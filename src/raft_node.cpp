#include "include/yyraft.h"

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <fcntl.h>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "encryption.h"
#include "http.h"
#include "p2p.h"
#include "raft.h"
#include "tool.h"
#include "yyasio.h"

namespace yyraft
{

namespace message
{

inline constexpr std::uint32_t RPC_MAGIC = 0x59525250;
inline constexpr std::uint16_t RPC_VERSION = 1;
inline constexpr std::size_t RPC_MAX_BODY_SIZE = 1024 * 1024;
inline constexpr std::size_t RPC_REQUEST_HEADER_SIZE = 4 + 2 + 2 + 8 + 4;
inline constexpr std::size_t RPC_RESPONSE_HEADER_SIZE = 4 + 2 + 2 + 8 + 4 + 4 + 4;
inline constexpr std::size_t RPC_CRC_SIZE = 4;

enum class RpcOp : std::uint16_t
{
    ProcessUserOp = 1,
    IsLeader = 2,
    GetLeader = 3,
    ConnectToPeer = 4,
};

struct RpcRequestHeader
{
    std::uint32_t magic = RPC_MAGIC;
    std::uint16_t version = RPC_VERSION;
    std::uint16_t op = 0;
    std::uint64_t id = 0;
    std::uint32_t body_size = 0;
};

struct RpcResponseHeader
{
    std::uint32_t magic = RPC_MAGIC;
    std::uint16_t version = RPC_VERSION;
    std::uint16_t op = 0;
    std::uint64_t id = 0;
    std::uint32_t status = 0;
    std::int32_t err = 0;
    std::uint32_t body_size = 0;
};

struct ProcessUserOpRequest
{
    std::uint32_t nonce = 0;
    std::uint64_t expire_index = 0;
    std::string encoded;
};

struct IsLeaderResponse
{
    bool is_leader = false;
};

struct GetLeaderResponse
{
    std::string leader_hex;
};

struct ConnectToPeerRequest
{
    std::string ip;
    std::uint16_t port = 0;
};

inline void pack(std::ostream& os, const RpcRequestHeader& value)
{
    pack(os, value.magic);
    pack(os, value.version);
    pack(os, value.op);
    pack(os, value.id);
    pack(os, value.body_size);
}

inline bool unpack(std::istream& is, RpcRequestHeader* value)
{
    return unpack(is, &value->magic)
        && unpack(is, &value->version)
        && unpack(is, &value->op)
        && unpack(is, &value->id)
        && unpack(is, &value->body_size);
}

inline void pack(std::ostream& os, const RpcResponseHeader& value)
{
    pack(os, value.magic);
    pack(os, value.version);
    pack(os, value.op);
    pack(os, value.id);
    pack(os, value.status);
    pack(os, static_cast<std::uint32_t>(value.err));
    pack(os, value.body_size);
}

inline bool unpack(std::istream& is, RpcResponseHeader* value)
{
    std::uint32_t err_bits = 0;
    const bool ok = unpack(is, &value->magic)
        && unpack(is, &value->version)
        && unpack(is, &value->op)
        && unpack(is, &value->id)
        && unpack(is, &value->status)
        && unpack(is, &err_bits)
        && unpack(is, &value->body_size);
    if (ok)
        value->err = static_cast<std::int32_t>(err_bits);
    return ok;
}

inline void pack(std::ostream& os, const ProcessUserOpRequest& value)
{
    pack(os, value.nonce);
    pack(os, value.expire_index);
    pack(os, value.encoded);
}

inline bool unpack(std::istream& is, ProcessUserOpRequest* value)
{
    return unpack(is, &value->nonce)
        && unpack(is, &value->expire_index)
        && unpack(is, &value->encoded);
}

inline void pack(std::ostream& os, const IsLeaderResponse& value)
{
    pack(os, value.is_leader);
}

inline bool unpack(std::istream& is, IsLeaderResponse* value)
{
    return unpack(is, &value->is_leader);
}

inline void pack(std::ostream& os, const GetLeaderResponse& value)
{
    pack(os, value.leader_hex);
}

inline bool unpack(std::istream& is, GetLeaderResponse* value)
{
    return unpack(is, &value->leader_hex);
}

inline void pack(std::ostream& os, const ConnectToPeerRequest& value)
{
    pack(os, value.ip);
    pack(os, value.port);
}

inline bool unpack(std::istream& is, ConnectToPeerRequest* value)
{
    return unpack(is, &value->ip)
        && unpack(is, &value->port);
}

} // namespace message

namespace
{

constexpr std::size_t kSchedulerEntries = 256;
constexpr long kPeerStopBudgetMs = 30000;
constexpr long kRpcStopBudgetMs = 5000;
constexpr long kHttpStopBudgetMs = 5000;
constexpr long kPollIntervalMs = 100;

std::uint32_t read_be32(const char* data)
{
    return (static_cast<std::uint32_t>(static_cast<unsigned char>(data[0])) << 24)
        | (static_cast<std::uint32_t>(static_cast<unsigned char>(data[1])) << 16)
        | (static_cast<std::uint32_t>(static_cast<unsigned char>(data[2])) << 8)
        | static_cast<std::uint32_t>(static_cast<unsigned char>(data[3]));
}

void append_be32(std::string* out, std::uint32_t value)
{
    out->push_back(static_cast<char>((value >> 24) & 0xFF));
    out->push_back(static_cast<char>((value >> 16) & 0xFF));
    out->push_back(static_cast<char>((value >> 8) & 0xFF));
    out->push_back(static_cast<char>(value & 0xFF));
}

void append_crc32(std::string* frame)
{
    const std::uint32_t crc = encryption::crc32(frame->data(), frame->size());
    append_be32(frame, crc);
}

bool verify_crc32(const char* raw_header, std::size_t header_size,
    const std::string& body, const char* raw_crc)
{
    std::uint32_t crc = encryption::crc32_init();
    crc = encryption::crc32_update(crc, raw_header, header_size);
    if (!body.empty())
        crc = encryption::crc32_update(crc, body.data(), body.size());
    crc = encryption::crc32_final(crc);
    return crc == read_be32(raw_crc);
}

std::string encode_request_frame(std::uint16_t op, std::uint64_t id, const std::string& body)
{
    message::RpcRequestHeader header;
    header.op = op;
    header.id = id;
    header.body_size = static_cast<std::uint32_t>(body.size());

    std::ostringstream out;
    message::pack(out, header);
    out.write(body.data(), static_cast<std::streamsize>(body.size()));
    std::string frame = out.str();
    append_crc32(&frame);
    return frame;
}

std::string encode_response_frame(const message::RpcResponseHeader& header,
    const std::string& body)
{
    message::RpcResponseHeader wire_header = header;
    wire_header.magic = message::RPC_MAGIC;
    wire_header.version = message::RPC_VERSION;
    wire_header.body_size = static_cast<std::uint32_t>(body.size());

    std::ostringstream out;
    message::pack(out, wire_header);
    out.write(body.data(), static_cast<std::streamsize>(body.size()));
    std::string frame = out.str();
    append_crc32(&frame);
    return frame;
}

bool decode_request_header(const char* raw_header, std::size_t header_size,
    message::RpcRequestHeader* header)
{
    std::istringstream in(std::string(raw_header, header_size));
    if (!message::unpack(in, header))
        return false;
    return header->magic == message::RPC_MAGIC
        && header->version == message::RPC_VERSION
        && header->body_size <= message::RPC_MAX_BODY_SIZE;
}

bool decode_response_header(const char* raw_header, std::size_t header_size,
    message::RpcResponseHeader* header)
{
    std::istringstream in(std::string(raw_header, header_size));
    if (!message::unpack(in, header))
        return false;
    return header->magic == message::RPC_MAGIC
        && header->version == message::RPC_VERSION
        && header->body_size <= message::RPC_MAX_BODY_SIZE;
}

bool read_exact_blocking(int fd, char* buffer, std::size_t len)
{
    std::size_t done = 0;
    while (done < len)
    {
        const ssize_t n = ::read(fd, buffer + done, len - done);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (n == 0)
            return false;
        done += static_cast<std::size_t>(n);
    }
    return true;
}

bool send_frame_blocking(int fd, const std::string& frame)
{
    std::size_t done = 0;
    while (done < frame.size())
    {
        const ssize_t n = ::send(fd, frame.data() + done, frame.size() - done, MSG_NOSIGNAL);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (n == 0)
            return false;
        done += static_cast<std::size_t>(n);
    }
    return true;
}

bool read_response_frame_blocking(int fd, message::RpcResponseHeader* header,
    std::string* body)
{
    std::array<char, message::RPC_RESPONSE_HEADER_SIZE> raw_header {};
    if (!read_exact_blocking(fd, raw_header.data(), raw_header.size()))
        return false;
    if (!decode_response_header(raw_header.data(), raw_header.size(), header))
        return false;

    body->resize(header->body_size);
    if (header->body_size > 0
        && !read_exact_blocking(fd, body->data(), body->size()))
    {
        return false;
    }

    std::array<char, message::RPC_CRC_SIZE> raw_crc {};
    if (!read_exact_blocking(fd, raw_crc.data(), raw_crc.size()))
        return false;
    return verify_crc32(raw_header.data(), raw_header.size(), *body, raw_crc.data());
}

yyasio::Task<bool> async_read_exact(yyasio::Scheduler* scheduler, int fd,
    void* buffer, std::size_t len)
{
    auto* bytes = static_cast<char*>(buffer);
    std::size_t done = 0;
    while (done < len)
    {
        const int n = co_await yyasio::read(scheduler, fd, bytes + done, len - done);
        if (n == -EINTR || n == -EAGAIN)
            continue;
        if (n <= 0)
            co_return false;
        done += static_cast<std::size_t>(n);
    }
    co_return true;
}

yyasio::Task<bool> async_send_all(yyasio::Scheduler* scheduler, int fd,
    const std::string& frame)
{
    std::size_t done = 0;
    while (done < frame.size())
    {
        const int n = co_await yyasio::send(
            scheduler, fd, frame.data() + done, frame.size() - done, MSG_NOSIGNAL);
        if (n == -EINTR || n == -EAGAIN)
            continue;
        if (n <= 0)
            co_return false;
        done += static_cast<std::size_t>(n);
    }
    co_return true;
}

enum class FrameReadStatus
{
    Ok,
    Closed,
    Invalid,
};

yyasio::Task<FrameReadStatus> read_request_frame_async(yyasio::Scheduler* scheduler,
    int fd, message::RpcRequestHeader* header, std::string* body)
{
    std::array<char, message::RPC_REQUEST_HEADER_SIZE> raw_header {};
    if (!(co_await async_read_exact(scheduler, fd, raw_header.data(), raw_header.size())))
        co_return FrameReadStatus::Closed;
    if (!decode_request_header(raw_header.data(), raw_header.size(), header))
        co_return FrameReadStatus::Invalid;

    body->resize(header->body_size);
    if (header->body_size > 0
        && !(co_await async_read_exact(scheduler, fd, body->data(), body->size())))
    {
        co_return FrameReadStatus::Closed;
    }

    std::array<char, message::RPC_CRC_SIZE> raw_crc {};
    if (!(co_await async_read_exact(scheduler, fd, raw_crc.data(), raw_crc.size())))
        co_return FrameReadStatus::Closed;
    if (!verify_crc32(raw_header.data(), raw_header.size(), *body, raw_crc.data()))
        co_return FrameReadStatus::Invalid;
    co_return FrameReadStatus::Ok;
}

bool wire_err_code(std::uint32_t raw, ErrCode* code)
{
    if (raw > static_cast<std::uint32_t>(ErrCode::Failed))
        return false;
    *code = static_cast<ErrCode>(raw);
    return true;
}

struct RpcReply
{
    message::RpcResponseHeader header;
    std::string body;
};

struct PendingRpc
{
    bool done = false;
    bool transport_ok = false;
    ErrCode error = ErrCode::Invalid;
    int error_no = 0;
    message::RpcResponseHeader header;
    std::string body;
    std::condition_variable cv;
};

class ClientChannel
{
public:
    explicit ClientChannel(int fd)
        : fd_(fd)
    {}

    ~ClientChannel()
    {
        if (fd_ >= 0)
            ::close(fd_);
    }

    ClientChannel(const ClientChannel&) = delete;
    ClientChannel& operator=(const ClientChannel&) = delete;

    int fd() const { return fd_; }

    Result<RpcReply> call(std::uint16_t op, const std::string& body)
    {
        if (body.size() > message::RPC_MAX_BODY_SIZE)
            return Result<RpcReply>(ErrCode::Invalid);

        auto waiter = std::make_shared<PendingRpc>();
        std::uint64_t id = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (broken_)
                return Result<RpcReply>(broken_code_, broken_err_);
            id = next_id_++;
            if (id == 0)
                id = next_id_++;
            pending_.emplace(id, waiter);
        }

        const std::string frame = encode_request_frame(op, id, body);
        bool send_ok = false;
        {
            std::lock_guard<std::mutex> lock(write_mutex_);
            send_ok = send_frame_blocking(fd_, frame);
        }
        if (!send_ok)
        {
            bool marked = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                auto iter = pending_.find(id);
                if (iter != pending_.end())
                {
                    pending_.erase(iter);
                    waiter->done = true;
                    waiter->transport_ok = false;
                    waiter->error = stopping_ ? ErrCode::NotRunning : ErrCode::Failed;
                    waiter->error_no = 0;
                    marked = true;
                }
            }
            if (marked)
                waiter->cv.notify_one();
        }

        std::unique_lock<std::mutex> lock(mutex_);
        waiter->cv.wait(lock, [&waiter]() { return waiter->done; });
        if (!waiter->transport_ok)
            return Result<RpcReply>(waiter->error, waiter->error_no);
        if (waiter->header.op != op)
            return Result<RpcReply>(ErrCode::Failed);
        return Result<RpcReply>(RpcReply{waiter->header, std::move(waiter->body)});
    }

    void complete(message::RpcResponseHeader header, std::string body)
    {
        std::shared_ptr<PendingRpc> waiter;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto iter = pending_.find(header.id);
            if (iter == pending_.end())
                return;
            waiter = std::move(iter->second);
            pending_.erase(iter);
            waiter->transport_ok = true;
            waiter->header = header;
            waiter->body = std::move(body);
            waiter->done = true;
        }
        waiter->cv.notify_one();
    }

    void mark_stopping()
    {
        std::vector<std::shared_ptr<PendingRpc>> waiters;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stopping_ = true;
            broken_ = true;
            broken_code_ = ErrCode::NotRunning;
            broken_err_ = 0;
            waiters = fail_all_locked(ErrCode::NotRunning, 0);
        }
        for (auto& waiter : waiters)
            waiter->cv.notify_one();
    }

    void fail_all(ErrCode code, int err = 0)
    {
        std::vector<std::shared_ptr<PendingRpc>> waiters;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (stopping_)
            {
                code = ErrCode::NotRunning;
                err = 0;
            }
            broken_ = true;
            broken_code_ = code;
            broken_err_ = err;
            waiters = fail_all_locked(code, err);
        }
        for (auto& waiter : waiters)
            waiter->cv.notify_one();
    }

    void shutdown_fd()
    {
        if (fd_ >= 0)
            ::shutdown(fd_, SHUT_RDWR);
    }

    bool is_stopping() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return stopping_;
    }

private:
    std::vector<std::shared_ptr<PendingRpc>> fail_all_locked(ErrCode code, int err)
    {
        std::vector<std::shared_ptr<PendingRpc>> waiters;
        waiters.reserve(pending_.size());
        for (auto& entry : pending_)
        {
            auto& waiter = entry.second;
            waiter->done = true;
            waiter->transport_ok = false;
            waiter->error = code;
            waiter->error_no = err;
            waiters.push_back(std::move(waiter));
        }
        pending_.clear();
        return waiters;
    }

    int fd_;
    mutable std::mutex mutex_;
    std::mutex write_mutex_;
    std::map<std::uint64_t, std::shared_ptr<PendingRpc>> pending_;
    std::uint64_t next_id_ = 1;
    bool stopping_ = false;
    bool broken_ = false;
    ErrCode broken_code_ = ErrCode::Failed;
    int broken_err_ = 0;
};

void client_reader_main(const std::shared_ptr<ClientChannel>& channel)
{
    for (;;)
    {
        message::RpcResponseHeader header;
        std::string body;
        if (!read_response_frame_blocking(channel->fd(), &header, &body))
        {
            channel->fail_all(channel->is_stopping() ? ErrCode::NotRunning : ErrCode::Failed);
            return;
        }
        channel->complete(header, std::move(body));
    }
}

struct ServerTransport
{
    ServerTransport(yyasio::Scheduler* scheduler_, int fd_)
        : scheduler(scheduler_)
        , fd(fd_)
        , write_event(scheduler_)
    {}

    void enqueue_response(std::string frame)
    {
        if (write_failed)
            return;
        write_queue.push_back(std::move(frame));
        write_event.set(1);
    }

    yyasio::Scheduler* scheduler;
    int fd;
    std::deque<std::string> write_queue;
    yyasio::Event<int> write_event;
    bool write_stopping = false;
    bool writer_done = false;
    bool write_failed = false;
    std::size_t active_handlers = 0;
};

yyasio::Task<void> rpc_writer_loop(ServerTransport* transport)
{
    for (;;)
    {
        while (!transport->write_queue.empty())
        {
            std::string frame = std::move(transport->write_queue.front());
            transport->write_queue.pop_front();
            if (!(co_await async_send_all(transport->scheduler, transport->fd, frame)))
            {
                transport->write_failed = true;
                transport->write_queue.clear();
                transport->writer_done = true;
                co_return;
            }
        }
        if (transport->write_stopping)
            break;
        co_await transport->write_event.wait();
    }
    transport->writer_done = true;
    co_return;
}

yyasio::Task<void> handle_rpc_request(ServerTransport* transport, raft::Node* raft_node,
    p2p::Node* p2p_node, message::RpcRequestHeader request_header, std::string request_body)
{
    message::RpcResponseHeader response_header;
    response_header.op = request_header.op;
    response_header.id = request_header.id;
    response_header.status = static_cast<std::uint32_t>(ErrCode::Success);
    response_header.err = 0;
    std::string response_body;

    switch (static_cast<message::RpcOp>(request_header.op))
    {
    case message::RpcOp::ProcessUserOp:
    {
        message::ProcessUserOpRequest request;
        std::istringstream in(request_body);
        if (!message::unpack(in, &request))
        {
            response_header.status = static_cast<std::uint32_t>(ErrCode::Invalid);
            break;
        }
        const Result<void> result = co_await raft_node->process_user_op(
            request.nonce, request.encoded, request.expire_index);
        response_header.status = static_cast<std::uint32_t>(result.code());
        response_header.err = result.err();
        break;
    }
    case message::RpcOp::IsLeader:
    {
        message::IsLeaderResponse response;
        if (raft_node->is_state_initialized())
        {
            response.is_leader = raft_node->current_leader() == raft_node->local_pubkey();
        }
        std::ostringstream out;
        message::pack(out, response);
        response_body = out.str();
        break;
    }
    case message::RpcOp::GetLeader:
    {
        if (!raft_node->is_state_initialized())
        {
            response_header.status = static_cast<std::uint32_t>(ErrCode::Invalid);
            break;
        }
        message::GetLeaderResponse response;
        response.leader_hex = tool::hexlify(raft_node->current_leader());
        std::ostringstream out;
        message::pack(out, response);
        response_body = out.str();
        break;
    }
    case message::RpcOp::ConnectToPeer:
    {
        message::ConnectToPeerRequest request;
        std::istringstream in(request_body);
        if (!message::unpack(in, &request) || request.ip.empty() || request.port == 0)
        {
            response_header.status = static_cast<std::uint32_t>(ErrCode::Invalid);
            break;
        }
        p2p_node->connect_to_peer(request.ip, request.port);
        break;
    }
    default:
        response_header.status = static_cast<std::uint32_t>(ErrCode::Invalid);
        break;
    }

    std::string frame = encode_response_frame(response_header, response_body);
    transport->enqueue_response(std::move(frame));
    --transport->active_handlers;
    co_return;
}

struct HttpStopHandler
{
    explicit HttpStopHandler(int server_fd)
        : _server_fd(server_fd)
    {
    }

    yyasio::Task<void> operator()(const nlohmann::json&, nlohmann::json& response) const
    {
        // wake the main loop's frame reader; its cleanup stops p2p, raft, HTTP and the scheduler
        ::shutdown(_server_fd, SHUT_RDWR);
        response["status"] = "ok";
        co_return;
    }

    int _server_fd = -1;
};

} // namespace

struct RaftNode::Impl
{
    Config config_;
    std::optional<encryption::seckey_t> seckey_;
    UserNode* user_node_ = nullptr;
    bool initialized_ = false;
    bool run_started_ = false;

    std::atomic<bool> running_{false};
    std::atomic<std::uint32_t> next_nonce_{1};

    std::mutex state_mutex_;
    std::shared_ptr<ClientChannel> rpc_channel_;

    std::mutex startup_mutex_;
    std::condition_variable startup_cv_;
    bool startup_done_ = false;
    bool startup_ok_ = false;

    std::mutex stop_mutex_;
    std::thread reader_thread_;
    std::thread thread_;

    ErrCode init(const Config& config)
    {
        if (initialized_ || run_started_)
        {
            return ErrCode::Invalid;
        }

        if (config.http.enabled
            && (config.http.sock_file.empty()
                || config.http.sock_file.size() >= sizeof(sockaddr_un::sun_path)
                || config.http.sock_file.find('\0') != std::string::npos))
        {
            return ErrCode::Invalid;
        }

        std::optional<encryption::seckey_t> seckey =
            encryption::load_private_key(config.p2p.seckey_file);
        if (!seckey)
        {
            return ErrCode::Invalid;
        }

        config_ = config;
        seckey_ = *seckey;
        initialized_ = true;
        return ErrCode::Success;
    }

    ErrCode register_user_node(UserNode* user_node)
    {
        if (!initialized_ || run_started_ || user_node == nullptr || user_node_ != nullptr)
        {
            return ErrCode::Invalid;
        }
        user_node_ = user_node;
        return ErrCode::Success;
    }

    ErrCode run()
    {
        if (!initialized_ || user_node_ == nullptr || run_started_)
        {
            return ErrCode::Invalid;
        }

        run_started_ = true;

        int fds[2] = { -1, -1 };
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) != 0)
        {
            return ErrCode::Failed;
        }

        const int flags = ::fcntl(fds[0], F_GETFL, 0);
        if (flags >= 0)
            ::fcntl(fds[0], F_SETFL, flags | O_NONBLOCK);

        auto channel = std::make_shared<ClientChannel>(fds[1]);
        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            rpc_channel_ = channel;
        }

        {
            std::lock_guard<std::mutex> lock(startup_mutex_);
            startup_done_ = false;
            startup_ok_ = false;
        }
        running_.store(true, std::memory_order_release);

        const int server_fd = fds[0];
        reader_thread_ = std::thread([channel]() { client_reader_main(channel); });
        thread_ = std::thread([this, server_fd, channel]() {
            thread_main(server_fd, channel);
        });

        bool ok = false;
        {
            std::unique_lock<std::mutex> lock(startup_mutex_);
            startup_cv_.wait(lock, [this]() { return startup_done_; });
            ok = startup_ok_;
        }
        if (!ok)
        {
            running_.store(false, std::memory_order_release);
            channel->mark_stopping();
            channel->shutdown_fd();
            if (reader_thread_.joinable())
                reader_thread_.join();
            if (thread_.joinable())
                thread_.join();
            {
                std::lock_guard<std::mutex> lock(state_mutex_);
                if (rpc_channel_ == channel)
                    rpc_channel_.reset();
            }
            return ErrCode::Failed;
        }
        return ErrCode::Success;
    }

    void stop() noexcept
    {
        std::lock_guard<std::mutex> stop_lock(stop_mutex_);
        running_.store(false, std::memory_order_release);

        std::shared_ptr<ClientChannel> channel;
        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            channel = rpc_channel_;
        }
        if (channel)
        {
            channel->mark_stopping();
            channel->shutdown_fd();
        }

        if (reader_thread_.joinable())
            reader_thread_.join();
        if (thread_.joinable())
            thread_.join();
        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            rpc_channel_.reset();
        }
    }

    void signal_startup(bool ok)
    {
        {
            std::lock_guard<std::mutex> lock(startup_mutex_);
            startup_done_ = true;
            startup_ok_ = ok;
        }
        startup_cv_.notify_all();
    }

    std::uint32_t next_nonce() noexcept
    {
        std::uint32_t nonce = next_nonce_.fetch_add(1, std::memory_order_relaxed);
        if (nonce == 0)
        {
            nonce = next_nonce_.fetch_add(1, std::memory_order_relaxed);
        }
        return nonce;
    }

    Result<RpcReply> rpc_call(message::RpcOp op, const std::string& body)
    {
        std::shared_ptr<ClientChannel> channel;
        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            channel = rpc_channel_;
        }
        if (!channel || !running_.load(std::memory_order_acquire))
            return Result<RpcReply>(ErrCode::NotRunning);
        return channel->call(static_cast<std::uint16_t>(op), body);
    }

    Result<void> process_user_op(const std::string& encoded_op)
    {
        message::ProcessUserOpRequest request;
        request.nonce = next_nonce();
        request.expire_index = 0;
        request.encoded = encoded_op;

        std::ostringstream out;
        message::pack(out, request);
        const Result<RpcReply> reply =
            rpc_call(message::RpcOp::ProcessUserOp, out.str());
        if (!reply.ok())
            return Result<void>(reply.code(), reply.err());

        const ErrCode status = wire_status_to_err_code((*reply).header.status);
        if (status == ErrCode::Success)
            return Result<void>();
        return Result<void>(status, (*reply).header.err);
    }

    ErrCode connect_to_peer(const std::string& node_ip, std::uint16_t port)
    {
        if (node_ip.empty() || port == 0)
            return ErrCode::Invalid;
        message::ConnectToPeerRequest request;
        request.ip = node_ip;
        request.port = port;

        std::ostringstream out;
        message::pack(out, request);
        const Result<RpcReply> reply =
            rpc_call(message::RpcOp::ConnectToPeer, out.str());
        if (!reply.ok())
            return reply.code();
        return wire_status_to_err_code((*reply).header.status);
    }

    bool is_leader()
    {
        const Result<RpcReply> reply = rpc_call(message::RpcOp::IsLeader, std::string());
        if (!reply.ok() || (*reply).header.status != static_cast<std::uint32_t>(ErrCode::Success))
            return false;

        message::IsLeaderResponse response;
        std::istringstream in((*reply).body);
        if (!message::unpack(in, &response))
            return false;
        return response.is_leader;
    }

    Result<std::string> get_leader()
    {
        const Result<RpcReply> reply = rpc_call(message::RpcOp::GetLeader, std::string());
        if (!reply.ok())
            return Result<std::string>(reply.code(), reply.err());

        const ErrCode status = wire_status_to_err_code((*reply).header.status);
        if (status != ErrCode::Success)
            return Result<std::string>(status, (*reply).header.err);

        message::GetLeaderResponse response;
        std::istringstream in((*reply).body);
        if (!message::unpack(in, &response))
            return Result<std::string>(ErrCode::Failed);
        return Result<std::string>(std::move(response.leader_hex));
    }

    static ErrCode wire_status_to_err_code(std::uint32_t raw)
    {
        ErrCode code = ErrCode::Failed;
        if (!wire_err_code(raw, &code))
            return ErrCode::Failed;
        return code;
    }

    yyasio::Task<void> main_loop(
        yyasio::Scheduler* scheduler,
        ServerTransport* transport,
        int server_fd,
        raft::Node* raft_node,
        p2p::Node* p2p_node,
        http::SimpleHttpServer* http_server)
    {
        co_await raft_node->run();
        p2p_node->run();
        if (http_server != nullptr)
            http_server->run();
        rpc_writer_loop(transport).detach();
        signal_startup(true);

        for (;;)
        {
            message::RpcRequestHeader header;
            std::string body;
            const FrameReadStatus status = co_await read_request_frame_async(
                scheduler, server_fd, &header, &body);
            if (status != FrameReadStatus::Ok)
                break;
            ++transport->active_handlers;
            handle_rpc_request(transport, raft_node, p2p_node, header, std::move(body)).detach();
        }

        ::shutdown(server_fd, SHUT_RDWR);

        p2p_node->shutdown();
        for (long waited = 0;
             waited < kPeerStopBudgetMs &&
             p2p_node->_status != p2p::Node::STOPPED;
             waited += kPollIntervalMs)
        {
            co_await yyasio::sleep(scheduler, std::chrono::milliseconds(kPollIntervalMs));
        }
        co_await raft_node->stop();

        if (http_server != nullptr)
        {
            http_server->stop();
            for (long waited = 0;
                 waited < kHttpStopBudgetMs && !http_server->stopped();
                 waited += kPollIntervalMs)
            {
                co_await yyasio::sleep(scheduler, std::chrono::milliseconds(kPollIntervalMs));
            }
        }

        for (long waited = 0;
             waited < kRpcStopBudgetMs && transport->active_handlers != 0;
             waited += kPollIntervalMs)
        {
            co_await yyasio::sleep(scheduler, std::chrono::milliseconds(kPollIntervalMs));
        }

        transport->write_stopping = true;
        transport->write_event.set(0);
        for (long waited = 0;
             waited < kRpcStopBudgetMs && !transport->writer_done;
             waited += kPollIntervalMs)
        {
            co_await yyasio::sleep(scheduler, std::chrono::milliseconds(kPollIntervalMs));
        }

        scheduler->stop();
        co_return;
    }

    void thread_main(int server_fd, const std::shared_ptr<ClientChannel>& channel)
    {
        auto scheduler = std::make_unique<yyasio::Scheduler>();
        if (scheduler->init(kSchedulerEntries) != yyasio::YYASIO_OK)
        {
            channel->fail_all(ErrCode::Failed);
            channel->shutdown_fd();
            ::close(server_fd);
            signal_startup(false);
            return;
        }

        auto raft_node = std::make_unique<raft::Node>(
            scheduler.get(), user_node_, &seckey_.value(), config_);
        auto p2p_node = std::make_unique<p2p::Node>(
            config_, raft_node.get(), scheduler.get());
        std::unique_ptr<http::SimpleHttpServer> http_server;
        if (config_.http.enabled)
        {
            http_server = std::make_unique<http::SimpleHttpServer>(config_, scheduler.get());
            http_server->register_json_handler("GET", "/p2p/status",
                http::handlers::P2PStatusHandler(p2p_node.get()));
            http_server->register_json_handler("GET", "/raft/status",
                http::handlers::RaftStatusHandler(raft_node.get()));
            http_server->register_json_handler("POST", "/raft/submit",
                http::handlers::SubmitOpHandler(raft_node.get()));
            http_server->register_json_handler("POST", "/raft/switch_leader",
                http::handlers::SwitchLeaderHandler(raft_node.get()));
            http_server->register_json_handler("POST", "/raft/get_tx",
                http::handlers::GetTxHandler(raft_node.get()));
            http_server->register_json_handler("POST", "/shutdown",
                http::handlers::ShutdownHandler(p2p_node.get()));
            http_server->register_json_handler("POST", "/stop", HttpStopHandler(server_fd));
        }
        ServerTransport transport(scheduler.get(), server_fd);

        main_loop(scheduler.get(), &transport, server_fd,
            raft_node.get(), p2p_node.get(), http_server.get()).detach();
        scheduler->run();

        running_.store(false, std::memory_order_release);
        channel->mark_stopping();
        channel->shutdown_fd();
        ::close(server_fd);

        http_server.reset();
        p2p_node.reset();
        raft_node.reset();
        scheduler.reset();
    }
};

RaftNode::RaftNode()
    : impl_(std::make_unique<Impl>())
{}

RaftNode::~RaftNode()
{
    impl_->stop();
}

ErrCode RaftNode::init(const Config& config)
{
    return impl_->init(config);
}

ErrCode RaftNode::register_user_node(UserNode* user_node)
{
    return impl_->register_user_node(user_node);
}

ErrCode RaftNode::run()
{
    return impl_->run();
}

void RaftNode::stop() noexcept
{
    impl_->stop();
}

Result<void> RaftNode::process_user_op(const std::string& encoded_op)
{
    return impl_->process_user_op(encoded_op);
}

ErrCode RaftNode::connect_to_peer(const std::string& node_ip, std::uint16_t port)
{
    return impl_->connect_to_peer(node_ip, port);
}

bool RaftNode::is_leader() const
{
    return impl_->is_leader();
}

Result<std::string> RaftNode::get_leader() const
{
    return impl_->get_leader();
}

} // namespace yyraft
