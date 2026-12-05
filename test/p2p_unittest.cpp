#define BOOST_TEST_MODULE P2PTest
#include <boost/test/unit_test.hpp>

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <ftw.h>
#include <iomanip>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <boost/test/unit_test.hpp>
#include "nlohmann/json.hpp"

#include "config.h"
#include "encryption.h"
#include "http.h"
#include "message.h"
#include "p2p.h"
#include "raft.h"
#include "yyasio.h"

using namespace yyraft;

namespace {

int unlink_cb(const char* fpath, const struct stat*, int, struct FTW*)
{
    ::remove(fpath);
    return 0;
}

// best-effort recursive delete; ignores a missing path
void remove_tree(const std::string& p)
{
    nftw(p.c_str(), unlink_cb, 16, FTW_DEPTH | FTW_PHYS);
}

// A per-process scratch dir under /dev/shm, named by PID. Held by fd; RAII-
// removed on scope exit (covers BOOST_REQUIRE throws). At construction it also
// reaps stale yyraft_ut_* dirs from crashed runs (older than a threshold, and
// never the live one), so nothing lingers indefinitely.
struct ShmDir
{
    std::string path;
    int fd = -1;
    explicit ShmDir(std::string p) : path(std::move(p))
    {
        reap_stale(path);
        if (::mkdir(path.c_str(), 0700) == 0)
            fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY);
    }
    static void reap_stale(const std::string& keep)
    {
        constexpr int MAX_AGE_SEC = 600;
        time_t now = time(nullptr);
        DIR* d = opendir("/dev/shm");
        if (!d)
            return;
        while (struct dirent* e = readdir(d))
        {
            if (strncmp(e->d_name, "yyraft_ut_", 10) != 0)
                continue;
            std::string full = std::string("/dev/shm/") + e->d_name;
            if (full == keep)
                continue;
            struct stat st;
            if (stat(full.c_str(), &st) == 0 && now - st.st_mtime > MAX_AGE_SEC)
                remove_tree(full);
        }
        closedir(d);
    }
    bool ok() const { return fd >= 0; }
    ~ShmDir()
    {
        if (fd >= 0)
            ::close(fd);
        remove_tree(path);
    }
    ShmDir(const ShmDir&) = delete;
    ShmDir& operator=(const ShmDir&) = delete;
};

// ---------------------------------------------------------------------------
// small utilities
// ---------------------------------------------------------------------------

std::string nodeid_hex(const message::NodeId& id)
{
    std::ostringstream os;
    os << std::hex << std::setfill('0');
    for (unsigned char c : id)
        os << std::setw(2) << static_cast<int>(c);
    return os.str();
}

// a transaction id with a recognizable, distinct pattern, so tests can tell ids apart
message::TransactionIdType make_trx_id(uint8_t v)
{
    message::TransactionIdType id{};
    id.fill(v);
    return id;
}

uint64_t now_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

// reserve a free TCP port on loopback by binding 0 and reading it back
uint16_t pick_free_port()
{
    int s = ::socket(AF_INET, SOCK_STREAM, 0);
    BOOST_REQUIRE_GE(s, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    BOOST_REQUIRE_EQUAL(::bind(s, (sockaddr*)&a, sizeof(a)), 0);
    socklen_t len = sizeof(a);
    BOOST_REQUIRE_EQUAL(::getsockname(s, (sockaddr*)&a, &len), 0);
    uint16_t port = ntohs(a.sin_port);
    ::close(s);
    return port;
}

void set_recv_timeout(int fd, int sec)
{
    struct timeval tv{ sec, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

bool send_all(int fd, const std::string& data)
{
    size_t off = 0;
    while (off < data.size())
    {
        ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
        if (n <= 0)
            return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

bool recv_all(int fd, char* p, size_t n)
{
    size_t off = 0;
    while (off < n)
    {
        ssize_t r = ::recv(fd, p + off, n - off, 0);
        if (r <= 0)
            return false;
        off += static_cast<size_t>(r);
    }
    return true;
}

// build a full wire frame: MessageHeader + packed MessageBody (no signature;
// the node neither signs on send nor reads a signature on recv).
std::string build_frame(const message::MessageBody& body)
{
    std::ostringstream bos;
    message::pack(bos, body);
    std::string b = bos.str();

    message::MessageHeader h;
    h.magic = message::MSG_MAGIC;
    h.send_time_in_ms = now_ms();
    h.body_size = static_cast<uint32_t>(b.size());

    std::ostringstream os;
    message::pack(os, h);
    return os.str() + b;
}

bool read_frame(int fd, message::MessageBody* out)
{
    char hdr[message::MESSAGE_HEADER_SIZE];
    if (!recv_all(fd, hdr, sizeof(hdr)))
        return false;
    std::istringstream hs(std::string(hdr, sizeof(hdr)));
    message::MessageHeader h;
    if (!message::unpack(hs, &h))
        return false;
    if (h.magic != message::MSG_MAGIC || h.body_size > message::MAX_MSG_SIZE)
        return false;
    std::string body(h.body_size, 0);
    if (h.body_size > 0 && !recv_all(fd, body.data(), h.body_size))
        return false;
    std::istringstream bs(body);
    return message::unpack(bs, out);
}

// connect to a peer's TCP port, retrying until it is listening (or timeout)
int connect_tcp(uint16_t port)
{
    for (int i = 0; i < 100; i++)
    {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(port);
        if (::connect(fd, (sockaddr*)&a, sizeof(a)) == 0)
        {
            set_recv_timeout(fd, 5);
            return fd;
        }
        ::close(fd);
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return -1;
}

struct HttpResponse
{
    int code = 0;
    std::string body;
};

// issue a request over the node's AF_UNIX HTTP socket. the server always answers
// with "Connection: close", so reading until EOF is the end-of-body signal.
HttpResponse http_request_unix(const std::string& sock_path, const std::string& method,
                              const std::string& url, const std::string& body = "")
{
    HttpResponse resp;
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::strncpy(a.sun_path, sock_path.c_str(), sizeof(a.sun_path) - 1);
    if (::connect(fd, (sockaddr*)&a, sizeof(a)) != 0)
    {
        ::close(fd);
        return resp;
    }
    set_recv_timeout(fd, 5);
    std::ostringstream req;
    req << method << " " << url << " HTTP/1.1\r\n"
        << "Host: localhost\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n"
        << "\r\n" << body;
    if (!send_all(fd, req.str()))
    {
        ::close(fd);
        return resp;
    }
    std::string raw, chunk(4096, 0);
    for (;;)
    {
        ssize_t n = ::recv(fd, chunk.data(), chunk.size(), 0);
        if (n <= 0)
            break;
        raw.append(chunk.data(), static_cast<size_t>(n));
    }
    ::close(fd);

    auto head_end = raw.find("\r\n\r\n");
    if (head_end == std::string::npos)
        return resp;
    // status line: "HTTP/1.1 <code> <reason>"
    auto first_line_end = raw.find("\r\n");
    if (raw.rfind("HTTP/1.1 ", 0) == 0 && first_line_end != std::string::npos)
    {
        std::string code_field = raw.substr(9, raw.find(' ', 9) - 9);
        if (!code_field.empty())
            resp.code = std::atoi(code_field.c_str());
    }
    resp.body = raw.substr(head_end + 4);
    return resp;
}

// issue a GET over the node's AF_UNIX HTTP socket and return the response body
std::string http_get_unix(const std::string& sock_path, const std::string& url)
{
    return http_request_unix(sock_path, "GET", url).body;
}

uint64_t elapsed_ms_since(const std::chrono::steady_clock::time_point& start)
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count());
}

// run pred until it holds or the budget runs out. returns the elapsed ms, so the
// caller can both assert ("< timeout" means satisfied) and log the latency
// introduced by a change
template <typename Pred>
uint64_t wait_for(Pred pred, uint64_t timeout_ms, uint64_t interval_ms = 100)
{
    auto start = std::chrono::steady_clock::now();
    for (;;)
    {
        if (pred())
            return elapsed_ms_since(start);
        uint64_t spent = elapsed_ms_since(start);
        if (spent >= timeout_ms)
            return spent;
        std::this_thread::sleep_for(std::chrono::milliseconds(interval_ms));
    }
}

// the "data" object of GET /p2p/status, or an empty object when the answer is not
// parseable, so polling helpers just see "not the expected state yet" instead of
// throwing on a half-written response
nlohmann::json get_status_data(const std::string& sock_path)
{
    std::string body = http_get_unix(sock_path, "/p2p/status");
    if (body.empty())
        return nlohmann::json::object();
    auto j = nlohmann::json::parse(body, nullptr, false);
    if (j.is_discarded() || !j.is_object() || !j.contains("data") || !j["data"].is_object())
        return nlohmann::json::object();
    return j["data"];
}

std::string node_status_of(const nlohmann::json& data)
{
    return data.value("status", std::string());
}

size_t count_running_connections(const nlohmann::json& data)
{
    if (!data.contains("connections") || !data["connections"].is_array())
        return 0;
    size_t n = 0;
    for (const auto& c : data["connections"])
    {
        if (c.is_object() && c.value("status", std::string()) == "RUNNING")
            n++;
    }
    return n;
}

// the node closes every connection fd while tearing down, so the peer must
// eventually see EOF. frames that arrive first (the farewell DisconnectMessage, or
// an unrelated AddressRequest) are consumed rather than treated as a failure.
bool wait_peer_eof(int fd, uint64_t timeout_ms, bool* saw_disconnect_msg)
{
    constexpr uint64_t kPollMs = 100;
    uint64_t waited = 0;
    while (waited < timeout_ms)
    {
        char peek = 0;
        ssize_t r = ::recv(fd, &peek, 1, MSG_PEEK | MSG_DONTWAIT);
        if (r == 0)
            return true; // EOF
        if (r > 0)
        {
            message::MessageBody in;
            if (read_frame(fd, &in) &&
                std::holds_alternative<message::DisconnectMessage>(in))
                *saw_disconnect_msg = true;
            continue; // consumed one frame, look for the next signal right away
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            return false; // a real socket error, not an empty queue
        std::this_thread::sleep_for(std::chrono::milliseconds(kPollMs));
        waited += kPollMs;
    }
    return false;
}

// ---------------------------------------------------------------------------
// driving a Hello handshake from the outside
// ---------------------------------------------------------------------------

// a connection from an "external peer" plus the first thing the node answered with.
// the fd is owned here and closed on scope exit, so a failing BOOST_REQUIRE cannot
// leave it behind
struct PeerHelloResult
{
    int fd = -1;
    message::MessageBody answer;
    bool answered = false;
    // the node tears a rejected connection down after the DisconnectMessage
    bool closed_by_node = false;

    PeerHelloResult() = default;
    PeerHelloResult(const PeerHelloResult&) = delete;
    PeerHelloResult& operator=(const PeerHelloResult&) = delete;
    ~PeerHelloResult() { if (fd >= 0) ::close(fd); }
};

// a Hello as an outside peer advertises itself. for an inbound connection the node
// insists that the advertised ip is the address the connection really came from, so
// "127.0.0.1" is the only value that gets through on loopback
message::HelloMessage make_hello(const yyraft::Config& config, const message::NodeId& from,
                                const std::string& ip, uint16_t port)
{
    message::HelloMessage hello;
    hello.network_id = config.p2p.network_id;
    hello.from = from;
    hello.ip = ip;
    hello.port = port;
    return hello;
}

// a peer node id that differs from the node's own and from every other generated one,
// so each scenario gets a fresh identity and cannot trip the duplicate connection
// check by accident
message::NodeId peer_id_like(const message::NodeId& node_id, int i)
{
    message::NodeId id = node_id;
    id[0] ^= static_cast<unsigned char>(i + 1);
    return id;
}

const char* disconnect_reason_name(message::DisconnectMessage::DisconnectReason reason)
{
    switch (reason)
    {
    case message::DisconnectMessage::NONE: return "NONE";
    case message::DisconnectMessage::NETWORK_ID_MISMATCH: return "NETWORK_ID_MISMATCH";
    case message::DisconnectMessage::CONNECTION_DUPLICATE: return "CONNECTION_DUPLICATE";
    case message::DisconnectMessage::MESSAGE_INVALID: return "MESSAGE_INVALID";
    case message::DisconnectMessage::TOO_MANY_CONNECTIONS: return "TOO_MANY_CONNECTIONS";
    case message::DisconnectMessage::NORMAL_SHUTDOWN: return "NORMAL_SHUTDOWN";
    }
    return "UNKNOWN";
}

std::string describe_answer(const message::MessageBody& answer)
{
    if (std::holds_alternative<message::HelloMessage>(answer))
        return "HelloMessage";
    if (std::holds_alternative<message::HeartbeatMessage>(answer))
        return "HeartbeatMessage";
    if (const auto* d = std::get_if<message::DisconnectMessage>(&answer))
        return std::string("DisconnectMessage(") + disconnect_reason_name(d->reason) + ")";
    if (std::holds_alternative<message::AddressRequestMessage>(answer))
        return "AddressRequestMessage";
    if (std::holds_alternative<message::AddressMessage>(answer))
        return "AddressMessage";
    return "unrecognized message";
}

std::string describe_answer(const PeerHelloResult& r)
{
    return r.answered ? describe_answer(r.answer) : std::string("no answer");
}

// connect, send one Hello and record how the node reacted. waiting for the close only
// when the node actually meant to drop us, so an accepted handshake costs no timeout
void send_hello(uint16_t listen_port, const message::HelloMessage& hello, PeerHelloResult* out)
{
    out->fd = connect_tcp(listen_port);
    BOOST_REQUIRE_GE(out->fd, 0);
    BOOST_REQUIRE(send_all(out->fd, build_frame(message::MessageBody{hello})));

    out->answered = read_frame(out->fd, &out->answer);
    if (!out->answered || std::holds_alternative<message::DisconnectMessage>(out->answer))
    {
        bool ignored = false;
        out->closed_by_node = wait_peer_eof(out->fd, 5000, &ignored);
    }
}

// a rejected Hello owes the peer two things: a DisconnectMessage naming the reason, so
// the other side knows why it was turned away, and then the close, so no half built
// connection is left occupying a slot
void expect_rejected(const PeerHelloResult& r,
                     message::DisconnectMessage::DisconnectReason expected, const char* what)
{
    const auto* d = r.answered ? std::get_if<message::DisconnectMessage>(&r.answer) : nullptr;
    BOOST_CHECK_MESSAGE(d != nullptr && d->reason == expected,
                        what << ": expected " << disconnect_reason_name(expected)
                             << ", got " << describe_answer(r));
    BOOST_CHECK_MESSAGE(r.closed_by_node,
                        what << ": the node did not close the rejected connection");
}

// is the node reporting a RUNNING connection for this peer id? the status API is the
// only view of the node this thread is allowed to read
bool has_running_connection(const nlohmann::json& data, const std::string& peer_id_hex)
{
    if (!data.contains("connections") || !data["connections"].is_array())
        return false;
    for (const auto& c : data["connections"])
    {
        if (c.is_object() && c.value("status", std::string()) == "RUNNING" &&
            c.value("node_id", std::string()) == peer_id_hex)
            return true;
    }
    return false;
}

size_t reported_connection_count(const nlohmann::json& data)
{
    if (!data.contains("connections") || !data["connections"].is_array())
        return 0;
    return data["connections"].size();
}

// the production intervals of the node's periodic loops are far too slow to wait for:
// a shutdown only completes once every loop has noticed the stopping state at its next
// tick, which with the 5s/10s defaults costs tens of seconds per test case. p2p.cpp
// clamps non-positive values to 1s, so 1 is the floor here.
void use_fast_intervals(yyraft::Config& config)
{
    config.p2p.heartbeat_check_interval_in_seconds = 1;
    config.p2p.connection_cleanup_interval_in_seconds = 1;
    config.p2p.peer_connect_interval_in_seconds = 1;
    config.p2p.address_request_interval_in_seconds = 1;
    config.p2p.peer_db_store_interval_in_seconds = 1;
}

// ---------------------------------------------------------------------------
// TestNode: a node, its http status API and the scheduler they share, on one thread
// ---------------------------------------------------------------------------
//
// A test brings it up with start() and takes it down with stop(). Everything that
// touches the io_uring ring stays on that one thread (the ring is set up
// SINGLE_ISSUER), the shutdown included: stop() only asks for it over the http API
// and then joins, so no coroutine is ever resumed from the wrong thread. The order
// the chain inside follows is node -> http server -> scheduler, because the status
// API is the channel through which the wind-down is observable and must therefore be
// the last thing to go. stop() returning is itself the assertion that every
// coroutine the node started has finished.
class TestNode
{
public:
    // config is kept by value: p2p::Node and SimpleHttpServer both store it by
    // reference, and both of them live inside this object
    explicit TestNode(const Config& config): _config(config) {}

    ~TestNode() { stop(); }

    TestNode(const TestNode&) = delete;
    TestNode& operator=(const TestNode&) = delete;

    // write the node key (unless the key file is already there), the scheduler, the
    // node and its http server. nothing is running when this returns
    void prepare()
    {
        if (!std::ifstream(_config.p2p.seckey_file).is_open())
        {
            // keys come from outside the program in production, so the test just writes
            // a fixed scalar. it is tied to the listen port so two nodes never end up
            // sharing a node id, and it stays clear of the zero scalar, which is not a
            // usable key
            encryption::seckey_t key = {};
            key[31] = uint8_t((_config.p2p.listen_port % 254) + 1);
            BOOST_REQUIRE(encryption::save_private_key(key, _config.p2p.seckey_file));
        }

        _scheduler = std::make_unique<yyasio::Scheduler>();
        // a hello reports the peer to raft through register_peer, so p2p needs a real raft
        // node behind the pointer. nothing of raft runs here: its loops are never started,
        // and register_peer only touches the in-memory peer table, so a null UserNode and
        // key are enough
        _raft_node = std::make_unique<raft::Node>(_scheduler.get(), nullptr, nullptr, _config);
        _node = std::make_unique<p2p::Node>(_config, _raft_node.get(), _scheduler.get());
        _http_server = std::make_unique<http::SimpleHttpServer>(_config, _scheduler.get());
        _http_server->register_json_handler("GET", "/p2p/status",
            http::handlers::P2PStatusHandler(_node.get()));
        _http_server->register_json_handler("POST", "/shutdown",
            [this](const nlohmann::json&, nlohmann::json& response) -> yyasio::Task<void> {
                shutdown_chain().detach();
                response["status"] = "ok";
                co_return;
            });
    }

    // run() on a worker thread, then wait until the status API answers: that is the
    // node listening. bounded, so a loop that never got going fails the test instead
    // of hanging the binary
    void start(uint64_t ready_timeout_ms = 5000)
    {
        BOOST_REQUIRE(_node != nullptr); // prepare() first
        _thread = std::thread([this] { run(); });
        BOOST_CHECK_MESSAGE(wait_for([this] { return status().contains("status"); },
                                     ready_timeout_ms, 20) < ready_timeout_ms,
                            "node did not come up, http socket " << _config.http.sock_file);
    }

    // shut down the way an operator would, then wait for the thread
    void stop()
    {
        if (!_thread.joinable())
            return; // never started, or already stopped

        BOOST_CHECK_EQUAL(
            http_request_unix(_config.http.sock_file, "POST", "/shutdown").code, 200);

        // the chain waits with a deadline and always reaches its own scheduler stop,
        // so the loop normally returns by itself. if it does not, something is wedged:
        // report it and hand the loop one more completion through the still live http
        // server rather than hanging forever in join()
        if (!wait_for([this] { return _loop_exited.load(); }, kJoinGraceMs, 20))
        {
            BOOST_ERROR("scheduler loop did not exit on its own, poking it once");
            (void)http_get_unix(_config.http.sock_file, "/p2p/status");
            wait_for([this] { return _loop_exited.load(); }, kJoinGraceMs, 20);
        }
        _thread.join();
        BOOST_CHECK_MESSAGE(_shutdown_ok, "shutdown did not complete: " << _shutdown_note);
    }

    // the "data" object of GET /p2p/status; empty when the server is not answering
    nlohmann::json status() const { return get_status_data(_config.http.sock_file); }

    uint16_t listen_port() const { return _config.p2p.listen_port; }
    const std::string& sock_file() const { return _config.http.sock_file; }
    message::NodeId node_id() const { return _node->node_id(); }
    const yyraft::Config& config() const { return _config; }

private:
    // the node's wind-down is dominated by the ticks of its own background loops, so
    // these budgets sit well above what a healthy shutdown takes with
    // use_fast_intervals() (measured ~2s); kJoinGraceMs has to cover both stage
    // budgets put together
    constexpr static uint64_t kNodeStopBudgetMs = 30000;
    constexpr static uint64_t kServerStopBudgetMs = 5000;
    constexpr static uint64_t kJoinGraceMs = kNodeStopBudgetMs + kServerStopBudgetMs + 5000;

    void run()
    {
        // io_uring with SINGLE_ISSUER must be created and drained by the same thread
        if (_scheduler->init(256) != yyasio::YYASIO_OK)
        {
            std::cerr << "TestNode: scheduler init failed\n";
            _loop_exited.store(true);
            return;
        }
        // run_in_thread's worker pool, on the thread that runs this node's ring
        _scheduler->create_thread_pool(5);
        _node->run();
        _http_server->run();
        _scheduler->run();
        _loop_exited.store(true);
    }

    yyasio::Task<void> sleep_ms(long ms)
    {
        struct __kernel_timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
        co_await yyasio::timeout(_scheduler.get(), &ts);
        co_return;
    }

    // runs on the node's thread. both waits are bounded and the stage that timed out
    // is recorded, so stop() can name the problem instead of hanging on it
    yyasio::Task<void> shutdown_chain()
    {
        bool ok = true;
        uint64_t waited = 0;

        _node->shutdown();

        // reading _status here is safe: this coroutine runs on the only thread that
        // writes it. STOPPED is reached after do_shutdown watched every background loop
        // finish and every connection tear down
        while (_node->_status != p2p::Node::STOPPED && waited < kNodeStopBudgetMs)
        {
            co_await sleep_ms(100);
            waited += 100;
        }

        if (_node->_status != p2p::Node::STOPPED)
        {
            ok = false;
            _shutdown_note = "node never reached STOPPED";
        }
        else
        {
            // the status API stayed alive through the whole wind-down above; it is the
            // last channel to go
            _http_server->stop();
            waited = 0;
            while (!_http_server->stopped() && waited < kServerStopBudgetMs)
            {
                co_await sleep_ms(100);
                waited += 100;
            }
            if (!_http_server->stopped())
            {
                ok = false;
                _shutdown_note = "http server never left its accept loop";
            }
        }

        _shutdown_ok = ok;
        // once the server is gone no request is left on the ring that could sleep
        // forever, so run() observes the flag on its next turn; when a stage timed out
        // this is also what keeps stop() from hanging on a wedged node
        _scheduler->stop();
        co_return;
    }

    Config _config;
    // declared before _node so the node that points at it is destroyed first
    std::unique_ptr<raft::Node> _raft_node;
    std::unique_ptr<p2p::Node> _node;
    std::unique_ptr<yyasio::Scheduler> _scheduler;
    std::unique_ptr<http::SimpleHttpServer> _http_server;
    std::thread _thread;
    std::atomic<bool> _loop_exited{false};
    bool _shutdown_ok = false;
    std::string _shutdown_note;
};

} // namespace

BOOST_AUTO_TEST_SUITE(P2PTests)

// One node on its own thread, and the test main thread playing an external peer over
// loopback: a Hello handshake, then an AddressRequest. Internal state is only read
// through the HTTP status API, which runs on the node's own thread, so the test never
// touches Node members from the wrong thread - not even at teardown.
BOOST_AUTO_TEST_CASE(test_hello_handshake_and_status)
{
    // --- isolated scratch dir under /dev/shm, named by pid, auto-cleaned ---
    const std::string base = "/dev/shm/yyraft_ut_" + std::to_string(::getpid());
    ShmDir shm(base);
    BOOST_REQUIRE(shm.ok());

    yyraft::Config config;
    config.p2p.network_id = "test_network";
    config.p2p.service_ip = "127.0.0.1";
    config.p2p.listen_port = pick_free_port();
    // TestNode::prepare() writes a fixed private key into this file, so node_id() is a
    // real pubkey hash and there is no separate key setup here
    config.p2p.seckey_file = base + "/node.bin";
    config.p2p.peer_db_file = base + "/peer.db";
    config.http.sock_file = base + "/status.sock";

    use_fast_intervals(config);

    TestNode node(config);
    node.prepare();
    node.start();

    // the intervals this test overrode have to come back out of the status dump: a
    // config field that is not reported there is how a mis-wired interval hides, and
    // it is also what makes a slow shutdown diagnosable in the field
    {
        nlohmann::json dumped = node.status()["config"];
        BOOST_REQUIRE_MESSAGE(dumped.is_object(), "status dump has no config object");
        BOOST_CHECK_EQUAL(dumped.value("p2p.heartbeat_check_interval_in_seconds", 0),
                          config.p2p.heartbeat_check_interval_in_seconds);
        BOOST_CHECK_EQUAL(dumped.value("p2p.peer_connect_interval_in_seconds", 0),
                          config.p2p.peer_connect_interval_in_seconds);
        BOOST_CHECK_EQUAL(dumped.value("p2p.address_request_interval_in_seconds", 0),
                          config.p2p.address_request_interval_in_seconds);
        BOOST_CHECK_EQUAL(dumped.value("p2p.peer_db_store_interval_in_seconds", 0),
                          config.p2p.peer_db_store_interval_in_seconds);
        BOOST_CHECK_EQUAL(dumped.value("p2p.peer_db_file", std::string()),
                          config.p2p.peer_db_file);
    }

    // ------------------------------------------------------------------
    // 1) external peer connects and performs the Hello handshake
    // ------------------------------------------------------------------
    int peer = connect_tcp(node.listen_port());
    BOOST_REQUIRE_GE(peer, 0);

    message::HelloMessage my_hello;
    my_hello.network_id = config.p2p.network_id;
    my_hello.from = node.node_id();
    my_hello.from[0] ^= 0xFF;         // any distinct id; here reuse ours
    my_hello.ip = "127.0.0.1";        // inbound must advertise the socket source ip
    // a port nothing listens on. advertising the node's own listen_port would have
    // the node dial itself once this peer reaches the db, and the self connection
    // would show up in the state the later assertions look at
    my_hello.port = pick_free_port();
    BOOST_REQUIRE(send_all(peer, build_frame(message::MessageBody{my_hello})));

    message::MessageBody reply;
    BOOST_REQUIRE(read_frame(peer, &reply));
    BOOST_REQUIRE(std::holds_alternative<message::HelloMessage>(reply));
    const auto& node_hello = std::get<message::HelloMessage>(reply);
    BOOST_CHECK_EQUAL(node_hello.network_id, config.p2p.network_id);
    BOOST_CHECK(node_hello.from == node.node_id());   // node identifies itself by pubkey hash

    // ------------------------------------------------------------------
    // 2) read internal state via HTTP (runs on the node scheduler thread)
    // ------------------------------------------------------------------
    const std::string peer_id = nodeid_hex(my_hello.from);
    constexpr uint64_t kUpTimeoutMs = 10000;
    uint64_t up_ms = wait_for([&] {
        nlohmann::json data = node.status();
        if (!data.contains("connections") || !data["connections"].is_array())
            return false;
        for (const auto& c : data["connections"])
        {
            if (c.is_object() && c.value("status", std::string()) == "RUNNING" &&
                c.value("node_id", std::string()) == peer_id)
                return true;
        }
        return false;
    }, kUpTimeoutMs);
    BOOST_CHECK_MESSAGE(up_ms < kUpTimeoutMs, "the peer connection never reached RUNNING");

    // ------------------------------------------------------------------
    // 3) AddressRequest -> node replies with an (empty) AddressMessage
    // ------------------------------------------------------------------
    BOOST_REQUIRE(send_all(peer, build_frame(message::MessageBody{message::AddressRequestMessage{}})));
    message::MessageBody addr_reply;
    BOOST_REQUIRE(read_frame(peer, &addr_reply));
    BOOST_CHECK(std::holds_alternative<message::AddressMessage>(addr_reply));
    // the only peer it knows is the one asking, and that one is excluded
    BOOST_CHECK(std::get<message::AddressMessage>(addr_reply).addresses.empty());

    ::close(peer);

    node.stop();

    // shm's destructor (already in scope) closes the dir fd and removes the whole
    // tree; no explicit unlink needed here.
}

// Everything the node should refuse to finish a handshake over. Each scenario gets a
// fresh peer id, so a rejection can never be mistaken for the duplicate connection
// check firing, and the positive controls at the top and in the middle prove that the
// setup works - a failure below is then about the one field that was changed.
BOOST_AUTO_TEST_CASE(test_rejected_hello_messages)
{
    const std::string base = "/dev/shm/yyraft_ut_" + std::to_string(::getpid()) + "_badhello";
    ShmDir shm(base);
    BOOST_REQUIRE(shm.ok());

    yyraft::Config config;
    config.p2p.network_id = "test_network";
    config.p2p.service_ip = "127.0.0.1";
    config.p2p.listen_port = pick_free_port();
    config.p2p.seckey_file = base + "/node.bin";
    config.p2p.peer_db_file = base + "/peer.db";
    config.http.sock_file = base + "/status.sock";
    use_fast_intervals(config);

    TestNode node(config);
    node.prepare();
    node.start();

    // --- positive control: this is what a good Hello looks like ---
    {
        PeerHelloResult r;
        send_hello(node.listen_port(),
                   make_hello(config, peer_id_like(node.node_id(), 0), "127.0.0.1",
                              pick_free_port()), &r);
        BOOST_CHECK_MESSAGE(r.answered &&
                            std::holds_alternative<message::HelloMessage>(r.answer),
                            "a valid Hello was not accepted, got " << describe_answer(r));
    }

    // --- a peer on another network: turned away, and told why ---
    {
        message::HelloMessage hello = make_hello(config, peer_id_like(node.node_id(), 1),
                                                "127.0.0.1", pick_free_port());
        hello.network_id = "some_other_chain";
        PeerHelloResult r;
        send_hello(node.listen_port(), hello, &r);
        expect_rejected(r, message::DisconnectMessage::NETWORK_ID_MISMATCH, "other network_id");
    }

    // --- port 0 is not a service address; nothing could ever be dialled back ---
    {
        PeerHelloResult r;
        send_hello(node.listen_port(),
                   make_hello(config, peer_id_like(node.node_id(), 2), "127.0.0.1", 0), &r);
        expect_rejected(r, message::DisconnectMessage::MESSAGE_INVALID, "zero port");
    }

    // --- an ip that is not an address at all ---
    {
        PeerHelloResult r;
        send_hello(node.listen_port(),
                   make_hello(config, peer_id_like(node.node_id(), 3), "not-an-address",
                              pick_free_port()), &r);
        expect_rejected(r, message::DisconnectMessage::MESSAGE_INVALID, "unparsable ip");
    }

    // --- a peer naming an address the connection did not come from. this is the check
    //     that keeps any peer from getting the node to advertise, and later dial,
    //     addresses it does not actually own ---
    {
        PeerHelloResult r;
        send_hello(node.listen_port(),
                   make_hello(config, peer_id_like(node.node_id(), 4), "8.8.8.8",
                              pick_free_port()), &r);
        expect_rejected(r, message::DisconnectMessage::MESSAGE_INVALID, "ip of another address");
    }

    // --- "0.0.0.0" is the documented please-detect-me value, not an invalid address ---
    {
        PeerHelloResult r;
        send_hello(node.listen_port(),
                   make_hello(config, peer_id_like(node.node_id(), 5), "0.0.0.0",
                              pick_free_port()), &r);
        BOOST_CHECK_MESSAGE(r.answered &&
                            std::holds_alternative<message::HelloMessage>(r.answer),
                            "a Hello with ip 0.0.0.0 should be accepted, got " << describe_answer(r));
    }

    // --- an established connection is not re-handshaked ---
    {
        const message::NodeId id = peer_id_like(node.node_id(), 6);
        PeerHelloResult a;
        send_hello(node.listen_port(), make_hello(config, id, "127.0.0.1", pick_free_port()), &a);
        BOOST_REQUIRE_MESSAGE(a.answered &&
                              std::holds_alternative<message::HelloMessage>(a.answer),
                              "the baseline handshake for the re-Hello case failed, got "
                                  << describe_answer(a));

        BOOST_REQUIRE(send_all(a.fd, build_frame(message::MessageBody{
                          make_hello(config, id, "127.0.0.1", pick_free_port())})));
        message::MessageBody second;
        const bool got = read_frame(a.fd, &second);
        const auto* d = got ? std::get_if<message::DisconnectMessage>(&second) : nullptr;
        BOOST_CHECK_MESSAGE(d != nullptr &&
                            d->reason == message::DisconnectMessage::MESSAGE_INVALID,
                            "a second Hello on an established connection should be rejected with "
                            "MESSAGE_INVALID, got "
                                << (got ? describe_answer(second) : std::string("no answer")));
        bool ignored = false;
        BOOST_CHECK_MESSAGE(wait_peer_eof(a.fd, 5000, &ignored),
                            "the node did not close the connection after the re-Hello");
    }

    // --- none of the rejections above may leave a connection behind: every refused
    //     handshake has to be reaped, not linger in the table as a zombie ---
    {
        constexpr uint64_t kReapedTimeoutMs = 5000;
        uint64_t reaped_ms = wait_for([&] {
            nlohmann::json data = node.status();
            return data.contains("connections") && reported_connection_count(data) == 0;
        }, kReapedTimeoutMs);
        BOOST_CHECK_MESSAGE(reaped_ms < kReapedTimeoutMs,
                            "rejected connections were not cleaned up, still reporting "
                                << reported_connection_count(node.status()));
    }

    // --- two connections from one peer id: the newcomer loses, the incumbent stays ---
    {
        const message::NodeId id = peer_id_like(node.node_id(), 7);
        const uint16_t service_port = pick_free_port();

        PeerHelloResult first;
        send_hello(node.listen_port(), make_hello(config, id, "127.0.0.1", service_port), &first);
        BOOST_REQUIRE_MESSAGE(first.answered &&
                              std::holds_alternative<message::HelloMessage>(first.answer),
                              "the first connection should be accepted, got "
                                  << describe_answer(first));

        PeerHelloResult second;
        send_hello(node.listen_port(), make_hello(config, id, "127.0.0.1", service_port), &second);
        expect_rejected(second, message::DisconnectMessage::CONNECTION_DUPLICATE,
                        "a second connection from the same peer id");

        // the tie breaker picks one winner; it must not clear both out
        BOOST_CHECK_MESSAGE(has_running_connection(node.status(), nodeid_hex(id)),
                            "the existing connection was dropped along with the duplicate");
    }

    node.stop();
}

// A node on its own thread, one handshaked peer, and a shutdown driven exactly the
// way an operator drives it. node.stop() can only come back after the shutdown chain
// inside has seen the node reach STOPPED, the http server leave its accept loop and
// the scheduler loop return, so what is asserted below is what the wind-down leaves
// behind, not the states flashing by.
BOOST_AUTO_TEST_CASE(test_graceful_shutdown)
{
    const std::string base = "/dev/shm/yyraft_ut_" + std::to_string(::getpid()) + "_stop";
    ShmDir shm(base);
    BOOST_REQUIRE(shm.ok());

    yyraft::Config config;
    config.p2p.network_id = "test_network";
    config.p2p.service_ip = "127.0.0.1";
    config.p2p.listen_port = pick_free_port();
    config.p2p.seckey_file = base + "/node.bin";
    config.p2p.peer_db_file = base + "/peer.db";
    config.http.sock_file = base + "/status.sock";

    use_fast_intervals(config);

    TestNode node(config);
    node.prepare();
    node.start();

    int peer = connect_tcp(node.listen_port());
    BOOST_REQUIRE_GE(peer, 0);

    message::HelloMessage hello;
    hello.network_id = config.p2p.network_id;
    hello.from = node.node_id();
    hello.from[0] ^= 0xFF;              // somebody else, not us
    hello.ip = "127.0.0.1";             // an inbound peer must match the socket source ip
    // nothing listens on this port. advertising node.listen_port instead would have
    // the node dial *itself* as soon as the record reaches the db, and the resulting
    // self connections would need explaining
    hello.port = pick_free_port();
    BOOST_REQUIRE(send_all(peer, build_frame(message::MessageBody{hello})));

    message::MessageBody reply;
    BOOST_REQUIRE(read_frame(peer, &reply));
    BOOST_REQUIRE(std::holds_alternative<message::HelloMessage>(reply));

    // make the stop path tear down a live connection, not an empty list
    constexpr uint64_t kUpTimeoutMs = 10000;
    uint64_t up_ms = wait_for([&] {
        nlohmann::json data = node.status();
        return node_status_of(data) == "RUNNING" && count_running_connections(data) > 0;
    }, kUpTimeoutMs);
    BOOST_CHECK_MESSAGE(up_ms < kUpTimeoutMs, "the connection never reached RUNNING");

    node.stop();

    // the http server is gone, listen fd closed and socket file removed
    BOOST_CHECK(!std::ifstream(node.sock_file()).is_open());
    {
        int probe = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(node.listen_port());
        BOOST_CHECK_MESSAGE(::connect(probe, (sockaddr*)&a, sizeof(a)) < 0,
                            "the listen port is still accepting");
        ::close(probe);
    }

    // the peer lost its connection, which takes every recv/send/monitor loop of that
    // connection finishing. the farewell DisconnectMessage is recorded rather than
    // asserted: its write SQE may lose the narrow race against cancel_fd
    bool saw_farewell = false;
    BOOST_CHECK_MESSAGE(wait_peer_eof(peer, 10000, &saw_farewell),
                        "the node did not close the peer connection");
    BOOST_TEST_MESSAGE("farewell DisconnectMessage received: " << (saw_farewell ? "yes" : "no"));
    ::close(peer);

    // the store loop flushed before the node reported STOPPED, so the handshaked peer
    // is on disk - and no half-empty key made it into the file either
    std::ifstream dbf(config.p2p.peer_db_file);
    BOOST_REQUIRE(dbf.is_open());
    bool found_peer = false;
    for (std::string line; std::getline(dbf, line);)
    {
        if (line.empty())
            continue;
        auto j = nlohmann::json::parse(line, nullptr, false);
        BOOST_REQUIRE_MESSAGE(!j.is_discarded(), "malformed peer db line: " << line);
        BOOST_CHECK(!j.value("ip", std::string()).empty());
        BOOST_CHECK_NE(j.value("port", 0), 0);
        found_peer = found_peer ||
            (j.value("ip", std::string()) == "127.0.0.1" &&
             j.value("port", 0) == static_cast<int>(hello.port));
    }
    BOOST_CHECK_MESSAGE(found_peer, "the handshaked peer was not persisted to the db");
}

// The advertise/fetch books are no longer six helpers on PeerConnection: they are plain
// containers on raft::PeerStatus, keyed by message::TxInfo{index, tx_id}, ordered by
// TxInfoCmp, and truncate() is the only operation over them. So this is a white-box unit
// test of PeerStatus.
//
// It used to stand up a PeerConnection on fd -1 with null collaborators. That pattern is
// gone for good: PeerConnection now constructs its RingStreamBuffer member in the ctor,
// which fstats the fd and std::terminate()s on anything that is neither a regular file
// nor a socket -- a placeholder fd would take the whole test binary down.
BOOST_AUTO_TEST_CASE(test_peer_status_trx_records)
{
    using message::TxInfo;

    raft::PeerStatus status;

    const auto a = make_trx_id(0xA1);
    const auto b = make_trx_id(0xB2);
    const auto c = make_trx_id(0xC3);

    encryption::signature_t sig {};
    sig.fill(0x5A);

    // --- tx_they_advertised: one entry per (index, id), duplicates are no-ops ---
    status.tx_they_advertised.insert(TxInfo{10, a});
    status.tx_they_advertised.insert(TxInfo{10, b});   // same index, different id
    status.tx_they_advertised.insert(TxInfo{10, a});   // duplicate insert must not grow the set
    status.tx_they_advertised.insert(TxInfo{20, c});   // a new index

    BOOST_CHECK_EQUAL(status.tx_they_advertised.size(), 3u);
    BOOST_CHECK_EQUAL(status.tx_they_advertised.count(TxInfo{10, a}), 1u);
    BOOST_CHECK_EQUAL(status.tx_they_advertised.count(TxInfo{10, b}), 1u);
    BOOST_CHECK_EQUAL(status.tx_they_advertised.count(TxInfo{20, c}), 1u);
    // an id only ever advertised at another index stays absent
    BOOST_CHECK_EQUAL(status.tx_they_advertised.count(TxInfo{20, a}), 0u);

    // TxInfoCmp compares index first, which keeps every entry of one index contiguous --
    // that contiguity is exactly what lets truncate() drop a whole prefix with one
    // lower_bound, so pin the iteration order down
    auto it = status.tx_they_advertised.begin();
    BOOST_REQUIRE(it != status.tx_they_advertised.end());
    BOOST_CHECK_EQUAL(it->index, 10u);
    BOOST_CHECK(it->tx_id == a);
    ++it;
    BOOST_REQUIRE(it != status.tx_they_advertised.end());
    BOOST_CHECK_EQUAL(it->index, 10u);
    BOOST_CHECK(it->tx_id == b);
    ++it;
    BOOST_REQUIRE(it != status.tx_they_advertised.end());
    BOOST_CHECK_EQUAL(it->index, 20u);
    BOOST_CHECK(it->tx_id == c);

    // --- tx_they_newly_advertised: the raw book, independent of the one above ---
    status.tx_they_newly_advertised.insert(TxInfo{10, a});
    status.tx_they_newly_advertised.insert(TxInfo{30, b});
    BOOST_CHECK_EQUAL(status.tx_they_newly_advertised.size(), 2u);
    // writing it leaves the processed book untouched
    BOOST_CHECK_EQUAL(status.tx_they_advertised.count(TxInfo{30, b}), 0u);

    // --- the signature books share the TxInfo keying; tx_they_want does not ---
    status.tx_sigs_we_feeded[TxInfo{10, a}].insert(sig);
    status.tx_sigs_they_feeded[TxInfo{20, c}].insert(sig);
    // tx_they_want holds the bare index: one entry per index, however many transactions were
    // advertised under it
    status.tx_they_want.insert(10);
    status.tx_they_want.insert(10);   // duplicate set insert is a no-op
    status.tx_they_want.insert(20);
    BOOST_CHECK_EQUAL(status.tx_they_want.size(), 2u);

    // the two advertise cursors are sequence numbers, not books: the books themselves live in
    // the cache, one queue per node, and a peer only remembers how far it has read
    BOOST_CHECK_EQUAL(status.tx_we_advertised_seq, 0u);
    BOOST_CHECK_EQUAL(status.sigs_feeded_seq, 0u);
    status.tx_we_advertised_seq = 7;
    status.sigs_feeded_seq = 11;
    BOOST_CHECK_EQUAL(status.tx_we_advertised_seq, 7u);
    BOOST_CHECK_EQUAL(status.sigs_feeded_seq, 11u);

    // --- truncate(applied_index): index <= applied_index leaves the four books ---
    // the four transaction books drop index <= applied_index. tx_they_want is deliberately left
    // out: a request leaves it only in feed_transactions_fast / feed_transactions_slow, once the
    // transaction has been fed or found to be gone. the feed path calls truncate on its own
    // schedule, so cutting requests here would drop one a feed could still answer.
    // applied_index 19 drops everything with index <= 19 from the four books; 20 and 30 stay.
    // the fetching book this case used to cover now lives in FetchingDB, which raft_unittest
    // exercises on its own.
    status.truncate(19);
    BOOST_CHECK_EQUAL(status.tx_they_advertised.count(TxInfo{10, a}), 0u);
    BOOST_CHECK_EQUAL(status.tx_they_advertised.count(TxInfo{10, b}), 0u);
    BOOST_CHECK_EQUAL(status.tx_they_advertised.count(TxInfo{20, c}), 1u);
    BOOST_CHECK_EQUAL(status.tx_they_newly_advertised.count(TxInfo{10, a}), 0u);
    BOOST_CHECK_EQUAL(status.tx_they_newly_advertised.count(TxInfo{30, b}), 1u);
    // the request book does not cut
    BOOST_CHECK_EQUAL(status.tx_they_want.count(10), 1u);
    BOOST_CHECK_EQUAL(status.tx_they_want.count(20), 1u);
    BOOST_CHECK_EQUAL(status.tx_sigs_we_feeded.count(TxInfo{10, a}), 0u);
    BOOST_CHECK_EQUAL(status.tx_sigs_they_feeded.count(TxInfo{20, c}), 1u);

    // lower_bound semantics: an absent boundary index still cuts everything below it and
    // keeps everything above. The old find()-based version would have landed on end()
    // here and wiped the whole book; assert that no longer happens.
    // tx_they_advertised now holds only {20, c}, tx_they_newly_advertised only {30, b}.
    status.truncate(25);   // 25 not present in any book
    BOOST_CHECK(status.tx_they_advertised.empty());                          // 20 was all that was left
    BOOST_CHECK_EQUAL(status.tx_they_newly_advertised.count(TxInfo{30, b}), 1u);   // 30 > 25, kept

    // the {0} tx_id sentinel means every id sitting at applied_index + 1 survives
    status.truncate(29);
    BOOST_CHECK_EQUAL(status.tx_they_newly_advertised.count(TxInfo{30, b}), 1u);

    // an entry sitting exactly on applied_index has been applied, so it leaves the books,
    // while an entry above it stays.
    status.tx_they_want.insert(29);
    status.tx_they_newly_advertised.insert(TxInfo{29, a});
    status.tx_sigs_we_feeded[TxInfo{29, a}].insert(sig);
    status.truncate(29);
    BOOST_CHECK_EQUAL(status.tx_they_newly_advertised.count(TxInfo{29, a}), 0u);
    BOOST_CHECK_EQUAL(status.tx_sigs_we_feeded.count(TxInfo{29, a}), 0u);
    BOOST_CHECK_EQUAL(status.tx_they_newly_advertised.count(TxInfo{30, b}), 1u);
    // a request survives truncate whatever boundary it is given: only the feed path drops it
    BOOST_CHECK_EQUAL(status.tx_they_want.count(29), 1u);

    // a later boundary still does not touch it either: truncate never cuts this book
    status.truncate(30);
    BOOST_CHECK_EQUAL(status.tx_they_want.count(29), 1u);
    // ... while the four books lose everything at 30
    BOOST_CHECK(status.tx_they_newly_advertised.empty());
}

BOOST_AUTO_TEST_SUITE_END()
