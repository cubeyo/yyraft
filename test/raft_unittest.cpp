#include <iterator>
#include <mutex>
#include <variant>
#define BOOST_TEST_MODULE RaftTest
#include <boost/test/unit_test.hpp>
// a case that runs once per network shape is a data case, and the shape is the dataset
#include <boost/test/data/test_case.hpp>

#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <future>
#include <initializer_list>
#include <map>
#include <memory>
#include <ostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "config.h"
#include "encryption.h"
#include "message.h"
#include "yyasio.h"
#define private public
#include "raft.h"
#undef private

// after the private-public block: http.h reaches raft.h through p2p.h, and that reach has to
// land on the header already included above
#include "http.h"

#include "log_dispatch.h"

using namespace yyraft;

namespace
{

class MockUserNode : public UserNode
{
public:
    ApplyStatus apply(const std::string& encoded_op) override
    {
        // the operation arrives on the node's own thread while the test reads what has landed
        // from its own: this list is the one piece of state the two share
        std::lock_guard<std::mutex> lock(_mutex);
        _applied.push_back(encoded_op);
        return ApplyStatus::Applied;
    }

    // the operations this node has applied, in the order they were handed over
    std::vector<std::string> applied() const
    {
        std::lock_guard<std::mutex> lock(_mutex);
        return _applied;
    }

    bool take_snapshot(const std::string&) override
    {
        return true;
    }

    bool load_snapshot(const std::string&) override
    {
        return true;
    }

private:
    mutable std::mutex _mutex;
    std::vector<std::string> _applied;
};

// ---------------------------------------------------------------------------
// asking a node for its status: GET /raft/status over the node's AF_UNIX socket
// ---------------------------------------------------------------------------
//
// these are plain blocking socket calls made on the test thread. the server only touches the
// node's state on the node's own ring, which is what makes the calls safe to interleave with a
// running cluster.

void set_recv_timeout(int fd, int sec)
{
    struct timeval tv { sec, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

bool send_all(int fd, const std::string& data)
{
    std::size_t off = 0;
    while (off < data.size())
    {
        const ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
        if (n <= 0)
            return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

struct HttpResponse
{
    int code = 0;
    std::string body;

    // how far the request got before there was no usable answer: "socket", "connect", "write" or
    // "read", and empty when the server did answer. a caller that has to decide whether asking
    // again is safe needs it: only a request that never reached the node can be repeated without
    // the node recording it twice
    std::string stage;
};

// the server always answers with "Connection: close", so reading until EOF is the end of body
HttpResponse http_request_unix(const std::string& sock_path, const std::string& method,
                               const std::string& url, const std::string& body = "",
                               int timeout_sec = 5)
{
    HttpResponse resp;
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        resp.stage = "socket";
        return resp;
    }

    sockaddr_un addr { };
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);

    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0)
    {
        resp.stage = "connect";
        ::close(fd);
        return resp;
    }
    set_recv_timeout(fd, timeout_sec);

    std::ostringstream request;
    request << method << ' ' << url << " HTTP/1.1\r\n"
            << "Host: localhost\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n"
            << "\r\n" << body;

    if (!send_all(fd, request.str()))
    {
        resp.stage = "write";
        ::close(fd);
        return resp;
    }

    std::string raw;
    std::vector<char> chunk(4096, 0);
    for (;;)
    {
        const ssize_t n = ::recv(fd, chunk.data(), chunk.size(), 0);
        if (n <= 0)
            break;
        raw.append(chunk.data(), static_cast<std::size_t>(n));
    }
    ::close(fd);

    const std::size_t head_end = raw.find("\r\n\r\n");
    if (head_end == std::string::npos)
    {
        resp.stage = "read";
        return resp;
    }

    // the status line is "HTTP/1.1 <code> <reason>"
    if (raw.rfind("HTTP/1.1 ", 0) == 0)
    {
        const std::size_t code_end = raw.find(' ', 9);
        if (code_end != std::string::npos)
            resp.code = std::atoi(raw.substr(9, code_end - 9).c_str());
    }
    resp.body = raw.substr(head_end + 4);
    return resp;
}

// the "data" object of GET /raft/status, or an empty object when nothing usable came back (the
// node is not up yet, or the answer was cut short), so a poller sees "not there yet" instead of
// throwing on a half-written response
nlohmann::json get_status_data(const std::string& sock_path)
{
    const std::string body = http_request_unix(sock_path, "GET", "/raft/status").body;
    if (body.empty())
        return nlohmann::json::object();

    const nlohmann::json json = nlohmann::json::parse(body, nullptr, false);
    if (json.is_discarded() || !json.is_object() || !json.contains("data")
        || !json["data"].is_object())
        return nlohmann::json::object();
    return json["data"];
}

// a public key as the status API prints it -- two hex digits per byte, lowercase -- back into the
// bytes it stands for. the length is checked first, so a short string is not read as a prefix
bool parse_pubkey_hex(const std::string& hex, encryption::pubkey_t* pubkey)
{
    if (hex.size() != pubkey->size() * 2)
        return false;

    for (std::size_t i = 0; i < pubkey->size(); ++i)
    {
        std::uint8_t byte = 0;
        for (std::size_t nibble = 0; nibble < 2; ++nibble)
        {
            const char c = hex[i * 2 + nibble];
            std::uint8_t digit = 0;
            if (c >= '0' && c <= '9')
                digit = static_cast<std::uint8_t>(c - '0');
            else if (c >= 'a' && c <= 'f')
                digit = static_cast<std::uint8_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                digit = static_cast<std::uint8_t>(c - 'A' + 10);
            else
                return false;
            byte = static_cast<std::uint8_t>(byte * 16 + digit);
        }
        (*pubkey)[i] = byte;
    }
    return true;
}

// the body both witness-change routes share: exactly the two keys a witness change carries, and the
// call the node makes of them. a raft op admits or drops a pair, never a single key -- the group has
// to stay odd
yyasio::Task<void> submit_witness_change(raft::Node* node, const nlohmann::json& request,
                                         nlohmann::json& response, bool add)
{
    std::array<encryption::pubkey_t, 2> pubkeys { };
    if (!request.is_object() || !request.contains("pubkeys") || !request["pubkeys"].is_array()
        || request["pubkeys"].size() != pubkeys.size())
    {
        response["status"] = "error";
        response["message"] = "pubkeys ([hex, hex]) is required";
        co_return;
    }

    for (std::size_t i = 0; i < pubkeys.size(); ++i)
    {
        if (!request["pubkeys"][i].is_string()
            || !parse_pubkey_hex(request["pubkeys"][i].get<std::string>(), &pubkeys[i]))
        {
            response["status"] = "error";
            response["message"] = "pubkeys ([hex, hex]) is required";
            co_return;
        }
    }

    // the two calls are named here rather than co_await'ed as a conditional expression: a temporary
    // materialized inside one is destroyed twice by this compiler (GCC 11), which the sanitizer
    // reports as a use-after-free
    yyasio::Task<raft::Node::SubmitOpResult> change = add ? node->add_witnesses(pubkeys)
                                                         : node->remove_witnesses(pubkeys);
    auto submitted = co_await change;
    if (!submitted.ok())
    {
        response["status"] = "error";
        response["message"] = "node refused the witness change";
        response["code"] = static_cast<std::uint32_t>(submitted.code());
        co_return;
    }

    response["status"] = "ok";
    response["data"]["index"] = (*submitted).index;
    response["data"]["tx_id"] = tool::hexlify((*submitted).tx_id);
    co_return;
}

// The scheduler is SINGLE_ISSUER: init, run and every resumption happen on the thread that owns it.
// Writing the genesis segment happens on the test thread, before the node's own scheduler exists, so
// it gets a short-lived ring of its own -- the same shape as the RingRunner the other suites use.
class RingRunner
{
public:
    RingRunner() = default;
    RingRunner(const RingRunner&) = delete;
    RingRunner& operator=(const RingRunner&) = delete;

    ~RingRunner() { join(); }

    // the task is expected to stop the scheduler itself once it is done: that is what lets run() return
    template <typename Fn>
    bool run(Fn fn, int timeout_sec = 60)
    {
        // the coroutine frame keeps a pointer to the closure, so the closure has to outlive the loop:
        // pin it in a shared_ptr owned by the thread lambda
        auto fn_keep = std::make_shared<Fn>(std::move(fn));
        auto finished = std::make_shared<std::promise<void>>();

        _thread = std::thread([this, fn_keep, finished] {
            _init_error = _scheduler.init(64);
            if (_init_error == yyasio::YYASIO_OK)
            {
                // run_in_thread's worker pool, on the ring thread before any coroutine starts
                _scheduler.create_thread_pool(5);
                (*fn_keep)(&_scheduler).detach();
            }
            if (_init_error == yyasio::YYASIO_OK)
                _scheduler.run();
            finished->set_value();
        });

        if (finished->get_future().wait_for(std::chrono::seconds(timeout_sec)) != std::future_status::ready)
        {
            // the task never reached its stop(): without the ticket run() keeps turning and the join
            // below would never come back
            _scheduler.stop();
            join();
            return false;
        }
        join();
        return _init_error == yyasio::YYASIO_OK;
    }

private:
    void join()
    {
        if (_thread.joinable())
            _thread.join();
    }

    yyasio::Scheduler _scheduler;
    std::thread _thread;
    yyasio::ErrorCode _init_error = yyasio::YYASIO_OK;
};

// ---------------------------------------------------------------------------
// the network shapes a cluster is wired in
// ---------------------------------------------------------------------------
//
// a topology is undirected adjacency over an ordered list of nodes. the order is the test's own, so
// entry 0 is the node the test starts as initial leader and the linear shape runs away from it.
// every edge is wired in both directions: an operation travels out as a broadcast and comes back as
// a signature, so an edge that carried only one of the two would leave half of the exchange cut off
enum class Topology
{
    full_mesh,  // every node reaches every other
    linear,     // 0-1-2-...: a node reaches its neighbours only, everything else is relayed
    bottleneck, // two cliques sharing the middle node, which is the only way across
    leader_hub, // the followers are a clique, and the leader reaches the first of them only
};

using TopologyEdges = std::vector<std::pair<std::size_t, std::size_t>>;

// the adjacency <topology> wires over <count> nodes, as index pairs with first < second
TopologyEdges topology_edges(Topology topology, std::size_t count)
{
    TopologyEdges edges;
    if (count < 2)
        return edges;

    const auto join = [&edges](std::size_t first, std::size_t second)
    {
        if (first != second)
            edges.emplace_back(std::min(first, second), std::max(first, second));
    };
    const auto join_clique = [&join](std::size_t first, std::size_t last)
    {
        for (std::size_t a = first; a <= last; ++a)
            for (std::size_t b = a + 1; b <= last; ++b)
                join(a, b);
    };

    switch (topology)
    {
    case Topology::full_mesh:
        join_clique(0, count - 1);
        break;
    case Topology::linear:
        for (std::size_t i = 1; i < count; ++i)
            join(i - 1, i);
        break;
    case Topology::bottleneck:
    {
        // the middle node sits in both cliques: every record that crosses between the halves goes
        // through it, and it is the only node that can carry one across
        const std::size_t bridge = count / 2;
        join_clique(0, bridge);
        join_clique(bridge, count - 1);
        break;
    }
    case Topology::leader_hub:
        join(0, 1);
        join_clique(1, count - 1);
        break;
    }

    std::sort(edges.begin(), edges.end());
    edges.erase(std::unique(edges.begin(), edges.end()), edges.end());
    return edges;
}

// a shape with the name it is reported under: the dataset value is what tells one run of a case
// from another in the log
struct TopologyCase
{
    Topology shape;
    const char* name;
};

std::ostream& operator<<(std::ostream& os, const TopologyCase& topology)
{
    return os << topology.name;
}

// the shapes worth running over <count> participants. three nodes are the small cluster: a middle
// bridge and a leader wired to one follower both come out as the same path the linear shape is (the
// leader is planned first, so it sits at an end), and one or two nodes have no shape to vary -- only
// the shapes that genuinely differ are run, so a case does not spend its time on the same wiring
// twice under two names
std::vector<TopologyCase> topologies_for(std::size_t count)
{
    const std::vector<TopologyCase> candidates {
        {Topology::full_mesh, "full_mesh"},
        {Topology::linear, "linear"},
        {Topology::bottleneck, "bottleneck"},
        {Topology::leader_hub, "leader_hub"},
    };

    std::vector<TopologyCase> distinct;
    std::vector<TopologyEdges> seen;
    for (const TopologyCase& candidate : candidates)
    {
        TopologyEdges edges = topology_edges(candidate.shape, count);
        if (std::find(seen.begin(), seen.end(), edges) != seen.end())
            continue;
        seen.push_back(std::move(edges));
        distinct.push_back(candidate);
    }
    return distinct;
}

class MockCluster
{
public:
    // boot() lives in MessageRouter but needs the per-node context, which is only defined
    // further down: forward declaration keeps the router above it
    struct NodeContext;

    struct MessageRouter
    {
        yyasio::Task<void> receive_on(const message::NodeId& node_id, raft::Node* node)
        {
            auto doorbell = node->get_message_ready_doorbell();
            while (true)
            {
                co_await doorbell->wait();
                if (!node->_is_running)
                {
                    break;
                }
                auto all_send = node->get_messages_to_send();
                std::lock_guard<std::mutex> lock(_mutex);
                for (auto& [to_peer, msgs] : all_send)
                {
                    if (!can_send_locked(node_id, to_peer))
                    {
                        continue;
                    }

                    auto& dst = _pending_messages[to_peer][node_id];
                    if (dst.empty())
                    {
                        dst.swap(msgs);
                    }
                    else
                    {
                        dst.reserve(dst.size() + msgs.size());
                        dst.insert(dst.end(), std::make_move_iterator(msgs.begin()), std::make_move_iterator(msgs.end()));
                        msgs.clear();
                    }
                }
            }
        }

        yyasio::Task<void> send_to(const message::NodeId& node_id, NodeContext* context)
        {
            raft::Node* const node = context->_node.get();
            while (true)
            {
                co_await yyasio::sleep(node->_scheduler, std::chrono::milliseconds(10));

                // nothing is handed to a node that does not know its peers yet: a message taken
                // here goes straight into the node, which drops it silently when the sender is not
                // in its peer map. registration is what boot() does before the ready handshake,
                // so this only skips the ticks between the thread starting and run() returning
                if (!context->_peers_registered)
                    continue;

                raft::Node::MsgSetType all_received;
                bool stop_node = false;
                {
                    std::lock_guard<std::mutex> lock(_mutex);
                    auto stop_iter = _nodes_to_stop.find(node_id);
                    if (stop_iter != _nodes_to_stop.end())
                    {
                        stop_node = true;
                        _nodes_to_stop.erase(stop_iter);
                    }
                    // register peers if needed
                    auto iter = _connections.lower_bound({node_id, {}});
                    while (iter != _connections.end() && std::get<0>(iter->first) == node_id)
                    {
                        auto& status = iter->second;
                        if (stop_node)
                        {
                            if (node_id < std::get<1>(iter->first)) // i am node1
                                status->allow_send_to_node1 = false;
                            else // i am node2
                                status->allow_send_to_node2 = false;
                        }

                        if (!status->node1_registered && node_id < std::get<1>(iter->first)) // i am node1
                        {
                            status->node1_registered = true;
                            node->register_peer(std::get<1>(iter->first)); // register node2
                        }
                        if (!status->node2_registered && node_id > std::get<1>(iter->first)) // i am node2
                        {
                            status->node2_registered = true;
                            // the second element is always the other end: lower_bound() parked the
                            // iterator on the entry whose first element is this node, whichever
                            // side of the pair it sits on
                            node->register_peer(std::get<1>(iter->first)); // register node1
                        }
                        iter++;
                    }
                    // fetch messages to me
                    all_received.swap(_pending_messages[node_id]);
                }

                if (stop_node)
                {
                    co_await node->stop();
                    node->signal_message_ready(); // wake up receive loop

                    // the http server keeps an accept parked on this ring. telling the scheduler to
                    // stop while that accept is still in flight would leave run() waiting for a
                    // completion that never comes, so the server goes first. stopped() turning true
                    // means its loop closed the listen fd and removed the socket file
                    context->_http_server->stop();
                    const auto deadline =
                        std::chrono::steady_clock::now() + std::chrono::seconds(5);
                    while (!context->_http_server->stopped()
                        && std::chrono::steady_clock::now() < deadline)
                    {
                        co_await yyasio::sleep(&context->_scheduler,
                            std::chrono::milliseconds(20));
                    }


                    // the node is down: every descriptor it owned has been closed on this ring,
                    // so only now may the scheduler be told to stop. doing it any earlier would
                    // make each close/unload inside Node::stop() come back ECANCELED and turn
                    // its 100ms poll into a busy loop.
                    node->_scheduler->stop();
                    break;
                }

                for (auto& [from_peer, msgs] : all_received)
                {
                    for (auto& msg : msgs)
                    {
                        if (std::holds_alternative<message::RaftMessage>(msg))
                        {
                            node->on_raft_message_received(from_peer, std::get<message::RaftMessage>(msg));
                        }
                        else if (std::holds_alternative<message::AcquireSegmentMessage>(msg))
                        {
                            node->on_acquire_segment_message_received(from_peer, std::get<message::AcquireSegmentMessage>(msg));
                        }
                        else if (std::holds_alternative<message::SegmentMessage>(msg))
                        {
                            node->on_segment_message_received(from_peer, std::get<message::SegmentMessage>(msg));
                        }
                        else if (std::holds_alternative<message::AcquireSegmentFileMessage>(msg))
                        {
                            node->on_acquire_segment_file_message_received(from_peer, std::get<message::AcquireSegmentFileMessage>(msg));
                        }
                        else if (std::holds_alternative<message::SegmentFileDataMessage>(msg))
                        {
                            node->on_segment_file_data_message_received(from_peer, std::get<message::SegmentFileDataMessage>(msg));
                        }
                        else if (std::holds_alternative<message::SegmentErrorMessage>(msg))
                        {
                            node->on_segment_error_message_received(from_peer, std::get<message::SegmentErrorMessage>(msg));
                        }
                        else if (std::holds_alternative<message::TransactionMessage>(msg))
                        {
                            node->on_transaction_message_received(from_peer, std::get<message::TransactionMessage>(msg));
                        }
                    }
                }
            }
        }

        // run() is the node's startup and it returns once the background loops are up:
        // awaiting it is how the node thread learns that the node is ready. before that point
        // _is_running is false, so Node::stop() would return without tearing anything down, and
        // the scheduler is not accepting io yet either. the promise handed to the thread that
        // called start_new_node() is set only after this returns.
        yyasio::Task<void> boot(NodeContext* context)
        {
            co_await context->_node->run();
            // the whole edge set of this node is registered here, once, on the thread that owns the
            // node: register_peer() fills the node's peer map and rings an event that belongs to
            // this thread. after run() the state machine is loaded, so the status message this
            // produces carries the applied index right away instead of waiting for a keepalive
            // tick, and before the ready handshake no peer can be told about this node before this
            // node knows about it
            register_peers(context);
            context->_ready.set_value();
        }

        // connect() only records the edge, because at that point neither end may have a Node yet --
        // register_peer() cannot be called from there without crossing onto another thread. so the
        // registration of every edge this node has is done here, at once, when the node starts.
        // an edge wired after boot (connect_node() on a running pair) is still picked up by
        // send_to(), which registers whatever the boot pass did not see
        void register_peers(NodeContext* context)
        {
            std::lock_guard<std::mutex> lock(_mutex);
            auto iter = _connections.lower_bound({context->_node_id, {}});
            while (iter != _connections.end() && std::get<0>(iter->first) == context->_node_id)
            {
                const message::NodeId& peer = std::get<1>(iter->first);
                auto& status = iter->second;
                // the second element is always the other end: lower_bound() parks the iterator on
                // the entry whose first element is this node, whichever side of the pair it sits on
                if (context->_node_id < peer)
                    status->node1_registered = true;
                else
                    status->node2_registered = true;

                context->_node->register_peer(peer);
                iter++;
            }
            context->_peers_registered = true;
        }

        void connect(message::NodeId node_id1, message::NodeId node_id2)
        {
            std::lock_guard<std::mutex> lock(_mutex);

            auto conn_status = get_conn_status(node_id1, node_id2);

            if (node_id1 < node_id2)
            {
                conn_status->allow_send_to_node2 = true;
            }
            else
            {
                conn_status->allow_send_to_node1 = true;
            }
        }

        void disconnect(message::NodeId node_id1, message::NodeId node_id2)
        {
            std::lock_guard<std::mutex> lock(_mutex);
            auto conn_status = get_conn_status(node_id1, node_id2);
            if (node_id1 < node_id2)
            {
                conn_status->allow_send_to_node2 = false;
            }
            else
            {
                conn_status->allow_send_to_node1 = false;
            }
        }

        // whether the edge lets <node_id1> send to <node_id2> right now. only the sender's own end
        // has to be registered: the receiver registers all of its edges in boot(), before its
        // send_to() takes anything out of _pending_messages, so a message that arrives ahead of
        // the receiver starting waits there instead of being thrown away
        bool can_send_locked(const message::NodeId& node_id1, const message::NodeId& node_id2)
        {
            auto status = get_conn_status(node_id1, node_id2);

            if (node_id1 < node_id2)
                return status->node1_registered && status->allow_send_to_node2;
            else
                return status->node2_registered && status->allow_send_to_node1;
        }

        void stop_node(const message::NodeId& node_id)
        {
            std::lock_guard<std::mutex> lock(_mutex);
            _nodes_to_stop.insert(node_id);
        }

        // a node that comes back carries a new Node, which knows no peers: the pairs it is part of
        // go back to the registration path. only the restarted end is cleared -- the peer that
        // stayed up still holds this one in its peer map, and dropping its flag would stop it from
        // sending anything until this node boots again. the allow flags are the connection intent
        // and stay as they are: whether the two ends may talk is not a restart's to decide
        void reset_registrations(const message::NodeId& node_id)
        {
            std::lock_guard<std::mutex> lock(_mutex);
            for (auto& entry : _connections)
            {
                // one entry per pair: the mirrored key shares the same status
                if (std::get<0>(entry.first) != node_id)
                    continue;
                if (node_id < std::get<1>(entry.first))
                    entry.second->node1_registered = false;
                else
                    entry.second->node2_registered = false;
            }
        }

        // for each connection peer,
        // node1 refers to min(node_id1, node_id2)
        // node2 refers to max(node_id1, node_id2)
        struct ConnectionStatus
        {
            bool node1_registered = false;
            bool node2_registered = false;
            bool allow_send_to_node1 = false;
            bool allow_send_to_node2 = false;
        };

        using ConnectionStatusPtr = std::shared_ptr<ConnectionStatus>;

        ConnectionStatusPtr get_conn_status(const message::NodeId& node_id1, const message::NodeId& node_id2)
        {
            if (!_connections.contains({node_id1, node_id2}))
            {
                auto status = std::make_shared<ConnectionStatus>();
                _connections[{node_id1, node_id2}] = status;
                _connections[{node_id2, node_id1}] = status;
            }
            return _connections.at({node_id1, node_id2});
        }

        std::mutex _mutex;
        std::map<message::NodeId, raft::Node::MsgSetType> _pending_messages; // to_peer -> {from_peer -> messages}
        std::set<message::NodeId> _nodes_to_stop;

        std::map<std::tuple<message::NodeId, message::NodeId>, ConnectionStatusPtr> _connections;
    };

    struct NodeContext
    {
        std::thread _thread;
        yyasio::Scheduler _scheduler;
        encryption::seckey_t _seckey;
        encryption::pubkey_t _pubkey { };
        message::NodeId _node_id;
        Config _config;
        std::unique_ptr<raft::Node> _node;
        // declared after _node so it is destroyed before the node its handler points at
        std::unique_ptr<http::SimpleHttpServer> _http_server;
        MockUserNode _user_node;
        std::promise<void> _ready;
        // set by boot() once every edge of this node has been registered; send_to() hands nothing
        // to a node that has not got there yet. only the node's own thread touches it
        bool _peers_registered = false;
    };

public:
    MockCluster(const std::string& root_dir = "")
        : _root_dir(resolve_root(root_dir))
    {
        // the tree is wiped here for the same reason CaseDir wipes its root: a directory left behind
        // by an interrupted run would be read back by create_segment() as an existing segment
        std::error_code ec;
        std::filesystem::remove_all(_root_dir, ec);
    }

    // a test that fails leaves through this destructor without ever reaching stop(): the nodes
    // would then be destroyed while their threads are still on the ring, and a connection
    // coroutine resumed there would read the http server that was just freed. stopping here keeps
    // a failed assertion from turning into a use-after-free that hides the assertion itself --
    // stop() is idempotent, so the normal exit through it is unaffected
    ~MockCluster()
    {
        stop();
    }

    // connect node from node1 -> node2
    // if only one direction is set, two peers will register to each other
    // but messages can only be transferred from node1 -> node2
    void connect_node(
        const message::NodeId& node_id1,
        const message::NodeId& node_id2)
    {
        _message_router.connect(node_id1, node_id2);
    }

    void disconnect_node(
        const message::NodeId& node_id1,
        const message::NodeId& node_id2)
    {
        _message_router.disconnect(node_id1, node_id2);
    }

    // wire <nodes> in <topology>: every edge of it, in both directions. an edge only has to exist
    // before the ends boot for the registration to be part of their startup: boot() registers every
    // edge its node has, so a node is a known peer of its neighbours from the moment it is up
    void connect_topology(Topology topology, const std::vector<message::NodeId>& nodes)
    {
        for (const auto& [first, second] : topology_edges(topology, nodes.size()))
        {
            connect_node(nodes[first], nodes[second]);
            connect_node(nodes[second], nodes[first]);
        }
    }

    // the first direction of <topology> whose two ends never registered each other, named for the
    // failure message, or empty once every one of them did. a pair the topology does not wire is
    // never asked about: the router only knows the pairs it was told, and such a pair is no more a
    // peer than two nodes in different clusters would be
    std::string missing_topology_peer(Topology topology, const std::vector<message::NodeId>& nodes,
                                      std::uint64_t timeout_ms) const
    {
        for (const auto& [first, second] : topology_edges(topology, nodes.size()))
        {
            if (!wait_for_peer(nodes[first], nodes[second], timeout_ms))
                return tool::hexlify(nodes[first]) + " -> " + tool::hexlify(nodes[second]);
            if (!wait_for_peer(nodes[second], nodes[first], timeout_ms))
                return tool::hexlify(nodes[second]) + " -> " + tool::hexlify(nodes[first]);
        }
        return "";
    }

    // the identity, the directories and the status socket name of a node, with no thread and no
    // genesis behind it: what it boots from is written by start_node(), because a genesis has to
    // name the group it belongs to. planning the identities of the group before any of them starts
    // is how every one of them gets a genesis naming the same witnesses; a node planned outside the
    // group -- one a raft op is still to admit -- boots from that same genesis without belonging to
    // it, which is what a newcomer waiting to be voted in looks like
    message::NodeId plan_node(bool in_genesis_group = true)
    {
        auto ctx = std::make_unique<NodeContext>();
        ctx->_seckey = encryption::generate_private_key();
        encryption::pubkey_from_seckey(ctx->_seckey, &ctx->_pubkey);
        ctx->_node_id = encryption::pubkey_hash(ctx->_pubkey);
        ctx->_config.raft.data_dir = _root_dir + "/" + tool::hexlify(ctx->_node_id);
        // a relative recycle_dir is opened against the working directory as it is, and every handler
        // moves things into <recycle_dir>/<module>: two nodes sharing the name would mix what they
        // recycled, so each node gets one below its own data dir
        ctx->_config.raft.recycle_dir = ctx->_config.raft.data_dir + "/recycle";
        // the status API listens on a socket of its own, named after the node it belongs to. only
        // a prefix of the id is used: an AF_UNIX address cannot be longer than sun_path, and the
        // id alone is 64 characters
        ctx->_config.http.sock_file = _root_dir + "/" + tool::hexlify(ctx->_node_id).substr(0, 20) + ".sock";
        // a path that does not fit is silently truncated by strncpy and then fails bind() inside
        // the server, where it is a fatal error: name it here instead
        BOOST_REQUIRE_MESSAGE(ctx->_config.http.sock_file.size() < sizeof(sockaddr_un::sun_path),
            "status socket path of node " << tool::hexlify(ctx->_node_id)
            << " does not fit AF_UNIX: " << ctx->_config.http.sock_file
            << ", use a shorter root_dir or YYRAFT_UT_TMPDIR");

        const message::NodeId node_id = ctx->_node_id;

        // the group the genesis of every node names: a node planned outside it is not a witness
        // until a raft op says so, and its own genesis has to say the same thing the others do
        if (in_genesis_group)
            _genesis_group.insert(ctx->_pubkey);

        // the node thread borrows the context for as long as it runs, so the context has to
        // outlive that thread: it is kept in _nodes from the moment it is planned, and stop() is
        // what releases it, by joining the thread first
        _nodes[node_id] = std::move(ctx);
        return node_id;
    }

    // write the genesis of a planned node -- the witnesses it names are the planned group -- and
    // start it
    void start_node(const message::NodeId& node_id, bool is_initial_leader)
    {
        const auto planned = _nodes.find(node_id);
        BOOST_REQUIRE_MESSAGE(planned != _nodes.end(),
            "starting a node that was never planned: " << tool::hexlify(node_id));
        NodeContext* context = planned->second.get();
        prepare_node_dir(context, is_initial_leader);
        launch(context);
    }

    // take one node off its ring and leave its directory as it is: what the node wrote there is
    // what the next start of it has to load. the teardown runs on the node's own thread, in the
    // router's stop branch -- joining is what waits for the whole chain, as in stop()
    void stop_node(const message::NodeId& node_id)
    {
        const auto planned = _nodes.find(node_id);
        BOOST_REQUIRE_MESSAGE(planned != _nodes.end(),
            "stopping a node that was never planned: " << tool::hexlify(node_id));
        NodeContext* context = planned->second.get();
        if (!context->_thread.joinable())
            return; // already down

        _message_router.stop_node(node_id);
        context->_thread.join();
    }

    // bring a stopped node back from what its directory holds: no genesis is written this time --
    // the node has a segment of its own, and prepare_node_dir() is the first boot only. the
    // scheduler, the promise and the Node belong to the thread that ran them, so a restarted node
    // gets a context of its own and only its identity and config carry over
    void restart_node(const message::NodeId& node_id)
    {
        const auto planned = _nodes.find(node_id);
        BOOST_REQUIRE_MESSAGE(planned != _nodes.end(),
            "restarting a node that was never planned: " << tool::hexlify(node_id));
        NodeContext* previous = planned->second.get();
        BOOST_REQUIRE_MESSAGE(!previous->_thread.joinable(),
            "restarting node " << tool::hexlify(node_id) << " while it still runs: stop it first");

        auto context = std::make_unique<NodeContext>();
        context->_seckey = previous->_seckey;
        context->_pubkey = previous->_pubkey;
        context->_node_id = previous->_node_id;
        context->_config = previous->_config;

        // the Node the router knew is gone with its thread, and the one replacing it knows no
        // peers: the pairs it is part of go back to the registration path, or a restarted node
        // would be a stranger to peers that still count it
        _message_router.reset_registrations(node_id);

        NodeContext* fresh = context.get();
        _nodes[node_id] = std::move(context);
        launch(fresh);
    }

    // the thread of a node, from init() to the ready handshake: a first start and a restart differ
    // only in what is already on disk, which is why a restart never reaches prepare_node_dir()
    void launch(NodeContext* context)
    {
        auto ready = context->_ready.get_future();
        context->_thread = std::thread([context, router = &_message_router]() {
            // every line this node logs -- raft, http, the router's two coroutines -- runs on this
            // thread, and one handler name means one sink for the whole process, so the thread is
            // the only thing that can tell this node's output from its peers': a file sink bound
            // here keeps them apart. the file sits beside the data dir rather than inside it, out
            // of the way of whatever scans the segment directory
            ut_log::bind(yyraft::log::make_file_logger(context->_config.raft.data_dir + ".log"));

            if (context->_scheduler.init(256) != yyasio::YYASIO_OK)
            {
                context->_ready.set_exception(std::make_exception_ptr(
                    std::runtime_error("yyasio::Scheduler::init failed")));
                return;
            }
            // run_in_thread's worker pool, on the thread that will run this node's ring
            context->_scheduler.create_thread_pool(5);

            context->_node = std::make_unique<raft::Node>(
                &context->_scheduler,
                &context->_user_node,
                &context->_seckey,
                context->_config
            );

            // the status API of this node runs on the same ring as the node: dump_status() reads
            // containers the node's loops mutate, so it has to run on the thread they run on. the
            // handler is registered before the server starts serving
            context->_http_server = std::make_unique<http::SimpleHttpServer>(
                context->_config, &context->_scheduler);
            context->_http_server->register_json_handler("GET", "/raft/status",
                http::handlers::RaftStatusHandler(context->_node.get()));
            context->_http_server->register_json_handler("POST", "/raft/submit",
                http::handlers::SubmitOpHandler(context->_node.get()));
            // handing the leadership on is a call on the node itself rather than a route the node
            // publishes, so the cluster lends it one: the handler runs on the node's scheduler, the
            // thread the state it reads belongs to, and awaits the call the way SubmitOpHandler does
            context->_http_server->register_json_handler("POST", "/raft/switch_leader",
                [node = context->_node.get()](const nlohmann::json& request, nlohmann::json& response)
                    -> yyasio::Task<void>
                {
                    encryption::pubkey_t candidate { };
                    if (!request.is_object() || !request.contains("pubkey")
                        || !request["pubkey"].is_string()
                        || !parse_pubkey_hex(request["pubkey"].get<std::string>(), &candidate))
                    {
                        response["status"] = "error";
                        response["message"] = "pubkey (66 hex characters) is required";
                        co_return;
                    }

                    auto switched = co_await node->switch_leader(candidate);
                    if (!switched.ok())
                    {
                        response["status"] = "error";
                        response["message"] = "node refused the switch";
                        response["code"] = static_cast<std::uint32_t>(switched.code());
                        co_return;
                    }

                    response["status"] = "ok";
                    response["data"]["index"] = (*switched).index;
                    response["data"]["tx_id"] = tool::hexlify((*switched).tx_id);
                    co_return;
                });
            // the witness changes are calls on the node itself too, so they get the same lending
            context->_http_server->register_json_handler("POST", "/raft/add_witnesses",
                [node = context->_node.get()](const nlohmann::json& request, nlohmann::json& response)
                    -> yyasio::Task<void>
                {
                    co_await submit_witness_change(node, request, response, true);
                });
            context->_http_server->register_json_handler("POST", "/raft/remove_witnesses",
                [node = context->_node.get()](const nlohmann::json& request, nlohmann::json& response)
                    -> yyasio::Task<void>
                {
                    co_await submit_witness_change(node, request, response, false);
                });
            context->_http_server->run();
            router->receive_on(context->_node_id, context->_node.get()).detach();
            router->send_to(context->_node_id, context).detach();
            router->boot(context).detach();
            context->_scheduler.run();
        });

        // an io-ready and stoppable node is the whole contract of this call: both are decided by
        // run(), so the caller waits for it instead of racing the node thread
        ready.get();

        // the status API is part of what a started node offers: wait until it answers, so a test
        // can call get_status() right away. bounded, so a server that never bound fails here
        // rather than leaving every later status read empty
        BOOST_REQUIRE_MESSAGE(wait_for_status(context->_node_id, 5000),
            "the status API of node " << tool::hexlify(context->_node_id) << " never answered on "
            << context->_config.http.sock_file);
    }

    message::NodeId start_new_node(bool is_initial_leader)
    {
        const message::NodeId node_id = plan_node();
        start_node(node_id, is_initial_leader);
        return node_id;
    }

    // the status report of <node_id> as GET /raft/status answers it: the "data" object, which
    // follows the status structs in raft.h field for field. an empty object means the node is
    // not answering -- not started yet, or already stopped.
    //
    // an empty answer is worth asking again: the report is built on the node's own ring, and a
    // ring busy closing a segment can leave a caller with nothing, which the one reading a field
    // out of the answer would take for a missing field rather than for a read to repeat. asking
    // again is cheap -- a node that is down has no socket file left, so connect() fails at once
    nlohmann::json get_status(const message::NodeId& node_id) const
    {
        const auto iter = _nodes.find(node_id);
        BOOST_REQUIRE_MESSAGE(iter != _nodes.end(),
            "status of an unknown node " << tool::hexlify(node_id));

        for (int attempt = 0;; ++attempt)
        {
            nlohmann::json status = get_status_data(iter->second->_config.http.sock_file);
            if (!status.empty() || attempt == 2)
                return status;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }

    // the apply loop sets the state machine up on its first tick, about a second after run()
    // returns, so the state a node reports is empty until then: poll until it reports the state it
    // loaded from its newest segment, so a test can ask about the leader right away
    bool wait_for_initialized(const message::NodeId& node_id, std::uint64_t timeout_ms) const
    {
        const auto start = std::chrono::steady_clock::now();
        while (true)
        {
            const nlohmann::json status = get_status(node_id);
            if (status.contains("state") && status["state"].is_object()
                && status["state"].value("initialized", false))
                return true;

            const auto elapsed = static_cast<std::uint64_t>(std::chrono::duration_cast<
                std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
            if (elapsed >= timeout_ms)
                return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }

    // poll until <node_id> reports <peer_id> among its peers. with <need_traffic>, also until a
    // message from that peer has landed: the router registers both ends of a connection on its own
    // tick, while the receive stamp moves only when the peer's broadcast actually arrives
    bool wait_for_peer(const message::NodeId& node_id, const message::NodeId& peer_id,
                       std::uint64_t timeout_ms, bool need_traffic = false) const
    {
        const std::string peer_hex = tool::hexlify(peer_id);
        const auto start = std::chrono::steady_clock::now();
        while (true)
        {
            const nlohmann::json status = get_status(node_id);
            if (status.contains("peers") && status["peers"].is_array())
            {
                for (const auto& peer : status["peers"])
                {
                    if (peer.value("node_id", "") != peer_hex)
                        continue;
                    if (!need_traffic || peer["last_receive_timestamp"].get<std::uint64_t>() != 0)
                        return true;
                    break;
                }
            }

            const auto elapsed = static_cast<std::uint64_t>(std::chrono::duration_cast<
                std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
            if (elapsed >= timeout_ms)
                return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }

    // POST /raft/submit: the parsed answer, or an object saying why there was none. only a request
    // that never reached the node is repeated: it cannot have been recorded, so it cannot take a
    // second index. the nonce is only deduplicated on the apply side -- the log gets a record per
    // submission -- so an answer that did not come back must not be asked again
    nlohmann::json submit_op(const message::NodeId& node_id, std::uint32_t nonce,
                             const std::string& encoded, std::uint64_t expire_index) const
    {
        nlohmann::json request;
        request["nonce"] = nonce;
        request["expire_index"] = expire_index;
        request["encoded"] = encoded;
        const std::string serialized = request.dump();

        // a ring that is closing a segment can hold the answer for seconds, longer than a status
        // poll should ever wait, so a submission gets a budget of its own
        constexpr int kSubmitTimeoutSeconds = 15;

        for (int attempt = 0;; ++attempt)
        {
            const HttpResponse response = http_request_unix(
                sock_file(node_id), "POST", "/raft/submit", serialized, kSubmitTimeoutSeconds);

            if (response.stage == "connect" && attempt < 2)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }

            if (response.code == 0)
            {
                // no answer at all: say where the request stopped, so a failed assertion does not
                // read as the node refusing the operation
                nlohmann::json unanswered = nlohmann::json::object();
                unanswered["status"] = "error";
                unanswered["transport"] = response.stage;
                unanswered["message"] = "the node never answered";
                return unanswered;
            }

            if (response.code != 200)
                return nlohmann::json::object();

            const nlohmann::json parsed = nlohmann::json::parse(response.body, nullptr, false);
            return parsed.is_object() ? parsed : nlohmann::json::object();
        }
    }

    // POST /raft/switch_leader, the route start_node() lends every node: the parsed answer, or an
    // empty object when nothing usable came back
    nlohmann::json switch_leader(const message::NodeId& node_id, const std::string& leader_hex) const
    {
        nlohmann::json request;
        request["pubkey"] = leader_hex;

        const HttpResponse response = http_request_unix(
            sock_file(node_id), "POST", "/raft/switch_leader", request.dump());
        if (response.code != 200)
            return nlohmann::json::object();

        const nlohmann::json body = nlohmann::json::parse(response.body, nullptr, false);
        return body.is_object() ? body : nlohmann::json::object();
    }

    // POST /raft/add_witnesses and /raft/remove_witnesses, the two routes start_node() lends every
    // node: the parsed answer, or an empty object when nothing usable came back. both changes carry
    // exactly two keys, which is why both calls take two
    nlohmann::json change_witnesses(const message::NodeId& node_id, const char* path,
                                    const std::string& first_hex, const std::string& second_hex) const
    {
        nlohmann::json request;
        request["pubkeys"] = nlohmann::json::array({first_hex, second_hex});

        const HttpResponse response = http_request_unix(
            sock_file(node_id), "POST", path, request.dump());
        if (response.code != 200)
            return nlohmann::json::object();

        const nlohmann::json body = nlohmann::json::parse(response.body, nullptr, false);
        return body.is_object() ? body : nlohmann::json::object();
    }

    nlohmann::json add_witnesses(const message::NodeId& node_id, const std::string& first_hex,
                                 const std::string& second_hex) const
    {
        return change_witnesses(node_id, "/raft/add_witnesses", first_hex, second_hex);
    }

    nlohmann::json remove_witnesses(const message::NodeId& node_id, const std::string& first_hex,
                                    const std::string& second_hex) const
    {
        return change_witnesses(node_id, "/raft/remove_witnesses", first_hex, second_hex);
    }

    // the witness the ring of witnesses names after the leader a status reports. that ring is
    // ordered by key -- the order std::set< pubkey_t > keeps, and lowercase hex keeps it too -- so
    // the successor is the smallest key above the leader's, wrapping to the smallest of all
    static std::string next_leader_hex(const nlohmann::json& status)
    {
        const std::string leader_hex = status["state"]["leader"].get<std::string>();
        std::set<std::string> ring;
        for (const auto& witness : status["state"]["witnesses"])
            ring.insert(witness.get<std::string>());

        BOOST_REQUIRE_MESSAGE(ring.count(leader_hex) == 1,
            "the leader " << leader_hex << " is not among the witnesses: " << status.dump());

        const auto successor = ring.upper_bound(leader_hex);
        return successor != ring.end() ? *successor : *ring.begin();
    }

    // the planned node whose identity is <pubkey_hex>: how a key read off a status becomes the node
    // a call is made on
    message::NodeId node_with_pubkey(const std::string& pubkey_hex) const
    {
        for (const auto& [id, ctx] : _nodes)
            if (tool::hexlify(ctx->_pubkey) == pubkey_hex)
                return id;

        BOOST_REQUIRE_MESSAGE(false, "no planned node owns pubkey " << pubkey_hex);
        return message::NodeId { };
    }

    // the operations <node_id> has applied so far, in order
    std::vector<std::string> applied_ops(const message::NodeId& node_id) const
    {
        const auto iter = _nodes.find(node_id);
        BOOST_REQUIRE_MESSAGE(iter != _nodes.end(),
            "applied operations of an unknown node " << tool::hexlify(node_id));
        return iter->second->_user_node.applied();
    }

    // poll until the state machine of <node_id> has applied through <index>
    bool wait_for_applied_index(const message::NodeId& node_id, std::uint64_t index,
                                std::uint64_t timeout_ms) const
    {
        const auto start = std::chrono::steady_clock::now();
        while (true)
        {
            const nlohmann::json status = get_status(node_id);
            if (status.contains("state") && status["state"].is_object()
                && status["state"].value("index", std::uint64_t {0}) >= index)
                return true;

            const auto elapsed = static_cast<std::uint64_t>(std::chrono::duration_cast<
                std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
            if (elapsed >= timeout_ms)
                return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }

    // poll until a submission arriving now is sure to take <index> on <node_id>. the leader derives
    // that index from the journal's next index, and falls back to state + 1 only when the journal
    // holds no record at all -- so either the operation before it is recorded (the journal's next
    // index is <index>, which is proof of its own) or it has been applied (the state is at <index>-1)
    bool wait_for_submit_index(const message::NodeId& node_id, std::uint64_t index,
                               std::uint64_t timeout_ms) const
    {
        const auto start = std::chrono::steady_clock::now();
        while (true)
        {
            const nlohmann::json status = get_status(node_id);
            const std::uint64_t state_index = status.contains("state") && status["state"].is_object()
                ? status["state"].value("index", std::uint64_t {0}) : 0;
            if (state_index + 1 >= index)
                return true;

            if (status.contains("unapplied") && status["unapplied"].contains("journal"))
            {
                const nlohmann::json& journal = status["unapplied"]["journal"];
                // an empty journal answers with the max value, which says nothing about where the
                // log continues: only an exact match is proof that the record is there
                if (journal.is_object()
                    && journal.value("next_index", std::uint64_t {0}) == index)
                    return true;
            }

            const auto elapsed = static_cast<std::uint64_t>(std::chrono::duration_cast<
                std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
            if (elapsed >= timeout_ms)
                return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }

    // the status socket of <node_id>, for a request get_status() does not cover
    const std::string& sock_file(const message::NodeId& node_id) const
    {
        return _nodes.at(node_id)->_config.http.sock_file;
    }

    // the file the node's own thread writes its log lines to: the sink is bound to the thread, so
    // one node's lines stay out of its peers', and the file is the only record of which path the
    // node took. the logger flushes behind the writes every 20ms, so a running node's file trails
    // it by a tick and is complete only once the thread has been joined
    std::string log_file(const message::NodeId& node_id) const
    {
        return _nodes.at(node_id)->_config.raft.data_dir + ".log";
    }

    // the public key a planned node's identity stands for: the only way to name a node that is in a
    // genesis but was never started, and therefore has no status to ask
    std::string planned_pubkey(const message::NodeId& node_id) const
    {
        return tool::hexlify(_nodes.at(node_id)->_pubkey);
    }

    // the config a planned node boots with: how the log is cut into segments and how many of them
    // stay in the window decide whether a peer ever has to fetch one, so a test has to be able to
    // bring those within reach before the node starts
    Config* planned_config(const message::NodeId& node_id)
    {
        const auto iter = _nodes.find(node_id);
        BOOST_REQUIRE_MESSAGE(iter != _nodes.end(),
            "config of an unknown node " << tool::hexlify(node_id));
        return &iter->second->_config;
    }

    void stop()
    {
        if (_stopped)
            return;
        _stopped = true;

        // the request only sets a flag the node's own send_to picks up on its next tick: the
        // teardown runs on the node thread, and that thread stops its scheduler only after
        // Node::stop() has returned (closing fds, unloading journal and segments and stopping
        // the recycle bin are all io_uring calls and need a scheduler that still accepts io).
        // joining is what waits for the whole chain.
        for (auto& [node_id, ctx] : _nodes)
            _message_router.stop_node(node_id);

        for (auto& entry : _nodes)
        {
            NodeContext* ctx = entry.second.get();
            if (ctx->_thread.joinable())
                ctx->_thread.join();
        }
    }

    void cleanup()
    { // cleanup all node dirs
        // removing the tree under a running node would leave its threads working on descriptors into
        // nothing, so the stop has to come first
        BOOST_REQUIRE_MESSAGE(_stopped || _nodes.empty(),
            "cleanup() while nodes are still running: stop() them first, their threads hold "
            "descriptors into " << _root_dir);

        std::error_code ec;
        std::filesystem::remove_all(_root_dir, ec);
        BOOST_REQUIRE_MESSAGE(!ec, "remove_all(" << _root_dir << ") failed: " << ec.message());
    }
private:
    // poll the status API until it answers. the first request may land before the accept loop
    // bound the socket, so "no answer" is retried instead of reported
    bool wait_for_status(const message::NodeId& node_id, std::uint64_t timeout_ms) const
    {
        const auto start = std::chrono::steady_clock::now();
        while (true)
        {
            if (!get_status(node_id).empty())
                return true;

            const auto elapsed = static_cast<std::uint64_t>(std::chrono::duration_cast<
                std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
            if (elapsed >= timeout_ms)
                return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }

    // a name becomes a directory below the UT scratch root; an empty one picks the default. an
    // absolute path is taken as it is
    static std::string resolve_root(const std::string& root_dir)
    {
        const std::filesystem::path given(root_dir);
        if (!root_dir.empty() && given.is_absolute())
            return given.string();

        // next to the test binary rather than in /tmp, so the suite stays runnable in sandboxes that
        // keep /tmp read-only
        const char* override_dir = ::getenv("YYRAFT_UT_TMPDIR");
        const std::filesystem::path base = override_dir && override_dir[0] != '\0'
            ? std::filesystem::path(override_dir)
            : std::filesystem::current_path() / "raft_ut_tmp";
        return (base / (root_dir.empty() ? "cluster" : root_dir)).string();
    }

    void prepare_node_dir(const NodeContext* ctx, bool is_initial_leader)
    {
        const auto& raft = ctx->_config.raft;
        const std::filesystem::path segment_dir =
            std::filesystem::path(raft.data_dir) / raft.segment_dir;

        // Node::run() opens data_dir and only makes <segment_dir> below it, so both levels are the
        // caller's to create; the segment itself is written into the second one
        std::error_code ec;
        std::filesystem::create_directories(segment_dir, ec);
        BOOST_REQUIRE_MESSAGE(!ec, "create " << segment_dir << " failed: " << ec.message());

        const std::string node_hex = tool::hexlify(ctx->_node_id);
        encryption::pubkey_t self { };
        const bool derived = encryption::pubkey_from_seckey(ctx->_seckey, &self);
        BOOST_REQUIRE_MESSAGE(derived, "deriving the pubkey of node " << node_hex << " failed");

        // the leader is the node started with is_initial_leader, and it has to be started before the
        // followers -- a follower cannot work the leader's key out on its own, it only names the one
        // published here
        if (is_initial_leader)
            _leader_pubkey = self;

        const encryption::pubkey_t leader =
            _leader_pubkey != encryption::pubkey_t { } ? _leader_pubkey : self;

        // the group a genesis records is the one the identities were planned into (see plan_node()):
        // every node of the cluster writes the same witness list, so a node planned outside the group
        // boots knowing it without belonging to it
        BOOST_REQUIRE_MESSAGE(_genesis_group.count(leader) == 1,
            "the initial leader of node " << node_hex << " is not among the planned witnesses: a "
            "genesis has to name its leader in the witness list");

        // State::unpack() refuses an even witness list, because such a group can split into two
        // halves of equal weight that never agree again. this has to fail here, by its own name,
        // rather than later as "the genesis does not unpack"
        BOOST_REQUIRE_MESSAGE(_genesis_group.size() % 2 == 1,
            "the genesis of node " << node_hex << " names " << _genesis_group.size()
            << " witnesses: a group has to be odd, so the identities are planned in pairs");

        // the state file of the segment at index 0, packed by hand in the order State::unpack reads:
        // index, leader, witnesses, nonces. index 0 is the state before the first transaction, so the
        // journal of this segment starts at 1
        std::ostringstream genesis;
        message::pack(genesis, std::uint64_t { 0 });
        message::pack(genesis, leader);
        message::pack(genesis, _genesis_group);
        message::pack(genesis, std::map<std::uint64_t, std::set<std::uint64_t>> { });

        // State wants a mutable UserNode* because it hands the snapshot over to take_snapshot(); the
        // context is only read here, and the object behind the pointer is not const
        raft::State state(&const_cast<NodeContext*>(ctx)->_user_node);
        BOOST_REQUIRE_MESSAGE(state.unpack(genesis.str()),
            "the genesis of node " << node_hex << " does not unpack");
        BOOST_REQUIRE_MESSAGE(state.index() == 0,
            "the genesis of node " << node_hex << " is not at index 0");

        const std::string segment_path = segment_dir.string();
        bool created = false;
        std::string failure;
        RingRunner ring;
        const bool ring_finished = ring.run([&](yyasio::Scheduler* scheduler) -> yyasio::Task<void> {
            const int parent_fd =
                co_await yyasio::openat(scheduler, AT_FDCWD, segment_path.c_str(), O_RDONLY | O_DIRECTORY);
            if (parent_fd < 0)
            {
                failure = "open " + segment_path + ": " + strerror(-parent_fd);
            }
            else
            {
                raft::SegmentHelper helper(scheduler, parent_fd);
                const Result<void> made = co_await helper.create_segment(state);
                created = made.ok();
                if (!created)
                    failure = std::string("create_segment: ") + strerror(-made.err());
                co_await io::close(scheduler, parent_fd);
            }
            scheduler->stop();
            co_return;
        });
        BOOST_REQUIRE_MESSAGE(ring_finished,
            "the ring writing the genesis of node " << node_hex << " never finished");
        BOOST_REQUIRE_MESSAGE(created,
            "the genesis segment of node " << node_hex << " was not created: " << failure);
    }

    const std::string _root_dir;
    MessageRouter _message_router;
    std::map<message::NodeId, std::unique_ptr<NodeContext>> _nodes;
    bool _stopped = false;
    // the group every node's genesis names: the leader is whoever is started with is_initial_leader,
    // the witnesses are the identities planned into the group
    encryption::pubkey_t _leader_pubkey { };
    std::set<encryption::pubkey_t> _genesis_group;
};

// ============================================================================
// FetchingDB
// ============================================================================
namespace
{

message::NodeId make_node_id(uint8_t tag)
{
    message::NodeId id { };
    id[0] = tag;
    return id;
}

message::TxInfo make_fetching_tx_info(std::uint64_t index, uint8_t tag)
{
    message::TxInfo tx_info { };
    tx_info.index = index;
    tx_info.tx_id[0] = tag;
    return tx_info;
}

} // namespace

BOOST_AUTO_TEST_SUITE(FetchingDBTests)

BOOST_AUTO_TEST_CASE(test_add_records_the_entry_in_every_index)
{
    raft::FetchingDB db;
    const auto now = std::chrono::steady_clock::now();
    const message::TxInfo tx_info = make_fetching_tx_info(7, 0x01);
    const message::NodeId peer = make_node_id(0xAA);

    db.add_fetching(tx_info, now, peer);

    BOOST_CHECK_EQUAL(db.inflight_count(), 1u);
    BOOST_CHECK_EQUAL(db.inflight_by_peer(peer), 1u);
    BOOST_CHECK_EQUAL(db.inflight_by_peer(make_node_id(0xBB)), 0u);

    const auto holder = db.is_fetching(tx_info);
    BOOST_REQUIRE(holder.has_value());
    BOOST_CHECK(*holder == peer);

    // an index query answers for any tx info of that index, and for no other index
    BOOST_CHECK(db.is_fetching(7));
    BOOST_CHECK(!db.is_fetching(8));
}

BOOST_AUTO_TEST_CASE(test_a_repeated_tx_info_is_not_a_second_fetch)
{
    raft::FetchingDB db;
    const auto now = std::chrono::steady_clock::now();
    const message::TxInfo tx_info = make_fetching_tx_info(3, 0x01);
    const message::NodeId first_peer = make_node_id(0xAA);
    const message::NodeId second_peer = make_node_id(0xBB);

    db.add_fetching(tx_info, now, first_peer);
    db.add_fetching(tx_info, now, second_peer);

    // the entry is keyed by tx info: the second request is droppd, not stacked
    BOOST_CHECK_EQUAL(db.inflight_count(), 1u);
    BOOST_CHECK_EQUAL(db.inflight_by_peer(first_peer), 1u);
    BOOST_CHECK_EQUAL(db.inflight_by_peer(second_peer), 0u);

    const auto holder = db.is_fetching(tx_info);
    BOOST_REQUIRE(holder.has_value());
    BOOST_CHECK(*holder == first_peer);
}

BOOST_AUTO_TEST_CASE(test_pop_returns_nothing_before_the_expire_time)
{
    raft::FetchingDB db;
    const auto emit_at = std::chrono::steady_clock::now();
    const message::TxInfo tx_info = make_fetching_tx_info(1, 0x01);
    const message::NodeId peer = make_node_id(0xAA);

    db.add_fetching(tx_info, emit_at, peer);

    message::TxInfo popped { };
    message::NodeId source { };
    std::set<message::NodeId> backups;

    // the expire time has to be strictly past the emit time, so "exactly at" is not past
    BOOST_CHECK(!db.pop_fetching(emit_at, &popped, &source, &backups));
    BOOST_CHECK_EQUAL(db.inflight_count(), 1u);

    BOOST_REQUIRE(db.pop_fetching(emit_at + std::chrono::nanoseconds(1), &popped, &source, &backups));
    BOOST_CHECK_EQUAL(popped.index, tx_info.index);
    BOOST_CHECK(popped.tx_id == tx_info.tx_id);
    BOOST_CHECK(source == peer);
    BOOST_CHECK(backups.empty());

    // popping is also the removal: every index has to agree
    BOOST_CHECK_EQUAL(db.inflight_count(), 0u);
    BOOST_CHECK_EQUAL(db.inflight_by_peer(peer), 0u);
    BOOST_CHECK(!db.is_fetching(tx_info).has_value());
    BOOST_CHECK(!db.pop_fetching(emit_at + std::chrono::seconds(1), &popped, &source, &backups));
}

BOOST_AUTO_TEST_CASE(test_pop_hands_over_the_backup_peers)
{
    raft::FetchingDB db;
    const auto emit_at = std::chrono::steady_clock::now();
    const message::TxInfo tx_info = make_fetching_tx_info(2, 0x02);
    const message::NodeId source = make_node_id(0xAA);
    const message::NodeId first_backup = make_node_id(0xBB);
    const message::NodeId second_backup = make_node_id(0xCC);

    db.add_fetching(tx_info, emit_at, source);
    db.add_backup_peer(tx_info, first_backup);
    db.add_backup_peer(tx_info, second_backup);
    db.add_backup_peer(tx_info, first_backup); // the same advertiser is still one backup
    db.add_backup_peer(make_fetching_tx_info(99, 0x09), first_backup); // unknown entry: no-op

    message::TxInfo popped { };
    message::NodeId popped_source { };
    // whatever the caller had in the set has to be gone: the pop swaps its own
    std::set<message::NodeId> backups {make_node_id(0xEE)};

    BOOST_REQUIRE(db.pop_fetching(emit_at + std::chrono::nanoseconds(1), &popped, &popped_source, &backups));
    BOOST_CHECK_EQUAL(popped.index, tx_info.index);
    BOOST_CHECK(popped_source == source);
    BOOST_CHECK_EQUAL(backups.size(), 2u);
    BOOST_CHECK(backups.contains(first_backup));
    BOOST_CHECK(backups.contains(second_backup));
}

BOOST_AUTO_TEST_CASE(test_entries_of_a_disconnected_peer_pop_before_the_expire_time)
{
    raft::FetchingDB db;
    const auto emit_at = std::chrono::steady_clock::now();
    const message::TxInfo first = make_fetching_tx_info(1, 0x01);
    const message::TxInfo second = make_fetching_tx_info(2, 0x02);
    const message::NodeId gone = make_node_id(0xAA);
    const message::NodeId alive = make_node_id(0xBB);

    db.add_fetching(first, emit_at, gone);
    db.add_fetching(second, emit_at, alive);
    db.on_peer_disconnected(gone);

    // the record stays (it is still owed an answer) but its peer stops counting as in flight
    BOOST_CHECK_EQUAL(db.inflight_count(), 2u);
    BOOST_CHECK_EQUAL(db.inflight_by_peer(gone), 0u);
    BOOST_CHECK_EQUAL(db.inflight_by_peer(alive), 1u);

    message::TxInfo popped { };
    message::NodeId source { };
    std::set<message::NodeId> backups;

    // no peer will ever answer for it, so it does not have to wait for the timeout
    BOOST_REQUIRE(db.pop_fetching(emit_at, &popped, &source, &backups));
    BOOST_CHECK_EQUAL(popped.index, first.index);
    BOOST_CHECK(source == gone);
    BOOST_CHECK_EQUAL(db.inflight_count(), 1u);

    // the one whose peer is still there does wait
    BOOST_CHECK(!db.pop_fetching(emit_at, &popped, &source, &backups));
    BOOST_REQUIRE(db.pop_fetching(emit_at + std::chrono::nanoseconds(1), &popped, &source, &backups));
    BOOST_CHECK_EQUAL(popped.index, second.index);
    BOOST_CHECK(source == alive);
}

BOOST_AUTO_TEST_CASE(test_on_tx_received_clears_the_entry_from_every_index)
{
    raft::FetchingDB db;
    const auto emit_at = std::chrono::steady_clock::now();
    const message::TxInfo tx_info = make_fetching_tx_info(4, 0x04);
    const message::NodeId peer = make_node_id(0xAA);

    db.add_fetching(tx_info, emit_at, peer);
    db.on_tx_received(tx_info);

    BOOST_CHECK_EQUAL(db.inflight_count(), 0u);
    BOOST_CHECK_EQUAL(db.inflight_by_peer(peer), 0u);
    BOOST_CHECK(!db.is_fetching(tx_info).has_value());
    BOOST_CHECK(!db.is_fetching(tx_info.index));

    message::TxInfo popped { };
    message::NodeId source { };
    std::set<message::NodeId> backups;
    BOOST_CHECK(!db.pop_fetching(emit_at + std::chrono::seconds(10), &popped, &source, &backups));

    // once answered, the same tx info can be requested again
    db.add_fetching(tx_info, emit_at, peer);
    BOOST_CHECK_EQUAL(db.inflight_count(), 1u);

    // an answer that matches nothing changes nothing
    db.on_tx_received(make_fetching_tx_info(77, 0x07));
    BOOST_CHECK_EQUAL(db.inflight_count(), 1u);
    BOOST_CHECK_EQUAL(db.inflight_by_peer(peer), 1u);
}

BOOST_AUTO_TEST_CASE(test_one_index_with_two_tx_ids_is_two_fetches)
{
    raft::FetchingDB db;
    const auto emit_at = std::chrono::steady_clock::now();
    const message::NodeId first_peer = make_node_id(0xAA);
    const message::NodeId second_peer = make_node_id(0xBB);
    const message::TxInfo left = make_fetching_tx_info(9, 0x01);
    const message::TxInfo right = make_fetching_tx_info(9, 0x02);

    db.add_fetching(left, emit_at, first_peer);
    db.add_fetching(right, emit_at, second_peer);

    // competing transactions for one index are distinct fetches: the key is the pair
    BOOST_CHECK_EQUAL(db.inflight_count(), 2u);
    BOOST_CHECK_EQUAL(db.inflight_by_peer(first_peer), 1u);
    BOOST_CHECK_EQUAL(db.inflight_by_peer(second_peer), 1u);

    message::TxInfo popped { };
    message::NodeId source { };
    std::set<message::NodeId> backups;

    BOOST_REQUIRE(db.pop_fetching(emit_at + std::chrono::nanoseconds(1), &popped, &source, &backups));
    BOOST_CHECK(popped == left);
    BOOST_CHECK(source == first_peer);

    BOOST_REQUIRE(db.pop_fetching(emit_at + std::chrono::nanoseconds(1), &popped, &source, &backups));
    BOOST_CHECK(popped == right);
    BOOST_CHECK(source == second_peer);
    BOOST_CHECK_EQUAL(db.inflight_count(), 0u);
}

BOOST_AUTO_TEST_CASE(test_an_empty_db_answers_without_entries)
{
    raft::FetchingDB db;

    message::TxInfo popped { };
    message::NodeId source { };
    std::set<message::NodeId> backups;

    BOOST_CHECK_EQUAL(db.inflight_count(), 0u);
    BOOST_CHECK_EQUAL(db.inflight_by_peer(make_node_id(0xAA)), 0u);
    BOOST_CHECK(!db.is_fetching(0));
    BOOST_CHECK(!db.is_fetching(make_fetching_tx_info(0, 0x01)).has_value());
    BOOST_CHECK(!db.pop_fetching(
        std::chrono::steady_clock::now() + std::chrono::seconds(1), &popped, &source, &backups));

    // removals that match nothing are not an error
    db.on_peer_disconnected(make_node_id(0xAA));
    db.on_tx_received(make_fetching_tx_info(1, 0x01));
    BOOST_CHECK_EQUAL(db.inflight_count(), 0u);
}

BOOST_AUTO_TEST_CASE(test_dump_status_reports_the_items_and_the_peer_counts)
{
    raft::FetchingDB db;
    const auto emit_at = std::chrono::steady_clock::now();
    const message::NodeId peer = make_node_id(0xAA);
    const message::NodeId other = make_node_id(0xBB);
    const message::TxInfo tx_info = make_fetching_tx_info(5, 0x05);

    db.add_fetching(tx_info, emit_at, peer);
    db.add_fetching(make_fetching_tx_info(6, 0x06), emit_at, other);
    db.add_backup_peer(tx_info, make_node_id(0xCC));

    raft::RaftStatus::FetchingDBStatus status;
    db.dump_status(&status);

    BOOST_CHECK_EQUAL(status.inflight_count, 2u);
    BOOST_CHECK_EQUAL(status.dangling_count, 0u);
    BOOST_REQUIRE_EQUAL(status.items.size(), 2u);
    BOOST_CHECK_EQUAL(status.items[0].index, 5u);
    BOOST_CHECK_EQUAL(status.items[0].tx_id, tool::hexlify(tx_info.tx_id));
    BOOST_CHECK_EQUAL(status.items[0].peer, tool::hexlify(peer));
    BOOST_CHECK_EQUAL(status.items[0].backup_peer_count, 1u);
    BOOST_CHECK_EQUAL(status.items[1].index, 6u);
    BOOST_CHECK_EQUAL(status.items[1].backup_peer_count, 0u);
    BOOST_CHECK_EQUAL(status.peers.size(), 2u);

    // a disconnected peer's entries stay as items but stop counting as that peer's inflight
    db.on_peer_disconnected(peer);
    raft::RaftStatus::FetchingDBStatus after;
    db.dump_status(&after);
    BOOST_CHECK_EQUAL(after.inflight_count, 2u);
    BOOST_CHECK_EQUAL(after.dangling_count, 1u);
    BOOST_CHECK_EQUAL(after.items.size(), 2u);
    BOOST_CHECK_EQUAL(after.peers.size(), 1u);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(RaftTests)

void run_leader_startup(const TopologyCase&)
{
    MockCluster cluster;
    const message::NodeId leader = cluster.start_new_node(true);

    // the genesis prepare_node_dir() wrote names the node started as initial leader. a single node
    // has no peer to hear from, so the leader it reports is the one it loaded from that genesis: an
    // initialized state at index 0, the node itself as leader, and the node as its only witness
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(leader, 5000),
        "the state machine of the leader never loaded the genesis");

    const nlohmann::json status = cluster.get_status(leader);
    BOOST_REQUIRE_MESSAGE(!status.empty(),
        "the status API of the leader answered nothing");
    BOOST_REQUIRE_MESSAGE(status.contains("state"),
        "the status of the leader carries no state section: " << status.dump());

    const nlohmann::json& state = status["state"];
    BOOST_REQUIRE_MESSAGE(state.is_object() && state.value("initialized", false),
        "the state machine of the leader never loaded the genesis: " << status.dump());
    BOOST_REQUIRE_MESSAGE(state["index"].get<std::uint64_t>() == 0,
        "the state machine of the leader is at index " << state["index"] << ", not at 0");

    const std::string pubkey = status["pubkey"].get<std::string>();
    BOOST_REQUIRE_MESSAGE(state["leader"].get<std::string>() == pubkey,
        "the leader the state machine loaded is " << state["leader"]
        << ", not the node itself (" << pubkey << ")");

    const nlohmann::json& witnesses = state["witnesses"];
    BOOST_REQUIRE_MESSAGE(witnesses.size() == 1
            && witnesses[0].get<std::string>() == pubkey,
        "the witness list of the single node is not exactly itself: " << witnesses.dump());

    cluster.stop();
}

// one node has no pair to wire: every shape is the empty graph, so the case runs once
BOOST_DATA_TEST_CASE(test_leader_startup, topologies_for(1), topology)
{
    run_leader_startup(topology);
}

void run_follower_joins_initial_leader(const TopologyCase& topology)
{
    MockCluster cluster;

    // every identity is planned before the first genesis is written, because a genesis names the
    // whole group. the second one is a witness that is never started: a leader and a follower alone
    // would make an even group, which State::unpack() refuses -- two halves of equal weight could
    // never settle who is next
    const message::NodeId leader = cluster.plan_node();
    const message::NodeId absent_witness = cluster.plan_node();
    const message::NodeId follower = cluster.plan_node();

    cluster.start_node(leader, true);
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(leader, 5000),
        "the state machine of the leader never loaded the genesis");
    const std::string leader_pubkey = cluster.get_status(leader)["pubkey"].get<std::string>();

    // a second node starts with nothing but the genesis prepare_node_dir() writes for it: no
    // journal, no segment of its own. that genesis names the leader planned first and lists every
    // planned node as witnesses, so a follower knows the group from its first boot
    cluster.start_node(follower, false);

    // connecting before the follower finishes loading is what keeps this test from waiting out a
    // whole broadcast period: the leader's monitor fires a broadcast of its own about a second
    // after the leader boots, and a tick that finds no registered peer is wasted, pushing the next
    // one three seconds out. the two of them are the whole cluster here -- the third identity is
    // never started -- so every shape comes out as this one edge
    cluster.connect_topology(topology.shape, {leader, follower});

    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(follower, 5000),
        "the state machine of the follower never loaded its genesis segment");

    const nlohmann::json status = cluster.get_status(follower);
    BOOST_REQUIRE_MESSAGE(status.contains("state") && status["state"].is_object(),
        "the status of the follower carries no state section: " << status.dump());
    const nlohmann::json& state = status["state"];

    // the state came out of the segment the follower loaded, not out of a conversation with the
    // leader: index 0 is where a genesis starts
    BOOST_REQUIRE_MESSAGE(state.value("initialized", false),
        "the state of the follower never initialized: " << status.dump());
    BOOST_REQUIRE_MESSAGE(state["index"].get<std::uint64_t>() == 0,
        "the follower's state is at index " << state["index"] << ", not at 0");

    const std::string follower_pubkey = status["pubkey"].get<std::string>();
    BOOST_REQUIRE_MESSAGE(state["leader"].get<std::string>() == leader_pubkey,
        "the follower's state names " << state["leader"] << " as leader, not the initial leader "
        << leader_pubkey);

    const nlohmann::json& witnesses = state["witnesses"];
    const auto names = [&](const std::string& pubkey) {
        return std::any_of(witnesses.begin(), witnesses.end(),
            [&](const nlohmann::json& item) { return item.get<std::string>() == pubkey; });
    };
    // the genesis names the whole planned group: the leader, the follower itself, and the witness
    // that was planned with them but never started
    BOOST_REQUIRE_MESSAGE(witnesses.size() == 3
            && names(leader_pubkey) && names(follower_pubkey)
            && names(cluster.planned_pubkey(absent_witness)),
        "the witnesses of the follower do not name the planned group: " << witnesses.dump());

    // the segments it loaded: the one seed at index 0, and nothing else
    const nlohmann::json& segments = status["segments"]["segments"];
    BOOST_REQUIRE_MESSAGE(segments.is_array() && segments.size() == 1,
        "the follower reports " << segments.size() << " segments instead of its one seed: "
        << status.dump());
    BOOST_REQUIRE_MESSAGE(segments[0]["index"].get<std::uint64_t>() == 0,
        "the segment the follower loaded is at index " << segments[0]["index"] << ", not at 0");

    // joining: the router registered both ends of the connection with each other, and that
    // registration is what makes them peers. the leader's broadcast then reaches the follower,
    // whose receive stamp for the leader moves with it
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_peer(follower, leader, 5000),
        "the follower never made a peer of the leader");
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_peer(leader, follower, 5000),
        "the leader never made a peer of the follower");
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_peer(follower, leader, 8000, true),
        "no message from the leader ever reached the follower");

    cluster.stop();
}

// the follower and the leader are the whole cluster here -- the third identity is never started --
// so every shape comes out as the one edge between them
BOOST_DATA_TEST_CASE(test_follower_joins_initial_leader, topologies_for(2), topology)
{
    run_follower_joins_initial_leader(topology);
}

// three nodes make a real quorum: the leader admits each operation, the peers sign it, and every
// node applies the five in the order they were submitted -- the two followers receive them through
// the broadcast path rather than through the HTTP call
void run_three_nodes_submit_in_order(const TopologyCase& topology)
{
    MockCluster cluster;

    // the identities are planned before any of them boots: the witness list of a genesis is the group
    // a node counts a signature quorum against, so all three have to name all three. a leader whose
    // genesis names only itself would commit on its own signature, behind the followers' backs
    const message::NodeId leader = cluster.plan_node();
    const message::NodeId follower1 = cluster.plan_node();
    const message::NodeId follower2 = cluster.plan_node();
    const std::vector<message::NodeId> node_ids {leader, follower1, follower2};

    cluster.start_node(leader, true);
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(leader, 5000),
        "the state machine of the leader never loaded the genesis");

    // both directions of every pair: an operation travels to the peers as a broadcast and comes
    // back as a signature, so neither half of the exchange may be cut off. connecting before the
    // followers boot lets the router register the peers on its first tick
    cluster.connect_topology(topology.shape, node_ids);

    cluster.start_node(follower1, false);
    cluster.start_node(follower2, false);

    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(follower1, 5000),
        "the state machine of the first follower never initialized");
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(follower2, 5000),
        "the state machine of the second follower never initialized");

    const std::string missing_peer = cluster.missing_topology_peer(topology.shape, node_ids, 5000);
    BOOST_REQUIRE_MESSAGE(missing_peer.empty(),
        "the pair " << missing_peer << " never registered each other under " << topology.name);

    // submitted one at a time, each waiting for the leader to record it: the index a submission takes
    // comes from the journal's next index, so a submission that races the one before it would be
    // handed that same index
    constexpr std::uint64_t expire_index = 1000;
    for (std::uint32_t i = 1; i <= 5; ++i)
    {
        const nlohmann::json response = cluster.submit_op(leader, i, std::to_string(i), expire_index);
        BOOST_REQUIRE_MESSAGE(response.value("status", "") == "ok",
            "submission " << i << " was refused: " << response.dump());

        const std::uint64_t index = response["data"]["index"].get<std::uint64_t>();
        BOOST_REQUIRE_MESSAGE(index == i,
            "submission " << i << " took index " << index << " instead of " << i);

        BOOST_REQUIRE_MESSAGE(cluster.wait_for_submit_index(leader, i + 1, 5000),
            "the leader never recorded submission " << i);
    }

    // every node ends up at index 5, and every node applied the five payloads in submission order
    const std::vector<std::string> expected {"1", "2", "3", "4", "5"};
    for (const message::NodeId& node : node_ids)
    {
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, 5, 30000),
            "node " << tool::hexlify(node) << " never applied through index 5: "
            << cluster.get_status(node).dump());

        const std::vector<std::string> applied = cluster.applied_ops(node);
        BOOST_REQUIRE_MESSAGE(applied == expected,
            "node " << tool::hexlify(node) << " applied " << applied.size()
            << " operations, expected 5 in order");
    }

    cluster.stop();
}

BOOST_DATA_TEST_CASE(test_three_nodes_submit_in_order, topologies_for(3), topology)
{
    run_three_nodes_submit_in_order(topology);
}

// the leadership moves along the ring the witnesses form: the incumbent submits the vote for the
// successor that ring names, and once the vote is applied every node reports the successor -- and
// only the successor admits what comes next. a vote for any other witness is refused on the spot
// and leaves nothing behind, so the log does not move and the incumbent keeps the leadership
void run_three_nodes_switch_leader(const TopologyCase& topology)
{
    MockCluster cluster;

    // three identities planned before the first genesis, as in the submit case: every genesis has to
    // name the whole group, and the ring of three is what makes a successor unambiguous
    const message::NodeId leader = cluster.plan_node();
    const message::NodeId follower1 = cluster.plan_node();
    const message::NodeId follower2 = cluster.plan_node();
    const std::vector<message::NodeId> node_ids {leader, follower1, follower2};

    cluster.start_node(leader, true);
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(leader, 5000),
        "the state machine of the leader never loaded the genesis");

    cluster.connect_topology(topology.shape, node_ids);

    cluster.start_node(follower1, false);
    cluster.start_node(follower2, false);

    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(follower1, 5000),
        "the state machine of the first follower never initialized");
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(follower2, 5000),
        "the state machine of the second follower never initialized");

    const std::string missing_peer = cluster.missing_topology_peer(topology.shape, node_ids, 5000);
    BOOST_REQUIRE_MESSAGE(missing_peer.empty(),
        "the pair " << missing_peer << " never registered each other under " << topology.name);

    // the two keys this case turns on: the successor the ring names, and a witness that is neither
    // the incumbent nor that successor
    const nlohmann::json initial = cluster.get_status(leader);
    BOOST_REQUIRE_MESSAGE(initial.contains("state") && initial["state"].is_object(),
        "the status of the leader carries no state section: " << initial.dump());

    const std::string incumbent_hex = initial["state"]["leader"].get<std::string>();
    const std::string successor_hex = MockCluster::next_leader_hex(initial);
    BOOST_REQUIRE_MESSAGE(successor_hex != incumbent_hex,
        "the ring names the incumbent " << incumbent_hex << " as its own successor");

    std::string other_hex;
    for (const auto& witness : initial["state"]["witnesses"])
    {
        const std::string hex = witness.get<std::string>();
        if (hex != incumbent_hex && hex != successor_hex)
        {
            other_hex = hex;
            break;
        }
    }
    BOOST_REQUIRE_MESSAGE(!other_hex.empty(),
        "the group has no third witness to vote for: " << initial["state"]["witnesses"].dump());

    const message::NodeId successor = cluster.node_with_pubkey(successor_hex);

    // one operation is recorded before the vote, so the index the vote takes says the log went on
    // rather than started over
    constexpr std::uint64_t expire_index = 1000;
    const nlohmann::json recorded = cluster.submit_op(leader, 1, "1", expire_index);
    BOOST_REQUIRE_MESSAGE(recorded.value("status", "") == "ok",
        "the operation before the vote was refused: " << recorded.dump());
    BOOST_REQUIRE_MESSAGE(recorded["data"]["index"].get<std::uint64_t>() == 1,
        "the operation before the vote took index " << recorded["data"]["index"] << ", not 1");

    for (const message::NodeId& node : node_ids)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, 1, 30000),
            "node " << tool::hexlify(node) << " never applied index 1: "
            << cluster.get_status(node).dump());

    // the wrong successor: a vote for it is the incumbent's to refuse, since the ring names
    // <successor>. nothing is queued and nothing is recorded, so every node stays where it was
    const nlohmann::json refused = cluster.switch_leader(leader, other_hex);
    BOOST_REQUIRE_MESSAGE(refused.value("status", "") == "error",
        "a vote for " << other_hex << " was admitted: " << refused.dump());
    BOOST_REQUIRE_MESSAGE(refused.value("code", 0u) == static_cast<std::uint32_t>(ErrCode::Invalid),
        "a vote for " << other_hex << " was refused with code " << refused["code"]
        << " instead of Invalid: " << refused.dump());

    for (const message::NodeId& node : node_ids)
    {
        const nlohmann::json status = cluster.get_status(node);
        BOOST_REQUIRE_MESSAGE(status["state"]["leader"].get<std::string>() == incumbent_hex,
            "node " << tool::hexlify(node) << " moved its leader to " << status["state"]["leader"]
            << " on a refused vote: " << status.dump());
        BOOST_REQUIRE_MESSAGE(status["state"]["index"].get<std::uint64_t>() == 1,
            "node " << tool::hexlify(node) << " is at index " << status["state"]["index"]
            << " after a refused vote, not at 1: " << status.dump());
    }

    // the right one: the incumbent records the vote at the index right after the operation
    const nlohmann::json switched = cluster.switch_leader(leader, successor_hex);
    BOOST_REQUIRE_MESSAGE(switched.value("status", "") == "ok",
        "the vote for the successor " << successor_hex << " was refused: " << switched.dump());
    BOOST_REQUIRE_MESSAGE(switched["data"]["index"].get<std::uint64_t>() == 2,
        "the vote took index " << switched["data"]["index"] << ", not 2");

    // the answer above means the vote is recorded, not that it is applied: every node has to reach
    // it before the leadership it hands over means anything
    for (const message::NodeId& node : node_ids)
    {
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, 2, 30000),
            "node " << tool::hexlify(node) << " never applied the vote: "
            << cluster.get_status(node).dump());

        const nlohmann::json status = cluster.get_status(node);
        BOOST_REQUIRE_MESSAGE(status["state"]["leader"].get<std::string>() == successor_hex,
            "node " << tool::hexlify(node) << " reports " << status["state"]["leader"]
            << " as leader after the vote, not " << successor_hex << ": " << status.dump());
    }

    // the former incumbent lost the right to admit with the vote it cast
    const nlohmann::json late = cluster.submit_op(leader, 2, "2", expire_index);
    BOOST_REQUIRE_MESSAGE(late.value("status", "") == "error",
        "the former leader admitted an operation after the vote: " << late.dump());
    BOOST_REQUIRE_MESSAGE(late.value("code", 0u) == static_cast<std::uint32_t>(ErrCode::Invalid),
        "the former leader refused with code " << late["code"] << " instead of Invalid: "
        << late.dump());

    // the successor holds the leadership now, and the operation it builds lands behind the vote: the
    // raft op is the whole of index 2, so this one takes 3
    const nlohmann::json accepted = cluster.submit_op(successor, 2, "2", expire_index);
    BOOST_REQUIRE_MESSAGE(accepted.value("status", "") == "ok",
        "the successor refused an operation: " << accepted.dump());
    BOOST_REQUIRE_MESSAGE(accepted["data"]["index"].get<std::uint64_t>() == 3,
        "the first operation of the new leader took index " << accepted["data"]["index"]
        << ", not 3");

    // the vote is a raft op, so the user state machine of every node sees the two payloads and
    // nothing else
    const std::vector<std::string> expected {"1", "2"};
    for (const message::NodeId& node : node_ids)
    {
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, 3, 30000),
            "node " << tool::hexlify(node) << " never applied through index 3: "
            << cluster.get_status(node).dump());

        const std::vector<std::string> applied = cluster.applied_ops(node);
        BOOST_REQUIRE_MESSAGE(applied == expected,
            "node " << tool::hexlify(node) << " applied " << applied.size()
            << " operations, expected the two in order");
    }

    cluster.stop();
}

BOOST_DATA_TEST_CASE(test_three_nodes_switch_leader, topologies_for(3), topology)
{
    run_three_nodes_switch_leader(topology);
}

// a genesis names the group a cluster starts with, not the group it ends up with: two nodes boot
// outside it and the incumbent admits them with one raft op, so the witness list grows from three to
// five; a second raft op drops two of the original three, and what is left of the group keeps
// committing. the two changes a state machine refuses -- a key already in the group, and the leader's
// own -- are recorded as votes all the same and leave the group untouched
void run_add_and_remove_witnesses(const TopologyCase& topology)
{
    MockCluster cluster;

    // three identities are planned into the genesis group, the other two outside it: every genesis
    // -- theirs included -- names the same three witnesses, so they boot as followers of a group they
    // are not (yet) members of
    const message::NodeId leader = cluster.plan_node();
    const message::NodeId witness1 = cluster.plan_node();
    const message::NodeId witness2 = cluster.plan_node();
    const message::NodeId newcomer1 = cluster.plan_node(false);
    const message::NodeId newcomer2 = cluster.plan_node(false);
    const std::vector<message::NodeId> node_ids {leader, witness1, witness2, newcomer1, newcomer2};

    cluster.start_node(leader, true);
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(leader, 5000),
        "the state machine of the leader never loaded the genesis");

    // every direction of every pair: the newcomers follow the log before they are voted in, which is
    // what a node has to be able to do before its signature may be counted for it
    cluster.connect_topology(topology.shape, node_ids);

    cluster.start_node(witness1, false);
    cluster.start_node(witness2, false);
    cluster.start_node(newcomer1, false);
    cluster.start_node(newcomer2, false);

    for (const message::NodeId& node : node_ids)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(node, 5000),
            "the state machine of node " << tool::hexlify(node) << " never initialized");

    const std::string missing_peer = cluster.missing_topology_peer(topology.shape, node_ids, 5000);
    BOOST_REQUIRE_MESSAGE(missing_peer.empty(),
        "the pair " << missing_peer << " never registered each other under " << topology.name);

    const std::string leader_hex = cluster.planned_pubkey(leader);
    const std::string witness1_hex = cluster.planned_pubkey(witness1);
    const std::string witness2_hex = cluster.planned_pubkey(witness2);
    const std::string newcomer1_hex = cluster.planned_pubkey(newcomer1);
    const std::string newcomer2_hex = cluster.planned_pubkey(newcomer2);

    const std::set<std::string> started_group {leader_hex, witness1_hex, witness2_hex};
    const std::set<std::string> admitted_group {
        leader_hex, witness1_hex, witness2_hex, newcomer1_hex, newcomer2_hex};
    const std::set<std::string> remaining_group {leader_hex, newcomer1_hex, newcomer2_hex};

    // the witnesses a status reports, as the sorted set the state machine keeps them in
    const auto witnesses_of = [](const nlohmann::json& status) {
        std::set<std::string> keys;
        for (const auto& item : status["state"]["witnesses"])
            keys.insert(item.get<std::string>());
        return keys;
    };

    // the genesis every node wrote names the three the group was planned with and says nothing about
    // the two that are waiting: a newcomer knows the group, it is simply not in it
    for (const message::NodeId& node : node_ids)
    {
        const nlohmann::json status = cluster.get_status(node);
        BOOST_REQUIRE_MESSAGE(status.contains("state") && status["state"].is_object(),
            "the status of node " << tool::hexlify(node) << " carries no state section");

        BOOST_REQUIRE_MESSAGE(witnesses_of(status) == started_group,
            "node " << tool::hexlify(node) << " boots with the witnesses "
            << status["state"]["witnesses"].dump() << " instead of the planned group");

        const bool listed = started_group.count(status["pubkey"].get<std::string>()) == 1;
        const bool newcomer = node == newcomer1 || node == newcomer2;
        BOOST_REQUIRE_MESSAGE(listed != newcomer,
            "node " << tool::hexlify(node) << (listed ? " is" : " is not")
            << " in the witness list it booted with: " << status.dump());
    }

    // wait until every node has applied through <index> and reports <expected> as the witnesses
    const auto wait_for_group = [&](std::uint64_t index, const std::set<std::string>& expected) {
        for (const message::NodeId& node : node_ids)
        {
            BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, index, 30000),
                "node " << tool::hexlify(node) << " never applied index " << index << ": "
                << cluster.get_status(node).dump());

            const nlohmann::json status = cluster.get_status(node);
            BOOST_REQUIRE_MESSAGE(witnesses_of(status) == expected,
                "node " << tool::hexlify(node) << " reports the witnesses "
                << status["state"]["witnesses"].dump() << " at index " << index
                << ", not the ones the vote left");
        }
    };

    // index 1: an operation, so the log the newcomers follow and later sign for is not empty. it is
    // applied by all five before anyone is a member
    constexpr std::uint64_t expire_index = 1000;
    const nlohmann::json recorded = cluster.submit_op(leader, 1, "1", expire_index);
    BOOST_REQUIRE_MESSAGE(recorded.value("status", "") == "ok",
        "the operation before the changes was refused: " << recorded.dump());
    BOOST_REQUIRE_MESSAGE(recorded["data"]["index"].get<std::uint64_t>() == 1,
        "the operation took index " << recorded["data"]["index"] << ", not 1");
    wait_for_group(1, started_group);

    // index 2: the pair is admitted, and the group becomes five
    const nlohmann::json added = cluster.add_witnesses(leader, newcomer1_hex, newcomer2_hex);
    BOOST_REQUIRE_MESSAGE(added.value("status", "") == "ok",
        "the two newcomers were not admitted: " << added.dump());
    BOOST_REQUIRE_MESSAGE(added["data"]["index"].get<std::uint64_t>() == 2,
        "the admission took index " << added["data"]["index"] << ", not 2");
    wait_for_group(2, admitted_group);

    // index 3: a pair that names a key already in the group. the vote is recorded like any other and
    // the state machine is what refuses it, because counting one witness twice is what the pair rule
    // exists to prevent
    const nlohmann::json duplicated = cluster.add_witnesses(leader, leader_hex, witness2_hex);
    BOOST_REQUIRE_MESSAGE(duplicated.value("status", "") == "ok",
        "a witness change from the leader was refused before the log: " << duplicated.dump());
    BOOST_REQUIRE_MESSAGE(duplicated["data"]["index"].get<std::uint64_t>() == 3,
        "the refused admission took index " << duplicated["data"]["index"] << ", not 3");
    wait_for_group(3, admitted_group);

    // index 4: taking the leader out would leave every quorum without the node the ring counts from,
    // so that too is refused when applied, and the group is still five
    const nlohmann::json leader_removal = cluster.remove_witnesses(leader, leader_hex, witness1_hex);
    BOOST_REQUIRE_MESSAGE(leader_removal.value("status", "") == "ok",
        "a removal naming the leader was refused before the log: " << leader_removal.dump());
    BOOST_REQUIRE_MESSAGE(leader_removal["data"]["index"].get<std::uint64_t>() == 4,
        "the refused removal took index " << leader_removal["data"]["index"] << ", not 4");
    wait_for_group(4, admitted_group);

    // index 5: the two the group started with are dropped, and what is left is the incumbent and the
    // two it admitted
    const nlohmann::json removed = cluster.remove_witnesses(leader, witness1_hex, witness2_hex);
    BOOST_REQUIRE_MESSAGE(removed.value("status", "") == "ok",
        "the two original witnesses were not dropped: " << removed.dump());
    BOOST_REQUIRE_MESSAGE(removed["data"]["index"].get<std::uint64_t>() == 5,
        "the removal took index " << removed["data"]["index"] << ", not 5");
    wait_for_group(5, remaining_group);

    // index 6: the group that is left commits on its own, and the nodes that were dropped keep
    // following the log they no longer sign for
    const nlohmann::json accepted = cluster.submit_op(leader, 2, "2", expire_index);
    BOOST_REQUIRE_MESSAGE(accepted.value("status", "") == "ok",
        "the operation after the changes was refused: " << accepted.dump());
    BOOST_REQUIRE_MESSAGE(accepted["data"]["index"].get<std::uint64_t>() == 6,
        "the operation after the changes took index " << accepted["data"]["index"]
        << ", not 6");
    wait_for_group(6, remaining_group);

    // the two witness changes are raft ops, so the user state machine of every node sees the two
    // payloads and nothing else
    const std::vector<std::string> expected {"1", "2"};
    for (const message::NodeId& node : node_ids)
    {
        const std::vector<std::string> applied = cluster.applied_ops(node);
        BOOST_REQUIRE_MESSAGE(applied == expected,
            "node " << tool::hexlify(node) << " applied " << applied.size()
            << " operations, expected the two in order");
    }

    cluster.stop();
}

BOOST_DATA_TEST_CASE(test_add_and_remove_witnesses, topologies_for(5), topology)
{
    run_add_and_remove_witnesses(topology);
}

// a node booting long after the group has closed and dropped the segment it would have to replay
// cannot be caught up record by record: the peers' window no longer holds those records, so the
// newcomer fetches the newest segment -- snapshot and journal together -- and installs it in place
// of replaying. the segment it was never fed is what tells the two paths apart
void run_newcomer_fetches_segment(const TopologyCase& topology)
{
    MockCluster cluster;

    // three identities are planned into the genesis group, the other two outside it: the ones that
    // are voted in later are also the ones that have to catch up from nothing
    const message::NodeId leader = cluster.plan_node();
    const message::NodeId witness1 = cluster.plan_node();
    const message::NodeId witness2 = cluster.plan_node();
    const message::NodeId newcomer1 = cluster.plan_node(false);
    const message::NodeId newcomer2 = cluster.plan_node(false);
    const std::vector<message::NodeId> group {leader, witness1, witness2};
    const std::vector<message::NodeId> newcomers {newcomer1, newcomer2};
    const std::vector<message::NodeId> node_ids {leader, witness1, witness2, newcomer1, newcomer2};

    // a segment is closed by a snapshot once it holds <segment_gap> records, and only the newest
    // <segment_preserve_count> segments stay in the window a peer can be fed from: both are brought
    // down here, so the operations below are enough to close the genesis segment and drop it. at
    // their defaults a test would have to commit a million records to get anywhere near this
    constexpr std::uint32_t segment_gap = 5;
    constexpr std::uint64_t missed_ops = 2 * static_cast<std::uint64_t>(segment_gap);
    constexpr std::uint64_t expire_index = 1000;
    for (const message::NodeId& node : node_ids)
    {
        Config* config = cluster.planned_config(node);
        config->raft.segment_gap = segment_gap;
        config->raft.segment_preserve_count = 1;
        // the fetch is started only once a node counts enough live neighbours, and the default of
        // three assumes a cluster wider than the one a topology gives every node here: in a linear
        // chain the newcomer sees two peers, in a hub shape it is the leader that sees three. bring
        // the trigger down to a single peer, which is the most any node is guaranteed to have
        config->raft.segment_fetch_trigger_peer_count = 1;
    }

    // the group boots first, with every direction of every pair connected: it is the cluster the
    // newcomers find already running
    cluster.start_node(leader, true);
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(leader, 5000),
        "the state machine of the leader never loaded the genesis");

    cluster.connect_topology(topology.shape, group);

    cluster.start_node(witness1, false);
    cluster.start_node(witness2, false);

    for (const message::NodeId& node : group)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(node, 5000),
            "the state machine of node " << tool::hexlify(node) << " never initialized");

    {
        const std::string missing_group_peer =
            cluster.missing_topology_peer(topology.shape, group, 5000);
        BOOST_REQUIRE_MESSAGE(missing_group_peer.empty(),
            "the pair " << missing_group_peer << " never registered each other under "
            << topology.name);
    }

    // the log the newcomers never see: submitted one at a time, each waiting for the leader to
    // record it, so every one of them takes the index after the one before
    for (std::uint64_t i = 1; i <= missed_ops; ++i)
    {
        const std::string payload = "op-" + std::to_string(i);
        const nlohmann::json recorded =
            cluster.submit_op(leader, static_cast<std::uint32_t>(i), payload, expire_index);
        BOOST_REQUIRE_MESSAGE(recorded.value("status", "") == "ok",
            "operation " << i << " was refused: " << recorded.dump());
        BOOST_REQUIRE_MESSAGE(recorded["data"]["index"].get<std::uint64_t>() == i,
            "operation " << i << " took index " << recorded["data"]["index"]
            << " instead of " << i);
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_submit_index(leader, i + 1, 5000),
            "the leader never recorded operation " << i);
    }

    // the segment is closed on the apply side, so the window is what it has to be only once the
    // group has applied through the last of them
    for (const message::NodeId& node : group)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, missed_ops, 60000),
            "node " << tool::hexlify(node) << " never applied through index " << missed_ops
            << ": " << cluster.get_status(node).dump());

    // one segment is left: the one the snapshot above the genesis closed. its records start after
    // the genesis segment, which the trim has already taken out of the window
    for (const message::NodeId& node : group)
    {
        const nlohmann::json status = cluster.get_status(node);
        BOOST_REQUIRE_MESSAGE(status.contains("segments") && status["segments"].contains("segments"),
            "node " << tool::hexlify(node) << " reported no segments at all: " << status.dump());
        const nlohmann::json& segments = status["segments"]["segments"];
        BOOST_REQUIRE_MESSAGE(segments.is_array() && segments.size() == 1,
            "node " << tool::hexlify(node) << " holds " << segments.size()
            << " segments, expected the one the snapshot closed: " << status.dump());
        BOOST_REQUIRE_MESSAGE(segments[0].value("index", std::uint64_t { 0 }) == segment_gap,
            "the segment of node " << tool::hexlify(node) << " was snapshotted at index "
            << segments[0]["index"] << ", not " << segment_gap << ": " << status.dump());
    }

    // the newcomers boot only now, from a genesis at index 0 whose records are not in the window any
    // more, and only their own directions are connected -- the group's are already carrying
    const auto is_newcomer = [&](const message::NodeId& node) {
        return node == newcomer1 || node == newcomer2;
    };
    // only the edges that touch a newcomer: the group's own edges are already carrying traffic,
    // and a newcomer reaches the group through the one or two peers the shape gives it
    for (const auto& [first, second] : topology_edges(topology.shape, node_ids.size()))
    {
        if (!is_newcomer(node_ids[first]) && !is_newcomer(node_ids[second]))
            continue;
        cluster.connect_node(node_ids[first], node_ids[second]);
        cluster.connect_node(node_ids[second], node_ids[first]);
    }

    cluster.start_node(newcomer1, false);
    cluster.start_node(newcomer2, false);

    for (const auto& [first, second] : topology_edges(topology.shape, node_ids.size()))
    {
        if (!is_newcomer(node_ids[first]) && !is_newcomer(node_ids[second]))
            continue;
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_peer(node_ids[first], node_ids[second], 5000),
            "node " << tool::hexlify(node_ids[first]) << " never made a peer of "
            << tool::hexlify(node_ids[second]) << " under " << topology.name);
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_peer(node_ids[second], node_ids[first], 5000),
            "node " << tool::hexlify(node_ids[second]) << " never made a peer of "
            << tool::hexlify(node_ids[first]) << " under " << topology.name);
    }

    // they land at the group's index without being fed the records below the closed segment: the
    // fetch is what carries them there
    for (const message::NodeId& newcomer : newcomers)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(newcomer, missed_ops, 60000),
            "newcomer " << tool::hexlify(newcomer) << " never caught up to index " << missed_ops
            << ": " << cluster.get_status(newcomer).dump());

    // and the segment they were never handed is in their own window now: a newcomer caught up by
    // records alone would still hold nothing but its genesis segment
    for (const message::NodeId& newcomer : newcomers)
    {
        const nlohmann::json status = cluster.get_status(newcomer);
        BOOST_REQUIRE_MESSAGE(status.contains("segments") && status["segments"].contains("segments"),
            "newcomer " << tool::hexlify(newcomer) << " reported no segments at all: "
            << status.dump());
        const nlohmann::json& segments = status["segments"]["segments"];
        bool installed = false;
        for (const auto& segment : segments)
            if (segment.value("index", std::uint64_t { 0 }) == segment_gap)
                installed = true;

        BOOST_REQUIRE_MESSAGE(installed,
            "newcomer " << tool::hexlify(newcomer) << " caught up without installing the segment "
            "at " << segment_gap << ": " << status.dump());
    }

    // the ones that fetched their way in are the ones voted in next: the admission rides the log the
    // fetch put them on
    const std::string newcomer1_hex = cluster.planned_pubkey(newcomer1);
    const std::string newcomer2_hex = cluster.planned_pubkey(newcomer2);
    const nlohmann::json added = cluster.add_witnesses(leader, newcomer1_hex, newcomer2_hex);
    BOOST_REQUIRE_MESSAGE(added.value("status", "") == "ok",
        "the newcomers were not admitted: " << added.dump());
    BOOST_REQUIRE_MESSAGE(added["data"]["index"].get<std::uint64_t>() == missed_ops + 1,
        "the admission took index " << added["data"]["index"] << ", not " << missed_ops + 1);

    const std::set<std::string> admitted_group {
        cluster.planned_pubkey(leader),
        cluster.planned_pubkey(witness1),
        cluster.planned_pubkey(witness2),
        newcomer1_hex,
        newcomer2_hex,
    };
    for (const message::NodeId& node : node_ids)
    {
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, missed_ops + 1, 60000),
            "node " << tool::hexlify(node) << " never applied the admission: "
            << cluster.get_status(node).dump());

        const nlohmann::json status = cluster.get_status(node);
        std::set<std::string> witnesses;
        for (const auto& witness : status["state"]["witnesses"])
            witnesses.insert(witness.get<std::string>());

        BOOST_REQUIRE_MESSAGE(witnesses == admitted_group,
            "node " << tool::hexlify(node) << " reports the witnesses "
            << status["state"]["witnesses"].dump() << " instead of the admitted group");
    }

    // the group that includes them commits: the record after the admission is fed, signed and
    // applied by the two that fetched their way in
    const std::string last_payload = "op-" + std::to_string(missed_ops + 1);
    const nlohmann::json accepted = cluster.submit_op(
        leader, static_cast<std::uint32_t>(missed_ops + 1), last_payload, expire_index);
    BOOST_REQUIRE_MESSAGE(accepted.value("status", "") == "ok",
        "the operation after the admission was refused: " << accepted.dump());
    BOOST_REQUIRE_MESSAGE(accepted["data"]["index"].get<std::uint64_t>() == missed_ops + 2,
        "the operation after the admission took index " << accepted["data"]["index"]
        << ", not " << missed_ops + 2);

    for (const message::NodeId& node : node_ids)
    {
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, missed_ops + 2, 60000),
            "node " << tool::hexlify(node) << " never applied the operation after the admission: "
            << cluster.get_status(node).dump());

        const std::vector<std::string> applied = cluster.applied_ops(node);
        BOOST_REQUIRE_MESSAGE(!applied.empty() && applied.back() == last_payload,
            "node " << tool::hexlify(node) << " applied " << applied.size()
            << " operations and the last one is not " << last_payload);
    }

    cluster.stop();
}

BOOST_DATA_TEST_CASE(test_newcomer_fetches_segment, topologies_for(5), topology)
{
    run_newcomer_fetches_segment(topology);
}

// days since 1970-01-01 of a proleptic Gregorian date, days_from_civil from Howard Hinnant's
// calendar arithmetic: spelled out here so the log stamps can be ordered without reaching for
// timegm, which is an extension the C library may or may not declare
std::int64_t days_from_civil(std::int64_t year, std::int64_t month, std::int64_t day)
{
    year -= month <= 2;
    const std::int64_t era = (year >= 0 ? year : year - 399) / 400;
    const std::int64_t year_of_era = year - era * 400;
    const std::int64_t day_of_year = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    const std::int64_t day_of_era =
        year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    return era * 146097 + day_of_era - 719468;
}

// the moment a log line was written, in nanoseconds since the epoch, or -1 for a line that does not
// open with the stamp the file sink puts on every line: [YYYY-MM-DD HH:MM:SS.nnnnnnnnn]. two nodes
// log to two files, so the order their lines carry is the only way to tell which of them went first
std::int64_t log_instant(const std::string& line)
{
    if (line.size() < 31 || line[0] != '[' || line[20] != '.' || line[30] != ']')
        return -1;

    const auto field = [&line](std::size_t offset, std::size_t count) -> std::int64_t {
        std::int64_t value = 0;
        for (std::size_t i = 0; i < count; ++i)
        {
            const char c = line[offset + i];
            if (c < '0' || c > '9')
                return -1;
            value = value * 10 + (c - '0');
        }
        return value;
    };

    const std::int64_t year = field(1, 4);
    const std::int64_t month = field(6, 2);
    const std::int64_t day = field(9, 2);
    const std::int64_t hour = field(12, 2);
    const std::int64_t minute = field(15, 2);
    const std::int64_t second = field(18, 2);
    const std::int64_t nanos = field(21, 9);
    if (year < 1970 || month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59
        || second > 60 || nanos < 0)
        return -1;

    const std::int64_t days = days_from_civil(year, month, day);
    return (days * 86400 + hour * 3600 + minute * 60 + second) * 1000000000 + nanos;
}

// the lines a node wrote to <path>, or none when there is no file: only complete once the node's
// thread has been joined, because the sink flushes behind the writes
std::vector<std::string> read_log(const std::string& path)
{
    std::vector<std::string> lines;
    std::ifstream input(path);
    std::string line;
    while (std::getline(input, line))
        lines.push_back(line);
    return lines;
}

// the first line of <lines> carrying every one of <parts>, or null when no line carries them all
const std::string* find_log_line(const std::vector<std::string>& lines,
                                 std::initializer_list<std::string> parts)
{
    for (const std::string& line : lines)
    {
        bool carries_all = true;
        for (const std::string& part : parts)
        {
            if (line.find(part) == std::string::npos)
            {
                carries_all = false;
                break;
            }
        }
        if (carries_all)
            return &line;
    }
    return nullptr;
}

// the pair of newcomers test_newcomer_fetches_segment boots at once, wired so that only one of them
// reaches the group: n1 -- <middle> below -- has the group node that has caught up beside it, n2 --
// <tail> -- has n1 and nothing else. the gate that starts a fetch takes the smallest index over the
// live neighbours, and a node still at the genesis advertises the same empty window n1 does: letting
// it into that minimum lets the tail, which has no source at all, veto the one node that can fetch.
// the tail's only source being that node, neither of them moves again -- which is what happens under
// the linear shape, where the tail has no second path to fall back on. the order is what this case
// pins down: n1 fetches, n2 follows once n1 holds the segment, and n2 starts no fetch before that
BOOST_AUTO_TEST_CASE(test_linear_chain_tail_starts_no_fetch_before_its_source)
{
    MockCluster cluster;

    const message::NodeId leader = cluster.plan_node();
    const message::NodeId witness1 = cluster.plan_node();
    const message::NodeId witness2 = cluster.plan_node();
    // n1: wired to witness2 and the tail. n2: wired to n1 and to nothing else
    const message::NodeId middle = cluster.plan_node(false);
    const message::NodeId tail = cluster.plan_node(false);
    const std::vector<message::NodeId> group {leader, witness1, witness2};
    const std::vector<message::NodeId> node_ids {leader, witness1, witness2, middle, tail};

    // two segments' worth of records close the genesis segment, and one segment stays in the window
    // a peer can be fed from: what is left is the segment the snapshot at 5 opened, and the records
    // a node at the genesis is missing are below it -- in no window at all
    constexpr std::uint32_t segment_gap = 5;
    constexpr std::uint64_t missed_ops = 2 * static_cast<std::uint64_t>(segment_gap);
    constexpr std::uint64_t expire_index = 1000;
    for (const message::NodeId& node : node_ids)
    {
        Config* config = cluster.planned_config(node);
        config->raft.segment_gap = segment_gap;
        config->raft.segment_preserve_count = 1;
        // one live neighbour is enough to start a fetch: the tail has exactly one, and how many it
        // has is not what keeps it from fetching -- having no source is
        config->raft.segment_fetch_trigger_peer_count = 1;
    }

    cluster.start_node(leader, true);
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(leader, 5000),
        "the state machine of the leader never loaded the genesis");

    cluster.connect_topology(Topology::full_mesh, group);

    cluster.start_node(witness1, false);
    cluster.start_node(witness2, false);

    for (const message::NodeId& node : group)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(node, 5000),
            "the state machine of node " << tool::hexlify(node) << " never initialized");

    {
        const std::string missing_group_peer =
            cluster.missing_topology_peer(Topology::full_mesh, group, 5000);
        BOOST_REQUIRE_MESSAGE(missing_group_peer.empty(),
            "the pair " << missing_group_peer << " never registered each other");
    }

    // the log the newcomers never see: one at a time, each waiting for the leader to record it
    for (std::uint64_t i = 1; i <= missed_ops; ++i)
    {
        const std::string payload = "op-" + std::to_string(i);
        const nlohmann::json recorded =
            cluster.submit_op(leader, static_cast<std::uint32_t>(i), payload, expire_index);
        BOOST_REQUIRE_MESSAGE(recorded.value("status", "") == "ok",
            "operation " << i << " was refused: " << recorded.dump());
        BOOST_REQUIRE_MESSAGE(recorded["data"]["index"].get<std::uint64_t>() == i,
            "operation " << i << " took index " << recorded["data"]["index"]
            << " instead of " << i);
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_submit_index(leader, i + 1, 5000),
            "the leader never recorded operation " << i);
    }

    for (const message::NodeId& node : group)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, missed_ops, 60000),
            "node " << tool::hexlify(node) << " never applied through index " << missed_ops
            << ": " << cluster.get_status(node).dump());

    // the window the newcomers are up against: the one segment the snapshot closed, nothing below it
    for (const message::NodeId& node : group)
    {
        const nlohmann::json status = cluster.get_status(node);
        BOOST_REQUIRE_MESSAGE(status.contains("segments") && status["segments"].contains("segments"),
            "node " << tool::hexlify(node) << " reported no segments at all: " << status.dump());
        const nlohmann::json& segments = status["segments"]["segments"];
        BOOST_REQUIRE_MESSAGE(segments.is_array() && segments.size() == 1
                && segments[0].value("index", std::uint64_t { 0 }) == segment_gap,
            "node " << tool::hexlify(node) << " holds " << segments.dump()
            << " instead of the single segment at " << segment_gap);
    }

    // the group's own edges are already carrying traffic; these three are the shape this case is
    // about -- witness2 reaches middle, middle reaches both, and tail reaches nothing but middle
    cluster.connect_node(witness2, middle);
    cluster.connect_node(middle, witness2);
    cluster.connect_node(middle, tail);
    cluster.connect_node(tail, middle);

    cluster.start_node(middle, false);
    cluster.start_node(tail, false);

    BOOST_REQUIRE_MESSAGE(cluster.wait_for_peer(middle, witness2, 5000),
        "the middle newcomer never made a peer of the group node beside it");
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_peer(witness2, middle, 5000),
        "the group node never made a peer of the middle newcomer");
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_peer(middle, tail, 5000),
        "the middle newcomer never made a peer of the tail");
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_peer(tail, middle, 5000),
        "the tail never made a peer of the middle newcomer");

    const auto holds_segment = [&cluster, segment_gap](const message::NodeId& node) {
        const nlohmann::json status = cluster.get_status(node);
        if (!status.contains("segments") || !status["segments"].contains("segments")
            || !status["segments"]["segments"].is_array())
            return false;
        for (const auto& segment : status["segments"]["segments"])
            if (segment.value("index", std::uint64_t { 0 }) == segment_gap)
                return true;
        return false;
    };

    // the segment has to land in the middle node's window: it is the only one of the two with a
    // source, and a fetch that has not happened within the budget left the chain stuck, which is
    // what the gate did while it counted the tail's empty window as a reason not to fetch
    const auto fetch_started = std::chrono::steady_clock::now();
    constexpr std::uint64_t kMiddleFetchBudgetMs = 30000;
    std::uint64_t middle_elapsed_ms = 0;
    bool middle_holds_segment = false;
    while (true)
    {
        middle_elapsed_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<
            std::chrono::milliseconds>(std::chrono::steady_clock::now() - fetch_started).count());
        if (holds_segment(middle))
        {
            middle_holds_segment = true;
            break;
        }
        if (middle_elapsed_ms >= kMiddleFetchBudgetMs)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    BOOST_REQUIRE_MESSAGE(middle_holds_segment,
        "the middle newcomer held no segment at " << segment_gap << " after " << middle_elapsed_ms
        << "ms while the group node beside it had applied through " << missed_ops << ": "
        << cluster.get_status(middle).dump());

    // nothing the tail could have fetched from yet: a segment in its window at this point would have
    // come from a peer that had nothing to hand over
    BOOST_REQUIRE_MESSAGE(!holds_segment(tail),
        "the tail newcomer held the segment at " << segment_gap
        << " before its only peer did: " << cluster.get_status(tail).dump());

    BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(tail, missed_ops, 60000),
        "the tail newcomer never caught up to index " << missed_ops
        << " after its only peer did: " << cluster.get_status(tail).dump());
    BOOST_REQUIRE_MESSAGE(holds_segment(tail),
        "the tail newcomer caught up without the segment at " << segment_gap
        << " in its window: " << cluster.get_status(tail).dump());

    // the paths and their order are in the logs, which are read once the node threads are down and
    // their sinks have flushed
    cluster.stop();

    const std::string installed_marker = ", Index:" + std::to_string(segment_gap);
    const std::vector<std::string> middle_log = read_log(cluster.log_file(middle));
    const std::vector<std::string> tail_log = read_log(cluster.log_file(tail));

    // n1 reached the segment through the catch-up gate -- not as a node holding no segment at all --
    // and took it from the group node beside it
    const std::string* middle_fetch =
        find_log_line(middle_log, {"Event:FetchSegmentToCatchupJournalIndex"});
    BOOST_REQUIRE_MESSAGE(middle_fetch != nullptr,
        "the middle newcomer installed the segment without going through the catch-up gate");
    BOOST_REQUIRE_MESSAGE(
        find_log_line(middle_log, {"Event:FetchSegmentForEmptySegmentManager"}) == nullptr,
        "the middle newcomer fetched as if its window were empty");
    BOOST_REQUIRE_MESSAGE(
        find_log_line(middle_log, {"Event:SelectedPeerToFetchSegment",
            "Peer:" + tool::hexlify(witness2)}) != nullptr,
        "the middle newcomer did not take the segment from the caught-up group node "
        << tool::hexlify(witness2));

    const std::string* middle_installed =
        find_log_line(middle_log, {"Event:SegmentInstalled", installed_marker});
    BOOST_REQUIRE_MESSAGE(middle_installed != nullptr,
        "the middle newcomer never logged the segment at " << segment_gap << " as installed");
    const std::int64_t installed_at = log_instant(*middle_installed);
    BOOST_REQUIRE_MESSAGE(installed_at > 0,
        "the install line carries no timestamp to order the two fetches by: " << *middle_installed);

    // the whole catch-up of n1, from the gate opening to the segment being in its window, is one
    // fetch: the two stamps it left behind are what says how long it took
    const std::int64_t fetch_at = log_instant(*middle_fetch);
    BOOST_REQUIRE_MESSAGE(fetch_at > 0,
        "the catch-up line of the middle newcomer carries no timestamp: " << *middle_fetch);
    BOOST_REQUIRE_MESSAGE(fetch_at <= installed_at,
        "the middle newcomer installed the segment before it started the fetch: " << *middle_fetch);
    const std::int64_t fetch_budget_ns = static_cast<std::int64_t>(kMiddleFetchBudgetMs) * 1000000;
    BOOST_REQUIRE_MESSAGE(installed_at - fetch_at <= fetch_budget_ns,
        "the fetch of the middle newcomer took " << (installed_at - fetch_at) / 1000000
        << "ms from the gate to the segment in its window");

    // n2 may start a fetch only after n1 holds the segment: anything it started earlier would have
    // been a fetch with no source behind it, the mistake this shape exists to catch
    for (const std::string& line : tail_log)
    {
        const bool starts_a_fetch =
            line.find("Event:FetchSegmentToCatchupJournalIndex") != std::string::npos
            || line.find("Event:FetchSegmentForEmptySegmentManager") != std::string::npos
            || line.find("Event:StartFetchSegment") != std::string::npos
            || line.find("Event:SelectedPeerToFetchSegment") != std::string::npos;
        if (!starts_a_fetch)
            continue;

        const std::int64_t started_at = log_instant(line);
        BOOST_REQUIRE_MESSAGE(started_at > 0,
            "a fetch line of the tail carries no timestamp: " << line);
        BOOST_REQUIRE_MESSAGE(started_at > installed_at,
            "the tail newcomer started a fetch " << (installed_at - started_at) / 1000000
            << "ms before its only source held the segment: " << line);
    }

    BOOST_REQUIRE_MESSAGE(find_log_line(tail_log, {"Event:FetchSegmentToCatchupJournalIndex"}) != nullptr,
        "the tail newcomer never went through the catch-up gate");
    BOOST_REQUIRE_MESSAGE(
        find_log_line(tail_log, {"Event:SelectedPeerToFetchSegment",
            "Peer:" + tool::hexlify(middle)}) != nullptr,
        "the tail newcomer did not take the segment from the only peer that had it");
}

// a witness taken off its ring comes back to a log it did not write while it was away: the records
// up to the snapshot on its disk are restored from that snapshot, the ones behind it from its own
// journal, and the records the group went on without it are fetched from its peers. the three
// sources meet at one index, and the group keeps committing once it is back
void run_witness_restarts_from_snapshot_and_journal(const TopologyCase& topology)
{
    MockCluster cluster;

    const message::NodeId leader = cluster.plan_node();
    const message::NodeId witness1 = cluster.plan_node();
    const message::NodeId witness2 = cluster.plan_node();
    const std::vector<message::NodeId> node_ids {leader, witness1, witness2};

    // six records close a segment and one segment stays in the window, so the records below leave
    // a node whose disk holds a snapshot at index 6 and a journal holding 7 -- a restore that has
    // to read both, and a log the group is still on whose records 8 to 12 fit in the one segment
    // the snapshot opened: a node coming back can be fed them one by one, without a segment fetch
    constexpr std::uint32_t segment_gap = 6;
    constexpr std::uint64_t before_stop = segment_gap + 1;
    constexpr std::uint64_t missed_ops = 5;
    constexpr std::uint64_t while_away = before_stop + missed_ops;
    constexpr std::uint64_t expire_index = 1000;
    for (const message::NodeId& node : node_ids)
    {
        Config* config = cluster.planned_config(node);
        config->raft.segment_gap = segment_gap;
        config->raft.segment_preserve_count = 1;
    }

    const auto payload_of = [](std::uint64_t i) { return "op-" + std::to_string(i); };

    // poll until the user state machine of <node> has applied exactly <expected>: the list is what
    // says which records were replayed, not just how far the state got
    const auto wait_for_applied_ops = [&](const message::NodeId& node,
                                          const std::vector<std::string>& expected,
                                          std::uint64_t timeout_ms) {
        const auto start = std::chrono::steady_clock::now();
        while (true)
        {
            if (cluster.applied_ops(node) == expected)
                return true;

            const auto elapsed = static_cast<std::uint64_t>(std::chrono::duration_cast<
                std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
            if (elapsed >= timeout_ms)
                return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    };

    cluster.start_node(leader, true);
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(leader, 5000),
        "the state machine of the leader never loaded the genesis");

    cluster.connect_topology(topology.shape, node_ids);

    cluster.start_node(witness1, false);
    cluster.start_node(witness2, false);

    for (const message::NodeId& node : node_ids)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(node, 5000),
            "the state machine of node " << tool::hexlify(node) << " never initialized");

    const std::string missing_peer = cluster.missing_topology_peer(topology.shape, node_ids, 5000);
    BOOST_REQUIRE_MESSAGE(missing_peer.empty(),
        "the pair " << missing_peer << " never registered each other under " << topology.name);

    // the log the restarted node will find on its own disk: seven records cross the first snapshot
    // and stop there, so the segment at index 6 holds 7 behind the snapshot that opened it
    for (std::uint64_t i = 1; i <= before_stop; ++i)
    {
        const nlohmann::json recorded = cluster.submit_op(
            leader, static_cast<std::uint32_t>(i), payload_of(i), expire_index);
        BOOST_REQUIRE_MESSAGE(recorded.value("status", "") == "ok",
            "operation " << i << " was refused: " << recorded.dump());
        BOOST_REQUIRE_MESSAGE(recorded["data"]["index"].get<std::uint64_t>() == i,
            "operation " << i << " took index " << recorded["data"]["index"]
            << " instead of " << i);
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_submit_index(leader, i + 1, 5000),
            "the leader never recorded operation " << i);
    }

    for (const message::NodeId& node : node_ids)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, before_stop, 30000),
            "node " << tool::hexlify(node) << " never applied through index " << before_stop
            << ": " << cluster.get_status(node).dump());

    // what the restart works from: the one segment the snapshot at index 6 closed. the genesis
    // segment is out of the window, so a replay from index 1 is no longer possible
    {
        const nlohmann::json status = cluster.get_status(witness2);
        const nlohmann::json& segments = status["segments"]["segments"];
        BOOST_REQUIRE_MESSAGE(segments.is_array() && segments.size() == 1,
            "the witness holds " << segments.size() << " segments, expected the one the snapshot "
            "closed: " << status.dump());
        BOOST_REQUIRE_MESSAGE(segments[0].value("index", std::uint64_t { 0 }) == segment_gap,
            "the segment of the witness was snapshotted at index " << segments[0]["index"]
            << ", not " << segment_gap << ": " << status.dump());
    }

    // the node goes down and the group goes on without it: two of three still make the quorum, and
    // the edges it has are cut first so that nothing is queued for a node that is not there
    for (const auto& [first, second] : topology_edges(topology.shape, node_ids.size()))
    {
        if (node_ids[first] != witness2 && node_ids[second] != witness2)
            continue;
        cluster.disconnect_node(node_ids[first], node_ids[second]);
        cluster.disconnect_node(node_ids[second], node_ids[first]);
    }
    cluster.stop_node(witness2);

    for (std::uint64_t i = before_stop + 1; i <= while_away; ++i)
    {
        const nlohmann::json recorded = cluster.submit_op(
            leader, static_cast<std::uint32_t>(i), payload_of(i), expire_index);
        BOOST_REQUIRE_MESSAGE(recorded.value("status", "") == "ok",
            "operation " << i << " was refused while a witness was down: " << recorded.dump());
        BOOST_REQUIRE_MESSAGE(recorded["data"]["index"].get<std::uint64_t>() == i,
            "operation " << i << " took index " << recorded["data"]["index"]
            << " instead of " << i);
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_submit_index(leader, i + 1, 5000),
            "the leader never recorded operation " << i);
    }

    for (const message::NodeId& node : {leader, witness1})
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, while_away, 60000),
            "node " << tool::hexlify(node) << " never applied through index " << while_away
            << ": " << cluster.get_status(node).dump());

    // it comes back with its peers still cut off, so what it reports is what its own disk gave it:
    // the snapshot at 6 plus the journal behind it, 7 -- and nothing of 1 to 6, which is what tells
    // a snapshot restore apart from a replay of the whole log
    cluster.restart_node(witness2);
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(witness2, 10000),
        "the state machine of the restarted node never initialized: "
        << cluster.get_status(witness2).dump());
    BOOST_REQUIRE_MESSAGE(
        wait_for_applied_ops(witness2, {payload_of(before_stop)}, 30000),
        "the restarted node never applied the journal behind its snapshot: "
        << cluster.get_status(witness2).dump());

    {
        const nlohmann::json status = cluster.get_status(witness2);
        BOOST_REQUIRE_MESSAGE(status["state"]["index"].get<std::uint64_t>() == before_stop,
            "the restarted node reports index " << status["state"]["index"] << " after its "
            "local restore, not " << before_stop << ": " << status.dump());
        BOOST_REQUIRE_MESSAGE(
            status["state"]["leader"].get<std::string>() == cluster.planned_pubkey(leader),
            "the restarted node reports " << status["state"]["leader"] << " as leader, not the "
            "one its snapshot stands for: " << status.dump());
    }

    // the peers are back in reach, and the records it missed are what carry it to the log the
    // group is on -- the one it already applied, 7, is not applied a second time
    std::vector<std::string> caught_up;
    for (std::uint64_t i = before_stop; i <= while_away; ++i)
        caught_up.push_back(payload_of(i));

    // the edges it had are the ones to restore: a pair the shape never wired has nothing to bring
    // back
    for (const auto& [first, second] : topology_edges(topology.shape, node_ids.size()))
    {
        if (node_ids[first] != witness2 && node_ids[second] != witness2)
            continue;
        cluster.connect_node(node_ids[first], node_ids[second]);
        cluster.connect_node(node_ids[second], node_ids[first]);
    }

    const std::string missing_after_restart =
        cluster.missing_topology_peer(topology.shape, node_ids, 10000);
    BOOST_REQUIRE_MESSAGE(missing_after_restart.empty(),
        "the pair " << missing_after_restart << " never registered each other after the restart "
        "under " << topology.name);

    BOOST_REQUIRE_MESSAGE(wait_for_applied_ops(witness2, caught_up, 60000),
        "the restarted node never caught up to index " << while_away << ": "
        << cluster.get_status(witness2).dump());

    // a full member again: the record after its return is signed and applied by all three
    const nlohmann::json accepted = cluster.submit_op(leader,
        static_cast<std::uint32_t>(while_away + 1), payload_of(while_away + 1), expire_index);
    BOOST_REQUIRE_MESSAGE(accepted.value("status", "") == "ok",
        "the operation after the restart was refused: " << accepted.dump());
    BOOST_REQUIRE_MESSAGE(accepted["data"]["index"].get<std::uint64_t>() == while_away + 1,
        "the operation after the restart took index " << accepted["data"]["index"] << ", not "
        << while_away + 1);

    for (const message::NodeId& node : node_ids)
    {
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, while_away + 1, 60000),
            "node " << tool::hexlify(node) << " never applied the operation after the restart: "
            << cluster.get_status(node).dump());
        const std::vector<std::string> applied = cluster.applied_ops(node);
        BOOST_REQUIRE_MESSAGE(!applied.empty() && applied.back() == payload_of(while_away + 1),
            "node " << tool::hexlify(node) << " applied " << applied.size()
            << " operations and the last one is not " << payload_of(while_away + 1));
    }

    cluster.stop();
}

BOOST_DATA_TEST_CASE(test_witness_restarts_from_snapshot_and_journal, topologies_for(3), topology)
{
    run_witness_restarts_from_snapshot_and_journal(topology);
}

// a leader cut off from the network leaves the group behind, not stuck: the witnesses stop hearing
// its heartbeat, and twice the heartbeat period later the two of them vote in the successor the ring
// names -- nobody tells the old leader, which cannot even be reached. the vote is an ordinary raft
// op, so every witness that applies it reports the new leader, and the log moves on: the successor
// goes on taking operations, which a leadership that kept flipping could not do
void run_witnesses_elect_successor_after_leader_disconnects(const TopologyCase& topology)
{
    MockCluster cluster;

    const message::NodeId leader = cluster.plan_node();
    const message::NodeId witness1 = cluster.plan_node();
    const message::NodeId witness2 = cluster.plan_node();
    const std::vector<message::NodeId> node_ids {leader, witness1, witness2};

    // loss is declared at twice the heartbeat period, and a witness does not vote during twice that
    // period after it starts. the period has to stay well under half of that grace: the leader only
    // re-signs a heartbeat once it is that old and notices it on its next monitor tick, so a
    // one-second period would let a witness outvote a leader that is still alive -- three leaves
    // two seconds of slack on either side and still brings the election within a few seconds of
    // the cut
    for (const message::NodeId& node : node_ids)
        cluster.planned_config(node)->raft.leader_heartbeat_seconds = 3;

    cluster.start_node(leader, true);
    BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(leader, 5000),
        "the state machine of the leader never loaded the genesis");

    cluster.connect_topology(topology.shape, node_ids);

    cluster.start_node(witness1, false);
    cluster.start_node(witness2, false);

    for (const message::NodeId& node : node_ids)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_initialized(node, 5000),
            "the state machine of node " << tool::hexlify(node) << " never initialized");

    const std::string missing_peer = cluster.missing_topology_peer(topology.shape, node_ids, 5000);
    BOOST_REQUIRE_MESSAGE(missing_peer.empty(),
        "the pair " << missing_peer << " never registered each other under " << topology.name);

    // the incumbent is read off a status rather than taken to be the node that planned first: a
    // genesis settles the leadership on a key of its own choosing, and both the key it settled on
    // and the successor the ring names are what this case turns on. the two witnesses are the rest
    const nlohmann::json initial = cluster.get_status(leader);
    BOOST_REQUIRE_MESSAGE(initial.contains("state") && initial["state"].is_object(),
        "the status of the leader carries no state section: " << initial.dump());

    const std::string incumbent_hex = initial["state"]["leader"].get<std::string>();
    const message::NodeId incumbent = cluster.node_with_pubkey(incumbent_hex);
    const std::string successor_hex = MockCluster::next_leader_hex(initial);
    const message::NodeId successor = cluster.node_with_pubkey(successor_hex);
    BOOST_REQUIRE_MESSAGE(successor != incumbent,
        "the ring names the incumbent " << incumbent_hex << " as its own successor");

    std::vector<message::NodeId> voters;
    for (const message::NodeId& node : node_ids)
        if (node != incumbent)
            voters.push_back(node);
    BOOST_REQUIRE_MESSAGE(voters.size() == 2,
        "the group does not have two witnesses beside its incumbent: " << initial.dump());
    BOOST_REQUIRE_MESSAGE(successor != incumbent && std::count(voters.begin(), voters.end(), successor) == 1,
        "the successor " << successor_hex << " is not one of the two witnesses");

    // one record before the cut, so the vote behind it can be told from a log that started over
    constexpr std::uint64_t expire_index = 1000;
    const nlohmann::json recorded = cluster.submit_op(incumbent, 1, "op-1", expire_index);
    BOOST_REQUIRE_MESSAGE(recorded.value("status", "") == "ok",
        "the operation before the cut was refused: " << recorded.dump());
    BOOST_REQUIRE_MESSAGE(recorded["data"]["index"].get<std::uint64_t>() == 1,
        "the operation before the cut took index " << recorded["data"]["index"] << ", not 1");

    for (const message::NodeId& node : node_ids)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(node, 1, 30000),
            "node " << tool::hexlify(node) << " never applied index 1: "
            << cluster.get_status(node).dump());

    // the cut: the incumbent loses every edge it has, and the witnesses keep the ones among
    // themselves -- the quorum a vote needs is on their side of it. the incumbent keeps running and
    // keeps naming itself; nobody asks it anything anymore. the leader is planned first, so it sits
    // at an end of every shape and cutting its edges leaves the witnesses connected
    for (const auto& [first, second] : topology_edges(topology.shape, node_ids.size()))
    {
        if (node_ids[first] != incumbent && node_ids[second] != incumbent)
            continue;
        cluster.disconnect_node(node_ids[first], node_ids[second]);
        cluster.disconnect_node(node_ids[second], node_ids[first]);
    }

    // nothing has moved yet: a cut that let something through would show up here, as a node that
    // already stands beyond the record before anyone had time to vote
    {
        const nlohmann::json settled = cluster.get_status(incumbent);
        BOOST_REQUIRE_MESSAGE(settled["state"]["leader"].get<std::string>() == incumbent_hex
            && settled["state"]["index"].get<std::uint64_t>() == 1,
            "the incumbent moved right after the cut: " << settled.dump());
    }

    // nothing is submitted until the vote lands: the only clock that moves is the heartbeat timer
    // on the witnesses, which decides the leader is gone twice the period after it last heard
    // from it
    const auto wait_for_leader = [&cluster](const message::NodeId& node,
                                            const std::string& expected, std::uint64_t timeout_ms)
    {
        const auto start = std::chrono::steady_clock::now();
        while (true)
        {
            const nlohmann::json status = cluster.get_status(node);
            if (status.contains("state") && status["state"].is_object()
                && status["state"].value("leader", "") == expected)
                return true;

            const auto elapsed = static_cast<std::uint64_t>(std::chrono::duration_cast<
                std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
            if (elapsed >= timeout_ms)
                return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    };

    for (const message::NodeId& voter : voters)
        BOOST_REQUIRE_MESSAGE(wait_for_leader(voter, successor_hex, 60000),
            "witness " << tool::hexlify(voter) << " never named " << successor_hex
            << " as leader: " << cluster.get_status(voter).dump());

    // the vote is a raft op and took the index right after the record, on both witnesses, which is
    // what says the log moved on rather than started over
    for (const message::NodeId& voter : voters)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(voter, 2, 30000),
            "witness " << tool::hexlify(voter) << " never applied the vote: "
            << cluster.get_status(voter).dump());

    // the old leader heard none of it: it still names itself and stands at the record, which is
    // what a node cut off from the group has to look like
    {
        const nlohmann::json isolated = cluster.get_status(incumbent);
        BOOST_REQUIRE_MESSAGE(isolated["state"]["leader"].get<std::string>() == incumbent_hex,
            "the isolated leader moved to " << isolated["state"]["leader"] << ": "
            << isolated.dump());
        BOOST_REQUIRE_MESSAGE(isolated["state"]["index"].get<std::uint64_t>() == 1,
            "the isolated leader is at index " << isolated["state"]["index"] << ", not 1: "
            << isolated.dump());
    }

    // the successor is a leader in fact, not only in name: an operation submitted to it takes the
    // index right after the vote and reaches both witnesses, and the quorum is on their side of
    // the cut -- none of that happens unless it holds the role long enough to sign and broadcast
    const nlohmann::json taken = cluster.submit_op(successor, 2, "op-2", expire_index);
    BOOST_REQUIRE_MESSAGE(taken.value("status", "") == "ok",
        "the successor refused the operation: " << taken.dump());
    BOOST_REQUIRE_MESSAGE(taken["data"]["index"].get<std::uint64_t>() == 3,
        "the operation after the vote took index " << taken["data"]["index"] << ", not 3");

    for (const message::NodeId& voter : voters)
        BOOST_REQUIRE_MESSAGE(cluster.wait_for_applied_index(voter, 3, 30000),
            "witness " << tool::hexlify(voter) << " never applied the operation the successor took: "
            << cluster.get_status(voter).dump());

    // and the role holds, which is the part a leadership that flipped again would fail: another
    // vote would take the next index, so after a window in which a witness could have declared the
    // successor lost -- twice the heartbeat period without a budget renewal -- the witnesses must
    // still name it and still stand on that operation
    std::this_thread::sleep_for(std::chrono::seconds(6));
    for (const message::NodeId& voter : voters)
    {
        const nlohmann::json held = cluster.get_status(voter);
        BOOST_REQUIRE_MESSAGE(held["state"]["leader"].get<std::string>() == successor_hex,
            "witness " << tool::hexlify(voter) << " moved to another leader: " << held.dump());
        BOOST_REQUIRE_MESSAGE(held["state"]["index"].get<std::uint64_t>() == 3,
            "witness " << tool::hexlify(voter) << " stands at index " << held["state"]["index"]
            << " instead of 3: " << held.dump());
    }

    cluster.stop();
}

BOOST_DATA_TEST_CASE(test_witnesses_elect_successor_after_leader_disconnects, topologies_for(3),
    topology)
{
    run_witnesses_elect_successor_after_leader_disconnects(topology);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// RaftNode: the public facade over the internal raft and p2p nodes
// ============================================================================
namespace
{

const char* raftnode_err_name(ErrCode code)
{
    switch (code)
    {
    case ErrCode::Success: return "Success";
    case ErrCode::AlreadyExist: return "AlreadyExist";
    case ErrCode::IOError: return "IOError";
    case ErrCode::NotFound: return "NotFound";
    case ErrCode::DataCorrupt: return "DataCorrupt";
    case ErrCode::Invalid: return "Invalid";
    case ErrCode::NotLeader: return "NotLeader";
    case ErrCode::UserError: return "UserError";
    case ErrCode::Busy: return "Busy";
    case ErrCode::NotRunning: return "NotRunning";
    case ErrCode::Timeout: return "Timeout";
    case ErrCode::NotApplied: return "NotApplied";
    case ErrCode::Failed: return "Failed";
    }
    return "Unknown";
}

struct RaftNodeTestSpec
{
    Config config;
    encryption::seckey_t seckey { };
    encryption::pubkey_t pubkey { };
    std::string pubkey_hex;
};

std::string raftnode_test_root(const std::string& name)
{
    const char* override_dir = ::getenv("YYRAFT_UT_TMPDIR");
    const std::filesystem::path base = override_dir && override_dir[0] != '\0'
        ? std::filesystem::path(override_dir)
        : std::filesystem::current_path() / "raft_ut_tmp";
    const std::filesystem::path root = base / ("raftnode_" + name);
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    ec.clear();
    std::filesystem::create_directories(root, ec);
    BOOST_REQUIRE_MESSAGE(!ec, "create " << root << " failed: " << ec.message());
    return root.string();
}

std::string raftnode_network_id(const std::string& suffix)
{
    return "raftnode_ut_" + suffix + "_" + std::to_string(::getpid());
}

std::vector<std::uint16_t> raftnode_pick_free_ports(std::size_t count)
{
    std::vector<int> fds;
    std::vector<std::uint16_t> ports;
    fds.reserve(count);
    ports.reserve(count);
    for (std::size_t i = 0; i < count; ++i)
    {
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        BOOST_REQUIRE_MESSAGE(fd >= 0, "socket for free port failed: " << strerror(errno));
        sockaddr_in addr { };
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        const int bound = ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        if (bound != 0)
        {
            const int err = errno;
            ::close(fd);
            for (const int open_fd : fds)
                ::close(open_fd);
            BOOST_FAIL("bind loopback port 0 failed: " << strerror(err));
        }
        socklen_t len = sizeof(addr);
        const int named = ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
        if (named != 0)
        {
            const int err = errno;
            ::close(fd);
            for (const int open_fd : fds)
                ::close(open_fd);
            BOOST_FAIL("getsockname failed: " << strerror(err));
        }
        ports.push_back(ntohs(addr.sin_port));
        fds.push_back(fd);
    }
    for (const int fd : fds)
        ::close(fd);
    return ports;
}

RaftNodeTestSpec make_raftnode_spec(const std::string& root, const std::string& name,
    std::uint16_t port, const std::string& network_id)
{
    RaftNodeTestSpec spec;
    const std::string data_dir = root + "/" + name;
    std::error_code ec;
    std::filesystem::create_directories(data_dir, ec);
    BOOST_REQUIRE_MESSAGE(!ec, "create " << data_dir << " failed: " << ec.message());

    spec.config.raft.data_dir = data_dir;
    // a relative recycle_dir is created against the current directory; keep it inside the test tree
    spec.config.raft.recycle_dir = data_dir + "/recycle";
    spec.config.raft.segment_fetch_trigger_wait_seconds = 1;

    spec.config.p2p.service_ip = "127.0.0.1";
    spec.config.p2p.listen_port = port;
    spec.config.p2p.network_id = network_id;
    spec.config.p2p.peer_db_file = data_dir + "/peer_db.json";
    spec.config.p2p.seckey_file = data_dir + "/key.bin";
    spec.config.p2p.heartbeat_check_interval_in_seconds = 1;
    spec.config.p2p.heartbeat_idle_threshold_in_seconds = 30;
    spec.config.p2p.connection_cleanup_interval_in_seconds = 1;
    spec.config.p2p.peer_connect_interval_in_seconds = 1;
    spec.config.p2p.address_request_interval_in_seconds = 1;
    spec.config.p2p.peer_db_store_interval_in_seconds = 1;

    spec.seckey = encryption::generate_private_key();
    const bool derived = encryption::pubkey_from_seckey(spec.seckey, &spec.pubkey);
    BOOST_REQUIRE_MESSAGE(derived, "deriving pubkey failed");
    BOOST_REQUIRE_MESSAGE(encryption::save_private_key(spec.seckey, spec.config.p2p.seckey_file),
        "saving private key failed: " << spec.config.p2p.seckey_file);
    spec.pubkey_hex = tool::hexlify(spec.pubkey);
    return spec;
}

class RaftNodeGenesisUserNode : public UserNode
{
public:
    ApplyStatus apply(const std::string&) override { return ApplyStatus::Applied; }
    bool take_snapshot(const std::string&) override { return true; }
    bool load_snapshot(const std::string&) override { return true; }
};

void write_raftnode_genesis(const RaftNodeTestSpec& spec,
    const encryption::pubkey_t& leader,
    const std::set<encryption::pubkey_t>& witnesses)
{
    const auto& raft = spec.config.raft;
    const std::filesystem::path segment_dir =
        std::filesystem::path(raft.data_dir) / raft.segment_dir;
    std::error_code ec;
    std::filesystem::create_directories(segment_dir, ec);
    BOOST_REQUIRE_MESSAGE(!ec, "create " << segment_dir << " failed: " << ec.message());
    BOOST_REQUIRE_MESSAGE(witnesses.contains(leader),
        "genesis leader is not among the witnesses");
    BOOST_REQUIRE_MESSAGE(witnesses.size() % 2 == 1,
        "genesis has an even witness count: " << witnesses.size());

    std::ostringstream genesis;
    message::pack(genesis, std::uint64_t { 0 });
    message::pack(genesis, leader);
    message::pack(genesis, witnesses);
    message::pack(genesis, std::map<std::uint64_t, std::set<std::uint64_t>> { });

    RaftNodeGenesisUserNode user;
    raft::State state(&user);
    BOOST_REQUIRE_MESSAGE(state.unpack(genesis.str()), "genesis state does not unpack");
    BOOST_REQUIRE_MESSAGE(state.index() == 0, "genesis state index is not 0");

    const std::string segment_path = segment_dir.string();
    bool created = false;
    std::string failure;
    RingRunner ring;
    const bool ring_finished = ring.run([&](yyasio::Scheduler* scheduler) -> yyasio::Task<void> {
        const int parent_fd =
            co_await yyasio::openat(scheduler, AT_FDCWD, segment_path.c_str(), O_RDONLY | O_DIRECTORY);
        if (parent_fd < 0)
        {
            failure = "open " + segment_path + ": " + strerror(-parent_fd);
        }
        else
        {
            raft::SegmentHelper helper(scheduler, parent_fd);
            const Result<void> made = co_await helper.create_segment(state);
            created = made.ok();
            if (!created)
                failure = std::string("create_segment: ") + strerror(-made.err());
            co_await io::close(scheduler, parent_fd);
        }
        scheduler->stop();
        co_return;
    });
    BOOST_REQUIRE_MESSAGE(ring_finished, "the ring writing genesis never finished");
    BOOST_REQUIRE_MESSAGE(created, "genesis segment was not created: " << failure);
}

void write_raftnode_peer_db(const std::vector<RaftNodeTestSpec>& specs, std::size_t self)
{
    std::ofstream out(specs[self].config.p2p.peer_db_file);
    BOOST_REQUIRE_MESSAGE(out.is_open(),
        "open " << specs[self].config.p2p.peer_db_file << " failed");
    for (std::size_t i = 0; i < specs.size(); ++i)
    {
        if (i == self)
            continue;
        out << "{\"ip\":\"127.0.0.1\",\"port\":"
            << specs[i].config.p2p.listen_port << "}\n";
    }
    out.flush();
    BOOST_REQUIRE_MESSAGE(out.good(),
        "write " << specs[self].config.p2p.peer_db_file << " failed");
}

template <typename Predicate>
bool raftnode_wait_for(Predicate pred, std::chrono::milliseconds timeout,
    std::chrono::milliseconds step = std::chrono::milliseconds(20))
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (true)
    {
        if (pred())
            return true;
        if (std::chrono::steady_clock::now() >= deadline)
            return false;
        std::this_thread::sleep_for(step);
    }
}

void start_raftnode(RaftNode& node, UserNode& user, const Config& config)
{
    const ErrCode init_code = node.init(config);
    BOOST_REQUIRE_MESSAGE(init_code == ErrCode::Success,
        "init failed: " << raftnode_err_name(init_code));
    const ErrCode register_code = node.register_user_node(&user);
    BOOST_REQUIRE_MESSAGE(register_code == ErrCode::Success,
        "register_user_node failed: " << raftnode_err_name(register_code));
    const ErrCode run_code = node.run();
    BOOST_REQUIRE_MESSAGE(run_code == ErrCode::Success,
        "run failed: " << raftnode_err_name(run_code));
}

bool raftnode_wait_leader_ready(const RaftNode& node, const RaftNodeTestSpec& spec,
    std::chrono::milliseconds timeout = std::chrono::seconds(15))
{
    return raftnode_wait_for([&] {
        const auto leader = node.get_leader();
        return leader.ok() && *leader == spec.pubkey_hex && node.is_leader();
    }, timeout);
}

class RaftNodeRecordingUserNode : public UserNode
{
public:
    ApplyStatus apply(const std::string& encoded_op) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        _state.push_back(encoded_op);
        _apply_calls.push_back(encoded_op);
        return ApplyStatus::Applied;
    }

    bool take_snapshot(const std::string& snapshot_dir) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        ++_snapshot_calls;
        std::ofstream out(snapshot_dir + "/state.txt");
        if (!out.is_open())
            return false;
        for (const std::string& op : _state)
            out << op << '\n';
        out.flush();
        return out.good();
    }

    bool load_snapshot(const std::string& snapshot_dir) override
    {
        std::vector<std::string> loaded;
        std::ifstream in(snapshot_dir + "/state.txt");
        if (in.is_open())
        {
            std::string line;
            while (std::getline(in, line))
            {
                if (!line.empty())
                    loaded.push_back(line);
            }
            if (in.bad())
                return false;
        }
        std::lock_guard<std::mutex> lock(_mutex);
        _state = std::move(loaded);
        ++_load_calls;
        return true;
    }

    std::vector<std::string> state() const
    {
        std::lock_guard<std::mutex> lock(_mutex);
        return _state;
    }

    std::vector<std::string> apply_calls() const
    {
        std::lock_guard<std::mutex> lock(_mutex);
        return _apply_calls;
    }

    int snapshot_calls() const
    {
        std::lock_guard<std::mutex> lock(_mutex);
        return _snapshot_calls;
    }

    int load_calls() const
    {
        std::lock_guard<std::mutex> lock(_mutex);
        return _load_calls;
    }

private:
    mutable std::mutex _mutex;
    std::vector<std::string> _state;
    std::vector<std::string> _apply_calls;
    int _snapshot_calls = 0;
    int _load_calls = 0;
};

class RaftNodeFailingUserNode : public UserNode
{
public:
    ApplyStatus apply(const std::string&) override { return ApplyStatus::Fatal; }
    bool take_snapshot(const std::string&) override { return true; }
    bool load_snapshot(const std::string&) override { return true; }
};

class RaftNodeRejectingUserNode : public UserNode
{
public:
    ApplyStatus apply(const std::string& encoded_op) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (encoded_op.rfind("reject", 0) == 0)
        {
            _rejected.push_back(encoded_op);
            return ApplyStatus::Rejected;
        }
        _applied.push_back(encoded_op);
        return ApplyStatus::Applied;
    }

    bool take_snapshot(const std::string&) override { return true; }
    bool load_snapshot(const std::string&) override { return true; }

    std::vector<std::string> applied() const
    {
        std::lock_guard<std::mutex> lock(_mutex);
        return _applied;
    }

    std::vector<std::string> rejected() const
    {
        std::lock_guard<std::mutex> lock(_mutex);
        return _rejected;
    }

private:
    mutable std::mutex _mutex;
    std::vector<std::string> _applied;
    std::vector<std::string> _rejected;
};

} // namespace

BOOST_AUTO_TEST_SUITE(RaftNodeTests)

BOOST_AUTO_TEST_CASE(test_lifecycle_validation_and_uninitialized_state)
{
    const std::string root = raftnode_test_root("lifecycle");
    const std::uint16_t port = raftnode_pick_free_ports(1)[0];

    {
        RaftNode node;
        BOOST_CHECK(!node.is_leader());
        const auto leader = node.get_leader();
        BOOST_REQUIRE_MESSAGE(!leader.ok(), "a default node reported a leader");
        BOOST_CHECK(leader.code() == ErrCode::NotRunning);
        const auto submit = node.process_user_op("op");
        BOOST_REQUIRE_MESSAGE(!submit.ok(), "a default node accepted an operation");
        BOOST_CHECK(submit.code() == ErrCode::NotRunning);
        BOOST_CHECK(node.connect_to_peer("127.0.0.1", 12345) == ErrCode::NotRunning);
        BOOST_CHECK(node.connect_to_peer("", 0) == ErrCode::Invalid);
        node.stop();
        node.stop();
    }

    {
        Config missing_key;
        missing_key.p2p.seckey_file = root + "/missing-key.bin";
        RaftNode node;
        MockUserNode user;
        BOOST_CHECK(node.register_user_node(&user) == ErrCode::Invalid);
        BOOST_CHECK(node.run() == ErrCode::Invalid);
        BOOST_CHECK(node.init(missing_key) == ErrCode::Invalid);
        BOOST_CHECK(node.register_user_node(&user) == ErrCode::Invalid);
        BOOST_CHECK(node.run() == ErrCode::Invalid);
    }

    RaftNodeTestSpec spec =
        make_raftnode_spec(root, "node", port, raftnode_network_id("lifecycle"));
    RaftNode node;
    MockUserNode user;
    BOOST_CHECK(node.init(spec.config) == ErrCode::Success);
    BOOST_CHECK(node.init(spec.config) == ErrCode::Invalid);
    BOOST_CHECK(node.register_user_node(nullptr) == ErrCode::Invalid);
    BOOST_CHECK(node.connect_to_peer("127.0.0.1", 12345) == ErrCode::NotRunning);
    BOOST_CHECK(node.run() == ErrCode::Invalid);
    BOOST_CHECK(node.register_user_node(&user) == ErrCode::Success);
    BOOST_CHECK(node.register_user_node(&user) == ErrCode::Invalid);
    BOOST_CHECK(node.run() == ErrCode::Success);
    BOOST_CHECK(node.run() == ErrCode::Invalid);
    BOOST_CHECK(node.register_user_node(&user) == ErrCode::Invalid);

    const auto leader = node.get_leader();
    BOOST_REQUIRE_MESSAGE(!leader.ok(), "a node without genesis reported a leader");
    BOOST_CHECK(leader.code() == ErrCode::Invalid);
    BOOST_CHECK(!node.is_leader());
    const auto submit = node.process_user_op("before-genesis");
    BOOST_REQUIRE_MESSAGE(!submit.ok(), "a node without genesis accepted an operation");
    BOOST_CHECK(submit.code() == ErrCode::Invalid);
    BOOST_CHECK(user.applied().empty());
    BOOST_CHECK(node.connect_to_peer("", 12345) == ErrCode::Invalid);
    BOOST_CHECK(node.connect_to_peer("127.0.0.1", 0) == ErrCode::Invalid);
    BOOST_CHECK(node.connect_to_peer("127.0.0.1", 12345) == ErrCode::Success);

    node.stop();
    node.stop();
    BOOST_CHECK(!node.is_leader());
    BOOST_CHECK(node.get_leader().code() == ErrCode::NotRunning);
    BOOST_CHECK(node.process_user_op("after-stop").code() == ErrCode::NotRunning);
    BOOST_CHECK(node.connect_to_peer("127.0.0.1", 12345) == ErrCode::NotRunning);
    BOOST_CHECK(node.run() == ErrCode::Invalid);
}

BOOST_AUTO_TEST_CASE(test_http_config_validation_and_disabled_default)
{
    Config defaults;
    BOOST_CHECK(!defaults.http.enabled);

    const std::string root = raftnode_test_root("http_config");
    const std::uint16_t port = raftnode_pick_free_ports(1)[0];
    RaftNodeTestSpec spec =
        make_raftnode_spec(root, "node", port, raftnode_network_id("http_config"));

    {
        RaftNode node;
        Config bad = spec.config;
        bad.http.enabled = true;
        bad.http.sock_file.clear();
        BOOST_CHECK(node.init(bad) == ErrCode::Invalid);
    }
    {
        RaftNode node;
        Config bad = spec.config;
        bad.http.enabled = true;
        bad.http.sock_file =
            root + "/" + std::string(sizeof(sockaddr_un::sun_path), 'x');
        BOOST_CHECK(node.init(bad) == ErrCode::Invalid);
    }
    {
        RaftNode node;
        Config disabled = spec.config;
        disabled.http.enabled = false;
        disabled.http.sock_file.clear();
        BOOST_CHECK(node.init(disabled) == ErrCode::Success);
    }

    const std::string sock_file = root + "/disabled.sock";
    spec.config.http.sock_file = sock_file;
    write_raftnode_genesis(spec, spec.pubkey, std::set<encryption::pubkey_t> { spec.pubkey });

    MockUserNode user;
    RaftNode node;
    start_raftnode(node, user, spec.config);
    BOOST_REQUIRE_MESSAGE(raftnode_wait_leader_ready(node, spec),
        "disabled-http node never became leader; get_leader="
        << raftnode_err_name(node.get_leader().code()));
    BOOST_CHECK(!std::filesystem::exists(sock_file));
    const auto submitted = node.process_user_op("no-http-op");
    BOOST_CHECK(submitted.ok());
    node.stop();
    BOOST_CHECK(!std::filesystem::exists(sock_file));
}

BOOST_AUTO_TEST_CASE(test_http_endpoints_when_enabled)
{
    const std::string root = raftnode_test_root("http_enabled");
    const std::uint16_t port = raftnode_pick_free_ports(1)[0];
    RaftNodeTestSpec spec =
        make_raftnode_spec(root, "node", port, raftnode_network_id("http_enabled"));
    const std::string sock_file = root + "/http.sock";
    BOOST_REQUIRE_LT(sock_file.size(), sizeof(sockaddr_un::sun_path));
    spec.config.http.enabled = true;
    spec.config.http.sock_file = sock_file;
    write_raftnode_genesis(spec, spec.pubkey, std::set<encryption::pubkey_t> { spec.pubkey });

    MockUserNode user;
    RaftNode node;
    start_raftnode(node, user, spec.config);

    const bool ready = raftnode_wait_for([&] {
        const HttpResponse response =
            http_request_unix(sock_file, "GET", "/raft/status", "", 1);
        if (response.code != 200)
            return false;
        const nlohmann::json parsed = nlohmann::json::parse(response.body, nullptr, false);
        if (parsed.is_discarded() || !parsed.is_object() || !parsed.contains("data")
            || !parsed["data"].is_object())
            return false;
        const nlohmann::json& data = parsed["data"];
        if (!data.contains("state") || !data["state"].is_object()
            || !data["state"].value("initialized", false))
            return false;
        if (data.value("pubkey", std::string()) != spec.pubkey_hex)
            return false;
        if (!data["state"].contains("leader") || !data["state"]["leader"].is_string()
            || data["state"]["leader"].get<std::string>() != spec.pubkey_hex)
            return false;
        const auto leader = node.get_leader();
        return leader.ok() && *leader == spec.pubkey_hex && node.is_leader();
    }, std::chrono::seconds(15), std::chrono::milliseconds(100));
    BOOST_REQUIRE_MESSAGE(ready,
        "HTTP status endpoint never reported a ready leader; get_leader="
        << raftnode_err_name(node.get_leader().code()));

    const HttpResponse p2p_resp = http_request_unix(sock_file, "GET", "/p2p/status");
    BOOST_REQUIRE_EQUAL(p2p_resp.code, 200);
    const nlohmann::json p2p_json = nlohmann::json::parse(p2p_resp.body, nullptr, false);
    BOOST_REQUIRE_MESSAGE(p2p_json.is_object() && p2p_json.contains("data")
        && p2p_json["data"].is_object(), "unexpected p2p status: " << p2p_resp.body);
    BOOST_CHECK_EQUAL(p2p_json.value("status", std::string()), "ok");
    const nlohmann::json& p2p_data = p2p_json["data"];
    BOOST_CHECK(p2p_data.contains("node_id"));
    BOOST_CHECK_EQUAL(p2p_data["port"].get<unsigned>(),
        static_cast<unsigned>(spec.config.p2p.listen_port));
    BOOST_REQUIRE(p2p_data.contains("config") && p2p_data["config"].is_object());
    BOOST_CHECK(p2p_data["config"].value("http.enabled", false));
    BOOST_CHECK_EQUAL(
        p2p_data["config"].value("http.sock_file", std::string()), sock_file);

    nlohmann::json submit_req;
    submit_req["nonce"] = 77;
    submit_req["expire_index"] = 0;
    submit_req["encoded"] = "http-op";
    const HttpResponse submit_resp = http_request_unix(
        sock_file, "POST", "/raft/submit", submit_req.dump(), 10);
    BOOST_REQUIRE_EQUAL(submit_resp.code, 200);
    const nlohmann::json submit_json =
        nlohmann::json::parse(submit_resp.body, nullptr, false);
    BOOST_REQUIRE_MESSAGE(submit_json.is_object()
        && submit_json.value("status", std::string()) == "ok"
        && submit_json.contains("data") && submit_json["data"].is_object(),
        "HTTP submit failed: " << submit_resp.body);
    const std::uint64_t tx_index = submit_json["data"]["index"].get<std::uint64_t>();
    BOOST_CHECK_GT(tx_index, 0);
    BOOST_REQUIRE_MESSAGE(raftnode_wait_for([&] {
        return user.applied() == std::vector<std::string> { "http-op" };
    }, std::chrono::seconds(10)), "operation submitted over HTTP was not applied");

    nlohmann::json tx_req;
    tx_req["index"] = tx_index;
    const HttpResponse tx_resp =
        http_request_unix(sock_file, "POST", "/raft/get_tx", tx_req.dump());
    BOOST_REQUIRE_EQUAL(tx_resp.code, 200);
    const nlohmann::json tx_json = nlohmann::json::parse(tx_resp.body, nullptr, false);
    BOOST_REQUIRE_MESSAGE(tx_json.is_object()
        && tx_json.value("status", std::string()) == "ok"
        && tx_json.contains("data") && tx_json["data"].is_object(),
        "HTTP get_tx failed: " << tx_resp.body);
    BOOST_CHECK_EQUAL(
        tx_json["data"].value("index", std::uint64_t { 0 }), tx_index);
    const std::string tx_str = tx_json["data"].value("tx", std::string());
    BOOST_CHECK_MESSAGE(tx_str.find("[User:N=77,E=0,L=7]") != std::string::npos,
        "unexpected transaction string: " << tx_str);

    nlohmann::json switch_req;
    switch_req["pubkey"] = spec.pubkey_hex;
    const HttpResponse switch_resp = http_request_unix(
        sock_file, "POST", "/raft/switch_leader", switch_req.dump(), 10);
    BOOST_REQUIRE_EQUAL(switch_resp.code, 200);
    const nlohmann::json switch_json =
        nlohmann::json::parse(switch_resp.body, nullptr, false);
    BOOST_REQUIRE_MESSAGE(switch_json.is_object()
        && switch_json.value("status", std::string()) == "ok"
        && switch_json.contains("data") && switch_json["data"].is_object(),
        "HTTP switch_leader failed: " << switch_resp.body);
    BOOST_CHECK(switch_json["data"].contains("index"));

    const HttpResponse stop_resp = http_request_unix(sock_file, "POST", "/stop");
    BOOST_REQUIRE_EQUAL(stop_resp.code, 200);
    const nlohmann::json stop_json = nlohmann::json::parse(stop_resp.body, nullptr, false);
    BOOST_REQUIRE_MESSAGE(stop_json.is_object()
        && stop_json.value("status", std::string()) == "ok",
        "HTTP stop failed: " << stop_resp.body);

    const bool stopped = raftnode_wait_for([&] {
        if (std::filesystem::exists(sock_file))
            return false;
        return node.get_leader().code() == ErrCode::NotRunning;
    }, std::chrono::seconds(30), std::chrono::milliseconds(100));
    BOOST_REQUIRE_MESSAGE(stopped,
        "HTTP /stop did not finish; socket exists="
        << std::filesystem::exists(sock_file) << " get_leader="
        << raftnode_err_name(node.get_leader().code()));
    node.stop();
    BOOST_CHECK(!std::filesystem::exists(sock_file));
}

BOOST_AUTO_TEST_CASE(test_single_node_leader_snapshot_and_apply)
{
    const std::string root = raftnode_test_root("single_node");
    const std::uint16_t port = raftnode_pick_free_ports(1)[0];
    RaftNodeTestSpec spec =
        make_raftnode_spec(root, "node", port, raftnode_network_id("single"));
    write_raftnode_genesis(spec, spec.pubkey, std::set<encryption::pubkey_t> { spec.pubkey });

    MockUserNode user;
    RaftNode node;
    start_raftnode(node, user, spec.config);
    BOOST_REQUIRE_MESSAGE(raftnode_wait_leader_ready(node, spec),
        "single node never became leader; get_leader="
        << raftnode_err_name(node.get_leader().code()));

    const auto submitted = node.process_user_op("op-one");
    BOOST_REQUIRE_MESSAGE(submitted.ok(),
        "single node submit failed: " << raftnode_err_name(submitted.code()));
    BOOST_CHECK(user.applied() == std::vector<std::string> { "op-one" });

    node.stop();
    BOOST_CHECK(!node.is_leader());
    BOOST_CHECK(node.get_leader().code() == ErrCode::NotRunning);
}

BOOST_AUTO_TEST_CASE(test_concurrent_process_user_op)
{
    const std::string root = raftnode_test_root("concurrent");
    const std::uint16_t port = raftnode_pick_free_ports(1)[0];
    RaftNodeTestSpec spec =
        make_raftnode_spec(root, "node", port, raftnode_network_id("concurrent"));
    write_raftnode_genesis(spec, spec.pubkey, std::set<encryption::pubkey_t> { spec.pubkey });

    MockUserNode user;
    RaftNode node;
    start_raftnode(node, user, spec.config);
    BOOST_REQUIRE_MESSAGE(raftnode_wait_leader_ready(node, spec),
        "single node never became leader; get_leader="
        << raftnode_err_name(node.get_leader().code()));

    constexpr int kThreads = 8;
    constexpr int kOpsPerThread = 5;
    constexpr std::size_t kTotalOps = static_cast<std::size_t>(kThreads * kOpsPerThread);
    std::vector<ErrCode> codes(kTotalOps, ErrCode::Invalid);
    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t)
    {
        threads.emplace_back([&, t] {
            for (int i = 0; i < kOpsPerThread; ++i)
            {
                const std::string op =
                    "thread-" + std::to_string(t) + "-op-" + std::to_string(i);
                const Result<void> result = node.process_user_op(op);
                codes[static_cast<std::size_t>(t * kOpsPerThread + i)] = result.code();
            }
        });
    }
    for (auto& thread : threads)
        thread.join();

    for (std::size_t i = 0; i < codes.size(); ++i)
    {
        BOOST_CHECK_MESSAGE(codes[i] == ErrCode::Success,
            "operation " << i << " returned " << raftnode_err_name(codes[i]));
    }
    const std::vector<std::string> applied = user.applied();
    BOOST_REQUIRE_EQUAL(applied.size(), kTotalOps);
    std::set<std::string> seen;
    for (const auto& op : applied)
        BOOST_CHECK_MESSAGE(seen.insert(op).second, "duplicate applied operation: " << op);
    for (int t = 0; t < kThreads; ++t)
    {
        for (int i = 0; i < kOpsPerThread; ++i)
        {
            const std::string op =
                "thread-" + std::to_string(t) + "-op-" + std::to_string(i);
            BOOST_CHECK_MESSAGE(seen.contains(op), "missing applied operation: " << op);
        }
    }

    node.stop();
}

BOOST_AUTO_TEST_CASE(test_process_user_op_timeout_without_quorum)
{
    const std::string root = raftnode_test_root("timeout");
    const std::vector<std::uint16_t> ports = raftnode_pick_free_ports(3);
    const std::string network_id = raftnode_network_id("timeout");
    std::vector<RaftNodeTestSpec> specs;
    specs.reserve(3);
    for (std::size_t i = 0; i < 3; ++i)
        specs.push_back(make_raftnode_spec(root, "node" + std::to_string(i), ports[i], network_id));

    std::set<encryption::pubkey_t> witnesses;
    for (const auto& spec : specs)
        witnesses.insert(spec.pubkey);
    specs[0].config.raft.apply_tx_wait_timeout_seconds = 2;
    write_raftnode_genesis(specs[0], specs[0].pubkey, witnesses);

    MockUserNode user;
    RaftNode node;
    start_raftnode(node, user, specs[0].config);
    BOOST_REQUIRE_MESSAGE(raftnode_wait_leader_ready(node, specs[0]),
        "leader node never became leader; get_leader="
        << raftnode_err_name(node.get_leader().code()));

    std::promise<Result<void>> promise;
    std::future<Result<void>> future = promise.get_future();
    std::thread caller([&] { promise.set_value(node.process_user_op("timeout-op")); });
    const auto wait_status = future.wait_for(std::chrono::seconds(15));
    if (wait_status != std::future_status::ready)
    {
        node.stop();
        caller.join();
        BOOST_FAIL("process_user_op without quorum did not time out within 15s");
    }
    const Result<void> result = future.get();
    caller.join();
    BOOST_REQUIRE_MESSAGE(!result.ok(), "process_user_op without quorum succeeded");
    BOOST_CHECK_MESSAGE(result.code() == ErrCode::Timeout,
        "expected Timeout, got " << raftnode_err_name(result.code()));
    BOOST_CHECK(user.applied().empty());

    node.stop();
}

BOOST_AUTO_TEST_CASE(test_submit_queue_full_returns_busy)
{
    const std::string root = raftnode_test_root("busy");
    const std::uint16_t port = raftnode_pick_free_ports(1)[0];
    RaftNodeTestSpec spec =
        make_raftnode_spec(root, "node", port, raftnode_network_id("busy"));
    // zero disables the facade's own pending cap and leaves the internal submit queue's
    // check (`size() > 0`) as the one that answers Busy when a dispatched batch has more than
    // one operation
    spec.config.raft.submit_queue_max_size = 0;
    write_raftnode_genesis(spec, spec.pubkey, std::set<encryption::pubkey_t> { spec.pubkey });

    MockUserNode user;
    RaftNode node;
    start_raftnode(node, user, spec.config);
    BOOST_REQUIRE_MESSAGE(raftnode_wait_leader_ready(node, spec),
        "single node never became leader; get_leader="
        << raftnode_err_name(node.get_leader().code()));

    constexpr std::size_t kBurst = 32;
    constexpr int kMaxRounds = 8;
    std::size_t total_success = 0;
    bool saw_busy = false;
    for (int round = 0; round < kMaxRounds && !saw_busy; ++round)
    {
        std::atomic<int> ready { 0 };
        std::atomic<bool> go { false };
        std::vector<ErrCode> codes(kBurst, ErrCode::Success);
        std::vector<std::thread> threads;
        threads.reserve(kBurst);
        for (std::size_t i = 0; i < kBurst; ++i)
        {
            threads.emplace_back([&, i] {
                ready.fetch_add(1, std::memory_order_release);
                while (!go.load(std::memory_order_acquire))
                {
                    // spin until the whole burst is ready, so the facade sees a full batch
                }
                const Result<void> result = node.process_user_op(
                    "burst-" + std::to_string(round) + "-" + std::to_string(i));
                codes[i] = result.code();
            });
        }
        while (ready.load(std::memory_order_acquire) != static_cast<int>(kBurst))
            std::this_thread::yield();
        go.store(true, std::memory_order_release);
        for (auto& thread : threads)
            thread.join();

        for (const ErrCode code : codes)
        {
            if (code == ErrCode::Success)
            {
                ++total_success;
            }
            else if (code == ErrCode::Busy)
            {
                saw_busy = true;
            }
            else
            {
                BOOST_ERROR("unexpected code from burst submit: " << raftnode_err_name(code));
            }
        }
    }
    BOOST_REQUIRE_MESSAGE(saw_busy, "no operation in the burst returned Busy");
    BOOST_REQUIRE_EQUAL(user.applied().size(), total_success);

    node.stop();
}

BOOST_AUTO_TEST_CASE(test_stop_wakes_blocked_callers)
{
    const std::string root = raftnode_test_root("stop_blocked");
    const std::vector<std::uint16_t> ports = raftnode_pick_free_ports(3);
    const std::string network_id = raftnode_network_id("stop_blocked");
    std::vector<RaftNodeTestSpec> specs;
    specs.reserve(3);
    for (std::size_t i = 0; i < 3; ++i)
        specs.push_back(make_raftnode_spec(root, "node" + std::to_string(i), ports[i], network_id));

    std::set<encryption::pubkey_t> witnesses;
    for (const auto& spec : specs)
        witnesses.insert(spec.pubkey);
    specs[0].config.raft.apply_tx_wait_timeout_seconds = 60;
    write_raftnode_genesis(specs[0], specs[0].pubkey, witnesses);

    MockUserNode user;
    RaftNode node;
    start_raftnode(node, user, specs[0].config);
    BOOST_REQUIRE_MESSAGE(raftnode_wait_leader_ready(node, specs[0]),
        "leader node never became leader; get_leader="
        << raftnode_err_name(node.get_leader().code()));

    constexpr int kCallers = 4;
    std::atomic<int> started { 0 };
    std::atomic<int> finished { 0 };
    std::vector<ErrCode> codes(kCallers, ErrCode::Success);
    std::vector<std::thread> callers;
    callers.reserve(kCallers);
    for (int i = 0; i < kCallers; ++i)
    {
        callers.emplace_back([&, i] {
            started.fetch_add(1, std::memory_order_release);
            const Result<void> result = node.process_user_op("blocked-" + std::to_string(i));
            codes[static_cast<std::size_t>(i)] = result.code();
            finished.fetch_add(1, std::memory_order_release);
        });
    }
    while (started.load(std::memory_order_acquire) != kCallers)
        std::this_thread::yield();
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    BOOST_CHECK_EQUAL(finished.load(std::memory_order_acquire), 0);

    node.stop();
    for (auto& caller : callers)
        caller.join();

    for (int i = 0; i < kCallers; ++i)
    {
        BOOST_CHECK_MESSAGE(codes[static_cast<std::size_t>(i)] == ErrCode::NotRunning,
            "blocked caller " << i << " returned "
            << raftnode_err_name(codes[static_cast<std::size_t>(i)]));
    }
    BOOST_CHECK_EQUAL(finished.load(std::memory_order_acquire), kCallers);
    node.stop();
    BOOST_CHECK(node.process_user_op("after-stop").code() == ErrCode::NotRunning);
    BOOST_CHECK(node.get_leader().code() == ErrCode::NotRunning);
    BOOST_CHECK(!node.is_leader());
}

BOOST_AUTO_TEST_CASE(test_snapshot_and_journal_replay_on_restart)
{
    const std::string root = raftnode_test_root("snapshot_restart");
    const std::uint16_t port = raftnode_pick_free_ports(1)[0];
    RaftNodeTestSpec spec =
        make_raftnode_spec(root, "node", port, raftnode_network_id("snapshot_restart"));
    spec.config.raft.segment_gap = 3;
    spec.config.raft.segment_preserve_count = 1;
    write_raftnode_genesis(spec, spec.pubkey, std::set<encryption::pubkey_t> { spec.pubkey });

    const std::vector<std::string> after_snapshot { "op-1", "op-2", "op-3" };
    const std::vector<std::string> after_four { "op-1", "op-2", "op-3", "op-4" };
    const std::vector<std::string> after_five { "op-1", "op-2", "op-3", "op-4", "op-5" };

    {
        RaftNodeRecordingUserNode user;
        RaftNode node;
        start_raftnode(node, user, spec.config);
        BOOST_REQUIRE_MESSAGE(raftnode_wait_leader_ready(node, spec),
            "first run never became leader; get_leader="
            << raftnode_err_name(node.get_leader().code()));

        for (int i = 1; i <= 4; ++i)
        {
            const auto result = node.process_user_op("op-" + std::to_string(i));
            BOOST_REQUIRE_MESSAGE(result.ok(),
                "submit op-" << i << " failed: " << raftnode_err_name(result.code()));
        }
        BOOST_CHECK_MESSAGE(user.state() == after_four, "first run state mismatch");
        BOOST_CHECK_MESSAGE(user.snapshot_calls() >= 1,
            "no snapshot was taken before the segment cut");
        node.stop();
    }

    {
        RaftNodeRecordingUserNode user;
        RaftNode node;
        start_raftnode(node, user, spec.config);

        const bool restored = raftnode_wait_for([&] {
            if (user.state() != after_four)
                return false;
            const auto leader = node.get_leader();
            return leader.ok() && *leader == spec.pubkey_hex && node.is_leader();
        }, std::chrono::seconds(15));
        BOOST_REQUIRE_MESSAGE(restored,
            "restarted node did not load snapshot and replay journal; state_size="
            << user.state().size() << " load_calls=" << user.load_calls()
            << " apply_calls=" << user.apply_calls().size());

        const std::vector<std::string> replay_calls = user.apply_calls();
        BOOST_REQUIRE_EQUAL(replay_calls.size(), 1);
        BOOST_CHECK_EQUAL(replay_calls[0], "op-4");
        BOOST_CHECK_EQUAL(user.snapshot_calls(), 0);

        const auto submitted = node.process_user_op("op-5");
        BOOST_REQUIRE_MESSAGE(submitted.ok(),
            "submit op-5 after restart failed: " << raftnode_err_name(submitted.code()));
        BOOST_CHECK_MESSAGE(user.state() == after_five, "restarted node state mismatch");
        node.stop();
    }
}

BOOST_AUTO_TEST_CASE(test_three_nodes_election_and_failover)
{
    const std::string root = raftnode_test_root("three_nodes");
    const std::vector<std::uint16_t> ports = raftnode_pick_free_ports(3);
    const std::string network_id = raftnode_network_id("three_nodes");
    std::vector<RaftNodeTestSpec> specs;
    specs.reserve(3);
    for (std::size_t i = 0; i < 3; ++i)
        specs.push_back(make_raftnode_spec(root, "node" + std::to_string(i), ports[i], network_id));

    std::set<encryption::pubkey_t> witnesses;
    for (const auto& spec : specs)
        witnesses.insert(spec.pubkey);
    for (auto& spec : specs)
    {
        spec.config.raft.leader_heartbeat_seconds = 3;
        spec.config.raft.sync_status_with_peers_seconds = 3;
        spec.config.raft.apply_tx_wait_timeout_seconds = 30;
        write_raftnode_genesis(spec, specs[0].pubkey, witnesses);
    }
    for (std::size_t i = 0; i < specs.size(); ++i)
        write_raftnode_peer_db(specs, i);

    std::array<std::unique_ptr<MockUserNode>, 3> users;
    std::array<std::unique_ptr<RaftNode>, 3> nodes;
    for (std::size_t i = 0; i < 3; ++i)
    {
        users[i] = std::make_unique<MockUserNode>();
        nodes[i] = std::make_unique<RaftNode>();
        start_raftnode(*nodes[i], *users[i], specs[i].config);
    }
    for (std::size_t i = 0; i < 3; ++i)
    {
        const bool ready = raftnode_wait_for([&] {
            const auto leader = nodes[i]->get_leader();
            return leader.ok() && *leader == specs[0].pubkey_hex
                && nodes[i]->is_leader() == (i == 0);
        }, std::chrono::seconds(15));
        BOOST_REQUIRE_MESSAGE(ready, "node " << i << " did not converge to the initial leader: "
            << raftnode_err_name(nodes[i]->get_leader().code()));
    }

    // peer_connect_loop runs once per second; give the loopback links time to handshake before
    // submitting, so the first transaction is built with its peers already registered
    std::this_thread::sleep_for(std::chrono::seconds(3));

    const auto first = nodes[0]->process_user_op("op-1");
    BOOST_REQUIRE_MESSAGE(first.ok(),
        "the initial leader refused op-1: " << raftnode_err_name(first.code()));
    const std::vector<std::string> after_first { "op-1" };
    for (std::size_t i = 0; i < 3; ++i)
    {
        BOOST_REQUIRE_MESSAGE(raftnode_wait_for([&] {
            return users[i]->applied() == after_first;
        }, std::chrono::seconds(20)),
            "node " << i << " did not apply op-1: applied=" << users[i]->applied().size());
    }

    const auto follower_submit = nodes[1]->process_user_op("follower-op");
    BOOST_REQUIRE_MESSAGE(!follower_submit.ok(), "a follower accepted an operation");
    BOOST_CHECK_MESSAGE(follower_submit.code() == ErrCode::Invalid,
        "expected Invalid from a follower, got " << raftnode_err_name(follower_submit.code()));

    std::set<encryption::pubkey_t> ordered = witnesses;
    auto next = ordered.upper_bound(specs[0].pubkey);
    if (next == ordered.end())
        next = ordered.begin();
    const encryption::pubkey_t successor_key = *next;
    std::size_t successor = 0;
    for (std::size_t i = 0; i < specs.size(); ++i)
    {
        if (specs[i].pubkey == successor_key)
            successor = i;
    }
    BOOST_REQUIRE_MESSAGE(successor != 0, "successor unexpectedly equals the initial leader");
    const std::string successor_hex = tool::hexlify(successor_key);

    nodes[0]->stop();
    BOOST_CHECK(!nodes[0]->is_leader());
    BOOST_CHECK(nodes[0]->get_leader().code() == ErrCode::NotRunning);

    for (std::size_t i = 1; i < 3; ++i)
    {
        const bool elected = raftnode_wait_for([&] {
            const auto leader = nodes[i]->get_leader();
            return leader.ok() && *leader == successor_hex
                && nodes[i]->is_leader() == (i == successor);
        }, std::chrono::seconds(30));
        BOOST_REQUIRE_MESSAGE(elected, "node " << i << " did not converge to successor "
            << successor_hex << ": get_leader="
            << raftnode_err_name(nodes[i]->get_leader().code())
            << " is_leader=" << nodes[i]->is_leader());
    }

    const auto second = nodes[successor]->process_user_op("op-2");
    BOOST_REQUIRE_MESSAGE(second.ok(),
        "the new leader refused op-2: " << raftnode_err_name(second.code()));
    const std::vector<std::string> after_second { "op-1", "op-2" };
    for (std::size_t i = 1; i < 3; ++i)
    {
        BOOST_REQUIRE_MESSAGE(raftnode_wait_for([&] {
            return users[i]->applied() == after_second;
        }, std::chrono::seconds(20)),
            "node " << i << " did not apply op-2: applied=" << users[i]->applied().size());
    }
    BOOST_CHECK(users[0]->applied() == after_first);

    for (std::size_t i = 1; i < 3; ++i)
        nodes[i]->stop();
}

BOOST_AUTO_TEST_CASE(test_apply_rejected_is_nonfatal_and_reports_user_error)
{
    const std::string root = raftnode_test_root("rejected_apply");
    const std::uint16_t port = raftnode_pick_free_ports(1)[0];
    RaftNodeTestSpec spec =
        make_raftnode_spec(root, "node", port, raftnode_network_id("rejected_apply"));
    write_raftnode_genesis(spec, spec.pubkey, std::set<encryption::pubkey_t> { spec.pubkey });

    RaftNodeRejectingUserNode user;
    RaftNode node;
    start_raftnode(node, user, spec.config);
    BOOST_REQUIRE_MESSAGE(raftnode_wait_leader_ready(node, spec),
        "node never became leader; get_leader="
        << raftnode_err_name(node.get_leader().code()));

    const auto rejected = node.process_user_op("reject-one");
    BOOST_REQUIRE_MESSAGE(!rejected.ok(), "a rejected op reported success");
    BOOST_CHECK_EQUAL(static_cast<int>(rejected.code()),
        static_cast<int>(ErrCode::UserError));
    BOOST_CHECK(user.applied().empty());

    const auto applied = node.process_user_op("accept-one");
    BOOST_REQUIRE_MESSAGE(applied.ok(),
        "an accepted op after a rejection failed: " << raftnode_err_name(applied.code()));
    BOOST_CHECK(user.applied() == std::vector<std::string> { "accept-one" });
    BOOST_CHECK(node.is_leader());

    // Concurrent mixed ops exercise multiple waiters across batched transactions: each caller
    // must see its own outcome, never another operation's.
    constexpr int kThreads = 4;
    constexpr int kOpsPerThread = 6;
    std::atomic<int> mismatches { 0 };
    std::vector<std::thread> callers;
    callers.reserve(kThreads);
    int expected_applied = 1;
    int expected_rejected = 1;
    for (int t = 0; t < kThreads; ++t)
    {
        for (int i = 0; i < kOpsPerThread; ++i)
        {
            if (((t + i) % 2) == 0)
                ++expected_rejected;
            else
                ++expected_applied;
        }
        callers.emplace_back([&node, &mismatches, t] {
            for (int i = 0; i < kOpsPerThread; ++i)
            {
                const bool reject = ((t + i) % 2) == 0;
                const std::string op = (reject ? "reject-" : "accept-")
                    + std::to_string(t) + "-" + std::to_string(i);
                const Result<void> result = node.process_user_op(op);
                if (reject)
                {
                    if (result.ok() || result.code() != ErrCode::UserError)
                        ++mismatches;
                }
                else if (!result.ok())
                {
                    ++mismatches;
                }
            }
        });
    }
    for (auto& caller : callers)
        caller.join();
    BOOST_CHECK_EQUAL(mismatches.load(), 0);
    BOOST_CHECK_EQUAL(static_cast<int>(user.applied().size()), expected_applied);
    BOOST_CHECK_EQUAL(static_cast<int>(user.rejected().size()), expected_rejected);
    BOOST_CHECK(node.is_leader());

    const auto final_op = node.process_user_op("accept-final");
    BOOST_REQUIRE_MESSAGE(final_op.ok(),
        "node stopped applying after rejections: " << raftnode_err_name(final_op.code()));
    node.stop();
}

BOOST_AUTO_TEST_CASE(test_apply_fatal_aborts_process)
{
    const std::string root = raftnode_test_root("fatal_apply");
    const std::uint16_t port = raftnode_pick_free_ports(1)[0];
    RaftNodeTestSpec spec =
        make_raftnode_spec(root, "node", port, raftnode_network_id("fatal_apply"));
    spec.config.raft.apply_tx_wait_timeout_seconds = 10;
    write_raftnode_genesis(spec, spec.pubkey, std::set<encryption::pubkey_t> { spec.pubkey });

    const pid_t pid = ::fork();
    BOOST_REQUIRE_MESSAGE(pid >= 0, "fork failed: " << strerror(errno));

    if (pid == 0)
    {
        // Boost.Test's execution monitor catches SIGABRT in the test harness; the child has to
        // let abort() end it by signal, as it would the production process
        ::signal(SIGABRT, SIG_DFL);
        const int devnull = ::open("/dev/null", O_WRONLY);
        if (devnull >= 0)
        {
            ::dup2(devnull, STDOUT_FILENO);
            ::dup2(devnull, STDERR_FILENO);
            ::close(devnull);
        }

        RaftNodeFailingUserNode user;
        RaftNode node;
        if (node.init(spec.config) != ErrCode::Success)
            ::_exit(70);
        if (node.register_user_node(&user) != ErrCode::Success)
            ::_exit(71);
        if (node.run() != ErrCode::Success)
            ::_exit(72);
        const bool ready = raftnode_wait_for([&] {
            const auto leader = node.get_leader();
            return leader.ok() && *leader == spec.pubkey_hex && node.is_leader();
        }, std::chrono::seconds(15));
        if (!ready)
            ::_exit(73);

        (void)node.process_user_op("fatal-op");
        ::_exit(78);
    }

    int status = 0;
    bool reaped = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (std::chrono::steady_clock::now() < deadline)
    {
        const pid_t got = ::waitpid(pid, &status, WNOHANG);
        if (got == pid)
        {
            reaped = true;
            break;
        }
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
        {
            const int err = errno;
            ::kill(pid, SIGKILL);
            ::waitpid(pid, &status, 0);
            BOOST_FAIL("waitpid failed: " << strerror(err));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (!reaped)
    {
        ::kill(pid, SIGKILL);
        ::waitpid(pid, &status, 0);
        BOOST_FAIL("the child did not terminate after apply returned Fatal (killed)");
    }

    const bool died_from_sigabrt = WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
    const bool exited_with_abort_code =
        WIFEXITED(status) && WEXITSTATUS(status) == 128 + SIGABRT;
    BOOST_REQUIRE_MESSAGE(died_from_sigabrt || exited_with_abort_code,
        "the child did not abort on a fatal apply: signaled=" << WIFSIGNALED(status)
        << " signal=" << (WIFSIGNALED(status) ? WTERMSIG(status) : 0)
        << " exited=" << WIFEXITED(status)
        << " exit_code=" << (WIFEXITED(status) ? WEXITSTATUS(status) : -1));
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace
