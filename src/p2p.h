#pragma once

#include <algorithm>
#include <string>
#include <queue>
#include <list>
#include <optional>
#include <chrono>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <cerrno>

#include "yyasio.h"
#include "peer_db.h"
#include "message.h"
#include "config.h"
#include "raft.h"
#include "encryption.h"
#include "tool.h"

namespace yyraft
{

namespace p2p
{

class Node;
class PeerConnection;
using PeerConnectionPtr = std::unique_ptr<PeerConnection>;
using PeerConnectionListIter = std::list<PeerConnectionPtr>::iterator;

class PeerConnection
{
public:
    // define state and state transitions
    enum Status
    {
        HANDSHAKING, // waiting for hello message to identify itself
        PAUSED, // paused, stop receiving messages
        RUNNING, // can send and receive messages
        DISCONNECTING, // disconnecting, stop sending and receiving messages
        DEAD // connection is closed and everything is cleaned up, waiting for destroy
    };

    class State
    {
        public:
            Status operator()() const { return _s; }
            void on_received_hello_msg() { assert(_s == HANDSHAKING); _s = RUNNING; }
            void on_flooded() { assert(_s == RUNNING); _s = PAUSED; }
            void on_flood_recovered() { assert(_s == PAUSED); _s = RUNNING; }
            void set_disconnecting() { _s = DISCONNECTING; }
            void on_everything_stopped() { assert(_s == DISCONNECTING); _s = DEAD; }
            std::string to_string() const {
                switch (_s)
                {
                    case HANDSHAKING: return "HANDSHAKING";
                    case PAUSED: return "PAUSED";
                    case RUNNING: return "RUNNING";
                    case DISCONNECTING: return "DISCONNECTING";
                    case DEAD: return "DEAD";
                    default: return "UNKNOWN";
                }
            }
        private:
            Status _s = HANDSHAKING;
    } status;

    enum Direction { INBOUND, OUTBOUND };

public:
    explicit PeerConnection(int conn_fd, Node* node, Direction direction, yyasio::Scheduler* scheduler)
        : _node(node)
        , _conn_fd(conn_fd)
        , _recv_buffer(scheduler, conn_fd)
        , _direction(direction)
        , _scheduler(scheduler)
    {
        socklen_t len = sizeof(struct sockaddr_in);
        getpeername(_conn_fd, (struct sockaddr*)&_remote_addr, &len);
        getsockname(_conn_fd, (struct sockaddr*)&_local_addr, &len);
    }

    void run()
    {
        recv_loop().detach();
        send_loop().detach();
        monitor_loop().detach();
    }

    void set_remote_id(const message::NodeId& id) { _remote_id = id; }
    const message::NodeId& remote_id() const { return _remote_id; }

    // set once this connection put its peer into raft's peer table; the cleanup path
    // must not unregister a peer that this connection never registered (a rejected
    // duplicate hello, for one, knows the peer id but never registers it)
    void mark_peer_registered() { _peer_registered = true; }
    bool peer_registered() const { return _peer_registered; }

    Direction direction() const { return _direction; }

    void set_peer_key(const PeerKey& peer_key)
    {
        _peer_key = peer_key;
    }

    PeerKey peer_key() const { return _peer_key; }

    void send_message(const message::MessageBody& body);

    const struct sockaddr_in& remote_addr() const { return _remote_addr; }
    const struct sockaddr_in& local_addr() const { return _local_addr; }

    bool is_inactive() const;

    std::chrono::steady_clock::time_point last_recv_time() const { return _last_recv_time; }
    std::chrono::steady_clock::time_point last_send_time() const { return _last_send_time; }

    // return duration in milliseconds
    std::chrono::milliseconds last_send_duration() const
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - _last_send_time);
    }

    enum DisconnectReason
    {
        NONE = 0,
        HANDSHAKE_TIMEOUT,
        NETWORK_ID_MISMATCH,
        TCP_DISCONNECTED,
        HEARTBEAT_MISSED,
        MESSAGE_INVALID,
        CONNECTION_DUPLICATE,
        DISCONNECT_MSG_RECEIVED,
        TOO_MANY_CONNECTIONS,
        NORMAL_SHUTDOWN,
        UNKNOWN_REASON
    };

    void disconnect(DisconnectReason reason)
    {
        // Unrecoverable error detected and we decide to disconnect with remote peer.
        _local_disconnect_reason = reason;
        status.set_disconnecting();
    }

    void on_remote_disconnect(message::DisconnectMessage::DisconnectReason reason)
    {
        _remote_disconnect_reason = reason;
    }

    DisconnectReason local_disconnect_reason() const { return _local_disconnect_reason; }
    message::DisconnectMessage::DisconnectReason remote_disconnect_reason() const { return _remote_disconnect_reason; }

private:
    yyasio::Task<void> recv_loop();
    yyasio::Task<void> send_loop();
    yyasio::Task<void> monitor_loop();
    void trigger_send_loop() { _send_loop_event.set(0); }

    yyasio::Task<bool> read_n_bytes(void* buf, size_t n);
    yyasio::Task<bool> write_n_bytes(const void* buf, size_t n);

    Node* _node;
    int _conn_fd;
    tool::RingStreamBuffer<16 * 1024, 4> _recv_buffer;
    Direction _direction;
    yyasio::Scheduler* _scheduler;

    // address of actual connection
    struct sockaddr_in _remote_addr;
    struct sockaddr_in _local_addr;

    // service address of this peer advertised in Hello message
    // if the connection is inbound, this maybe different from _remote_addr
    PeerKey _peer_key;

    std::chrono::steady_clock::time_point _last_recv_time = std::chrono::steady_clock::now();
    std::chrono::steady_clock::time_point _last_send_time = std::chrono::steady_clock::time_point{};

    message::NodeId _remote_id {};
    bool _peer_registered = false;
    bool _recv_loop_stopped = false;
    bool _send_loop_stopped = false;

    DisconnectReason _local_disconnect_reason = NONE;
    message::DisconnectMessage::DisconnectReason _remote_disconnect_reason = message::DisconnectMessage::NONE;

    std::queue<std::string> _message_to_send;
    yyasio::Event<int> _send_loop_event;
};

struct NodeStatus
{
    std::string node_id;
    std::uint16_t port;

    Config config;
    std::string status;

    struct ConnectionStatus
    {
        std::string node_id;
        std::string status;

        std::string local_ip;
        std::uint16_t local_port;
        std::uint16_t remote_port;
        std::string remote_ip;

        std::string service_ip;
        std::uint16_t service_port;

        std::chrono::system_clock::time_point last_recv_time;
        std::chrono::system_clock::time_point last_send_time;

        bool is_inbound;
    };
    std::vector<ConnectionStatus> connections;
};

struct MessageBodyProcessor;

class Node
{
public:
    enum {
        RUNNING,
        STOPPING_NEW_CONNECTIONS,
        STOPPING_EXIST_CONNECTIONS,
        STOPPED
    } _status = RUNNING;

public:
    explicit Node(const yyraft::Config& config, yyraft::raft::Node* raft_node,yyasio::Scheduler* scheduler)
        : _scheduler(scheduler)
        , _raft_node(raft_node)
        , _config(config)
        , _privkey(encryption::load_private_key(config.p2p.seckey_file))
        , _peer_db(config.p2p.peer_db_file, config.p2p.connect_peer_max_retries, scheduler)
        , _message_ready_doorbell(raft_node->get_message_ready_doorbell())

    {
        if (!_privkey || !encryption::pubkey_from_seckey(*_privkey, &_pubkey))
        {
            std::cerr << "cannot load a secp256k1 private key from: "
                      << config.p2p.seckey_file
                      << " (missing, not exactly " << encryption::SECKEY_SIZE
                      << " bytes, or not a valid secret scalar)\n"
                      << "generate one with: openssl rand -out "
                      << config.p2p.seckey_file << " " << encryption::SECKEY_SIZE << "\n";
            std::terminate();
        }

        // node id is sha256 of the compressed public key
        _node_id = encryption::pubkey_hash(_pubkey);

        // the counterpart needs this pubkey to reach us and to check our signatures,
        // and deriving it here is what keeps the operator from having to convert the
        // raw key file by hand
        std::cerr << "pubkey "
                  << [&] {
                         static const char* digits = "0123456789abcdef";
                         std::string hex;
                         for (unsigned char byte : _pubkey)
                         {
                             hex += digits[byte >> 4];
                             hex += digits[byte & 0xF];
                         }
                         return hex;
                     }()
                  << "\n";
    }

    message::NodeId node_id() const { return _node_id; }
    const encryption::pubkey_t& pubkey() const { return _pubkey; }

    void run();
    yyasio::Task<bool> process_message(const message::Message& msg, PeerConnection* from);

    std::string pack_and_sign_message(const message::MessageBody& body);

    void connect_to_peer(const std::string& node_ip, uint16_t port);
    void send_message(const message::MessageBody& msg, PeerConnection* conn);

    // functions called by http server
    void shutdown();
    void dump_status(NodeStatus* status) const;

    const Config& config() const { return _config; }

private:
    yyasio::Task<void> accept_connections_loop() noexcept;

    yyasio::Task<void> heartbeat_loop() noexcept;
    void do_send_heartbeat() noexcept;

    yyasio::Task<void> cleanup_connections_loop() noexcept;
    void do_cleanup_connections() noexcept;

    yyasio::Task<void> peer_connect_loop() noexcept;
    yyasio::Task<void> do_peer_connect() noexcept;
    yyasio::Task<int> connect_one_peer(const PeerKey& peer_key) noexcept; // return connect fd

    yyasio::Task<void> request_address_loop() noexcept;

    yyasio::Task<void> store_peerdb_loop() noexcept;

    yyasio::Task<void> send_message_loop() noexcept;
    void do_send_message() noexcept;

    yyasio::Task<void> do_shutdown() noexcept;

    void get_peers_to_advertise(std::vector<message::PeerAddress>* addresses, const PeerKey& exclude);

    PeerConnection* get_connected_connection(const message::NodeId& peer_id) const
    {
        const auto iter = std::find_if(_connections.begin(), _connections.end(),
            [&peer_id](const PeerConnectionPtr& conn) {
                return (conn->status() == PeerConnection::RUNNING ||
                    conn->status() == PeerConnection::PAUSED) &&
                    conn->remote_id() == peer_id;
            });
        if (iter != _connections.end())
            return iter->get();
        return nullptr;
    }

private:
    yyasio::Scheduler* _scheduler;
    yyraft::raft::Node* _raft_node = nullptr;
    const yyraft::Config& _config;
    // the secret only; the public half is derived from it in the constructor into _pubkey
    std::optional<encryption::seckey_t> _privkey;
    PeerDB _peer_db;

    // raft module uses this doorbell to notify
    // p2p module there are messages ready to be sent
    yyasio::Event<int>* _message_ready_doorbell;

    std::list<PeerConnectionPtr> _connections;
    std::set<PeerKey> _add_once_peers;

    int _listen_fd = -1;
    size_t _inbound_connection_cnt = 0;
    size_t _outbound_connection_cnt = 0;

    std::set<PeerKey> _peers_to_advertise;
    std::chrono::steady_clock::time_point _peer_advertisement_last_refresh = std::chrono::steady_clock::time_point();

    encryption::pubkey_t _pubkey = {};
    message::NodeId _node_id = {};

    yyasio::Task<void> _accept_connections_task;
    yyasio::Task<void> _heartbeat_task;
    yyasio::Task<void> _peer_connect_task;
    yyasio::Task<void> _cleanup_connections_task;
    yyasio::Task<void> _request_address_task;
    yyasio::Task<void> _store_peerdb_task;
    yyasio::Task<void> _send_message_task;

    // close() will be blocked until all pending messages got ack, or linger time(set to 5s) elapsed
    // This ensures the Disconnect message sent before we actually shutdown connection
    constexpr static struct linger kLinger = { .l_onoff = 1, .l_linger = 5 };

    friend struct MessageBodyProcessor;
};

} // namespace p2p

} // namespace yyraft
