#include <algorithm>
#include <arpa/inet.h>
#include <asm-generic/errno.h>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iostream>
#include <chrono>
#include <sstream>
#include <iomanip>
#include <variant>

#include "p2p.h"
#include "encryption.h"
#include "io.h"
#include "message.h"
#include "log.h"
#include "peer_db.h"
#include "tool.h"
#include "yyasio.h"

static auto sLogger = yyraft::log::get_logger("p2p");

namespace yyraft
{

namespace p2p
{

namespace detail
{

static std::string sockaddr_to_str(const struct sockaddr_in& addr)
{
    char addr_str[INET_ADDRSTRLEN + 8];
    inet_ntop(AF_INET, &addr.sin_addr, addr_str, sizeof(addr_str));
    char port_str[8];
    snprintf(port_str, sizeof(port_str), ":%d", ntohs(addr.sin_port));
    return std::string(addr_str) + port_str;
}

static bool ip_is_valid(const std::string& ip_str)
{
    struct in_addr tmp_addr;
    return inet_pton(AF_INET, ip_str.c_str(), &tmp_addr) == 1;
}

static std::chrono::system_clock::time_point steady_clock_to_system_clock(std::chrono::steady_clock::time_point tp)
{
    return std::chrono::system_clock::now() + std::chrono::duration_cast<std::chrono::system_clock::duration>(tp - std::chrono::steady_clock::now());
}

// the node's periodic loops sleep for a configured number of seconds; a non-positive
// value would turn them into busy spins, so clamp it to one second
static struct __kernel_timespec interval_in_seconds(int seconds)
{
    struct __kernel_timespec ts = { .tv_sec = seconds > 0 ? seconds : 1, .tv_nsec = 0 };
    return ts;
}

// how often do_shutdown re-checks whether a background loop has finished. that is
// event granularity rather than policy, so it stays short and is not configurable
static struct __kernel_timespec shutdown_poll_interval()
{
    struct __kernel_timespec ts = { .tv_sec = 0, .tv_nsec = 100 * 1000000 }; // 100 ms
    return ts;
}

// used in tie breaker of two peer connections on duplicate connection detected
// return true for peer-a, return false for peer-b
static bool cmp_connection_to_same_peer(const PeerConnection* a, const PeerConnection* b, const message::NodeId& self_id)
{
    assert (a->remote_id() == b->remote_id());

    if (a->direction() == b->direction())
    {
        // actually it should not happen if remote peer is following correct rule
        // just choose b for simple (in our usage, is the new connection)
        return false;
    }

    // node is compared by nodeid
    // the smaller node choose inbound and bigger choose outbound
    // which ensures two nodes choose same connection
    if (self_id < a->remote_id())
    {
        if (a->direction() == PeerConnection::Direction::INBOUND)
            return true;
        else
            return false;
    }
    else
    {
        if (a->direction() == PeerConnection::Direction::INBOUND)
            return false;
        else
            return true;
    }
}

static std::string to_string(const PeerConnection::DisconnectReason reason)
{
    switch (reason)
    {
    case PeerConnection::NONE:
        return "NONE";
    case PeerConnection::HANDSHAKE_TIMEOUT:
        return "HANDSHAKE_TIMEOUT";
    case PeerConnection::NETWORK_ID_MISMATCH:
        return "NETWORK_ID_MISMATCH";
    case PeerConnection::TCP_DISCONNECTED:
        return "TCP_DISCONNECTED";
    case PeerConnection::HEARTBEAT_MISSED:
        return "HEARTBEAT_MISSED";
    case PeerConnection::MESSAGE_INVALID:
        return "MESSAGE_INVALID";
    case PeerConnection::CONNECTION_DUPLICATE:
        return "CONNECTION_DUPLICATE";
    case PeerConnection::TOO_MANY_CONNECTIONS:
        return "TOO_MANY_CONNECTIONS";
    case PeerConnection::NORMAL_SHUTDOWN:
        return "NORMAL_SHUTDOWN";
    default:
        return "UNKNOWN_REASON";
    }
}

static std::string to_string(const message::DisconnectMessage::DisconnectReason reason)
{
    switch (reason)
    {
    case message::DisconnectMessage::NONE:
        return "NONE";
    case message::DisconnectMessage::NETWORK_ID_MISMATCH:
        return "NETWORK_ID_MISMATCH";
    case message::DisconnectMessage::CONNECTION_DUPLICATE:
        return "CONNECTION_DUPLICATE";
    case message::DisconnectMessage::MESSAGE_INVALID:
        return "MESSAGE_INVALID";
    case message::DisconnectMessage::TOO_MANY_CONNECTIONS:
        return "TOO_MANY_CONNECTIONS";
    default:
        return "UNKNOWN_REASON";
    }
}

static std::string to_string(typeof(Node::_status) status)
{
    switch (status)
    {
    case Node::RUNNING:
        return "RUNNING";
    case Node::STOPPING_NEW_CONNECTIONS:
        return "STOPPING_NEW_CONNECTIONS";
    case Node::STOPPING_EXIST_CONNECTIONS:
        return "STOPPING_EXIST_CONNECTIONS";
    case Node::STOPPED:
        return "STOPPED";
    default:
        return "UNKNOWN_STATUS";
    }
}

}

// ============================================================================
// PeerConnection
// ============================================================================

bool PeerConnection::is_inactive() const
{
    return std::chrono::steady_clock::now() - _last_recv_time > std::chrono::seconds(_node->config().p2p.connection_inactive_threshold_in_seconds);
}

yyasio::Task<void> PeerConnection::recv_loop()
{
    auto coro_id = co_await yyasio::current_coro_id();

    LOG_DEBUG(sLogger)
        ("RecvLoop", "Started")
        ("CoroId", coro_id)
        ("Addr", detail::sockaddr_to_str(_remote_addr));

    std::string buffer(message::MESSAGE_HEADER_SIZE, 0);
    while (status() != DISCONNECTING)
    {
        if (status() == PAUSED)
        {
            struct __kernel_timespec ts = { .tv_sec = 0, .tv_nsec = 100000000 }; // wait 100 ms
            co_await yyasio::timeout(_scheduler, &ts);
            continue;
        }

        // LOG_DEBUG(sLogger)
        //     ("Coro", coro_id)
        //     ("StartRead", detail::sockaddr_to_str(_addr));

        // TODO: use ring buffer to reduce read io count
        bool ret = co_await read_n_bytes(buffer.data(), message::MESSAGE_HEADER_SIZE);
        if (!ret)
        {
            LOG_ERROR(sLogger)
                ("Coro", coro_id)
                ("Peer", detail::sockaddr_to_str(_remote_addr))
                ("ConnectionClosedWhenRecvMsgHeader", _conn_fd);
            _local_disconnect_reason = TCP_DISCONNECTED;
            break;
        }

        // LOG_DEBUG(sLogger)
        //     ("Coro", coro_id)
        //     ("RecvMsgHeaderFrom", detail::sockaddr_to_str(_addr))
        //     ("Hex", detail::binary_to_hex(buffer));

        message::Message msg;
        std::stringstream is(buffer);
        if (!message::unpack(is, &msg.header))
        {
            LOG_ERROR(sLogger)
                ("Event", "InvalidMessageHeader")
                ("Coro", coro_id)
                ("From", detail::sockaddr_to_str(_remote_addr));
            _local_disconnect_reason = MESSAGE_INVALID;
            break;
        }

        if (msg.header.body_size > message::MAX_MSG_SIZE)
        {
            LOG_ERROR(sLogger)
                ("Event", "MsgTooLarge")
                ("Coro", coro_id)
                ("BodySize", msg.header.body_size)
                ("MaxMsgSize", message::MAX_MSG_SIZE);
            _local_disconnect_reason = MESSAGE_INVALID;
            break;
        }

        // LOG_DEBUG(sLogger)
        //     ("Coro", coro_id)
        //     ("RecvMsgBodyFrom", detail::sockaddr_to_str(_addr))
        //     ("MsgSize", msg.header.body_size);

        std::string body_buffer(msg.header.body_size, 0);

        ret = co_await read_n_bytes(body_buffer.data(), msg.header.body_size);
        if (!ret)
        {
            LOG_ERROR(sLogger)
                ("Coro", coro_id)
                ("ConnectionClosedWhenRecvMsgBody", _conn_fd)
                ("DataSize", msg.header.body_size);
            _local_disconnect_reason = TCP_DISCONNECTED;
            break;
        }

        // LOG_DEBUG(sLogger)
        //     ("Coro", coro_id)
        //     ("RecvMsgBodyFrom", detail::sockaddr_to_str(_addr))
        //     ("MsgSize", msg.header.body_size)
        //     ("Hex", detail::binary_to_hex(body_buffer));

        std::stringstream body_is(body_buffer);
        if (!message::unpack(body_is, &msg.body))
        {
            LOG_ERROR(sLogger)
                ("Event", "InvalidMessageBody")
                ("Coro", coro_id)
                ("From", detail::sockaddr_to_str(_remote_addr));
            _local_disconnect_reason = MESSAGE_INVALID;
            break;
        }

        LOG_DEBUG(sLogger)
            ("Coro", coro_id)
            ("GotMessageFrom", detail::sockaddr_to_str(_remote_addr))
            ("MsgType", msg.body.index());

        if (co_await _node->process_message(msg, this))
        {
            _last_recv_time = std::chrono::steady_clock::now();
        }
    }
    _recv_loop_stopped = true;
    status.set_disconnecting();
}

yyasio::Task<void> PeerConnection::send_loop()
{
    auto coro_id = co_await yyasio::current_coro_id();

    LOG_DEBUG(sLogger)
        ("SendLoop", "Started")
        ("CoroId", coro_id)
        ("Addr", detail::sockaddr_to_str(_remote_addr));

    while (status() != DISCONNECTING)
    {
        co_await _send_loop_event.wait();

        // LOG_DEBUG(sLogger)("SendloopWakeuped", detail::sockaddr_to_str(_addr));

        // in disconnecting status, we still try to send the remaining messages
        // this allows send some farewell message to peer
        while (!_message_to_send.empty())
        {
            std::string data = std::move(_message_to_send.front());
            _message_to_send.pop();
            LOG_DEBUG(sLogger)
                ("SendMsgTo", detail::sockaddr_to_str(_remote_addr))
                ("HeaderSize", data.size());

            bool ret = co_await write_n_bytes(data.data(), data.size());
            if (!ret)
            {
                LOG_ERROR(sLogger)("ConnectionBrokenOnWrite", _conn_fd)("DataSize", data.size());
                _local_disconnect_reason = TCP_DISCONNECTED;
                break;
            }
            else
            {
                _last_send_time = std::chrono::steady_clock::now();
                // LOG_DEBUG(sLogger)
                //     ("SentMessageTo", detail::sockaddr_to_str(_addr))
                //     ("MsgSize", data.size())
                //     ("MsgType", msg.body.index());
            }
        }
    }
    LOG_INFO(sLogger)
        ("SendLoopStopped", _conn_fd)
        ("Status", status.to_string())
        ("Peer", detail::sockaddr_to_str(_remote_addr));
    _send_loop_stopped = true;
    status.set_disconnecting();
}

yyasio::Task<void> PeerConnection::monitor_loop()
{
    auto coro_id = co_await yyasio::current_coro_id();

    LOG_DEBUG(sLogger)
        ("MonitorLoop", "Started")
        ("CoroId", coro_id)
        ("Addr", detail::sockaddr_to_str(_remote_addr));

    while (status() != DISCONNECTING && !_recv_loop_stopped && !_send_loop_stopped)
    {
        struct __kernel_timespec ts = { .tv_sec = 0, .tv_nsec = 100000000 }; // wait 100 ms
        co_await yyasio::timeout(_scheduler, &ts);
        if (is_inactive())
        {
            LOG_INFO(sLogger)("ConnectionInactive", _conn_fd)
                ("Peer", detail::sockaddr_to_str(_remote_addr))
                ("InactiveDuration(s)", std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::steady_clock::now() - _last_recv_time).count());
            disconnect(PeerConnection::HEARTBEAT_MISSED);
        }
    }

    LOG_INFO(sLogger)
        ("Event", "ConnectionBroken")
        ("ConnFd", _conn_fd)
        ("Peer", detail::sockaddr_to_str(_remote_addr))
        ("ReceiveLoop", _recv_loop_stopped ? "Stopped" : "Running")
        ("SendLoop", _send_loop_stopped ? "Stopped" : "Running")
        ("LocalDisconnectReason", detail::to_string(_local_disconnect_reason))
        ("RemoteDisconnectReason", detail::to_string(_remote_disconnect_reason))
        ("Status", status.to_string());

    // cancel fd only cancels those io uring operation not submitted to kernel
    // if tcp write operation got co_await response, it is already submitted to kernel
    // and will not be canceled
    co_await yyasio::cancel_fd(_scheduler, _conn_fd);
    trigger_send_loop();

    while (!_recv_loop_stopped || !_send_loop_stopped)
    {
        struct __kernel_timespec ts = { .tv_sec = 0, .tv_nsec = 100000000 }; // wait 100 ms
        co_await yyasio::timeout(_scheduler, &ts);
    }


    co_await io::close(_scheduler, _conn_fd);
    LOG_INFO(sLogger)
        ("Event", "ConnectionClosed")
        ("ConnFd", _conn_fd);

    status.on_everything_stopped();
}

void PeerConnection::send_message(const message::MessageBody& body)
{
    LOG_DEBUG(sLogger)
        ("Event", "ScheduleSendMessage")
        ("Peer", detail::sockaddr_to_str(_remote_addr))
        ("MsgType", body.index());

    message::MessageHeader header;
    header.magic = message::MSG_MAGIC;
    header.send_time_in_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());

    std::ostringstream os;
    message::pack(os, header);
    const std::streampos body_offset = os.tellp();
    message::pack(os, body);
    header.body_size = static_cast<std::uint32_t>(os.tellp() - body_offset);
    os.seekp(0);
    message::pack(os, header);
    assert(os.tellp() == body_offset);

    _message_to_send.push(std::move(os).str());
    trigger_send_loop();
}

yyasio::Task<bool> PeerConnection::read_n_bytes(void* buf, size_t bytes_cnt)
{
    while (bytes_cnt > 0)
    {
        // TODO: use ring buffer to reduce read io count
        int bytes_read = co_await yyasio::read(_scheduler, _conn_fd, buf, bytes_cnt);
        if (bytes_read <= 0)
        {
            co_return false;
        }
        if (static_cast<size_t>(bytes_read) > bytes_cnt)
        {
            // critical, buffer may be corrupted
            LOG_FATAL(sLogger)
                ("Event", "BytesReadExceedsBytesWant")
                ("BytesRead", bytes_read)
                ("BytesWant", bytes_cnt);
        }
        bytes_cnt -= bytes_read;
        buf = static_cast<char*>(buf) + bytes_read;
    }
    co_return true;
}

yyasio::Task<bool> PeerConnection::write_n_bytes(const void* buf, size_t bytes_cnt)
{
    // auto coro_id = co_await yyasio::current_coro_id();
    // LOG_DEBUG(sLogger)
    //     ("WriteBytesSubcoro", "Started")
    //     ("CoroId", coro_id)
    //     ("Addr", detail::sockaddr_to_str(_addr))
    //     ("BytesCnt", bytes_cnt);

    while (bytes_cnt > 0)
    {
        int bytes_written = co_await yyasio::send(_scheduler, _conn_fd, buf, bytes_cnt, MSG_NOSIGNAL);
        if (bytes_written <= 0)
        {
            co_return false;
        }
        bytes_cnt -= bytes_written;
        buf = static_cast<const char*>(buf) + bytes_written;
    }
    // LOG_DEBUG(sLogger)
    //     ("WriteBytesSubcoro", "Finished")
    //     ("CoroId", coro_id)
    //     ("Addr", detail::sockaddr_to_str(_addr))
    //     ("BytesCnt", bytes_cnt);
    co_return true;
}

// ============================================================================
// Node
// ============================================================================
void Node::run()
{
    LOG_INFO(sLogger)
        ("Event", "P2PNodeStart")
        ("NodeId", tool::hexlify(_node_id));

    if(!_peer_db.load())
    {
        LOG_FATAL(sLogger)
            ("Event", "PeerDBLoadFailed");
    }

    _accept_connections_task = accept_connections_loop();
    _heartbeat_task = heartbeat_loop();
    _peer_connect_task = peer_connect_loop();
    _cleanup_connections_task = cleanup_connections_loop();
    _request_address_task = request_address_loop();
    _store_peerdb_task = store_peerdb_loop();
    _send_message_task = send_message_loop();

    _accept_connections_task.detach();
    _peer_connect_task.detach();
    _heartbeat_task.detach();
    _cleanup_connections_task.detach();
    _request_address_task.detach();
    _store_peerdb_task.detach();
    _send_message_task.detach();
}

void Node::shutdown()
{
    do_shutdown().detach();
}

yyasio::Task<void> Node::do_shutdown() noexcept
{
    LOG_DEBUG(sLogger)
        ("Event", "ShutdownStarted");

    _status = STOPPING_NEW_CONNECTIONS;

    co_await yyasio::cancel_fd(_scheduler, _listen_fd);

    // wake up send message loop
    _message_ready_doorbell->set(0);

    LOG_DEBUG(sLogger)
        ("Event", "WaitForNewConnectionLoopStop");

    while (true)
    {
        bool new_connection_loop_finished =
            _accept_connections_task.is_finished() &&
            _peer_connect_task.is_finished() &&
            _request_address_task.is_finished() &&
            _send_message_task.is_finished();
        if (new_connection_loop_finished)
        {
            break;
        }
        struct __kernel_timespec ts = detail::shutdown_poll_interval();
        co_await yyasio::timeout(_scheduler, &ts);
    }
    LOG_DEBUG(sLogger)
        ("Event", "NewConnectionLoopStopped");

    LOG_DEBUG(sLogger)
        ("Event", "DisconnectAllConnections")
        ("ConnectedPeers", _connections.size());

    for (auto& conn : _connections)
    {
        if (conn->status() != PeerConnection::DEAD)
        {
            send_message(message::DisconnectMessage{ message::DisconnectMessage::DisconnectReason::NORMAL_SHUTDOWN}, conn.get());
            conn->disconnect(PeerConnection::NORMAL_SHUTDOWN);
        }
    }

    LOG_DEBUG(sLogger)
        ("Event", "WaitingForDisconnect");

    while (!_connections.empty())
    {
        struct __kernel_timespec ts = detail::shutdown_poll_interval();
        co_await yyasio::timeout(_scheduler, &ts);
    }

    LOG_DEBUG(sLogger)
        ("Event", "AllConnectionsDisconnected");

    LOG_DEBUG(sLogger)
        ("Event", "WaitingForConnectionLoopStop");

    _status = STOPPING_EXIST_CONNECTIONS;
    while (true)
    {
        bool connection_loop_finished =
            _heartbeat_task.is_finished() &&
            _cleanup_connections_task.is_finished() &&
            _store_peerdb_task.is_finished();
        if (connection_loop_finished)
        {
            break;
        }
        struct __kernel_timespec ts = detail::shutdown_poll_interval();
        co_await yyasio::timeout(_scheduler, &ts);
    }
    LOG_DEBUG(sLogger)
        ("Event", "ConnectionLoopStopped");

    _status = STOPPED;
}

yyasio::Task<void> Node::accept_connections_loop() noexcept
{
    auto coro_id = co_await yyasio::current_coro_id();
    LOG_DEBUG(sLogger)
        ("AcceptConnections", "Started")
        ("CoroId", coro_id);

    _listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (_listen_fd < 0)
    {
        std::cerr << "socket failed: " << strerror(errno) << "\n";
        std::terminate();
    }

    int opt = 1;
    if (setsockopt(_listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0)
    {
        std::cerr << "setsockopt failed: " << strerror(errno) << "\n";
        std::terminate();
    }

    sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(_config.p2p.listen_port);

    if (bind(_listen_fd, (sockaddr*)&addr, sizeof(addr)) < 0)
    {
        std::cerr << "bind failed: " << strerror(errno) << "\n";
        std::terminate();
    }

    if (listen(_listen_fd, SOMAXCONN) < 0)
    {
        std::cerr << "listen failed: " << strerror(errno) << "\n";
        std::terminate();
    }

    struct __kernel_timespec ts = { .tv_sec = 0, .tv_nsec = _config.p2p.accecpt_loop_wait_gap_in_ms * 1000000 };
    while (_status == RUNNING)
    {
        struct sockaddr_in addr{};
        socklen_t len = sizeof(addr);
        int conn_fd = co_await yyasio::accept(_scheduler, _listen_fd,
            reinterpret_cast<struct sockaddr*>(&addr), &len);

        if (conn_fd < 0)
        {
            LOG_ERROR(sLogger)("AcceptFailed", strerror(-conn_fd));
            continue;
        }

        LOG_INFO(sLogger)
            ("NewConnection", conn_fd)
            ("PeerAddr", detail::sockaddr_to_str(addr));

        setsockopt(conn_fd, SOL_SOCKET, SO_LINGER, &kLinger, sizeof(kLinger));

        auto conn = std::make_unique<PeerConnection>(conn_fd, this, PeerConnection::INBOUND, _scheduler);
        conn->run();
        _connections.emplace_back(std::move(conn));
        _inbound_connection_cnt++;

        if (_inbound_connection_cnt >= _config.p2p.maximum_inbound_connections)
        {
            LOG_WARNING(sLogger)
                ("Event", "MaximumInboundConnectionsReached")
                ("MaximumInboundConnections", _config.p2p.maximum_inbound_connections);
            auto& new_conn = _connections.back();
            send_message(message::DisconnectMessage{ message::DisconnectMessage::DisconnectReason::TOO_MANY_CONNECTIONS }, new_conn.get());
            new_conn->disconnect(PeerConnection::TOO_MANY_CONNECTIONS);
        }
        // CAUTION: do not move position of this sleep, otherwise will break
        // correct sequence when shutting down
        co_await yyasio::timeout(_scheduler, &ts);
    }
    co_await io::close(_scheduler, _listen_fd);
}

void Node::do_cleanup_connections() noexcept
{
    auto it = _connections.begin();
    for (; it != _connections.end();)
    {
        if ((*it)->status() != PeerConnection::DEAD)
        {
            it++;
            continue;
        }

        LOG_INFO(sLogger)
            ("Event", "ConnectionCleanedUp")
            ("Peer", detail::sockaddr_to_str((*it)->remote_addr()))
            ("Status", (*it)->status.to_string());

        if ((*it)->peer_registered())
        {
            _raft_node->unregister_peer((*it)->remote_id());
        }

        if ((*it)->direction() == PeerConnection::INBOUND)
        {
            _inbound_connection_cnt--;
        }
        else
        {
            _outbound_connection_cnt--;
        }

        // the peer has not identified itself, thus we can not determine who it is when updating peer database
        if ((*it)->peer_key().empty())
        {
            // outbound connection initializes peer key on connection establishment
            assert ((*it)->direction() == PeerConnection::INBOUND);
            it = _connections.erase(it);
            continue;
        }

        if ((*it)->remote_disconnect_reason() != message::DisconnectMessage::DisconnectReason::NONE)
        {
            // remote peer sent us a disconnect message
            switch ((*it)->remote_disconnect_reason())
            {
                case message::DisconnectMessage::DisconnectReason::NONE:
                    break;
                case message::DisconnectMessage::DisconnectReason::NETWORK_ID_MISMATCH:
                    _peer_db.on_peer_connect_fail((*it)->peer_key());
                    break;
                case message::DisconnectMessage::DisconnectReason::MESSAGE_INVALID:
                case message::DisconnectMessage::DisconnectReason::TOO_MANY_CONNECTIONS:
                    _peer_db.on_peer_disconnected((*it)->peer_key());
                    break;
                case message::DisconnectMessage::DisconnectReason::CONNECTION_DUPLICATE:
                case message::DisconnectMessage::DisconnectReason::NORMAL_SHUTDOWN:
                    break;
            }
            it = _connections.erase(it);
            continue;
        }

        assert((*it)->local_disconnect_reason() != PeerConnection::DisconnectReason::NONE);

        switch ((*it)->local_disconnect_reason())
        {
            case PeerConnection::DisconnectReason::NONE:
                break;

            case PeerConnection::DisconnectReason::UNKNOWN_REASON:
            case PeerConnection::DisconnectReason::MESSAGE_INVALID:
            case PeerConnection::DisconnectReason::HEARTBEAT_MISSED:
            case PeerConnection::DisconnectReason::TCP_DISCONNECTED:
            case PeerConnection::DisconnectReason::HANDSHAKE_TIMEOUT:
            case PeerConnection::DisconnectReason::TOO_MANY_CONNECTIONS:
                _peer_db.on_peer_disconnected((*it)->peer_key());
                break;

            case PeerConnection::DisconnectReason::NETWORK_ID_MISMATCH:
                _peer_db.on_peer_connect_fail((*it)->peer_key());
                break;

            case PeerConnection::DisconnectReason::DISCONNECT_MSG_RECEIVED:
            case PeerConnection::DisconnectReason::CONNECTION_DUPLICATE:
            case PeerConnection::DisconnectReason::NORMAL_SHUTDOWN:
                break;
        }

        it = _connections.erase(it);
    }
}

yyasio::Task<void> Node::cleanup_connections_loop() noexcept
{
    auto coro_id = co_await yyasio::current_coro_id();
    LOG_DEBUG(sLogger)
        ("ProcessConnections", "Started")
        ("CoroId", coro_id);

    struct __kernel_timespec ts = detail::interval_in_seconds(_config.p2p.connection_cleanup_interval_in_seconds);
    while (_status == RUNNING || _status == STOPPING_NEW_CONNECTIONS)
    {
        co_await yyasio::timeout(_scheduler, &ts);
        do_cleanup_connections();
    }
}

void Node::do_send_heartbeat() noexcept
{
    auto it = _connections.begin();
    for (; it != _connections.end(); it++)
    {
        if ((*it)->status() != PeerConnection::RUNNING)
        {
            continue;
        }

        if ((*it)->last_send_duration() < std::chrono::seconds(_config.p2p.heartbeat_idle_threshold_in_seconds))
        {
            continue;
        }

        send_message(message::HeartbeatMessage{}, it->get());
    }
}

yyasio::Task<void> Node::heartbeat_loop() noexcept
{
    auto coro_id = co_await yyasio::current_coro_id();
    LOG_DEBUG(sLogger)
        ("HeartbeatLoop", "Started")
        ("CoroId", coro_id);

    struct __kernel_timespec ts = detail::interval_in_seconds(_config.p2p.heartbeat_check_interval_in_seconds);
    while (_status == RUNNING || _status == STOPPING_NEW_CONNECTIONS)
    {
        co_await yyasio::timeout(_scheduler, &ts);
        do_send_heartbeat();
    }
}

yyasio::Task<int> Node::connect_one_peer(const PeerKey& peer_key) noexcept
{
    auto coro_id = co_await yyasio::current_coro_id();
    LOG_DEBUG(sLogger)
        ("ConnectPeer", "Started")
        ("CoroId", coro_id)
        ("Peer", peer_key.to_string());

    int conn_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (conn_fd < 0)
    {
        LOG_ERROR(sLogger)("CreateSocketFailed", strerror(errno));
        co_return conn_fd;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(peer_key.port);
    inet_pton(AF_INET, peer_key.ip.c_str(), &addr.sin_addr);

    _peer_db.on_peer_connect_attempted(peer_key);
    int ret = co_await yyasio::connect(_scheduler, conn_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    if (ret < 0)
    {
        _peer_db.on_peer_connect_fail(peer_key);
        LOG_ERROR(sLogger)("ConnectFailed", detail::sockaddr_to_str(addr));
        co_await io::close(_scheduler, conn_fd);
        co_return -1;
    }

    setsockopt(conn_fd, SOL_SOCKET, SO_LINGER, &kLinger, sizeof(kLinger));

    _peer_db.on_peer_connected(peer_key);
    co_return conn_fd;
}

yyasio::Task<void> Node::do_peer_connect() noexcept
{
    if (_outbound_connection_cnt >= _config.p2p.maximum_outbound_connections)
    {
        co_return;
    }

    std::vector<PeerKey> connected_peers;
    std::for_each(_connections.begin(), _connections.end(), [&](auto& conn) {
        connected_peers.emplace_back(conn->peer_key());
    });

    std::set<PeerKey> peers_from_peerdb;
    _peer_db.get_peers_to_connect(connected_peers, &peers_from_peerdb, _config.p2p.maximum_outbound_connections - _outbound_connection_cnt);

    // add once peers have higher priority
    std::vector<PeerKey> peers_to_connect;
    for (const auto& peer_key : _add_once_peers)
        peers_to_connect.emplace_back(peer_key);

    for (const auto& peer_key: peers_from_peerdb)
    {
        if (_add_once_peers.contains(peer_key))
            continue;
        peers_to_connect.emplace_back(peer_key);
    }

    _add_once_peers.clear();

    for (const auto& peer_key : peers_to_connect)
    {
        int conn_fd = co_await connect_one_peer(peer_key);
        if (conn_fd < 0)
        {
            continue;
        }
        auto conn = std::make_unique<PeerConnection>(conn_fd, this, PeerConnection::OUTBOUND, _scheduler);
        // for outbound connections, we can determine the peer key before handshake
        conn->set_peer_key(peer_key);
        conn->run();

        send_message(message::HelloMessage{
            config().p2p.network_id,
            node_id(),
            config().p2p.service_ip,
            config().p2p.listen_port
        }, conn.get());

        _connections.emplace_back(std::move(conn));
        _outbound_connection_cnt++;
        if (_outbound_connection_cnt >= _config.p2p.maximum_outbound_connections)
        {
            co_return;
        }
    }
}

yyasio::Task<void> Node::peer_connect_loop() noexcept
{
    auto coro_id = co_await yyasio::current_coro_id();
    LOG_DEBUG(sLogger)
        ("PeerConnectLoop", "Started")
        ("CoroId", coro_id);

    struct __kernel_timespec ts = detail::interval_in_seconds(_config.p2p.peer_connect_interval_in_seconds);
    while (_status == RUNNING)
    {
        co_await yyasio::timeout(_scheduler, &ts);

        co_await do_peer_connect();
    }
}

yyasio::Task<void> Node::request_address_loop() noexcept
{
    auto coro_id = co_await yyasio::current_coro_id();
    LOG_DEBUG(sLogger)
        ("RequestAddressLoop", "Started")
        ("CoroId", coro_id);

    struct __kernel_timespec ts = detail::interval_in_seconds(_config.p2p.address_request_interval_in_seconds);
    while (_status == RUNNING)
    {
        co_await yyasio::timeout(_scheduler, &ts);
        if (_outbound_connection_cnt >= _config.p2p.maximum_outbound_connections)
        {
            continue;
        }

        for (auto& conn: _connections)
        {
            if (conn->status() == PeerConnection::Status::RUNNING)
            {
                send_message(message::AddressRequestMessage{}, conn.get());
            }
        }
    }
}

yyasio::Task<void> Node::store_peerdb_loop() noexcept
{
    auto coro_id = co_await yyasio::current_coro_id();
    LOG_DEBUG(sLogger)
        ("StorePeerDBLoop", "Started")
        ("CoroId", coro_id);

    struct __kernel_timespec ts = detail::interval_in_seconds(_config.p2p.peer_db_store_interval_in_seconds);
    while (_status != STOPPED && _status != STOPPING_EXIST_CONNECTIONS)
    {
        co_await yyasio::timeout(_scheduler, &ts);
        co_await _peer_db.store();
    }
    co_await _peer_db.store();
}

void Node::do_send_message() noexcept
{
    auto messages = _raft_node->get_messages_to_send();
    for (auto& conn : _connections)
    {
        if (conn->status() == PeerConnection::Status::RUNNING)
        {
            auto iter = messages.find(conn->remote_id());
            if (iter == messages.end())
            {
                continue;
            }
            for (const auto& msg : iter->second)
            {
                send_message(msg, conn.get());
            }
            messages.erase(iter);
        }
    }

    for (const auto& [peer, msg_list] : messages)
    {
        LOG_WARNING(sLogger)
            ("Event", "MessageNotSentSinceConnectionLost")
            ("Peer", tool::hexlify(peer))
            ("MessageCount", msg_list.size());
    }
}

yyasio::Task<void> Node::send_message_loop() noexcept
{
    auto coro_id = co_await yyasio::current_coro_id();
    LOG_DEBUG(sLogger)
        ("BroadcastMessageLoop", "Started")
        ("CoroId", coro_id);

    while (_status == RUNNING)
    {
        co_await _message_ready_doorbell->wait();
        do_send_message();
    }
}

void Node::connect_to_peer(const std::string& node_ip, uint16_t port)
{
    PeerKey peer_key {node_ip, port};
    if (peer_key.empty())
    {
        LOG_ERROR(sLogger)
            ("ConnectToPeer", "InvalidPeerKey")
            ("Peer", peer_key.to_string());
        return;
    }
    _add_once_peers.insert(std::move(peer_key));
}

void Node::get_peers_to_advertise(std::vector<message::PeerAddress>* addresses, const PeerKey& exclude)
{
    addresses->clear();

    // refresh the cached candidate set only when it has aged out, so a burst of
    // address requests does not re-run scoring/sampling on every message
    auto now = std::chrono::steady_clock::now();
    auto interval = std::chrono::seconds(_config.p2p.peer_advertisement_refresh_interval_in_seconds);
    if (now - _peer_advertisement_last_refresh >= interval)
    {
        _peer_db.get_peers_to_advertise(&_peers_to_advertise, _config.p2p.max_peers_to_advertise);
        _peer_advertisement_last_refresh = now;
    }

    // the cache holds (ip, port); PeerAddress only carries an address, so just
    // replay the set into the output
    for (const auto& [ip, port] : _peers_to_advertise)
    {
        if (ip == exclude.ip && port == exclude.port)
        {
            continue;
        }
        addresses->emplace_back(ip, port);
    }
}

void Node::dump_status(NodeStatus* status) const
{
    status->node_id = tool::hexlify(_node_id);
    status->port = _config.p2p.listen_port;
    status->config = _config;
    status->status = detail::to_string(this->_status);

    // Connected peers
    for (const auto& conn : _connections)
    {
        NodeStatus::ConnectionStatus peer;
        peer.node_id = tool::hexlify(conn->remote_id());
        peer.status = conn->status.to_string();

        peer.local_ip = detail::sockaddr_to_str(conn->local_addr());
        peer.local_port = ntohs(conn->local_addr().sin_port);
        peer.remote_ip = detail::sockaddr_to_str(conn->remote_addr());
        peer.remote_port = ntohs(conn->remote_addr().sin_port);

        peer.service_ip = conn->peer_key().ip;
        peer.service_port = conn->peer_key().port;

        peer.last_recv_time = detail::steady_clock_to_system_clock(conn->last_recv_time());
        peer.last_send_time = detail::steady_clock_to_system_clock(conn->last_send_time());

        peer.is_inbound = (conn->direction() == PeerConnection::INBOUND);

        status->connections.push_back(std::move(peer));
    }
}

struct MessageBodyProcessor
{
public:
    explicit MessageBodyProcessor(Node* node, raft::Node* raft_node, PeerConnection* from):
        _node(node), _raft_node(raft_node), _from(from) {}

    using RetType = PeerConnection::DisconnectReason;
    RetType operator() (const message::HelloMessage& msg) const;
    RetType operator() (const message::HeartbeatMessage& msg) const;
    RetType operator() (const message::DisconnectMessage& msg) const;
    RetType operator() (const message::AddressRequestMessage& msg) const;
    RetType operator() (const message::AddressMessage& msg) const;
    RetType operator() (const message::RaftMessage& msg) const;
    RetType operator() (const message::TransactionMessage& msg) const;
    RetType operator() (const message::AcquireSegmentMessage& msg) const;
    RetType operator() (const message::SegmentMessage& msg) const;
    RetType operator() (const message::AcquireSegmentFileMessage& msg) const;
    RetType operator() (const message::SegmentFileDataMessage& msg) const;
    RetType operator() (const message::SegmentErrorMessage& msg) const;

private:
    Node* _node;
    raft::Node* _raft_node;
    PeerConnection* _from;
};

void Node::send_message(const message::MessageBody& msg, PeerConnection* conn)
{
    _peer_db.on_peer_msg_sent(conn->peer_key());
    conn->send_message(msg);
}

yyasio::Task<bool> Node::process_message(const message::Message& msg, PeerConnection* from)
{
    if (msg.header.magic != message::MSG_MAGIC)
    {
        LOG_ERROR(sLogger)
            ("Peer", detail::sockaddr_to_str(from->remote_addr()))
            ("InvalidMsgMagic", msg.header.magic)
            ("Expected", message::MSG_MAGIC);
        co_return false;
    }

    auto current_time_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());

    if (current_time_ms > msg.header.send_time_in_ms + _config.p2p.message_timeout_seconds * 1000)
    {
        LOG_ERROR(sLogger)
            ("Peer", detail::sockaddr_to_str(from->remote_addr()))
            ("MsgExpired", true)
            ("SendTimeMs", msg.header.send_time_in_ms)
            ("CurrentTimeMs", current_time_ms);
        co_return false;
    }

    auto reason = std::visit(MessageBodyProcessor(this, _raft_node, from), msg.body);

    if (reason != PeerConnection::NONE)
    {
        // the processor gives reason to disconnect from remote peer
        from->disconnect(reason);
    }
    else
    {
        _peer_db.on_peer_msg_received(from->peer_key());
    }
    co_return true;
}

MessageBodyProcessor::RetType MessageBodyProcessor::operator()(const message::HelloMessage& msg) const
{
    LOG_DEBUG(sLogger)
        ("ProcessHelloMessageFrom", detail::sockaddr_to_str(_from->remote_addr()))
        ("NodeId", tool::hexlify(msg.from))
        ("Ip", msg.ip)
        ("Port", msg.port);

    if (msg.network_id != _node->config().p2p.network_id)
    {
        LOG_WARNING(sLogger)
            ("Event", "GotHelloMessageOfDifferentNetworkId")
            ("Peer", detail::sockaddr_to_str(_from->remote_addr()))
            ("Expected", _node->config().p2p.network_id)
            ("Got", msg.network_id);
        _node->send_message(message::DisconnectMessage{message::DisconnectMessage::NETWORK_ID_MISMATCH}, _from);
        return PeerConnection::NETWORK_ID_MISMATCH;
    }

    if (_from->status() != PeerConnection::HANDSHAKING)
    {
        LOG_WARNING(sLogger)
            ("Event", "GotHelloMessageInNonHandshakingState")
            ("Peer", detail::sockaddr_to_str(_from->remote_addr()))
            ("State", _from->status.to_string());
        _node->send_message(message::DisconnectMessage{message::DisconnectMessage::MESSAGE_INVALID}, _from);
        return PeerConnection::MESSAGE_INVALID;
    }

    if (msg.ip != "0.0.0.0")
    {
        if (!detail::ip_is_valid(msg.ip))
        {
            LOG_WARNING(sLogger)
                ("Event", "InvalidIpInHelloMessage")
                ("Peer", detail::sockaddr_to_str(_from->remote_addr()))
                ("InvalidIp", msg.ip);
            _node->send_message(message::DisconnectMessage{message::DisconnectMessage::MESSAGE_INVALID}, _from);
            return PeerConnection::MESSAGE_INVALID;
        }
    }

    if (msg.port == 0)
    {
        LOG_WARNING(sLogger)
            ("Event", "InvalidPortInHelloMessage")
            ("Peer", detail::sockaddr_to_str(_from->remote_addr()))
            ("InvalidPort", msg.port);
        _node->send_message(message::DisconnectMessage{message::DisconnectMessage::MESSAGE_INVALID}, _from);
        return PeerConnection::MESSAGE_INVALID;
    }

    char ip_buf[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, &_from->remote_addr().sin_addr, ip_buf, sizeof(ip_buf));
    std::string network_ip(ip_buf);

    std::string serv_ip;
    uint16_t serv_port = msg.port;
    if (msg.ip == "0.0.0.0")
    { // peer service on any ip, use the endpoint ip as it's service ip
        serv_ip = network_ip;
    }
    else
    {
        serv_ip = msg.ip;
    }

    PeerKey peer_key_from_hello_msg(serv_ip, serv_port);
    if (_from->direction() == PeerConnection::OUTBOUND)
    {
        // For outbound connections, peer key is set right after connected
        // and the value is address we connected to
        // Remote peer introduces self as a different address either if:
        // 1. the remote peer is malicious
        // 2. the remote peer works behind a network gateway mapping external address to internal,
        //    and the peer's configuration only provides internal address(which is packed into
        //    HelloMessage)
        // case 2 is not supported now, so we regard all these cases as invalid
        if (peer_key_from_hello_msg != _from->peer_key())
        {
            LOG_WARNING(sLogger)
                ("Event", "OutboundConnectionPeerKeyMismatch")
                ("Peer", detail::sockaddr_to_str(_from->remote_addr()))
                ("Expected", _from->peer_key().to_string())
                ("Got", peer_key_from_hello_msg.to_string());
            _node->send_message(message::DisconnectMessage{message::DisconnectMessage::MESSAGE_INVALID}, _from);
            return PeerConnection::MESSAGE_INVALID;
        }
    }
    else
    {
        // For inbound connections, we got peer key from hello message
        if (serv_ip != network_ip)
        {
            // The peer introduces itself on address A, but the incoming connection is from address B (not 0.0.0.0)
            LOG_WARNING(sLogger)
                ("Event", "InboundConnectionPeerKeyMismatch")
                ("Peer", detail::sockaddr_to_str(_from->remote_addr()))
                ("Expected", network_ip)
                ("Got", serv_ip);
            _node->send_message(message::DisconnectMessage{message::DisconnectMessage::MESSAGE_INVALID}, _from);
            return PeerConnection::MESSAGE_INVALID;
        }

        _from->set_peer_key(peer_key_from_hello_msg);
    }

    _from->set_remote_id(msg.from);
    _node->_peer_db.on_peer_got_nodeid(_from->peer_key(), tool::hexlify(msg.from));

    PeerConnection* exist_connection = _node->get_connected_connection(msg.from);
    if (exist_connection)
    {
        LOG_WARNING(sLogger)
            ("Event", "GotHelloMessageFromAlreadyConnectedPeer")
            ("Peer", detail::sockaddr_to_str(_from->remote_addr()))
            ("NodeId", tool::hexlify(msg.from));

        bool res = detail::cmp_connection_to_same_peer(exist_connection, _from, _node->node_id());
        if (res) // disconnect exist connect
        {
            _node->send_message(message::DisconnectMessage{message::DisconnectMessage::CONNECTION_DUPLICATE}, exist_connection);
            exist_connection->disconnect(PeerConnection::CONNECTION_DUPLICATE);
        }
        else
        { // disconnect this new connection
            _node->send_message(message::DisconnectMessage{message::DisconnectMessage::CONNECTION_DUPLICATE}, _from);
            return PeerConnection::CONNECTION_DUPLICATE;
        }
    }

    _raft_node->register_peer(_from->remote_id());
    _from->mark_peer_registered();
    _node->_peer_db.on_peer_handshaked(_from->peer_key());


    if (_from->direction() == PeerConnection::INBOUND)
    {
        _node->send_message(message::HelloMessage{
            _node->config().p2p.network_id,
            _node->node_id(),
            _node->config().p2p.service_ip,
            _node->config().p2p.listen_port
        }, _from);

        // If this is inbound connection, we cannot get service ip/port
        // which is used as key to identify a peer, until we got
        // a success hello message. So this is the first time we know
        // who is connecting us.
        _node->_peer_db.on_peer_connected(_from->peer_key());
    }

    _from->status.on_received_hello_msg();
    return PeerConnection::DisconnectReason::NONE;
}

MessageBodyProcessor::RetType MessageBodyProcessor::operator()(const message::HeartbeatMessage&) const
{
    LOG_DEBUG(sLogger)
        ("ProcessHeartbeatMessageFrom", detail::sockaddr_to_str(_from->remote_addr()));
    return PeerConnection::DisconnectReason::NONE;
}

MessageBodyProcessor::RetType MessageBodyProcessor::operator()(const message::DisconnectMessage& msg) const
{
    LOG_DEBUG(sLogger)
        ("ProcessDisconnectMessageFrom", detail::sockaddr_to_str(_from->remote_addr()));
    _from->on_remote_disconnect(msg.reason);
    return PeerConnection::DisconnectReason::DISCONNECT_MSG_RECEIVED;
}

MessageBodyProcessor::RetType MessageBodyProcessor::operator()(const message::AddressRequestMessage&) const
{
    LOG_DEBUG(sLogger)
        ("ProcessAddressRequestMessageFrom", detail::sockaddr_to_str(_from->remote_addr()));

    message::AddressMessage addr_msg;
    _node->get_peers_to_advertise(&addr_msg.addresses, _from->peer_key());
    _node->send_message(addr_msg, _from);
    return PeerConnection::DisconnectReason::NONE;
}

MessageBodyProcessor::RetType MessageBodyProcessor::operator()(const message::AddressMessage& msg) const
{
    LOG_DEBUG(sLogger)
        ("ProcessAddressMessageFrom", detail::sockaddr_to_str(_from->remote_addr()));

    // validate all advertised peers
    for (const auto& addr: msg.addresses)
    {
        if (!detail::ip_is_valid(addr.ip) || addr.port == 0)
        {
            LOG_WARNING(sLogger)
                ("Event", "InvalidPeerAddressMessage")
                ("Peer", detail::sockaddr_to_str(_from->remote_addr()))
                ("Ip", addr.ip)
                ("Port", addr.port);
            _node->send_message(message::DisconnectMessage{message::DisconnectMessage::MESSAGE_INVALID}, _from);
            return PeerConnection::DisconnectReason::MESSAGE_INVALID;
        }
    }

    for (const auto& addr : msg.addresses)
    {
        _node->_peer_db.on_peer_advertised(
            {addr.ip, addr.port},
            tool::hexlify(_from->remote_id()));
    }
    return PeerConnection::DisconnectReason::NONE;
}

MessageBodyProcessor::RetType MessageBodyProcessor::operator()(const message::RaftMessage& msg) const
{
    LOG_DEBUG(sLogger)
        ("Event", "RaftMessage")
        ("From", detail::sockaddr_to_str(_from->remote_addr()))
        ("largest_applied_index", msg.applied_index)
        ("tx_to_fetch_size", msg.transactions_to_fetch.size())
        ("tx_to_advertise_size", msg.transactions_to_advertise.size());

    auto suc = _raft_node->on_raft_message_received(_from->remote_id(), msg);
    if (!suc)
        return PeerConnection::DisconnectReason::MESSAGE_INVALID;
    return PeerConnection::DisconnectReason::NONE;
}

MessageBodyProcessor::RetType MessageBodyProcessor::operator()(const message::TransactionMessage& msg) const
{
    LOG_DEBUG(sLogger)
        ("Event", "TransactionMessage")
        ("From", detail::sockaddr_to_str(_from->remote_addr()))
        ("Size", msg.transactions.size());

    auto suc = _raft_node->on_transaction_message_received(_from->remote_id(), msg);
    if (!suc)
        return PeerConnection::DisconnectReason::MESSAGE_INVALID;
    return PeerConnection::DisconnectReason::NONE;
}

MessageBodyProcessor::RetType MessageBodyProcessor::operator()(const message::AcquireSegmentMessage& msg) const
{
    LOG_DEBUG(sLogger)
        ("ProcessAcquireSnapshotMessageFrom", detail::sockaddr_to_str(_from->remote_addr()));
    auto suc = _raft_node->on_acquire_segment_message_received(_from->remote_id(), msg);
    if (!suc)
        return PeerConnection::DisconnectReason::MESSAGE_INVALID;
    return PeerConnection::DisconnectReason::NONE;
}

MessageBodyProcessor::RetType MessageBodyProcessor::operator()(const message::SegmentMessage& msg) const
{
    LOG_DEBUG(sLogger)
        ("ProcessSnapshotMessageFrom", detail::sockaddr_to_str(_from->remote_addr()));
    auto suc = _raft_node->on_segment_message_received(_from->remote_id(), msg);
    if (!suc)
    {
        LOG_WARNING(sLogger)
            ("Event", "InvalidSnapshotMessage")
            ("Peer", detail::sockaddr_to_str(_from->remote_addr()));
    }
    return PeerConnection::DisconnectReason::NONE;
}

MessageBodyProcessor::RetType MessageBodyProcessor::operator()(const message::AcquireSegmentFileMessage& msg) const
{
    LOG_DEBUG(sLogger)
        ("ProcessAcquireSnapshotFileMessageFrom", detail::sockaddr_to_str(_from->remote_addr()));
    auto suc = _raft_node->on_acquire_segment_file_message_received(_from->remote_id(), msg);
    if (!suc)
        return PeerConnection::DisconnectReason::MESSAGE_INVALID;
    return PeerConnection::DisconnectReason::NONE;
}

MessageBodyProcessor::RetType MessageBodyProcessor::operator()(const message::SegmentFileDataMessage& msg) const
{
    LOG_DEBUG(sLogger)
        ("ProcessSnapshotFileDataMessageFrom", detail::sockaddr_to_str(_from->remote_addr()));
    auto suc = _raft_node->on_segment_file_data_message_received(_from->remote_id(), msg);
    if (!suc)
        return PeerConnection::DisconnectReason::MESSAGE_INVALID;
    return PeerConnection::DisconnectReason::NONE;
}

MessageBodyProcessor::RetType MessageBodyProcessor::operator()(const message::SegmentErrorMessage& msg) const
{
    LOG_DEBUG(sLogger)
        ("ProcessSnapshotErrorMessageFrom", detail::sockaddr_to_str(_from->remote_addr()));
    _raft_node->on_segment_error_message_received(_from->remote_id(), msg);
    return PeerConnection::DisconnectReason::NONE;
}

// return packed message headed with message header and tailed with signature
std::string Node::pack_and_sign_message(const message::MessageBody& body)
{
    // TODO: serialize header (with empty signature), sign with _privkey, set msg.header.signature
    message::MessageHeader header;
    header.magic = message::MSG_MAGIC;
    header.send_time_in_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());

    std::ostringstream body_stream;
    message::pack(body_stream, body);
    auto body_str = body_stream.str();

    auto body_size = body_str.size();
    if (body_size > message::MAX_MSG_SIZE)
    {
        LOG_FATAL(sLogger)("InvalidBodySize", body_size)("MaxMsgSize", message::MAX_MSG_SIZE);
        std::terminate();
    }
    header.body_size = body_size;

    std::ostringstream header_stream;
    message::pack(header_stream, header);
    auto header_str = header_stream.str();

    std::string payload = header_str + body_str;
    auto signature = encryption::ecdsa_sign(*_privkey, encryption::sha256(payload));
    std::ostringstream signature_stream;
    message::pack(signature_stream, signature);
    return payload + signature_stream.str();
}

} // namespace p2p

} // namespace yyraft
