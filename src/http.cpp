#include <limits>
#include <string>
#include "http.h"
#include "io.h"
#include "log.h"

static auto sLogger = yyraft::log::get_logger("http");

namespace yyraft
{

namespace http
{

namespace detail
{

inline std::string to_lower(std::string_view sv) {
    std::string res;
    res.reserve(sv.size());
    for (unsigned char c : sv) {
        res += static_cast<char>(std::tolower(c));
    }
    return res;
}

inline std::uint64_t system_clock_to_epoch(const std::chrono::system_clock::time_point& tp)
{
    return std::chrono::duration_cast<std::chrono::seconds>(tp.time_since_epoch()).count();
}

}

yyasio::Task<void> SimpleHttpServer::accept_loop()
{
    _listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (_listen_fd < 0)
    {
        LOG_FATAL(sLogger)
            ("CreateHttpSocketFail", strerror(errno));
        std::terminate();
    }

    // a stale socket file from a previous run is not an error, and neither is its removal
    // failing: bind() below is what reports an unusable path
    const std::string sock_path = _config.http.sock_file;
    co_await io::unlink(_scheduler, AT_FDCWD, sock_path);

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, _config.http.sock_file.c_str(), sizeof(addr.sun_path) - 1);

    if (bind(_listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0)
    {
        LOG_FATAL(sLogger)
            ("BindHttpFail", strerror(errno));
    }

    if (::listen(_listen_fd, SOMAXCONN) < 0)
    {
        LOG_FATAL(sLogger)
            ("ListenHttpFail", strerror(errno));
    }

    while (!_stopping)
    {
        sockaddr_un client_addr{};
        socklen_t len = sizeof(client_addr);
        int conn_fd = co_await yyasio::accept(_scheduler, _listen_fd,
            reinterpret_cast<sockaddr*>(&client_addr), &len);

        if (conn_fd >= 0)
        {
            if (_stopping)
            {
                // a connection raced with stop(): there is no loop iteration left to
                // serve it, so drop it instead of leaking the fd
                co_await io::close(_scheduler, conn_fd);
                break;
            }
            handle_connection(conn_fd).detach();
            continue;
        }

        if (_stopping)
            break; // the accept was cancelled by do_stop(), this error is our own

        LOG_ERROR(sLogger)
            ("AcceptHttpFail", conn_fd);
    }

    // nothing is in flight on the listen fd any more: the accept either completed or
    // was cancelled, and the loop only gets here after having seen that result
    co_await io::close(_scheduler, _listen_fd);
    _listen_fd = -1;
    // keeping the path around would only hand clients a connection refused on a file
    // that nothing listens on any more
    co_await io::unlink(_scheduler, AT_FDCWD, sock_path);

    LOG_INFO(sLogger)
        ("Event", "HttpServerStopped");
}

yyasio::Task<void> SimpleHttpServer::do_stop()
{
    if (_listen_fd < 0)
        co_return; // run() never got as far as creating the socket

    // the loop is normally parked in accept(), and cancelling the fd is what turns
    // that wait into a completion so it can observe the flag. an accept that
    // completes on its own wakes it up just as well.
    co_await yyasio::cancel_fd(_scheduler, _listen_fd);

    // the accept loop is the one that closes the fd and removes the socket file, so
    // stopped() must not turn true before it really left
    while (!_accept_task.is_finished())
    {
        struct __kernel_timespec ts = { .tv_sec = 0, .tv_nsec = 100000 }; // wait 100 ms
        co_await yyasio::timeout(_scheduler, &ts);
    }

    // a handler still running holds this object: the caller frees the server as soon as stopped()
    // turns true, and a handler resumed after that would read a freed scheduler. the wait is
    // bounded because a client that never finishes its request parks the handler in a read, and
    // this object can report that but cannot cancel what it does not own -- stopped() stays false
    // in that case, and still turns true by itself once the count does reach zero
    constexpr std::size_t kInflightWaitBudgetMs = 5000;
    for (std::size_t waited = 0; _inflight_connections != 0; waited += 100)
    {
        if (waited >= kInflightWaitBudgetMs)
        {
            LOG_ERROR(sLogger)
                ("Reason", "HttpStopInflightTimeout")
                ("InflightConnections", _inflight_connections);
            co_return;
        }
        struct __kernel_timespec ts = { .tv_sec = 0, .tv_nsec = 100000000 }; // wait 100 ms
        co_await yyasio::timeout(_scheduler, &ts);
    }
}

// TODO: handle malicious http request
yyasio::Task<bool> SimpleHttpServer::get_http_request_body(int conn_fd, std::string* method,
    std::string* uri, std::string* body, std::string* pending, bool* keep_alive)
{
    // a keep-alive connection may already hold the start of the next request, so the buffered
    // bytes are searched for the header delimiter first and read() only runs when it is missing
    auto delim = pending->find("\r\n\r\n");
    while (delim == std::string::npos)
    {
        // this is enough for header
        char chunk[8192];
        int n = co_await yyasio::read(_scheduler, conn_fd, chunk, sizeof chunk);
        if (n <= 0)
        {
            LOG_DEBUG(sLogger)
                ("ReadHttpBodyFail", n);
            co_return false;
        }
        pending->append(chunk, static_cast<std::size_t>(n));
        if (pending->size() > 64 * 1024)
        {
            // header is too large, give up
            LOG_ERROR(sLogger)
                ("CannotFindHeaderDelimiter", pending->size());
            co_return false;
        }
        delim = pending->find("\r\n\r\n");
    }

    std::string header;
    header.assign(pending->begin(), pending->begin() + delim + 2);

    std::size_t pos = 0;
    std::string version;
    std::map<std::string, std::string> header_values;
    for (; pos < header.size();)
    {
        size_t line_end = header.find("\r\n", pos);
        if (line_end == std::string::npos) break;
        std::string line = header.substr(pos, line_end - pos);
        if (pos == 0)
        {
            // first line is request line
            size_t sp1 = line.find(' ');
            size_t sp2 = line.find(' ', sp1 + 1);
            *method = line.substr(0, sp1);
            *uri = line.substr(sp1 + 1, sp2 - sp1 - 1);
            version = line.substr(sp2 + 1);

            pos = line_end + 2;
            continue;
        }

        auto pos2 = line.find(':');
        if (pos2 == std::string::npos)
        {
            LOG_ERROR(sLogger)
                ("InvalidHttpHeaderLine", line);
            co_return false;
        }

        std::string key = line.substr(0, pos2);
        std::string val = line.substr(pos2 + 1);
        header_values[detail::to_lower(key)] = val;
        pos = line_end + 2;
    }

    // HTTP/1.1 keeps the connection open unless the client says otherwise. a client that sends
    // "close" reads until EOF, so a server that keeps it open leaves that client waiting for a
    // timeout -- and HTTP/1.0 has to ask for the opposite explicitly
    const std::string connection = header_values.contains("connection")
        ? detail::to_lower(header_values["connection"]) : std::string();
    if (connection.find("close") != std::string::npos)
        *keep_alive = false;
    else if (connection.find("keep-alive") != std::string::npos)
        *keep_alive = true;
    else
        *keep_alive = version != "HTTP/1.0";

    // if content_length is not set, regard as 0
    size_t content_length = 0;
    if (header_values.contains("content-length"))
    {
        content_length = std::stoul(header_values["content-length"]);
    }

    if (content_length > 32 * 1024)
    {// in our case, body size should not be greater than 32k
        LOG_ERROR(sLogger)
            ("Reason", "ContentLengthExceedsLimit")
            ("ContentLength", content_length);
        co_return false;
    }

    // the body may already be partly buffered: grow to the declared length, then read the rest.
    // body_start is sampled before the resize for the same reason as before -- resize moves the
    // contents, so an offset taken afterwards points at zeros
    const std::size_t body_start = delim + 4;
    if (pending->size() - body_start < content_length)
    {
        const std::size_t have = pending->size() - body_start;
        pending->resize(body_start + content_length);

        std::size_t got = have;
        while (got < content_length)
        {
            // a single read may deliver fewer bytes than requested
            int n = co_await yyasio::read(_scheduler, conn_fd, pending->data() + body_start + got,
                content_length - got);
            if (n <= 0)
            {
                LOG_ERROR(sLogger)
                    ("Reason", "ReadBodyFailed")
                    ("Read", n)
                    ("Remaining", content_length - got);
                co_return false;
            }
            got += static_cast<std::size_t>(n);
        }
    }

    body->assign(pending->data() + body_start, content_length);
    // bytes past this request belong to the next one on the same connection
    pending->erase(0, body_start + content_length);
    co_return true;
}

yyasio::Task<bool> SimpleHttpServer::send_http_response_body(int conn_fd, const std::string& response_body, bool keep_alive)
{
    std::string response = "HTTP/1.1 200 OK\r\n"
         "Content-Type: application/json\r\n"
         "Content-Length: " + std::to_string(response_body.size()) + "\r\n"
         "Connection: " + (keep_alive ? "keep-alive" : "close") + "\r\n"
         "\r\n" + response_body;

    size_t total_written = 0;
    while (total_written < response.size())
    {
        int n = co_await yyasio::send(_scheduler, conn_fd,
            response.data() + total_written, response.size() - total_written, MSG_NOSIGNAL);
        if (n <= 0) break;
        total_written += n;
    }
    co_return total_written == response.size();
}

yyasio::Task<void> SimpleHttpServer::handle_connection(int conn_fd)
{
    // the body reads this server -- its scheduler and handler table -- until it returns, so the
    // server must not be freed before then. counting around the await, instead of inside the body,
    // makes every early return in it count as well
    ++_inflight_connections;
    co_await handle_connection_body(conn_fd);
    --_inflight_connections;
}

yyasio::Task<void> SimpleHttpServer::handle_connection_body(int conn_fd)
{
    // one connection may carry many requests: a client that keeps it open pays connect/accept/close
    // once instead of once per request, which is where most of the per-op syscall cost sat
    std::string pending;
    while (!_stopping)
    {
        std::string method, uri, body;
        bool keep_alive = true;
        bool suc = co_await get_http_request_body(conn_fd, &method, &uri, &body, &pending, &keep_alive);
        if (!suc)
            break; // the peer closed, or the request was broken beyond repair

        LOG_DEBUG(sLogger)
            ("Event", "GotHttpRequest")
            ("Method", method)
            ("URI", uri)
            ("Body", body);

        auto iter = _json_handlers.find(std::make_tuple(method, uri));
        if (iter == _json_handlers.end())
        {
            // Better return http code 404
            LOG_ERROR(sLogger)
                ("Reason", "HTTPRequestHandlerNotFound")
                ("Method", method)
                ("URI", uri);
            break;
        }

        // the body is the request: a handler that takes fields reads them from here. an empty body
        // (the status GET) is an empty object, and a body that does not parse as JSON is refused
        // rather than handed over half-read
        nlohmann::json request = nlohmann::json::object();
        if (!body.empty())
        {
            request = nlohmann::json::parse(body, nullptr, false);
            if (request.is_discarded())
            {
                LOG_ERROR(sLogger)
                    ("Reason", "HTTPRequestBodyNotJson")
                    ("Body", body);
                break;
            }
        }

        nlohmann::json response;
        // the handler is copied out of the map: it is invoked as a coroutine and may suspend,
        // so its captures (this pointers and the like) have to outlive the call
        json_http_handler handler = iter->second;
        co_await handler(request, response);
        const auto resp_str = response.dump();
        suc = co_await send_http_response_body(conn_fd, resp_str, keep_alive);
        if (!suc || !keep_alive)
            break;
    }
    co_await io::close(_scheduler, conn_fd);
}

namespace handlers
{
yyasio::Task<void> P2PStatusHandler::operator()(const nlohmann::json&, nlohmann::json& response) const
{
    p2p::NodeStatus status;
    _node->dump_status(&status);

    nlohmann::json data;
    response["status"] = "ok";
    data["node_id"] = status.node_id;
    data["port"] = status.port;
    data["status"] = status.status;

    nlohmann::json connections = nlohmann::json::array();
    for (const auto& conn : status.connections)
    {
        nlohmann::json conn_json;
        conn_json["node_id"] = conn.node_id;
        conn_json["status"] = conn.status;
        conn_json["local_ip"] = conn.local_ip;
        conn_json["local_port"] = conn.local_port;
        conn_json["remote_ip"] = conn.remote_ip;
        conn_json["remote_port"] = conn.remote_port;
        conn_json["service_ip"] = conn.service_ip;
        conn_json["service_port"] = conn.service_port;
        conn_json["last_recv_time"] = detail::system_clock_to_epoch(conn.last_recv_time);
        conn_json["last_send_time"] = detail::system_clock_to_epoch(conn.last_send_time);
        conn_json["is_inbound"] = conn.is_inbound;
        connections.push_back(conn_json);
    }
    data["connections"] = connections;

    // keep this list in sync with struct Config (src/config.h) and in the same order,
    // so a new field is obviously missing rather than silently absent
    nlohmann::json config;
    config["http.enabled"] = status.config.http.enabled;
    config["http.sock_file"] = status.config.http.sock_file;
    config["p2p.network_id"] = status.config.p2p.network_id;
    config["p2p.service_ip"] = status.config.p2p.service_ip;
    config["p2p.peer_db_file"] = status.config.p2p.peer_db_file;
    config["p2p.listen_port"] = status.config.p2p.listen_port;
    config["p2p.seckey_file"] = status.config.p2p.seckey_file;
    config["p2p.connection_inactive_threshold_in_seconds"] = status.config.p2p.connection_inactive_threshold_in_seconds;
    config["p2p.accecpt_loop_wait_gap_in_ms"] = status.config.p2p.accecpt_loop_wait_gap_in_ms;
    config["p2p.maximum_outbound_connections"] = status.config.p2p.maximum_outbound_connections;
    config["p2p.maximum_inbound_connections"] = status.config.p2p.maximum_inbound_connections;
    config["p2p.heartbeat_check_interval_in_seconds"] = status.config.p2p.heartbeat_check_interval_in_seconds;
    config["p2p.heartbeat_idle_threshold_in_seconds"] = status.config.p2p.heartbeat_idle_threshold_in_seconds;
    config["p2p.connection_cleanup_interval_in_seconds"] = status.config.p2p.connection_cleanup_interval_in_seconds;
    config["p2p.peer_connect_interval_in_seconds"] = status.config.p2p.peer_connect_interval_in_seconds;
    config["p2p.address_request_interval_in_seconds"] = status.config.p2p.address_request_interval_in_seconds;
    config["p2p.peer_db_store_interval_in_seconds"] = status.config.p2p.peer_db_store_interval_in_seconds;
    config["p2p.peer_advertisement_refresh_interval_in_seconds"] = status.config.p2p.peer_advertisement_refresh_interval_in_seconds;
    config["p2p.max_peers_to_advertise"] = status.config.p2p.max_peers_to_advertise;
    config["p2p.message_timeout_seconds"] = status.config.p2p.message_timeout_seconds;
    config["p2p.connect_peer_max_retries"] = status.config.p2p.connect_peer_max_retries;
    data["config"] = config;

    response["data"] = data;
    co_return;
}

namespace
{

/// parse a 66 character hex string into a compressed public key: a short or non-hex string is a
/// request the caller has to fix, so it is rejected instead of being filled in part way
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

nlohmann::json file_desc_to_json(const message::FileDesc& file)
{
    nlohmann::json one;
    one["file_name"] = file.file_name;
    one["is_directory"] = file.is_directory;
    one["crc32"] = file.crc32;
    one["file_size"] = file.file_size;
    return one;
}

/// the journal answers kIndexNotExist -- the largest uint64 -- for "no such index", which is what
/// an empty file or an empty set reports. Carrying that number into the report would read as a real
/// index, so it goes out as null instead.
nlohmann::json index_to_json(std::uint64_t index)
{
    if (index == raft::JournalFile::kIndexNotExist)
        return nullptr;
    return index;
}

nlohmann::json journal_file_to_json(const raft::JournalFileStatus& file)
{
    nlohmann::json one;
    one["file_name"] = file.file_name;
    one["first_index"] = index_to_json(file.first_index);
    one["last_index"] = index_to_json(file.last_index);

    // the header as the file carries it, field for field
    one["header"]["magic"] = file.header.magic;
    one["header"]["version"] = file.header.version;
    one["header"]["tx_capacity"] = file.header.tx_capacity;
    return one;
}

nlohmann::json journal_to_json(const raft::JournalFileSetStatus& journal)
{
    nlohmann::json one;
    // with loaded == false the set is not open, so the window below is 0 and means nothing
    one["loaded"] = journal.loaded;
    one["first_index"] = index_to_json(journal.first_index);
    one["last_index"] = index_to_json(journal.last_index);
    one["pin_cnt"] = journal.pin_cnt;

    nlohmann::json files = nlohmann::json::array();
    for (const auto& file : journal.files)
        files.push_back(journal_file_to_json(file));
    one["files"] = files;
    return one;
}

nlohmann::json heartbeat_to_json(const raft::RaftStatus::LeaderHeartbeatStatus& heartbeat)
{
    nlohmann::json one;
    one["index"] = heartbeat.index;
    one["timestamp"] = heartbeat.timestamp;
    one["random"] = heartbeat.random;
    one["signer"] = heartbeat.signer;
    return one;
}

nlohmann::json peer_to_json(const raft::RaftStatus::PeerStatus_& peer)
{
    nlohmann::json one;
    one["node_id"] = peer.node_id;
    one["last_receive_timestamp"] = peer.last_receive_timestamp;
    one["last_send_timestamp"] = peer.last_send_timestamp;
    one["last_segment_acquire_timestamp"] = peer.last_segment_acquire_timestamp;
    one["applied_index"] = peer.applied_index;
    one["largest_segment_index"] = peer.largest_segment_index;
    one["smallest_segment_index"] = peer.smallest_segment_index;
    one["segment_they_want"] = peer.segment_they_want;
    one["segment_we_advertised"] = peer.segment_we_advertised;
    one["leader_hb_they_advertised"] = heartbeat_to_json(peer.leader_hb_they_advertised);
    one["leader_hb_we_advertised"] = heartbeat_to_json(peer.leader_hb_we_advertised);

    // the collections are answered as their element counts
    one["tx_they_advertised"] = peer.tx_they_advertised;
    one["tx_they_newly_advertised"] = peer.tx_they_newly_advertised;
    one["tx_they_want"] = peer.tx_they_want;
    one["segment_data_they_want"] = peer.segment_data_they_want;
    return one;
}

nlohmann::json peers_to_json(const std::vector<raft::RaftStatus::PeerStatus_>& peers)
{
    nlohmann::json list = nlohmann::json::array();
    for (const auto& peer : peers)
        list.push_back(peer_to_json(peer));
    return list;
}

nlohmann::json segments_to_json(const raft::SegmentStatus& segments)
{
    nlohmann::json one;
    one["segment_gap"] = segments.segment_gap;
    one["preserve_count"] = segments.preserve_count;
    one["preserve_seconds"] = segments.preserve_seconds;

    nlohmann::json list = nlohmann::json::array();
    for (const auto& segment : segments.segments)
    {
        nlohmann::json item;
        item["index"] = segment.index;
        item["pin_cnt"] = segment.pin_cnt;
        item["reserve_until"] = segment.reserve_until;

        nlohmann::json files = nlohmann::json::array();
        for (const auto& file : segment.snapshot_files)
            files.push_back(file_desc_to_json(file));
        item["snapshot_files"] = files;
        item["journal"] = journal_to_json(segment.journal);

        list.push_back(item);
    }
    one["segments"] = list;
    return one;
}

nlohmann::json state_to_json(const raft::StateMachineStatus& state)
{
    nlohmann::json one;
    one["initialized"] = state.initialized;
    one["index"] = state.index;
    one["leader"] = state.leader;
    one["witnesses"] = state.witnesses;
    one["nonces"] = state.nonces;
    return one;
}

nlohmann::json unapplied_to_json(const raft::UnappliedStatus& unapplied)
{
    nlohmann::json one;
    one["journal"] = journal_to_json(unapplied.journal);
    return one;
}

nlohmann::json cache_to_json(const raft::TransactionCacheStatus& cache)
{
    nlohmann::json one;
    one["size"] = cache.size;
    one["pending_signatures"] = cache.pending_signatures;
    one["peer_known_signatures"] = cache.peer_known_signatures;
    one["smallest_index"] = index_to_json(cache.smallest_index);
    one["largest_index"] = index_to_json(cache.largest_index);
    return one;
}

nlohmann::json fetching_db_to_json(const raft::RaftStatus::FetchingDBStatus& fetching_db)
{
    nlohmann::json one;
    one["inflight_count"] = fetching_db.inflight_count;
    one["dangling_count"] = fetching_db.dangling_count;

    nlohmann::json items = nlohmann::json::array();
    for (const auto& entry : fetching_db.items)
    {
        nlohmann::json item;
        item["index"] = entry.index;
        item["tx_id"] = entry.tx_id;
        item["peer"] = entry.peer;
        item["emit_at"] = entry.emit_at;
        item["backup_peer_count"] = entry.backup_peer_count;
        items.push_back(std::move(item));
    }
    one["items"] = std::move(items);

    nlohmann::json peers = nlohmann::json::array();
    for (const auto& entry : fetching_db.peers)
    {
        nlohmann::json peer;
        peer["node_id"] = entry.node_id;
        peer["inflight_count"] = entry.inflight_count;
        peers.push_back(std::move(peer));
    }
    one["peers"] = std::move(peers);

    return one;
}

} // namespace

yyasio::Task<void> RaftStatusHandler::operator()(const nlohmann::json&, nlohmann::json& response) const
{
    raft::RaftStatus status;
    _node->dump_status(&status);

    nlohmann::json data;
    response["status"] = "ok";

    data["node_id"] = status.node_id;
    data["pubkey"] = status.pubkey;
    data["leader_hb"] = heartbeat_to_json(status.leader_hb);

    nlohmann::json blacklist = nlohmann::json::array();
    for (const auto& entry : status.segment_blacklist)
    {
        nlohmann::json item;
        item["node_id"] = entry.node_id;
        item["index"] = entry.index;
        blacklist.push_back(item);
    }
    data["segment_blacklist"] = blacklist;

    data["peers"] = peers_to_json(status.peers);
    data["fetching_db"] = fetching_db_to_json(status.fetching_db);
    data["segments"] = segments_to_json(status.segments);
    data["unapplied"] = unapplied_to_json(status.unapplied);
    data["cache"] = cache_to_json(status.cache);
    data["state"] = state_to_json(status.state);

    // the benchmark counters, flat on purpose: a run reads them twice and subtracts, so the
    // numbers that matter are the differences rather than these totals
    nlohmann::json counters;
    counters["tx_msgs_sent"] = status.counters.tx_msgs_sent;
    counters["tx_payloads_sent"] = status.counters.tx_payloads_sent;
    counters["raft_msgs_sent"] = status.counters.raft_msgs_sent;
    counters["tx_msgs_received"] = status.counters.tx_msgs_received;
    counters["sigs_received"] = status.counters.sigs_received;
    counters["feed_rounds"] = status.counters.feed_rounds;
    counters["apply_rounds"] = status.counters.apply_rounds;
    counters["apply_skips"] = status.counters.apply_skips;
    counters["committed"] = status.counters.committed;
    data["counters"] = counters;

    response["data"] = data;
    co_return;
}

yyasio::Task<void> GetTxHandler::operator()(const nlohmann::json& request, nlohmann::json& response) const
{
    if (!request.is_object()
        || !request.contains("index") || !request["index"].is_number_unsigned())
    {
        response["status"] = "error";
        response["message"] = "index (unsigned) is required";
        co_return;
    }

    const std::uint64_t index = request["index"].get<std::uint64_t>();

    message::Transaction tx;
    auto got = co_await _node->get_transaction(index, &tx);
    if (!got.ok())
    {
        response["status"] = "error";
        // NotFound is the ordinary answer for an index this node does not hold: past what it has
        // synced, or already dropped by a segment snapshot
        response["message"] = "no transaction at this index";
        response["code"] = static_cast<std::uint32_t>(got.code());
        co_return;
    }

    response["status"] = "ok";
    response["data"]["index"] = index;
    // one form serves both readers: tx_to_str is what the node logs and what this answer carries
    response["data"]["tx"] = tool::tx_to_str(tx);
    co_return;
}

yyasio::Task<void> SubmitOpHandler::operator()(const nlohmann::json& request, nlohmann::json& response) const
{
    // every field has to be there and of the type the transaction takes: a missing or mis-typed one
    // is a request the caller has to fix, not something to guess a default for
    if (!request.is_object()
        || !request.contains("nonce") || !request["nonce"].is_number_unsigned()
        || !request.contains("expire_index") || !request["expire_index"].is_number_unsigned()
        || !request.contains("encoded") || !request["encoded"].is_string())
    {
        response["status"] = "error";
        response["message"] = "nonce (unsigned), expire_index (unsigned) and encoded (string) are required";
        co_return;
    }

    const std::uint64_t nonce = request["nonce"].get<std::uint64_t>();
    if (nonce > std::numeric_limits<std::uint32_t>::max())
    {
        response["status"] = "error";
        response["message"] = "nonce does not fit in 32 bits";
        co_return;
    }

    const std::uint64_t expire_index = request["expire_index"].get<std::uint64_t>();
    const std::string encoded = request["encoded"].get<std::string>();

    auto submitted = co_await _node->submit_user_op(
        static_cast<std::uint32_t>(nonce), encoded, expire_index);
    if (!submitted.ok())
    {
        response["status"] = "error";
        response["message"] = "node refused the operation";
        response["code"] = static_cast<std::uint32_t>(submitted.code());
        co_return;
    }

    response["status"] = "ok";
    response["data"]["index"] = (*submitted).index;
    response["data"]["tx_id"] = tool::hexlify((*submitted).tx_id);
    response["data"]["op_index"] = (*submitted).op_index;
    co_return;
}

yyasio::Task<void> SwitchLeaderHandler::operator()(const nlohmann::json& request, nlohmann::json& response) const
{
    encryption::pubkey_t new_leader {};
    if (!request.is_object() || !request.contains("pubkey") || !request["pubkey"].is_string()
        || !parse_pubkey_hex(request["pubkey"].get<std::string>(), &new_leader))
    {
        response["status"] = "error";
        response["message"] = "pubkey (66 hex characters) is required";
        co_return;
    }

    auto switched = co_await _node->switch_leader(new_leader);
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
}

yyasio::Task<void> ShutdownHandler::operator()(const nlohmann::json&, nlohmann::json& response) const
{
    _node->shutdown();
    response["status"] = "ok";
    co_return;
}
} // namespace handlers

} // namespace http

} // namespace yyraft
