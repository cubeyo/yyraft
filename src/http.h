#pragma once

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "config.h"
#include "yyasio.h"
#include "nlohmann/json.hpp"

#include "p2p.h"

namespace yyraft
{

namespace http
{

// handlers are coroutines: the request is handled on the scheduler thread and a
// handler that has to wait (e.g. for a raft submission) suspends instead of blocking it
using json_http_handler = std::function<yyasio::Task<void>(const nlohmann::json&, nlohmann::json&)>;

namespace handlers
{
// handle requests for p2p module
struct P2PStatusHandler
{
    P2PStatusHandler(const p2p::Node * node): _node(node) {}

    yyasio::Task<void> operator()(const nlohmann::json& request, nlohmann::json& response) const;
    const p2p::Node * const _node = nullptr;
};

// handle requests for raft module
struct RaftStatusHandler
{
    RaftStatusHandler(const raft::Node * node): _node(node) {}

    yyasio::Task<void> operator()(const nlohmann::json& request, nlohmann::json& response) const;
    const raft::Node * const _node = nullptr;
};

// read one record of the raft log back: the request names the index, the node answers with the
// string form of the transaction it stores there (tool::tx_to_str)
struct GetTxHandler
{
    GetTxHandler(raft::Node * node): _node(node) {}

    yyasio::Task<void> operator()(const nlohmann::json& request, nlohmann::json& response) const;
    raft::Node * const _node = nullptr;
};

// put a user operation on the raft log
struct SubmitOpHandler
{
    SubmitOpHandler(raft::Node * node): _node(node) {}

    yyasio::Task<void> operator()(const nlohmann::json& request, nlohmann::json& response) const;
    raft::Node * const _node = nullptr;
};

// hand the leadership to the next candidate on the ring: the request names the pubkey the
// caller wants, and the node answers with the index the vote took
struct SwitchLeaderHandler
{
    SwitchLeaderHandler(raft::Node * node): _node(node) {}

    yyasio::Task<void> operator()(const nlohmann::json& request, nlohmann::json& response) const;
    raft::Node * const _node = nullptr;
};

struct ShutdownHandler
{
    ShutdownHandler(p2p::Node * node): _node(node) {}

    yyasio::Task<void> operator()(const nlohmann::json& request, nlohmann::json& response) const;
    p2p::Node * const _node = nullptr;
};

}

class SimpleHttpServer
{
public:
    SimpleHttpServer(const Config& config, yyasio::Scheduler* scheduler):
        _config(config), _scheduler(scheduler)
    {}

    void run()
    {
        _accept_task = accept_loop();
        _accept_task.detach();
    }

    // Stop accepting new connections and release the unix socket. Like
    // p2p::Node::shutdown() this is fire and forget: the call returns at once and stopped()
    // is what observes the end. A connection already being served reads this object until its
    // handler returns, so stopped() turns true only after both the accept loop and those
    // connections have left: freeing the server then cannot leave a coroutine reading a
    // destroyed scheduler. Must be called from the scheduler thread, because waking the parked
    // accept resumes a coroutine on a SINGLE_ISSUER ring. Calling it before run() is not
    // supported.
    void stop()
    {
        if (_stopping)
            return; // idempotent: never cancel a fd that is already on its way out
        _stopping = true;
        do_stop().detach();
    }

    // true once the accept loop has really left -- listen fd closed and socket file removed --
    // and no connection handler is still running on this server
    bool stopped() const { return _accept_task.is_finished() && _inflight_connections == 0; }

    void register_json_handler(const std::string& method, const std::string& path, json_http_handler handler)
    {
        _json_handlers[std::make_tuple(method, path)] = handler;
    }

private:
    yyasio::Task<void> accept_loop();
    yyasio::Task<void> do_stop();

    // return true on success
    yyasio::Task<bool> get_http_request_body(int conn_fd, std::string* method, std::string* uri,
        std::string* body, std::string* pending, bool* keep_alive);
    yyasio::Task<bool> send_http_response_body(int conn_fd, const std::string& response, bool keep_alive);

    yyasio::Task<void> handle_connection(int conn_fd);
    yyasio::Task<void> handle_connection_body(int conn_fd);

    // <Method, uri> -> handler
    // e.g. ("GET", "/status") -> handler
    std::map<std::tuple<std::string, std::string>, json_http_handler> _json_handlers;

    const Config& _config;
    yyasio::Scheduler* _scheduler;

    yyasio::Task<void> _accept_task;
    int _listen_fd = -1;
    bool _stopping = false;

    // connections whose handler has not returned yet. each one reads this server, so the caller
    // must not free it while the count is not zero -- do_stop() waits for it, and stopped()
    // reports it. touched only on the scheduler ring, which is why a plain counter is enough
    std::size_t _inflight_connections = 0;
};

}

}
