#pragma once

#include <memory>
#include <string_view>
#include <utility>

#include "log.h"

/// \brief a sink that sends each line to the sink the calling thread bound, or to a fallback
/// \details the modules cache the sink they got from log::get_logger during dynamic
///          initialization, so one handler name -- "raft", say -- holds exactly one Logger for the
///          whole process, and log() is handed no node identity to tell two nodes apart by. What a
///          log statement does carry, every time it runs, is the thread it runs on: in these tests
///          a node's raft::Node, http server and router coroutines all live on the node's own
///          thread, so binding a file sink to that thread splits the output per node without
///          touching a single LOG_* call site or the library.
///          A thread that never binds -- the test body, the temporary ring that writes a genesis
///          segment -- keeps writing where it always did, through the fallback.
namespace ut_log
{

/// \brief the sink of the calling thread, empty until bind() runs on it
/// \details thread_local because the binding belongs to the thread that logs, not to the logger:
///          one DispatchLogger serves every thread, and each thread reads its own cell with no
///          lock and no lookup on the log path. Declared ahead of DispatchLogger so the member
///          function below can name it.
inline thread_local yyraft::log::LoggerPtr tls_sink;

class DispatchLogger : public yyraft::log::Logger
{
public:
    /// \param fallback where lines go when the calling thread has bound nothing
    explicit DispatchLogger(yyraft::log::LoggerPtr fallback)
        : _fallback(std::move(fallback))
    {
    }

    void log(yyraft::log::LogLevel level, yyraft::log::Location location,
             std::string_view msg) override
    {
        if (tls_sink)
            tls_sink->log(level, location, msg);
        else
            _fallback->log(level, location, msg);
    }

private:
    yyraft::log::LoggerPtr _fallback;
};

/// \brief point the calling thread at <sink>; call it first thing on a thread that will log
/// \details the sink lives as long as the binding does, so a thread that binds a file logger
///          flushes and closes its file when the thread returns, which is also when the harness
///          joins it.
inline void bind(yyraft::log::LoggerPtr sink)
{
    tls_sink = std::move(sink);
}

/// \brief installs the dispatcher during dynamic initialization, once per test binary
/// \details it must run before the modules' own initializers cache get_logger(), which the test
///          binary's position ahead of libyyraft.a on the link line provides: see the note on
///          log.h's set_logger. It is the only installer of the default sink in this binary -- a
///          second one would race it -- so anything else that has to see these lines (a fatal
///          recorder, say) belongs behind DispatchLogger as its fallback, not beside it.
struct Installer
{
    Installer()
    {
        yyraft::log::set_default_logger(
            std::make_shared<DispatchLogger>(yyraft::log::make_stdio_logger()));
    }
};

inline Installer installer;

} // namespace ut_log
