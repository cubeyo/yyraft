#pragma once

#include <cstdlib>
#include <string_view>
#include <memory>
#include <sstream>

namespace yyraft
{

namespace log
{

struct Location
{
    const char* filename {nullptr};
    int line {0};
    const char* funcname {nullptr};
};

enum LogLevel
{
    LogLevel_Debug = 0,
    LogLevel_Info = 1,
    LogLevel_Warning = 2,
    LogLevel_Error = 3,
    LogLevel_Fatal = 4,
};

/// \brief whether a line at <level> is emitted at all
/// The threshold comes from YYRAFT_LOG_LEVEL (debug/info/warning/error/fatal, case insensitive),
/// defaulting to debug. The guard sits in the macros rather than in a sink because a line's fields
/// are appended by continuing the expression: a sink that dropped the finished line would still have
/// paid for the hexlify, the tx digest and the formatting. A disabled level therefore costs one call
/// and no field expression at the call site runs.
bool enabled(LogLevel level);

class Logger
{
public:
    virtual ~Logger() = default;
    virtual void log(LogLevel level, Location location, std::string_view msg) = 0;
};

using LoggerPtr = std::shared_ptr<Logger>;

/// \brief field accumulation shared by every log item, including the fatal one
/// Kept apart from LogItem so that specializing LogItem for LogLevel_Fatal only has to decide what
/// happens when the statement ends, and cannot drift from the common formatting as the syntax grows.
template<LogLevel level>
class LogItemBase
{
public:
    explicit LogItemBase(LoggerPtr logger, const char* file, int line, const char* func)
        : loc_{file, line, func}
        , logger_(std::move(logger))
    {
    }

    LogItemBase(const LogItemBase&) = delete;
    LogItemBase& operator=(const LogItemBase&) = delete;
    LogItemBase(LogItemBase&&) = delete;
    LogItemBase& operator=(LogItemBase&&) = delete;

    ~LogItemBase() = default;

    template<typename T>
    LogItemBase& operator()(const char* field, const T& value)
    {
        if (!is_first_)
        {
            os_ << ", ";
        }
        os_ << field << ":" << value;
        is_first_ = false;
        return *this;
    }

protected:
    void flush() const
    {
        logger_->log(level, loc_, os_.str());
    }

private:
    bool is_first_ = true;
    std::ostringstream os_;
    Location loc_;
    LoggerPtr logger_;
};

template<LogLevel level>
class LogItem : public LogItemBase<level>
{
public:
    using LogItemBase<level>::LogItemBase;

    ~LogItem() { this->flush(); }
};

/// \brief a FATAL line ends the process, and no sink can talk it out of that
/// The termination lives in this type rather than in the Logger so that registering a handler only
/// decides how the line is reported, never whether control returns to the statement after it. Code
/// past a fatal site assumes it does not; a logger that returned quietly would hand it broken state.
template<>
class LogItem<LogLevel_Fatal> : public LogItemBase<LogLevel_Fatal>
{
public:
    using LogItemBase<LogLevel_Fatal>::LogItemBase;

    [[noreturn]] ~LogItem()
    {
        this->flush();
        std::abort();
    }
};

using LogDebug = LogItem<LogLevel_Debug>;
using LogInfo = LogItem<LogLevel_Info>;
using LogWarning = LogItem<LogLevel_Warning>;
using LogError = LogItem<LogLevel_Error>;
using LogFatal = LogItem<LogLevel_Fatal>;

// Macros to capture caller's location
//
// Every level but fatal is wrapped in a one-shot loop rather than a plain if: the fields of a line
// are appended after the macro, so the guard has to be a statement the chain can attach to, and
// "if (...) item" would capture the else of an enclosing if/else at the call site.
#define LOG_DEBUG(logger) \
    for (bool yy_log_enabled = ::yyraft::log::enabled(::yyraft::log::LogLevel_Debug); \
         yy_log_enabled; yy_log_enabled = false) \
        ::yyraft::log::LogDebug(logger, __FILE__, __LINE__, __func__)
#define LOG_INFO(logger) \
    for (bool yy_log_enabled = ::yyraft::log::enabled(::yyraft::log::LogLevel_Info); \
         yy_log_enabled; yy_log_enabled = false) \
        ::yyraft::log::LogInfo(logger, __FILE__, __LINE__, __func__)
#define LOG_WARNING(logger) \
    for (bool yy_log_enabled = ::yyraft::log::enabled(::yyraft::log::LogLevel_Warning); \
         yy_log_enabled; yy_log_enabled = false) \
        ::yyraft::log::LogWarning(logger, __FILE__, __LINE__, __func__)
#define LOG_ERROR(logger) \
    for (bool yy_log_enabled = ::yyraft::log::enabled(::yyraft::log::LogLevel_Error); \
         yy_log_enabled; yy_log_enabled = false) \
        ::yyraft::log::LogError(logger, __FILE__, __LINE__, __func__)
#define LOG_FATAL(logger) ::yyraft::log::LogFatal(logger, __FILE__, __LINE__, __func__)

/// \brief log a FATAL line, and end the process, only when <condition> says so
/// The fields are appended by continuing the expression after the macro, the same way every other
/// level writes them:
///     LOG_FATAL_IF(!is_loaded(), sLogger)
///         ("Event", "AppendBeforeLoad")
///         ("File", _file_name);
/// so the macro must not be wrapped in do/while(0) -- the caller's chain would land on the closing
/// while(...) instead of on the log item. The condition is tested by the macro, so no item is built
/// on the healthy path. It expands to "if (!cond) {} else ..." rather than "if (cond) ..." on
/// purpose: a bare nested if would capture the else of an enclosing if/else at the call site and
/// quietly move the guard into the wrong branch.
#define LOG_FATAL_IF(condition, logger) \
    if (!(condition)) {} else ::yyraft::log::LogFatal(logger, __FILE__, __LINE__, __func__)

#define LOG_FATAL_IF_NOT(condition, logger) \
    if ((condition)) {} else ::yyraft::log::LogFatal(logger, __FILE__, __LINE__, __func__)

/// \brief the sink registered for a handler name right now
/// The result is meant to be cached -- modules keep it in a `static auto sLogger`, so a logging
/// statement is one virtual call with no lookup and no lock on the path. That is deliberate: a
/// scheduler runs every coroutine on a single thread, so a blocking primitive inside a log line
/// stalls the whole scheduler. The cost is that the cache freezes whatever was registered at the
/// time, so ordering matters: see set_logger.
LoggerPtr get_logger(const std::string& handler);

/// \brief say what a handler name writes to, and what the names without one of their own write to
///
/// Registration is for initialization only -- before the first ring thread exists, in practice from a
/// dynamic initializer, because a module's `sLogger` is itself initialized during that phase and will
/// never look again. Hence a handler installed after that point does not reach the modules that
/// already cached another sink, and there is no lock guarding these maps, so re-registering while a
/// scheduler is logging is a data race rather than merely late. A test binary gets the ordering it
/// needs from the link line: its own objects precede libyyraft.a, so its initializers run first. That
/// holds for this static-archive setup but is not guaranteed across translation units; if the library
/// ever becomes a shared object, this would need to become an atomically-published sink.
void set_logger(const std::string& handler, LoggerPtr logger);

void set_default_logger(LoggerPtr logger);

/// \brief a sink with the behaviour the process starts out with: the formatted line on stdout (up to
///        INFO) or stderr
/// Exposed so that something replacing the registration -- a test's recorder, say -- can still hand
/// the ordinary levels to the real output instead of reimplementing the format.
LoggerPtr make_stdio_logger();

/// \brief a sink that formats like make_stdio_logger() and appends every line to <filename>
/// log() renders the line into a ring buffer and returns, so the thread that logged is never parked
/// behind a write; a thread of the sink's own appends what the buffer holds. The buffer is shared
/// through atomics only, and a full one drops arriving lines -- losing a line beats stalling the code
/// that logged it. A fatal line waits for nothing but loses nothing either: what is already queued is
/// drained ahead of it, because the abort that follows leaves the flush thread no turn. The path is
/// taken as it stands -- a relative name lands in the working directory, the file is created when
/// missing, parent directories are not.
LoggerPtr make_file_logger(const std::string& filename);

} // namespace log
} // namespace yyraft
