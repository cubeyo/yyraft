#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <map>
#include <iostream>
#include <ctime>
#include <iomanip>
#include <memory>
#include <thread>
#include <utility>
#include "log.h"

namespace yyraft
{

namespace log
{

static const char* LogLevelStr[] = {"DEBUG", "INFO", "WARNING", "ERROR", "FATAL"};

namespace
{
// the threshold any given process runs with, read once: the environment does not change under a
// running node, and a per-line getenv would put a string compare on the hottest path there is
LogLevel read_threshold()
{
    const char* text = std::getenv("YYRAFT_LOG_LEVEL");
    if (text == nullptr || *text == '\0')
        return LogLevel_Debug;

    std::string value(text);
    std::transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    if (value == "debug")
        return LogLevel_Debug;
    if (value == "info")
        return LogLevel_Info;
    if (value == "warning" || value == "warn")
        return LogLevel_Warning;
    if (value == "error")
        return LogLevel_Error;
    if (value == "fatal")
        return LogLevel_Fatal;
    return LogLevel_Debug;
}
} // namespace

bool enabled(LogLevel level)
{
    static const LogLevel threshold = read_threshold();
    return level >= threshold;
}

static constexpr const char* filename_only(const char* path) {
    const char* name = path;
    for (const char* p = path; *p; ++p) { if (*p == '/') name = p + 1; }
    return name;
}

// one rendered line, exactly as both sinks write it: the sink decides only where the finished
// characters land, so a line in the file reads like the same line on the console
static void format_log(std::ostream& os, LogLevel level, const Location& location, std::string_view msg)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm;
    localtime_r(&ts.tv_sec, &tm);
    char time_buf[32];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", &tm);

    os << "[" << time_buf << "." << std::setw(9) << std::setfill('0') << ts.tv_nsec << "]"
       << " [" << filename_only(location.filename) << ":" << location.line << "]"
       << " [" << LogLevelStr[level] << "] " << msg << "\n";
}

class StdioLogger : public Logger
{
public:
    void log(LogLevel level, Location location, std::string_view msg) override
    {
        // FATAL is reported here like any other level. Ending the process is the job of
        // LogItem<LogLevel_Fatal>'s destructor, so a handler -- this one, or one a unit test
        // registers -- decides only how the line reaches the reader, never whether control falls
        // through it.
        format_log(level <= LogLevel_Info ? std::cout : std::cerr, level, location, msg);
    }
};

/// \brief StdioLogger's format, with the file written by a thread of its own
/// log() never touches the disk: it renders the line into a ring buffer and returns, so the thread
/// that emitted the line -- often a scheduler running every coroutine of its ring -- is never parked
/// behind a write(). A thread started by the constructor walks the buffer and appends to the file.
/// The two sides share it through atomics only: a producer takes a slot with a compare-exchange on
/// _write_pos and the flush thread follows _read_pos. A full buffer drops the arriving line rather
/// than waiting for room -- losing a line beats stalling the code that logged it, and it is what
/// keeps the logging path lock-free.
class SimpleFileLogger : public Logger
{
public:
    /// \brief open <filename> as it stands: a relative name lands in the working directory, and the
    ///        file is created when it does not exist. Parent directories are not created.
    explicit SimpleFileLogger(std::string filename);
    ~SimpleFileLogger() override;

    SimpleFileLogger(const SimpleFileLogger&) = delete;
    SimpleFileLogger& operator=(const SimpleFileLogger&) = delete;

    void log(LogLevel level, Location location, std::string_view msg) override;

private:
    // one line fits one slot, and a longer one is truncated rather than split: the file never
    // holds half a line. 1024 slots of this size keep about 1MB of pending lines, which is the
    // burst the buffer absorbs before it starts dropping
    static constexpr std::size_t kMaxLineSize = 1024;
    static constexpr std::size_t kCapacity = 1024;

    enum SlotState : std::uint32_t
    {
        kEmpty = 0,
        kFilled = 1,
    };

    struct Slot
    {
        std::atomic<std::uint32_t> state {kEmpty};
        std::uint32_t len = 0;
        char data[kMaxLineSize];
    };

    // renders <level, location, msg> into a free slot; false when every slot is taken or still
    // waiting to be flushed
    bool push(LogLevel level, const Location& location, std::string_view msg);

    // appends every filled slot to the file and returns true when anything was written. the ring
    // has exactly one consumer at a time, which is why two threads never call this together: the
    // flush thread owns it while the logger lives, and a fatal line takes it over only after the
    // flush thread has been stopped
    bool drain_slots();

    void flush_loop();

    std::string _filename;
    FILE* _file = nullptr;
    // declared before the thread so the buffer the thread walks outlives it
    std::unique_ptr<Slot[]> _slots;
    std::atomic<std::uint64_t> _write_pos {0};
    std::atomic<std::uint64_t> _read_pos {0};
    std::atomic<bool> _stop {false};
    std::thread _thread;
};

SimpleFileLogger::SimpleFileLogger(std::string filename)
    : _filename(std::move(filename))
{
    _file = std::fopen(_filename.c_str(), "a");
    if (!_file)
    {
        // there is nowhere to put the lines, and a logger that threw or aborted would take down a
        // process that only wanted a log file: report the failure once, then drop every line
        std::cerr << "SimpleFileLogger: open " << _filename
                  << " failed: " << std::strerror(errno) << "\n";
        return;
    }

    _slots = std::make_unique<Slot[]>(kCapacity);
    _thread = std::thread([this] { flush_loop(); });
}

SimpleFileLogger::~SimpleFileLogger()
{
    _stop.store(true, std::memory_order_relaxed);
    if (_thread.joinable())
        _thread.join(); // the loop drains what is left before it returns

    if (_file)
    {
        drain_slots(); // a logger whose flush thread was stopped early may still hold a slot
        std::fflush(_file);
        std::fclose(_file);
    }
}

void SimpleFileLogger::log(LogLevel level, Location location, std::string_view msg)
{
    if (!_file)
        return;

    // a fatal line is followed by abort() on the calling thread, so whatever is still queued would
    // die with the process. the flush thread is stopped first -- it is the ring's only other
    // consumer, and draining from two threads would hand the same slot to both -- then this thread
    // drains what the ring still holds, writes the fatal line behind it, and flushes the lot
    if (level == LogLevel_Fatal)
    {
        _stop.store(true, std::memory_order_relaxed);
        if (_thread.joinable())
            _thread.join();

        drain_slots();

        std::ostringstream os;
        format_log(os, level, location, msg);
        const std::string line = os.str();
        std::fwrite(line.data(), 1, line.size(), _file);
        std::fflush(_file);
        return;
    }

    push(level, location, msg);
}

bool SimpleFileLogger::push(LogLevel level, const Location& location, std::string_view msg)
{
    std::uint64_t write_pos = _write_pos.load(std::memory_order_acquire);
    for (;;)
    {
        // the flush thread may have caught up since the last attempt, so the distance is re-read
        // on every round: only when it is still full does the line get dropped
        if (write_pos - _read_pos.load(std::memory_order_acquire) >= kCapacity)
            return false;

        if (_write_pos.compare_exchange_weak(write_pos, write_pos + 1,
                std::memory_order_acq_rel, std::memory_order_acquire))
            break;
    }

    std::ostringstream os;
    format_log(os, level, location, msg);
    const std::string line = os.str();

    Slot& slot = _slots[write_pos % kCapacity];
    slot.len = static_cast<std::uint32_t>(std::min(line.size(), kMaxLineSize));
    std::memcpy(slot.data, line.data(), slot.len);
    // the state is the whole handover: the flush thread never looks into a slot that is not
    // kFilled, so the bytes above are visible to it by the time it takes the slot
    slot.state.store(kFilled, std::memory_order_release);
    return true;
}

bool SimpleFileLogger::drain_slots()
{
    bool wrote = false;
    for (;;)
    {
        // the ring has one consumer at a time, so a relaxed read of _read_pos is this consumer's
        // own last position: the first slot that may hold a line. a slot claimed by a producer but
        // not filled yet reads as empty and is retried on the next round
        const std::uint64_t read_pos = _read_pos.load(std::memory_order_relaxed);
        Slot& slot = _slots[read_pos % kCapacity];
        if (slot.state.load(std::memory_order_acquire) != kFilled)
            break;

        std::fwrite(slot.data, 1, slot.len, _file);
        slot.state.store(kEmpty, std::memory_order_release);
        _read_pos.store(read_pos + 1, std::memory_order_release);
        wrote = true;
    }

    return wrote;
}

void SimpleFileLogger::flush_loop()
{
    while (!_stop.load(std::memory_order_relaxed))
    {
        // a burst is drained all the way before the thread sleeps: the buffer is the only place a
        // line can be lost, so it is emptied as soon as it has something in it. the flush behind
        // the drain is what actually puts the bytes on the disk
        if (drain_slots())
            std::fflush(_file);
        else
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    drain_slots();
}

/// \brief which sink each handler name writes to
/// Deliberately unsynchronized, and deliberately without a per-line indirection: modules cache what
/// get_logger returned during dynamic initialization, so a logging statement is one virtual call and
/// no lookup at all. A lock here would block the single thread that runs every coroutine of its
/// scheduler, which is the one thing a log line must never do -- so the price of the design is the
/// rule stated on set_logger: registration belongs to initialization, before any ring thread exists.
class LogManager
{
public:
    LogManager()
    {
        _default_logger = std::make_shared<StdioLogger>();
    }

    static LogManager& getInstance()
    {
        static LogManager instance;
        return instance;
    }

    LoggerPtr getLogger(const std::string& handler)
    {
        auto it = _loggers.find(handler);
        return it != _loggers.end() ? it->second : _default_logger;
    }

    void setLogger(const std::string& handler, LoggerPtr logger)
    {
        if (logger) {
            _loggers[handler] = std::move(logger);
        }
    }

    void setDefaultLogger(LoggerPtr logger)
    {
        if (logger) {
            _default_logger = std::move(logger);
        }
    }

private:
    LoggerPtr _default_logger;
    std::map<std::string, LoggerPtr> _loggers;
};

LoggerPtr get_logger(const std::string& handler)
{
    return LogManager::getInstance().getLogger(handler);
}

void set_default_logger(LoggerPtr logger)
{
    LogManager::getInstance().setDefaultLogger(std::move(logger));
}

void set_logger(const std::string& handler, LoggerPtr logger)
{
    LogManager::getInstance().setLogger(handler, std::move(logger));
}

LoggerPtr make_stdio_logger()
{
    return std::make_shared<StdioLogger>();
}

LoggerPtr make_file_logger(const std::string& filename)
{
    return std::make_shared<SimpleFileLogger>(filename);
}

} // namespace log

} // namespace yyraft
