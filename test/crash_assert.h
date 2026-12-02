#pragma once

// Observing a deliberate crash without taking the test binary down with it.
//
// A FATAL site ends the process on purpose, which is exactly what makes it untestable from inside
// the same process: the fatal line's destructor aborts, and abort() kills the runner -- so the
// test cannot tell "this site fired" apart from "every site stopped firing and the body died
// somewhere else", since both look like a dead child. The capture therefore happens one level up,
// in the logging module: this helper registers a recording handler, and that handler reports the
// fatal line to a pipe instead of to stderr. The parent gets two independent facts: the pipe
// contents (did *this* site fire, at which line, with which fields) and how the child exited.
//
// One handler serves the whole test binary, and it tells the armed child from everybody else by
// record_fd(): the child sets that to the write end of the pipe after forking, so only a child that
// deliberately armed it diverts a fatal line, and everyone else -- the parent, and every other test
// -- still writes to stderr and still lets a fatal line end the process. The handler is registered
// from a dynamic initializer rather than from the test body, because the modules cache their sink
// during that same phase and the log path holds no lock to re-read it through: see
// FatalCaptureInstaller and the note on log.h's set_logger.
//
// Only the combination "the handler wrote a record" + "the child exited with Crashed" proves the
// site fired. Anything else is a failure, including a child that finished normally (no site fired)
// and a child that died some other way (it got somewhere else first).
//
// Two constraints worth knowing before using it:
//   - fork happens from the test thread while no RingRunner is alive. The child would otherwise
//     be missing the parent's ring thread (and ASan refuses to fork a threaded process at all),
//     so build the scenario's files in the parent first and let the child only read them back.
//   - body() runs in the child, so it must not report through Boost.Test: the parent cannot
//     recover a child's assertions. It drives the scenario, nothing more.
#include <chrono>
#include <cstdlib>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#include "log.h"

namespace crash_assert
{

// how the child ended; only Crashed can prove a FATAL site fired
enum Outcome : int
{
    Crashed = 77,
    ReturnedWithoutCrashing = 78,
    TimedOut = 79,
};

// the pipe the armed child reports fatal lines to; -1 everywhere else, which is how the registered
// handler knows it is not the armed child
inline int& record_fd()
{
    static int fd = -1;
    return fd;
}

/// \brief the process-wide handler: reports fatal lines to the pipe once a child has armed it
/// \details an armed child ends itself here rather than returning to LogItem's abort, for the same
///          reason the sink this replaced did: _Exit skips the atexit-driven shutdown (ASan's leak
///          check, the stream flushes) that a process ending on purpose should not run, and it
///          leaves a plain exit status instead of a signal ASan would otherwise convert.
///          Everything else -- the parent, and any level short of FATAL -- goes to the real stderr
///          handler, so ordinary logging stays readable and a fatal line outside an armed child
///          still behaves exactly as it does in production.
class FatalRecorder : public yyraft::log::Logger
{
public:
    FatalRecorder() : _stdio(yyraft::log::make_stdio_logger()) {}

    void log(yyraft::log::LogLevel level, yyraft::log::Location location,
             std::string_view msg) override
    {
        const int fd = record_fd();
        if (fd < 0 || level != yyraft::log::LogLevel_Fatal)
        {
            _stdio->log(level, location, msg);
            return;
        }

        const std::string line = std::string(location.filename ? location.filename : "?")
            + ":" + std::to_string(location.line) + " "
            + (location.funcname ? location.funcname : "?") + ": " + std::string(msg) + "\n";
        const ssize_t written = ::write(fd, line.data(), line.size());
        (void)written;
        std::_Exit(Crashed);
    }

private:
    yyraft::log::LoggerPtr _stdio;
};

/// \brief registers the recorder during dynamic initialization, once for the whole test binary
/// \details it cannot be registered from the test body: the modules cache the sink they get from
///          log::get_logger in their own `static auto sLogger`, and the log path deliberately holds
///          no lock and does no lookup, so a registration made after that cache exists would never
///          reach the code under test. A test binary's own objects precede libyyraft.a on the link
///          line, which is what puts this initializer ahead of the library's.
///          inline, so that several test TUs including this header still register exactly once.
struct FatalCaptureInstaller
{
    FatalCaptureInstaller()
    {
        yyraft::log::set_default_logger(std::make_shared<FatalRecorder>());
    }
};

inline FatalCaptureInstaller fatal_capture_installer;

struct Result
{
    int outcome = ReturnedWithoutCrashing;
    // only meaningful when the child really died by a signal: under ASan its own SIGSEGV/SIGABRT
    // handlers end the child with an exit code instead of re-raising, so a crash that way shows
    // up in outcome rather than here. Nothing depends on it -- guard_fired() is the judgement
    // this helper exists to make, and the two fields together are only for the failure message.
    bool died_by_signal = false;
    int signal = 0;
    std::string record;

    bool guard_fired() const { return outcome == Crashed && !record.empty(); }
};

// the text a failing case should print: what the FATAL site reported, or how the child really ended
inline std::string describe(const Result& result)
{
    if (result.died_by_signal)
        return "child died by signal " + std::to_string(result.signal)
            + " without reaching a FATAL site; report was: " + result.record;
    switch (result.outcome)
    {
    case Crashed:
        return "FATAL site fired: " + result.record;
    case ReturnedWithoutCrashing:
        return "child finished normally, no FATAL site fired (the site this case is about has "
            "stopped working)";
    case TimedOut:
        return "child timed out: after the site failed to fire the body went on holding state it "
            "was never meant to keep";
    default:
        return "child exited with status " + std::to_string(result.outcome)
            + "; report was: " + result.record;
    }
}

/// \brief run body() in a child and report whether a FATAL site fired there
/// \details timeout_ms bounds the case where the site that should have fired did not: the code
///          then continues with a half-built state, so a hang is a real possible outcome and must
///          come back as a failure rather than being waited on.
inline Result expect_crash(const std::function<void()>& body, int timeout_ms = 20000)
{
    Result result;
    int fds[2];
    if (::pipe(fds) != 0)
    {
        result.record = "pipe() failed";
        return result;
    }

    const pid_t child = ::fork();
    if (child < 0)
    {
        ::close(fds[0]);
        ::close(fds[1]);
        result.record = "fork() failed";
        return result;
    }

    if (child == 0)
    {
        ::close(fds[0]);
        // arming this is what makes the process-wide recorder ours rather than the stderr handler
        record_fd() = fds[1];

        std::thread watchdog([timeout_ms] {
            std::this_thread::sleep_for(std::chrono::milliseconds(timeout_ms));
            std::_Exit(TimedOut);
        });
        watchdog.detach();

        body();
        std::_Exit(ReturnedWithoutCrashing);
    }

    ::close(fds[1]);
    // whichever way the child leaves, its _Exit closes the write end and this read reaches EOF
    for (;;)
    {
        char buffer[512];
        const ssize_t got = ::read(fds[0], buffer, sizeof(buffer));
        if (got <= 0)
            break;
        result.record.append(buffer, static_cast<std::size_t>(got));
    }
    ::close(fds[0]);

    int status = 0;
    ::waitpid(child, &status, 0);
    if (WIFSIGNALED(status))
    {
        result.died_by_signal = true;
        result.signal = WTERMSIG(status);
    }
    else if (WIFEXITED(status))
    {
        result.outcome = WEXITSTATUS(status);
    }
    return result;
}

} // namespace crash_assert
