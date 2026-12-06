// Unit tests for yyraft::tool (src/tool.h): RingStreamBuffer, the get_file_list family --
// by path and by descriptor, each with a plain and a coroutine form -- get_tx_id, hexlify,
// CleanupGuard and RangeRecord.
//
// The buffer is a coroutine-only abstraction: read() issues io_uring reads through a
// yyasio::Scheduler, and the scheduler is SINGLE_ISSUER, so everything (init, run and
// every coroutine resumption) has to live on one thread. That shapes the whole harness
// below:
//
//   * RingRunner puts a scheduler on its own thread, kicks one driver coroutine on the
//     ring thread, runs the loop, and hands the results back to the test thread through
//     a promise. All assertions stay on the test thread.
//   * File cases write the file first and read it afterwards, so no ordering assumption
//     is baked in.
//   * The socket cases that need something to happen *while a read is parked* use a
//     PeerActor: a plain thread that waits until the driver announces it is about to
//     issue the read, gives it a moment to actually park, then touches the socket. Every
//     such case is written so both interleavings (early action / late action) produce
//     the same expected outcome, so a slow machine cannot flip the result.
//
// Not covered on purpose:
//   * the three constructor rejections (fstat failure, socket with a non-zero
//     back_offset, fd that is neither a regular file nor a socket) call std::terminate(),
//     so they cannot be exercised without killing the test binary.
//   * offset() on a socket-backed buffer: _back_offset stays 0 there, so the subtraction
//     wraps once anything is buffered and the value means nothing. Only the file-type
//     case is pinned down.
//   * CleanupGuard's "remove <dir> did not run" branch, which needs run_in_thread itself
//     to fail (a stopped scheduler); everything else it reports is covered, including the
//     two branches that are supposed to stay quiet.
//   * the *ec of get_file_list_async only says whether run_in_thread handed the walk to a worker
//     (ECANCELED when it never ran): it stays 0 when the directory is missing or unreadable,
//     because get_file_list swallows its
//     std::error_code. The async suite records that as it is, since callers branch on it.

#define BOOST_TEST_MODULE ToolTest
#include <boost/test/unit_test.hpp>

#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <memory>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <random>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "tool.h"
#include "yyasio.h"

namespace
{

using yyraft::message::Transaction;
using yyraft::message::UserOp;
using yyraft::tool::CleanupGuard;
using yyraft::tool::RangeRecord;

// ---------------------------------------------------------------- test scratch area --

// The scratch files sit next to the test binary (ctest runs from the build dir) rather
// than in /tmp, so the tests stay runnable in sandboxes that keep /tmp read-only.
const std::filesystem::path& ut_dir()
{
    static const std::filesystem::path dir = [] {
        const char* override_dir = ::getenv("YYRAFT_UT_TMPDIR");
        std::filesystem::path p = override_dir && override_dir[0] != '\0'
            ? std::filesystem::path(override_dir)
            : std::filesystem::current_path() / "tool_ut_tmp";
        std::error_code ec;
        std::filesystem::create_directories(p, ec);
        return p;
    }();
    return dir;
}

// a deterministic byte per file offset, so any slice of any file can be re-derived
char pattern_byte(uint64_t offset)
{
    return static_cast<char>((offset * 131u + 17u) & 0xffu);
}

std::string pattern_string(uint64_t offset, size_t len)
{
    std::string out(len, '\0');
    for (size_t i = 0; i < len; ++i)
        out[i] = pattern_byte(offset + i);
    return out;
}

// ------------------------------------------------------------------------ ring thread --

struct ReadOutcome
{
    size_t bytes = 0;
    int error = 0;
};

// Owns one scheduler and the thread that runs it. run() executes `fn` as a coroutine on
// the ring thread and blocks until that coroutine is done; the coroutine itself has to
// end with scheduler->stop(), which is what lets run() return (same shape as the p2p
// shutdown chain). If the coroutine never gets there, the deadline turns the hang into a
// reported failure instead of a wedged test run.
class RingRunner
{
public:
    RingRunner() = default;
    RingRunner(const RingRunner&) = delete;
    RingRunner& operator=(const RingRunner&) = delete;

    ~RingRunner()
    {
        join();
    }

    template <typename Fn>
    void run(Fn fn, int timeout_sec = 60)
    {
        // The coroutine frame keeps a pointer to the closure, so the closure has to
        // outlive the loop: pin it in a shared_ptr owned by the thread lambda.
        auto fn_keep = std::make_shared<Fn>(std::move(fn));
        auto started = std::make_shared<std::promise<void>>();
        _finished = std::make_shared<std::promise<void>>();

        _thread = std::thread([this, fn_keep, started, finished = _finished] {
            _init_error = _sched->init(64);
            if (_init_error == yyasio::YYASIO_OK)
            {
                // run_in_thread's worker pool, built on the ring thread before any coroutine starts
                _sched->create_thread_pool(5);
                // detach() starts the coroutine here, on the ring thread; it returns as
                // soon as the driver suspends on its first io_uring await.
                auto task = (*fn_keep)(_sched.get());
                task.detach();
            }
            started->set_value();
            if (_init_error == yyasio::YYASIO_OK)
                _sched->run();
            finished->set_value();
        });

        started->get_future().wait();
        BOOST_REQUIRE_MESSAGE(_init_error == yyasio::YYASIO_OK,
            "scheduler init failed on the ring thread, cannot run the test");

        auto status = _finished->get_future().wait_for(std::chrono::seconds(timeout_sec));
        if (status != std::future_status::ready)
        {
            BOOST_ERROR("driver coroutine did not finish within " << timeout_sec
                << "s: the read it is waiting for never completed");
            _sched->stop();   // safe from another thread, it only pokes the control pipe
        }
        join();
    }

private:
    void join()
    {
        if (_thread.joinable())
            _thread.join();
    }

    std::shared_ptr<yyasio::Scheduler> _sched = std::make_shared<yyasio::Scheduler>();
    std::shared_ptr<std::promise<void>> _finished;
    std::thread _thread;
    yyasio::ErrorCode _init_error = yyasio::YYASIO_OK;
};

// -------------------------------------------------------------------------- test file --

// A regular file plus the image the reader is supposed to see. Truncating without writing
// leaves a hole, and a hole reads back as zero bytes, so the image carries '\0' there.
class TestFile
{
public:
    explicit TestFile(const std::string& name)
    {
        _path = ut_dir() / name;
        _fd = ::open(_path.c_str(), O_RDWR | O_NONBLOCK | O_CREAT | O_TRUNC, 0644);
        BOOST_REQUIRE_MESSAGE(_fd >= 0, "open(" << _path << ") failed: " << ::strerror(errno));
    }

    ~TestFile()
    {
        if (_fd >= 0)
            ::close(_fd);
        std::error_code ec;
        std::filesystem::remove(_path, ec);
    }

    TestFile(const TestFile&) = delete;
    TestFile& operator=(const TestFile&) = delete;

    int fd() const { return _fd; }
    size_t size() const { return _image.size(); }
    std::string expected(size_t offset, size_t len) const
    {
        BOOST_TEST_REQUIRE(offset + len <= _image.size(), "test bug: past the file image");
        return _image.substr(offset, len);
    }

    void truncate_to(size_t len)
    {
        BOOST_REQUIRE_EQUAL(::ftruncate(_fd, static_cast<off_t>(len)), 0);
        _image.resize(len, '\0');
    }

    void write_at(size_t offset, const std::string& data)
    {
        size_t written = 0;
        while (written < data.size())
        {
            ssize_t ret = ::pwrite(_fd, data.data() + written, data.size() - written,
                static_cast<off_t>(offset + written));
            BOOST_TEST_REQUIRE(ret > 0, ::strerror(errno));
            written += static_cast<size_t>(ret);
        }
        if (offset + data.size() > _image.size())
            _image.resize(offset + data.size(), '\0');
        for (size_t i = 0; i < data.size(); ++i)
            _image[offset + i] = data[i];
    }

    void write_pattern_at(size_t offset, size_t len)
    {
        // built in 64 KiB pieces so a multi-megabyte file does not need a huge scratch
        // allocation per call
        static constexpr size_t Piece = 64 * 1024;
        for (size_t done = 0; done < len; done += Piece)
        {
            size_t chunk = std::min(Piece, len - done);
            write_at(offset + done, pattern_string(offset + done, chunk));
        }
    }

private:
    std::filesystem::path _path;
    int _fd = -1;
    std::string _image;
};

// ------------------------------------------------------------------------ tcp helpers --

struct TcpPair
{
    // buffer_fd is the end handed to RingStreamBuffer (non-blocking, as the class asks
    // for), peer_fd is the end the test writes into and closes. A helper that closes
    // the peer end sets peer_fd to -1 so the socket pair cannot close it twice.
    int buffer_fd = -1;
    int peer_fd = -1;

    ~TcpPair()
    {
        if (peer_fd >= 0)
            ::close(peer_fd);
        if (buffer_fd >= 0)
            ::close(buffer_fd);
    }

    TcpPair() = default;   // the deleted copy ctor below would otherwise hide it
    TcpPair(const TcpPair&) = delete;
    TcpPair& operator=(const TcpPair&) = delete;
};

// a real loopback TCP connection: the accepted side is what the buffer reads from.
void make_tcp_pair(TcpPair* p)
{
    int listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    BOOST_TEST_REQUIRE(listen_fd >= 0, ::strerror(errno));

    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    BOOST_TEST_REQUIRE(::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    BOOST_TEST_REQUIRE(::listen(listen_fd, 1) == 0);

    socklen_t len = sizeof(addr);
    BOOST_TEST_REQUIRE(::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);

    // blocking connect: on loopback it is through the three-way handshake by the time it
    // returns, so the following accept() cannot block.
    int cli_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    BOOST_TEST_REQUIRE(cli_fd >= 0);
    BOOST_TEST_REQUIRE(::connect(cli_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);

    int srv_fd = ::accept4(listen_fd, nullptr, nullptr, SOCK_NONBLOCK);
    BOOST_TEST_REQUIRE(srv_fd >= 0, ::strerror(errno));
    ::close(listen_fd);

    p->buffer_fd = srv_fd;
    p->peer_fd = cli_fd;
}

void peer_write(TcpPair* p, const std::string& data)
{
    size_t written = 0;
    while (written < data.size())
    {
        ssize_t ret = ::write(p->peer_fd, data.data() + written, data.size() - written);
        BOOST_TEST_REQUIRE(ret > 0, ::strerror(errno));
        written += static_cast<size_t>(ret);
    }
}

// graceful close: the peer sends FIN, the reader sees the queued bytes and then EOF.
void peer_close(TcpPair* p)
{
    BOOST_TEST_REQUIRE(::close(p->peer_fd) == 0);
    p->peer_fd = -1;
}

// abortive close: SO_LINGER with a zero timeout makes close() send RST instead of FIN, so
// a reader parked on the socket wakes up with an error rather than with EOF.
void peer_reset(TcpPair* p)
{
    struct linger lin {};
    lin.l_onoff = 1;
    lin.l_linger = 0;
    BOOST_TEST_REQUIRE(::setsockopt(p->peer_fd, SOL_SOCKET, SO_LINGER, &lin, sizeof(lin)) == 0);
    BOOST_TEST_REQUIRE(::close(p->peer_fd) == 0);
    p->peer_fd = -1;
}

// Does something to the peer end while the reader is parked inside a read.
// `ready` is set by the driver right before it issues that read; the actor then waits
// `settle_ms` more, long enough for the read to actually be in the kernel. The action
// also runs when the driver never announces anything (ready stays false), so a stalled
// test reports a failed assertion instead of deadlocking.
class PeerActor
{
public:
    template <typename Fn>
    PeerActor(std::atomic<bool>& ready, int settle_ms, Fn&& fn)
        : _thread([fn = std::forward<Fn>(fn), &ready, settle_ms] {
              for (int waited = 0; waited < 5000 && !ready.load(); waited += 5)
                  std::this_thread::sleep_for(std::chrono::milliseconds(5));
              std::this_thread::sleep_for(std::chrono::milliseconds(settle_ms));
              fn();
          })
    {}

    ~PeerActor()
    {
        if (_thread.joinable())
            _thread.join();
    }

    PeerActor(const PeerActor&) = delete;
    PeerActor& operator=(const PeerActor&) = delete;

private:
    std::thread _thread;
};

// -------------------------------------------------------------------- driver helpers --

using RingBuf2 = yyraft::tool::RingStreamBuffer<8, 2>;
using RingBuf12 = yyraft::tool::RingStreamBuffer<4, 3>;
using RingBuf64 = yyraft::tool::RingStreamBuffer<16, 4>;

// Runs exactly the listed requests, one after another, appending everything read to
// `sink` and logging the size/error of each request. Nothing is inferred about when to
// stop: the test decides the request plan.
template <typename Buf>
yyasio::Task<void> read_requests(Buf* buf, const std::vector<size_t>& requests,
                                 std::string* sink, std::vector<ReadOutcome>* log)
{
    for (size_t want : requests)
    {
        std::vector<char> tmp(want > 0 ? want : 1);
        ReadOutcome outcome {};
        outcome.bytes = co_await buf->read(tmp.data(), want, &outcome.error);
        sink->append(tmp.data(), outcome.bytes);
        log->push_back(outcome);
    }
    co_return;
}

// Pulls until end of file / error, in requests of `chunk` bytes. Bounded so a mistake
// shows up as a failed assertion rather than an endless loop.
template <typename Buf>
yyasio::Task<void> read_until_eof(Buf* buf, size_t chunk, std::string* sink,
                                  std::vector<ReadOutcome>* log)
{
    std::vector<char> tmp(chunk > 0 ? chunk : 1);
    for (int guard = 0; guard < 100000; ++guard)
    {
        ReadOutcome outcome {};
        outcome.bytes = co_await buf->read(tmp.data(), chunk, &outcome.error);
        sink->append(tmp.data(), outcome.bytes);
        log->push_back(outcome);
        if (outcome.bytes < chunk)
            break;   // EOF (error == 0) or a failure (error < 0)
    }
    co_return;
}

// Every read must return exactly what was asked for, until the source runs dry; and no
// read may ever return more. Checked centrally so each case gets the same guarantee.
void expect_no_overread(const std::vector<ReadOutcome>& log, const std::vector<size_t>& requests)
{
    BOOST_TEST_REQUIRE(log.size() == requests.size());
    for (size_t i = 0; i < log.size(); ++i)
    {
        BOOST_TEST(log[i].bytes <= requests[i],
            "request " << i << " asked for " << requests[i] << " and got " << log[i].bytes);
        if (log[i].bytes < requests[i])
        {
            BOOST_TEST_REQUIRE(log[i].error <= 0,
                "request " << i << " came up short but error says more data is available");
        }
    }
}

// Reads the listed request sizes in order and records offset() before the first one and
// after each one, so a case can pin the reported file position to the bytes consumed
// rather than to whatever the buffer happened to fetch ahead.
template <typename Buf>
yyasio::Task<void> read_with_offsets(Buf* buf, const std::vector<size_t>& requests,
                                     std::string* sink, std::vector<ReadOutcome>* log,
                                     std::vector<std::uint64_t>* offsets)
{
    offsets->push_back(buf->offset());
    for (size_t want : requests)
    {
        std::vector<char> tmp(want > 0 ? want : 1);
        ReadOutcome outcome {};
        outcome.bytes = co_await buf->read(tmp.data(), want, &outcome.error);
        sink->append(tmp.data(), outcome.bytes);
        log->push_back(outcome);
        offsets->push_back(buf->offset());
    }
    co_return;
}

// ------------------------------------------------------------------ filesystem cases --

// One directory tree per case, laid out and inspected with plain std::filesystem on the
// test thread. Removal restores write permission on the way out, because one case leaves
// a directory read-only on purpose to make remove_all fail.
class ScratchDir
{
public:
    explicit ScratchDir(const std::string& name)
        : _root(ut_dir() / name)
    {
        restore_permissions();
        std::error_code ec;
        std::filesystem::remove_all(_root, ec);
        ec.clear();
        std::filesystem::create_directories(_root, ec);
        BOOST_REQUIRE_MESSAGE(!ec, "create " << _root << " failed: " << ec.message());
    }

    ~ScratchDir()
    {
        restore_permissions();
        std::error_code ec;
        std::filesystem::remove_all(_root, ec);
    }

    ScratchDir(const ScratchDir&) = delete;
    ScratchDir& operator=(const ScratchDir&) = delete;

    const std::filesystem::path& root() const { return _root; }
    std::string root_str() const { return _root.string(); }

    void touch(const std::string& rel, const std::string& content = "x")
    {
        const std::filesystem::path p = _root / rel;
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
        BOOST_TEST_REQUIRE(!ec, "create dirs for " << p << ": " << ec.message());
        std::ofstream os(p, std::ios::binary | std::ios::trunc);
        BOOST_TEST_REQUIRE(os.is_open(), "cannot create " << p);
        os << content;
        BOOST_TEST_REQUIRE(os.good(), "cannot write " << p);
    }

    void mkdir(const std::string& rel)
    {
        std::error_code ec;
        std::filesystem::create_directories(_root / rel, ec);
        BOOST_TEST_REQUIRE(!ec, "create " << rel << ": " << ec.message());
    }

    // r-x on <rel>: the entry can still be stat-ed and walked through, only creating or
    // removing entries inside it is refused -- which is what makes remove_all fail there
    void make_readonly(const std::string& rel)
    {
        BOOST_REQUIRE_EQUAL(::chmod((_root / rel).c_str(), S_IRUSR | S_IXUSR), 0);
    }

    void make_unreadable(const std::string& rel)
    {
        BOOST_REQUIRE_EQUAL(::chmod((_root / rel).c_str(), 0), 0);
    }

    // a symlink to <target> under <link_rel>; <target> is resolved against the case root
    void symlink_to(const std::string& target_rel, const std::string& link_rel)
    {
        const std::filesystem::path link = _root / link_rel;
        std::error_code ec;
        std::filesystem::create_directories(link.parent_path(), ec);
        BOOST_TEST_REQUIRE(!ec, "create dirs for " << link);
        BOOST_TEST_REQUIRE(::symlink((_root / target_rel).c_str(), link.c_str()) == 0,
            ::strerror(errno));
    }

    bool exists(const std::string& rel) const
    {
        std::error_code ec;
        return std::filesystem::exists(_root / rel, ec);
    }

private:
    void restore_permissions()
    {
        std::error_code ec;
        if (!std::filesystem::is_directory(_root, ec))
            return;
        std::filesystem::permissions(_root, std::filesystem::perms::owner_all, ec);
        // permissions() has no recursive mode, and remove_all needs write and search
        // permission on every directory of the tree
        for (std::filesystem::recursive_directory_iterator it(_root,
                std::filesystem::directory_options::skip_permission_denied, ec), end;
             !ec && it != end; it.increment(ec))
        {
            std::error_code one_ec;
            std::filesystem::permissions(it->path(), std::filesystem::perms::owner_all, one_ec);
        }
    }

    std::filesystem::path _root;
};

// A descriptor on one of those directories, closed on the way out: BOOST_REQUIRE leaves a
// case by throwing, so a plain close() at the end of the case would be skipped exactly when
// the fd matters most
class DirFd
{
public:
    explicit DirFd(const std::filesystem::path& path)
        : _fd(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC))
    {
        BOOST_REQUIRE_MESSAGE(_fd >= 0, "open " << path << ": " << ::strerror(errno));
    }

    ~DirFd()
    {
        if (_fd >= 0)
            ::close(_fd);
    }

    DirFd(const DirFd&) = delete;
    DirFd& operator=(const DirFd&) = delete;

    int get() const { return _fd; }

private:
    int _fd;
};

// CleanupGuard reports what it could not clean on std::cerr, and staying quiet is part of
// its contract as well, so a case that cares swaps cerr's buffer for a memory one for the
// duration of the run. Nothing else in this binary writes to std::cerr while the capture
// is installed: the ring thread only runs the guard, and the test thread waits for it.
class ScopedCerrCapture
{
public:
    ScopedCerrCapture()
        : _saved(std::cerr.rdbuf(_buffer.rdbuf())) {}

    ~ScopedCerrCapture() { std::cerr.rdbuf(_saved); }

    ScopedCerrCapture(const ScopedCerrCapture&) = delete;
    ScopedCerrCapture& operator=(const ScopedCerrCapture&) = delete;

    std::string text() const { return _buffer.str(); }

private:
    std::ostringstream _buffer;
    std::streambuf* _saved;
};

// --------------------------------------------------------------------- tx id fixtures --

// A one-operation user transaction: index, nonce and payload all vary, so a tx id can be
// shown to depend on each of them separately.
Transaction make_user_tx(std::uint64_t index, std::uint32_t nonce, const std::string& encoded)
{
    Transaction tx;
    tx.index = index;
    UserOp op;
    op.nonce = nonce;
    op.expire_index = index + 100;
    op.encoded = encoded;
    tx.operations.emplace_back(op);
    return tx;
}

std::string packed_transaction(const Transaction& tx)
{
    std::ostringstream oss;
    yyraft::message::pack(oss, tx);
    return oss.str();
}

std::size_t open_fd_count()
{
    std::error_code ec;
    std::size_t count = 0;
    for (std::filesystem::directory_iterator it("/proc/self/fd", ec), end; it != end; it.increment(ec))
    {
        if (ec)
            break;
        ++count;
    }
    return count;
}

// Nothing a listing opened may outlive it: the caller's descriptor is its own, and every directory
// the walk opened -- the one it started from and each subdirectory it descended into -- has to be
// closed on the way out, including on the paths that end early. open_fd_count() reads 0 when
// /proc cannot be read at all, which a process with a stdin, a stdout and the directory it is
// counting through never does, so 0 is treated as a check that saw nothing rather than a pass.
void expect_no_fd_leak(std::size_t before, const char* what)
{
    BOOST_CHECK_MESSAGE(before > 0, what << ": /proc/self/fd was unreadable, the check is blind");
    const std::size_t after = open_fd_count();
    BOOST_CHECK_MESSAGE(after == before,
        what << ": " << before << " descriptors open before the listing, " << after << " after");
}

using FileList = std::vector<std::string>;

// the name a descriptor was opened on, through /proc/self/fd: the only way to tell which
// component of an open_path() result a descriptor belongs to
std::string fd_name(int fd)
{
    std::string path;
    BOOST_TEST_REQUIRE(yyraft::tool::fd_to_path(fd, &path));
    return std::filesystem::path(path).filename().string();
}

// a failing list comparison is about order and membership, so the message has to show the
// whole list rather than "values are not equal" (and the vectors themselves are not
// streamable through Boost's default printer)
std::string join_names(const FileList& names)
{
    std::string out;
    for (const std::string& name : names)
        out += (out.empty() ? std::string() : std::string(" ")) + name;
    return out;
}

void expect_list(const FileList& got, const FileList& expected, const char* what)
{
    BOOST_CHECK_MESSAGE(got == expected,
        what << ": got [" << join_names(got) << "], expected [" << join_names(expected) << "]");
}

// a.txt, b.bin, e/f.abc, sub/c.txt, sub/deep/d.txt and an empty directory other/ -- the
// tree the doc comment on get_file_list describes, one level deeper. Created deepest first,
// so nothing can depend on the walk order producing the sorted result the callers expect.
void build_standard_tree(ScratchDir& dir)
{
    dir.touch("sub/deep/d.txt");
    dir.touch("sub/c.txt");
    dir.touch("e/f.abc");
    dir.touch("b.bin");
    dir.touch("a.txt");
    dir.mkdir("other");
}

} // anonymous namespace

BOOST_AUTO_TEST_SUITE(RingBlkBufferTests)

// ============================================================ 1. empty file = EOF at 0
BOOST_AUTO_TEST_CASE(test_file_empty)
{
    TestFile file("empty.dat");
    BOOST_CHECK_EQUAL(file.size(), 0u);

    std::string sink;
    std::vector<ReadOutcome> log;
    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RingBuf2 buf(s, file.fd());
        co_await read_requests(&buf, {4, 1, 16}, &sink, &log);
        s->stop();
        co_return;
    });

    BOOST_TEST(log.size() == 3u);
    for (const auto& outcome : log)
    {
        BOOST_CHECK_EQUAL(outcome.bytes, 0u);
        // 0 means "end of file", and an empty file is end of file on the first ask
        BOOST_CHECK_EQUAL(outcome.error, 0);
    }
    BOOST_TEST(sink.empty());

    // asking for nothing must not touch the buffer at all, and must not report an error
    sink.clear();
    log.clear();
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RingBuf2 buf(s, file.fd());
        co_await read_requests(&buf, {0, 0}, &sink, &log);
        s->stop();
        co_return;
    });
    BOOST_TEST_REQUIRE(log.size() == 2u);
    BOOST_CHECK_EQUAL(log[0].bytes, 0u);
    BOOST_CHECK_EQUAL(log[0].error, 0);
    BOOST_CHECK_EQUAL(log[1].bytes, 0u);
    BOOST_CHECK_EQUAL(log[1].error, 0);
}

// ================================================== 2. one-byte file, both request sizes
BOOST_AUTO_TEST_CASE(test_file_one_byte)
{
    TestFile file("one_byte.dat");
    file.write_at(0, "X");
    BOOST_CHECK_EQUAL(file.size(), 1u);

    std::string sink;
    std::vector<ReadOutcome> log;
    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        // (a) ask for exactly the one byte, then ask again to see the EOF
        RingBuf2 exact(s, file.fd());
        co_await read_requests(&exact, {1, 1}, &sink, &log);

        // (b) ask for more than the file holds in a single request: the short segment
        //     ends the call, so the caller learns about EOF inside the same read
        RingBuf2 greedy(s, file.fd());
        co_await read_requests(&greedy, {8}, &sink, &log);

        // (c) a request the size of the whole ring against a 1-byte file
        RingBuf2 ringful(s, file.fd());
        co_await read_requests(&ringful, {16}, &sink, &log);
        s->stop();
        co_return;
    });

    BOOST_TEST_REQUIRE(log.size() == 4u);
    BOOST_CHECK_EQUAL(log[0].bytes, 1u);
    BOOST_CHECK_EQUAL(log[0].error, 0);       // the byte came, EOF not yet observed
    BOOST_CHECK_EQUAL(log[1].bytes, 0u);
    BOOST_CHECK_EQUAL(log[1].error, 0);       // EOF, and repeatable
    BOOST_CHECK_EQUAL(log[2].bytes, 1u);      // short request satisfied, then EOF
    BOOST_CHECK_EQUAL(log[2].error, 0);
    BOOST_CHECK_EQUAL(log[3].bytes, 1u);
    BOOST_CHECK_EQUAL(log[3].error, 0);
    BOOST_CHECK_EQUAL(sink.size(), 3u);
    BOOST_CHECK_EQUAL(sink, std::string("XXX"));
    expect_no_overread(log, {1, 1, 8, 16});
}

// ============================================================= 3. file with holes in it
BOOST_AUTO_TEST_CASE(test_file_with_hole)
{
    TestFile file("hole.dat");
    file.write_at(0, "abc");        // data
    file.truncate_to(1024);         // everything past 3 is a hole
    file.write_at(512, "xyz");      // data in the middle of the hole
    file.write_at(1023, "9");       // data in the very last byte
    BOOST_CHECK_EQUAL(file.size(), 1024u);

    // how sparse the file really is is filesystem business; the reader only cares that a
    // hole comes back as zero bytes, so this is informational
    off_t data_at = ::lseek(file.fd(), 3, SEEK_DATA);
    if (data_at == static_cast<off_t>(512))
        BOOST_TEST_MESSAGE("hole is sparse: first data after offset 3 sits at 512");
    else
        BOOST_TEST_MESSAGE("filesystem preallocated the hole (lseek SEEK_DATA gave "
            << data_at << "), reads still have to yield zeroes");

    std::string sink;
    std::vector<ReadOutcome> log;
    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        // ring is 12 bytes, chunks of 7: the hole is crossed by many small requests, by
        // requests that straddle the ring wrap, and by one request bigger than the ring
        RingBuf12 stepper(s, file.fd());
        co_await read_until_eof(&stepper, 7, &sink, &log);

        RingBuf12 big(s, file.fd());
        co_await read_requests(&big, {300}, &sink, &log);
        s->stop();
        co_return;
    });

    size_t drained = sink.size() - 300;
    BOOST_CHECK_EQUAL(drained, 1024u);
    // byte 0..2 data, 3..511 zeroes, 512..514 data, 515..1022 zeroes, 1023 data
    BOOST_CHECK_EQUAL(sink.substr(0, 1024), file.expected(0, 1024));
    BOOST_CHECK_EQUAL(std::string(sink.data() + 3, 5), std::string(5, '\0'));
    BOOST_CHECK_EQUAL(std::string(sink.data() + 100, 3), std::string(3, '\0'));
    BOOST_CHECK_EQUAL(sink.substr(1024), file.expected(0, 300));
    // 1024 = 146 * 7 + 2, so the drain is 146 satisfied requests, the short one that
    // reported EOF, and then the single 300 byte request on a fresh buffer
    BOOST_TEST_REQUIRE(log.size() == 148u);
    BOOST_CHECK_EQUAL(log[145].bytes, 7u);
    BOOST_CHECK_EQUAL(log[145].error, 0);
    BOOST_CHECK_EQUAL(log[146].bytes, 2u);
    BOOST_CHECK_EQUAL(log[146].error, 0);   // EOF came through a short read
    BOOST_CHECK_EQUAL(log[147].bytes, 300u);
    BOOST_CHECK_EQUAL(log[147].error, 0);
}

// ==================================================== 4a. tcp peer closes during a read
BOOST_AUTO_TEST_CASE(test_tcp_peer_close_mid_read)
{
    TcpPair pair;
    make_tcp_pair(&pair);
    peer_write(&pair, "0123456789");   // 10 bytes queued, request is for 32

    std::atomic<bool> read_issued { false };
    ReadOutcome first {};
    ReadOutcome second {};
    std::string sink;

    // the actor has to be up while the driver is parked, so it outlives the run call
    RingRunner runner;
    PeerActor actor(read_issued, 150, [&pair] { peer_close(&pair); });
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RingBuf64 buf(s, pair.buffer_fd);
        char data[64] = {};

        // the buffer takes what is there and then parks for the rest of the request; the
        // peer goes away while it is parked
        read_issued.store(true);
        first.bytes = co_await buf.read(data, 32, &first.error);
        sink.append(data, first.bytes);

        // reading an EOF'd socket again keeps saying EOF instead of erroring out
        second.bytes = co_await buf.read(data, 32, &second.error);
        s->stop();
        co_return;
    });

    BOOST_CHECK_EQUAL(first.bytes, 10u);
    BOOST_CHECK_EQUAL(first.error, 0);        // peer closed: EOF, not an error
    BOOST_CHECK_EQUAL(sink, std::string("0123456789"));
    BOOST_CHECK_EQUAL(second.bytes, 0u);
    BOOST_CHECK_EQUAL(second.error, 0);
}

// ==================================================== 4b. tcp peer resets during a read
BOOST_AUTO_TEST_CASE(test_tcp_peer_reset_mid_read)
{
    TcpPair pair;
    make_tcp_pair(&pair);
    peer_write(&pair, pattern_string(0, 8));

    std::atomic<bool> read_issued { false };
    ReadOutcome first {};
    ReadOutcome second {};
    std::string sink;

    RingRunner runner;
    PeerActor actor(read_issued, 100, [&pair] { peer_reset(&pair); });
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RingBuf64 buf(s, pair.buffer_fd);
        char data[64] = {};

        // take the 8 bytes that are in order first, so the reset cannot be blamed for
        // data that was never delivered
        first.bytes = co_await buf.read(data, 8, &first.error);
        sink.append(data, first.bytes);

        read_issued.store(true);
        second.bytes = co_await buf.read(data, 16, &second.error);
        s->stop();
        co_return;
    });

    BOOST_CHECK_EQUAL(first.bytes, 8u);
    BOOST_CHECK_EQUAL(first.error, 0);
    BOOST_CHECK_EQUAL(sink, pattern_string(0, 8));
    BOOST_TEST_REQUIRE(second.bytes == 0u);
    // an RST is the unrecoverable path: error is reported as negative
    BOOST_TEST_MESSAGE("reset read reported error " << second.error
        << " (" << ::strerror(-second.error) << ")");
    BOOST_TEST_REQUIRE(second.error < 0);
    BOOST_CHECK_EQUAL(second.error, -ECONNRESET);
}

// ============================== 4c. tcp data trickles in, request spans several segments
BOOST_AUTO_TEST_CASE(test_tcp_data_arrives_in_pieces)
{
    TcpPair pair;
    make_tcp_pair(&pair);
    peer_write(&pair, pattern_string(0, 5));   // first tranche

    std::atomic<bool> read_issued { false };
    std::string sink;
    std::vector<ReadOutcome> log;

    RingRunner runner;
    PeerActor actor(read_issued, 20, [&pair] {
        peer_write(&pair, pattern_string(5, 7));   // completes the 12
        peer_write(&pair, pattern_string(12, 2));  // half of the next request
        peer_write(&pair, pattern_string(14, 2));  // and its other half
    });
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RingBuf64 buf(s, pair.buffer_fd);
        // 12 asked, 5 present: parks until the rest shows up
        read_issued.store(true);
        co_await read_requests(&buf, {12}, &sink, &log);
        // then a second request fed by two smaller writes, so the buffer has to stitch
        // segments together again
        co_await read_requests(&buf, {4}, &sink, &log);
        s->stop();
        co_return;
    });

    BOOST_TEST_REQUIRE(log.size() == 2u);
    BOOST_CHECK_EQUAL(log[0].bytes, 12u);
    BOOST_CHECK_EQUAL(log[0].error, 0);
    BOOST_CHECK_EQUAL(log[1].bytes, 4u);
    BOOST_CHECK_EQUAL(log[1].error, 0);
    BOOST_CHECK_EQUAL(sink, pattern_string(0, 16));
}

// ==================================================================== 5. SegLength == 1
BOOST_AUTO_TEST_CASE(test_seglength_one)
{
    TestFile file("tiny_seg.dat");
    file.write_pattern_at(0, 24);

    using Tiny = yyraft::tool::RingStreamBuffer<1, 2>;    // 2 bytes of ring
    using Tiny3 = yyraft::tool::RingStreamBuffer<1, 3>;   // 3 bytes of ring

    std::string sink;
    std::vector<ReadOutcome> log;
    std::vector<size_t> one_by_one(24, 1);
    std::vector<size_t> plan = one_by_one;
    plan.push_back(24);
    plan.push_back(30);
    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        // one byte at a time: every head/tail transition of the smallest legal ring
        Tiny by_one(s, file.fd());
        co_await read_requests(&by_one, one_by_one, &sink, &log);

        // and the same file in a single greedy request, which has to loop through the
        // ring once per byte
        Tiny greedy(s, file.fd());
        co_await read_requests(&greedy, {24}, &sink, &log);

        // the request larger than the ring must still land whole
        Tiny3 three(s, file.fd());
        co_await read_requests(&three, {30}, &sink, &log);
        s->stop();
        co_return;
    });

    BOOST_TEST_REQUIRE(log.size() == 26u);
    for (size_t i = 0; i < 24; ++i)
    {
        BOOST_CHECK_EQUAL(log[i].bytes, 1u);
        BOOST_CHECK_EQUAL(log[i].error, 0);
    }
    BOOST_CHECK_EQUAL(log[24].bytes, 24u);   // whole file, no EOF seen yet
    BOOST_CHECK_EQUAL(log[24].error, 0);
    BOOST_CHECK_EQUAL(log[25].bytes, 24u);   // ring of 3 still short of the request
    BOOST_CHECK_EQUAL(log[25].error, 0);
    BOOST_CHECK_EQUAL(sink.size(), 72u);
    BOOST_CHECK_EQUAL(sink.substr(0, 24), file.expected(0, 24));
    BOOST_CHECK_EQUAL(sink.substr(24, 24), file.expected(0, 24));
    BOOST_CHECK_EQUAL(sink.substr(48, 24), file.expected(0, 24));
    expect_no_overread(log, plan);
}

// ================================================================== 6. SegCount == 2
BOOST_AUTO_TEST_CASE(test_segcount_two_and_odd_seglength)
{
    TestFile file("segcount2.dat");
    file.write_pattern_at(0, 100);

    using Ring = yyraft::tool::RingStreamBuffer<7, 2>;   // 14 bytes, non power-of-two

    std::string sink;
    std::vector<ReadOutcome> log;
    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        // requests that step through the ring boundary by 6 each time
        Ring stepper(s, file.fd());
        co_await read_requests(&stepper, {6, 6, 6, 6, 6, 6}, &sink, &log);

        // a request just under / exactly / just over the whole ring, all three served by
        // the same buffer, so they walk the file forward: 0..12, 13..26, 27..41
        Ring edge(s, file.fd());
        co_await read_requests(&edge, {13, 14, 15}, &sink, &log);

        // far beyond the ring, with the file running out underneath it
        Ring greedy(s, file.fd());
        co_await read_requests(&greedy, {1000}, &sink, &log);
        s->stop();
        co_return;
    });

    BOOST_TEST_REQUIRE(log.size() == 10u);
    for (size_t i = 0; i < 6; ++i)
    {
        BOOST_CHECK_EQUAL(log[i].bytes, 6u);
        BOOST_CHECK_EQUAL(log[i].error, 0);
    }
    BOOST_CHECK_EQUAL(log[6].bytes, 13u);
    BOOST_CHECK_EQUAL(log[7].bytes, 14u);   // exactly one ring worth
    BOOST_CHECK_EQUAL(log[8].bytes, 15u);   // one ring plus a byte, needs two fetches
    BOOST_CHECK_EQUAL(log[9].bytes, 100u);  // everything the file has, then EOF
    BOOST_CHECK_EQUAL(log[9].error, 0);
    for (size_t i = 0; i < 9; ++i)
        BOOST_CHECK_EQUAL(log[i].error, 0);

    BOOST_CHECK_EQUAL(sink.size(), 36u + 13u + 14u + 15u + 100u);
    BOOST_CHECK_EQUAL(sink.substr(0, 36), file.expected(0, 36));
    BOOST_CHECK_EQUAL(sink.substr(36, 13), file.expected(0, 13));
    BOOST_CHECK_EQUAL(sink.substr(49, 14), file.expected(13, 14));
    BOOST_CHECK_EQUAL(sink.substr(63, 15), file.expected(27, 15));
    BOOST_CHECK_EQUAL(sink.substr(78, 100), file.expected(0, 100));
    expect_no_overread(log, {6, 6, 6, 6, 6, 6, 13, 14, 15, 1000});
}

// ============================================================== 7. many small requests
BOOST_AUTO_TEST_CASE(test_user_small_reads)
{
    TestFile file("small_reads.dat");
    file.write_pattern_at(0, 1000);

    using Ring = yyraft::tool::RingStreamBuffer<64, 4>;   // 256 bytes
    std::vector<size_t> plan { 1, 2, 3, 5, 8, 13, 21, 34, 55, 89 };
    while (plan.back() < 1000)
    {
        size_t next = plan[plan.size() - 1] + plan[plan.size() - 2];
        if (next > 200)
            break;
        plan.push_back(next);
    }

    std::string sink;
    std::vector<ReadOutcome> log;
    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        Ring buf(s, file.fd());
        co_await read_requests(&buf, plan, &sink, &log);
        s->stop();
        co_return;
    });

    size_t planned = 0;
    for (size_t want : plan)
        planned += want;
    BOOST_TEST_REQUIRE(log.size() == plan.size());
    BOOST_CHECK_EQUAL(sink.size(), planned);
    BOOST_CHECK_LT(planned, 1000u);
    for (size_t i = 0; i < log.size(); ++i)
    {
        BOOST_CHECK_EQUAL(log[i].bytes, plan[i]);
        BOOST_CHECK_EQUAL(log[i].error, 0);
    }
    BOOST_CHECK_EQUAL(sink, file.expected(0, planned));
    expect_no_overread(log, plan);
}

// ==================================================== 8. requests over seg / over ring
BOOST_AUTO_TEST_CASE(test_user_large_reads)
{
    TestFile over_seg("large_over_seg.dat");
    over_seg.write_pattern_at(0, 200);
    TestFile exact_ring("large_exact_ring.dat");
    exact_ring.write_pattern_at(0, 64);   // == SegLength * SegCount
    TestFile ring_plus("large_ring_plus.dat");
    ring_plus.write_pattern_at(0, 65);

    using Ring = yyraft::tool::RingStreamBuffer<16, 4>;   // 64 bytes
    std::string sink;
    std::vector<ReadOutcome> log;
    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        // (a) bigger than one segment, smaller than the ring
        Ring a(s, over_seg.fd());
        co_await read_requests(&a, {40, 40}, &sink, &log);

        // (b) bigger than the whole ring
        Ring b(s, over_seg.fd());
        co_await read_requests(&b, {200}, &sink, &log);

        // (c) a file that is exactly one ring long: the fetch must not wrap the tail all
        //     the way back onto the head and make full data look like an empty buffer
        Ring c(s, exact_ring.fd());
        co_await read_requests(&c, {64, 64}, &sink, &log);

        // (d) one byte more than the ring
        Ring d(s, ring_plus.fd());
        co_await read_requests(&d, {65}, &sink, &log);

        // (e) far more than the ring against a file smaller than the request
        Ring e(s, over_seg.fd());
        co_await read_requests(&e, {100000}, &sink, &log);
        s->stop();
        co_return;
    });

    // seven requests were planned: a(2) + b(1) + c(2) + d(1) + e(1)
    BOOST_TEST_REQUIRE(log.size() == 7u);
    BOOST_CHECK_EQUAL(log[0].bytes, 40u);
    BOOST_CHECK_EQUAL(log[0].error, 0);
    BOOST_CHECK_EQUAL(log[1].bytes, 40u);
    BOOST_CHECK_EQUAL(log[1].error, 0);
    BOOST_CHECK_EQUAL(log[2].bytes, 200u);      // over the ring, file fits exactly
    BOOST_CHECK_EQUAL(log[2].error, 0);
    BOOST_CHECK_EQUAL(log[3].bytes, 64u);       // the full-ring case
    BOOST_CHECK_EQUAL(log[3].error, 0);
    BOOST_CHECK_EQUAL(log[4].bytes, 0u);        // and EOF after it is repeatable
    BOOST_CHECK_EQUAL(log[4].error, 0);
    BOOST_CHECK_EQUAL(log[5].bytes, 65u);
    BOOST_CHECK_EQUAL(log[5].error, 0);
    BOOST_CHECK_EQUAL(log[6].bytes, 200u);      // 100000 asked, 200 there
    BOOST_CHECK_EQUAL(log[6].error, 0);         // EOF, not an error

    BOOST_CHECK_EQUAL(sink.substr(0, 80), over_seg.expected(0, 80));
    BOOST_CHECK_EQUAL(sink.substr(80, 200), over_seg.expected(0, 200));
    BOOST_CHECK_EQUAL(sink.substr(280, 64), exact_ring.expected(0, 64));
    BOOST_CHECK_EQUAL(sink.substr(344, 65), ring_plus.expected(0, 65));
    BOOST_CHECK_EQUAL(sink.substr(409, 200), over_seg.expected(0, 200));
    BOOST_CHECK_EQUAL(sink.size(), 80u + 200u + 64u + 65u + 200u);
    expect_no_overread(log, {40, 40, 200, 64, 64, 65, 100000});
}

// ====================================================================== 9. 100M ring
BOOST_AUTO_TEST_CASE(test_huge_ring)
{
    static constexpr uint64_t OneMiB = 1024 * 1024;
    using Huge = yyraft::tool::RingStreamBuffer<OneMiB, 100>;   // 100 MiB of ring
    static_assert(OneMiB * 100 == 104857600, "ring size");

    TestFile file("huge.dat");
    file.write_pattern_at(0, 8 * OneMiB);

    std::string sink;
    std::vector<ReadOutcome> log;
    RingRunner runner;
    // 3 MiB + 5 MiB requested out of an 8 MiB file, through a ring bigger than the file;
    // the buffer is far too big for the stack, so it goes to the heap
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        auto buf = std::make_unique<Huge>(s, file.fd());
        co_await read_requests(buf.get(), {3 * OneMiB}, &sink, &log);
        co_await read_requests(buf.get(), {5 * OneMiB}, &sink, &log);

        // and once more as a single request that covers the entire file
        auto again = std::make_unique<Huge>(s, file.fd());
        co_await read_requests(again.get(), {9 * OneMiB}, &sink, &log);
        s->stop();
        co_return;
    }, 180);

    BOOST_TEST_REQUIRE(log.size() == 3u);
    BOOST_CHECK_EQUAL(log[0].bytes, 3 * OneMiB);
    BOOST_CHECK_EQUAL(log[0].error, 0);
    BOOST_CHECK_EQUAL(log[1].bytes, 5 * OneMiB);
    BOOST_CHECK_EQUAL(log[1].error, 0);
    BOOST_CHECK_EQUAL(log[2].bytes, 8 * OneMiB);   // whole file, request was bigger
    BOOST_CHECK_EQUAL(log[2].error, 0);

    BOOST_CHECK_EQUAL(sink.size(), 16 * OneMiB);
    BOOST_CHECK_EQUAL(sink.substr(0, 8 * OneMiB), file.expected(0, 8 * OneMiB));
    BOOST_CHECK_EQUAL(sink.substr(8 * OneMiB), file.expected(0, 8 * OneMiB));
}

BOOST_AUTO_TEST_SUITE_END()

// ======================================================= RingStreamBuffer file position --
BOOST_AUTO_TEST_SUITE(RingStreamBufferOffsetTests)

// offset() is the file position the reader has *consumed*, not the position the buffer has
// fetched ahead: journal uses it to locate the next block, so a value that ran ahead of the
// caller would make it skip bytes it never saw.
BOOST_AUTO_TEST_CASE(test_offset_tracks_consumed_bytes)
{
    TestFile file("offset_track.dat");
    file.write_pattern_at(0, 200);

    using Ring = yyraft::tool::RingStreamBuffer<16, 4>;   // 64 bytes of ring
    std::string sink;
    std::vector<ReadOutcome> log;
    std::vector<std::uint64_t> offsets;
    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        Ring buf(s, file.fd());
        // below one segment, across segments, and beyond the whole ring
        co_await read_with_offsets(&buf, {10, 70, 120}, &sink, &log, &offsets);
        s->stop();
        co_return;
    });

    BOOST_TEST_REQUIRE(offsets.size() == 4u);
    BOOST_CHECK_EQUAL(offsets[0], 0u);
    BOOST_CHECK_EQUAL(offsets[1], 10u);
    BOOST_CHECK_EQUAL(offsets[2], 80u);
    BOOST_CHECK_EQUAL(offsets[3], 200u);
    BOOST_CHECK_EQUAL(sink, file.expected(0, 200));
    BOOST_TEST_REQUIRE(log.size() == 3u);
    BOOST_CHECK_EQUAL(log[2].bytes, 120u);
    BOOST_CHECK_EQUAL(log[2].error, 0);
}

// the constructor's back_offset is the offset of the first byte to read, not decoration:
// the caller resumes a file where it left off, so both the data and offset() have to start
// there. A zero length request must not move anything.
BOOST_AUTO_TEST_CASE(test_offset_and_data_with_nonzero_back_offset)
{
    TestFile file("offset_start.dat");
    file.write_pattern_at(0, 64);

    using Ring = yyraft::tool::RingStreamBuffer<8, 2>;   // 16 bytes of ring
    std::string sink;
    std::vector<ReadOutcome> log;
    std::vector<std::uint64_t> offsets;
    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        Ring buf(s, file.fd(), 40);
        co_await read_with_offsets(&buf, {8, 0, 16, 24}, &sink, &log, &offsets);
        s->stop();
        co_return;
    });

    BOOST_TEST_REQUIRE(offsets.size() == 5u);
    BOOST_CHECK_EQUAL(offsets[0], 40u);
    BOOST_CHECK_EQUAL(offsets[1], 48u);
    BOOST_CHECK_EQUAL(offsets[2], 48u);   // an empty request leaves the position alone
    BOOST_CHECK_EQUAL(offsets[3], 64u);
    BOOST_CHECK_EQUAL(offsets[4], 64u);   // past the end, and it stays at the file size
    BOOST_CHECK_EQUAL(sink, file.expected(40, 24));
    BOOST_TEST_REQUIRE(log.size() == 4u);
    BOOST_CHECK_EQUAL(log[1].bytes, 0u);
    BOOST_CHECK_EQUAL(log[1].error, 0);
    BOOST_CHECK_EQUAL(log[2].bytes, 16u);
    BOOST_CHECK_EQUAL(log[3].bytes, 0u);
    BOOST_CHECK_EQUAL(log[3].error, 0);
}

BOOST_AUTO_TEST_SUITE_END()

// ===================================================== RingStreamBuffer under concurrency --
BOOST_AUTO_TEST_SUITE(RingStreamBufferConcurrentReadTests)

// Two coroutines reading the same buffer: _mutex serializes them, so together they must
// consume a contiguous stretch of the file with nothing replayed and nothing dropped.
// Which of them goes first is not fixed, so the assertions accept either partition.
BOOST_AUTO_TEST_CASE(test_concurrent_reads_partition_the_stream)
{
    TestFile file("concurrent_reads.dat");
    file.write_pattern_at(0, 200);

    using Ring = yyraft::tool::RingStreamBuffer<16, 4>;

    struct Report
    {
        std::string a;
        std::string b;
        int a_error = 1;
        int b_error = 1;
        std::uint64_t offset_after = 0;
    };
    Report rep;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        Ring buf(s, file.fd());
        yyasio::Event<bool> both_done{s};
        int finished = 0;   // only ever touched on the ring thread

        auto worker = [&](std::string* sink, int* error, size_t want) -> yyasio::Task<void> {
            std::vector<char> tmp(want);
            const size_t got = co_await buf.read(tmp.data(), want, error);
            sink->append(tmp.data(), got);
            if (++finished == 2)
                both_done.set(true);
            co_return;
        };

        worker(&rep.a, &rep.a_error, 30).detach();
        worker(&rep.b, &rep.b_error, 50).detach();
        co_await both_done.wait();
        rep.offset_after = buf.offset();
        s->stop();
        co_return;
    });

    BOOST_CHECK_EQUAL(rep.a.size(), 30u);
    BOOST_CHECK_EQUAL(rep.b.size(), 50u);
    BOOST_CHECK_EQUAL(rep.a_error, 0);
    BOOST_CHECK_EQUAL(rep.b_error, 0);

    const std::string expect_80 = file.expected(0, 80);
    BOOST_CHECK_MESSAGE(rep.a + rep.b == expect_80 || rep.b + rep.a == expect_80,
        "the two concurrent reads did not partition the first 80 bytes (a="
        << rep.a.size() << " b=" << rep.b.size() << ")");
    BOOST_CHECK_EQUAL(rep.offset_after, 80u);
}

// Same, with the requests together asking for more than the file holds: the second one has
// to come back short and report end of file (error 0), and the bytes handed out in total
// must be exactly the file.
BOOST_AUTO_TEST_CASE(test_concurrent_reads_stop_at_end_of_file)
{
    TestFile file("concurrent_eof.dat");
    file.write_pattern_at(0, 200);

    using Ring = yyraft::tool::RingStreamBuffer<16, 4>;

    struct Report
    {
        std::string joined;
        size_t a_bytes = 0;
        size_t b_bytes = 0;
        int a_error = 1;
        int b_error = 1;
        std::uint64_t offset_after = 0;
    };
    Report rep;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        Ring buf(s, file.fd());
        yyasio::Event<bool> both_done{s};
        int finished = 0;

        // the sink is shared on purpose: whatever order the two serialized reads land in,
        // their concatenation has to be the whole file
        auto worker = [&](size_t want, size_t* got_out, int* error_out) -> yyasio::Task<void> {
            std::vector<char> tmp(want);
            const size_t got = co_await buf.read(tmp.data(), want, error_out);
            rep.joined.append(tmp.data(), got);
            *got_out = got;
            if (++finished == 2)
                both_done.set(true);
            co_return;
        };

        worker(150, &rep.a_bytes, &rep.a_error).detach();
        worker(100, &rep.b_bytes, &rep.b_error).detach();
        co_await both_done.wait();
        rep.offset_after = buf.offset();
        s->stop();
        co_return;
    });

    BOOST_CHECK_EQUAL(rep.a_bytes + rep.b_bytes, 200u);
    BOOST_CHECK_EQUAL(rep.joined, file.expected(0, 200));
    // one of the two asked past the end, came back short, and was told it was end of file
    BOOST_CHECK_LT(std::min(rep.a_bytes, rep.b_bytes), 100u);
    BOOST_CHECK_MESSAGE(rep.a_error == 0 && rep.b_error == 0,
        "reading past the end of a file must report end of file, not an error: a_error="
        << rep.a_error << " b_error=" << rep.b_error);
    BOOST_CHECK_EQUAL(rep.offset_after, 200u);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================ hexlify --
BOOST_AUTO_TEST_SUITE(HexlifyTests)

// The array form is what every tx_id, NodeId and digest reaches the log through, so the
// two things that go wrong with byte formatting are pinned: a small value must keep its
// zero padding, and the length must be exactly two characters per byte.
BOOST_AUTO_TEST_CASE(test_hexlify_array)
{
    const std::array<uint8_t, 4> bytes {0x00, 0x0f, 0xa1, 0xff};
    BOOST_CHECK_EQUAL(yyraft::tool::hexlify(bytes), "000fa1ff");

    const std::array<uint8_t, 32> digest {};
    BOOST_CHECK_EQUAL(yyraft::tool::hexlify(digest).size(), 64u);
    BOOST_CHECK_EQUAL(yyraft::tool::hexlify(digest), std::string(64, '0'));

    const std::array<uint8_t, 0> empty {};
    BOOST_CHECK(yyraft::tool::hexlify(empty).empty());
}

BOOST_AUTO_TEST_SUITE_END()

// ========================================================================== get_tx_id --
BOOST_AUTO_TEST_SUITE(GetTxIdTests)

// The id is what the journal stores in every block header and what signatures are made
// over, so it has to be a pure function of the packed transaction: same bytes in, same
// digest out, and any change to index, nonce, payload or operation count changes it.
BOOST_AUTO_TEST_CASE(test_get_tx_id_is_deterministic)
{
    const Transaction tx = make_user_tx(7, 4242, "payload");

    const yyraft::message::TransactionIdType first = yyraft::tool::get_tx_id(tx);
    const yyraft::message::TransactionIdType second = yyraft::tool::get_tx_id(tx);
    // compared as hex: a digest is not streamable, and the hex form is also what the log
    // lines the journal writes show, so a failure reads like the log does
    BOOST_CHECK_EQUAL(yyraft::tool::hexlify(first), yyraft::tool::hexlify(second));
    BOOST_CHECK_EQUAL(first.size(), 32u);

    // and a copy that is equal by value has to give the same id, because the id is meant
    // to be recomputable from any deserialized transaction
    Transaction copy = tx;
    BOOST_CHECK_EQUAL(yyraft::tool::hexlify(yyraft::tool::get_tx_id(copy)),
        yyraft::tool::hexlify(first));
}

// get_tx_id is sha256 over message::pack of the transaction -- the id the journal writes
// and the id a verifier rebuilds have to come from the same bytes, so that a difference in
// pack() shows up as a failed digest instead of as a silent mismatch elsewhere
BOOST_AUTO_TEST_CASE(test_get_tx_id_is_sha256_of_the_packed_transaction)
{
    const Transaction tx = make_user_tx(3, 99, "some encoded operation");
    const std::string packed = packed_transaction(tx);
    BOOST_REQUIRE(!packed.empty());

    BOOST_CHECK_EQUAL(yyraft::tool::hexlify(yyraft::tool::get_tx_id(tx)),
        yyraft::tool::hexlify(yyraft::encryption::sha256(packed)));
}

BOOST_AUTO_TEST_CASE(test_get_tx_id_depends_on_every_field)
{
    const yyraft::message::TransactionIdType base = yyraft::tool::get_tx_id(make_user_tx(1, 1, "abc"));

    // the index: two transactions with the same content at different positions are
    // different entries of the log
    BOOST_CHECK(yyraft::tool::get_tx_id(make_user_tx(2, 1, "abc")) != base);
    // the nonce, which is what the replay guard keys on
    BOOST_CHECK(yyraft::tool::get_tx_id(make_user_tx(1, 2, "abc")) != base);
    // the payload, including one bit of it
    BOOST_CHECK(yyraft::tool::get_tx_id(make_user_tx(1, 1, "abd")) != base);
    // and a payload that only differs in length, where a reader that trusted the
    // serialized framing by accident would produce the same digest
    BOOST_CHECK(yyraft::tool::get_tx_id(make_user_tx(1, 1, "abcd")) != base);

    // no operation versus one operation
    Transaction empty_tx;
    empty_tx.index = 1;
    const yyraft::message::TransactionIdType empty_id = yyraft::tool::get_tx_id(empty_tx);
    BOOST_CHECK(empty_id != base);

    // two empty transactions at different indices: the index must be inside the digest,
    // otherwise an id could not tell two replay guards apart
    Transaction empty_tx_2;
    empty_tx_2.index = 2;
    BOOST_CHECK(yyraft::tool::get_tx_id(empty_tx_2) != empty_id);

    // two operations, distinguished by the second one only
    Transaction two_ops = make_user_tx(1, 1, "abc");
    UserOp another;
    another.nonce = 5;
    another.expire_index = 101;
    another.encoded = "abc";
    two_ops.operations.emplace_back(another);
    BOOST_CHECK(yyraft::tool::get_tx_id(two_ops) != base);

    Transaction two_ops_swapped = make_user_tx(1, 1, "abc");
    UserOp first;
    first.nonce = 5;
    first.expire_index = 101;
    first.encoded = "abc";
    two_ops_swapped.operations.emplace_back(first);
    two_ops_swapped.operations.emplace_back(two_ops.operations.front());
    BOOST_CHECK(yyraft::tool::get_tx_id(two_ops_swapped) != yyraft::tool::get_tx_id(two_ops));
}

BOOST_AUTO_TEST_SUITE_END()

// ======================================================================== get_file_list --
BOOST_AUTO_TEST_SUITE(GetFileListTests)

// default: regular files only, the whole tree, paths relative to dir with '/' separators,
// sorted so the result is stable across calls (the walk order itself is unspecified)
BOOST_AUTO_TEST_CASE(test_get_file_list_default_is_the_whole_file_tree)
{
    ScratchDir dir("fl_standard");
    build_standard_tree(dir);

    const FileList files = yyraft::tool::get_file_list(dir.root_str());
    const FileList expected {"a.txt", "b.bin", "e/f.abc", "sub/c.txt", "sub/deep/d.txt"};
    expect_list(files, expected, "whole tree, files only");

    // created in a different order, listed the same way
    ScratchDir again("fl_standard_again");
    build_standard_tree(again);
    expect_list(yyraft::tool::get_file_list(again.root_str()), expected, "same tree, twice");
}

// directory_only picks one kind, it does not add directories on top of the files
BOOST_AUTO_TEST_CASE(test_get_file_list_directories_only)
{
    ScratchDir dir("fl_dirs");
    build_standard_tree(dir);

    const FileList dirs = yyraft::tool::get_file_list(dir.root_str(), -1, true);
    const FileList expected {"e", "other", "sub", "sub/deep"};
    expect_list(dirs, expected, "directories only");
}

// max_depth == 0 stops at the entries directly under dir
BOOST_AUTO_TEST_CASE(test_get_file_list_depth_zero)
{
    ScratchDir dir("fl_depth0");
    build_standard_tree(dir);

    const FileList files = yyraft::tool::get_file_list(dir.root_str(), 0);
    const FileList expected {"a.txt", "b.bin"};
    expect_list(files, expected, "depth 0, files only");

    const FileList dirs = yyraft::tool::get_file_list(dir.root_str(), 0, true);
    const FileList expected_dirs {"e", "other", "sub"};
    expect_list(dirs, expected_dirs, "depth 0, directories only");
}

// max_depth == 1 also descends one level: entries at that depth are still collected, only
// their subdirectories are not entered
BOOST_AUTO_TEST_CASE(test_get_file_list_depth_one)
{
    ScratchDir dir("fl_depth1");
    build_standard_tree(dir);

    const FileList files = yyraft::tool::get_file_list(dir.root_str(), 1);
    const FileList expected {"a.txt", "b.bin", "e/f.abc", "sub/c.txt"};
    expect_list(files, expected, "depth 1");
    // sub/deep/d.txt sits at depth 2 and must be the only thing missing
    BOOST_CHECK(std::find(files.begin(), files.end(), "sub/deep/d.txt") == files.end());
}

// a negative max_depth is unlimited; the disable-recursion branch must never trigger for
// it, or a depth of -1 would behave like 0
BOOST_AUTO_TEST_CASE(test_get_file_list_negative_depth_is_unlimited)
{
    ScratchDir dir("fl_depth_negative");
    build_standard_tree(dir);

    BOOST_CHECK_EQUAL(yyraft::tool::get_file_list(dir.root_str(), -1).size(), 5u);
    expect_list(yyraft::tool::get_file_list(dir.root_str(), -1),
        yyraft::tool::get_file_list(dir.root_str()), "-1 and the default are the same walk");
    BOOST_CHECK_EQUAL(yyraft::tool::get_file_list(dir.root_str(), -7).size(), 5u);
}

// an empty directory is a perfectly good empty list, and so is a directory of nothing but
// subdirectories when the caller asked for files
BOOST_AUTO_TEST_CASE(test_get_file_list_empty_and_fileless_trees)
{
    ScratchDir empty_dir("fl_empty");
    BOOST_CHECK(yyraft::tool::get_file_list(empty_dir.root_str()).empty());
    BOOST_CHECK(yyraft::tool::get_file_list(empty_dir.root_str(), -1, true).empty());

    ScratchDir only_dirs("fl_only_dirs");
    only_dirs.mkdir("a/b");
    BOOST_CHECK(yyraft::tool::get_file_list(only_dirs.root_str()).empty());
    const FileList expected {"a", "a/b"};
    expect_list(yyraft::tool::get_file_list(only_dirs.root_str(), -1, true), expected,
        "fileless tree, directories only");
}

// a directory that is not there yields an empty list rather than an exception: every caller
// runs this during startup, where "nothing yet" and "cannot read it" have to be told apart
// by more than this return value (see the note on get_file_list_async's ec)
BOOST_AUTO_TEST_CASE(test_get_file_list_missing_directory)
{
    ScratchDir dir("fl_missing");
    const std::string absent = (dir.root() / "never_created").string();
    BOOST_CHECK(!dir.exists("never_created"));

    BOOST_CHECK_NO_THROW(yyraft::tool::get_file_list(absent));
    BOOST_CHECK(yyraft::tool::get_file_list(absent).empty());
}

// a symlink to a file is collected, and a symlink to a directory is not descended into.
// The names it produces are recorded as they are today, and they are wrong: relative()
// canonicalises both arguments, so a symlink is entered under its *target's* name and the
// link's own name disappears. The snapshot inventory is built through this call, so a user
// directory holding a symlink gets an inventory entry that names a different file than the
// one its machine wrote -- fix get_file_list and this case together, expecting
// {"a.txt", "link.txt", "sub/c.txt"} and {"linkdir", "sub"} there.
BOOST_AUTO_TEST_CASE(test_get_file_list_reports_symlinks_by_their_target_name)
{
    ScratchDir dir("fl_symlinks");
    dir.touch("a.txt");
    dir.mkdir("sub");
    dir.touch("sub/c.txt");
    dir.symlink_to("a.txt", "link.txt");
    dir.symlink_to("sub", "linkdir");

    const FileList files = yyraft::tool::get_file_list(dir.root_str());
    const FileList expected {"a.txt", "a.txt", "sub/c.txt"};
    expect_list(files, expected, "a file symlink is listed under its target's name");

    // the linked directory is still not walked through: sub/c.txt appears once, and nothing
    // appears under the linkdir name
    const FileList dirs = yyraft::tool::get_file_list(dir.root_str(), -1, true);
    const FileList expected_dirs {"sub", "sub"};
    expect_list(dirs, expected_dirs, "a directory symlink is listed under its target's name");
    BOOST_CHECK(std::find(files.begin(), files.end(), "linkdir/c.txt") == files.end());
}

// skip_permission_denied means one unreadable subdirectory costs its own contents and
// nothing else: the walk must not stop half way through the tree
BOOST_AUTO_TEST_CASE(test_get_file_list_skips_unreadable_directories)
{
    if (::geteuid() == 0)
    {
        BOOST_TEST_MESSAGE("skipped: running as root, permission bits are not enforced");
        return;
    }
    ScratchDir dir("fl_unreadable");
    dir.touch("a.txt");
    dir.mkdir("locked");
    dir.touch("locked/hidden.txt");
    dir.touch("sub/c.txt");
    dir.make_unreadable("locked");

    const FileList files = yyraft::tool::get_file_list(dir.root_str());
    const FileList expected {"a.txt", "sub/c.txt"};
    expect_list(files, expected, "unreadable subdirectory is skipped, walk continues");
}

BOOST_AUTO_TEST_SUITE_END()

// =================================================================== get_file_list_async --
BOOST_AUTO_TEST_SUITE(GetFileListAsyncTests)

struct AsyncReport
{
    FileList files;
    FileList dirs;
    FileList depth0;
    FileList missing;
    int ec_files = -1;
    int ec_dirs = -1;
    int ec_depth0 = -1;
    int ec_missing = -1;
};

// The async form is the same walk on a worker thread, so for every parameter combination
// it has to return exactly what the synchronous form returns: the snapshot and journal
// paths branch on it while these cases pin the plain behaviour, and the two must not drift.
BOOST_AUTO_TEST_CASE(test_get_file_list_async_matches_the_sync_walk)
{
    ScratchDir dir("fl_async");
    build_standard_tree(dir);

    AsyncReport rep;
    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        rep.files = co_await yyraft::tool::get_file_list_async(s, dir.root_str(), &rep.ec_files);
        rep.dirs = co_await yyraft::tool::get_file_list_async(
            s, dir.root_str(), &rep.ec_dirs, -1, true);
        rep.depth0 = co_await yyraft::tool::get_file_list_async(
            s, dir.root_str(), &rep.ec_depth0, 0);
        const std::string absent = (dir.root() / "never_created").string();
        rep.missing = co_await yyraft::tool::get_file_list_async(s, absent, &rep.ec_missing);
        s->stop();
        co_return;
    });

    expect_list(rep.files, yyraft::tool::get_file_list(dir.root_str()), "files, both forms");
    expect_list(rep.dirs, yyraft::tool::get_file_list(dir.root_str(), -1, true),
        "directories, both forms");
    expect_list(rep.depth0, yyraft::tool::get_file_list(dir.root_str(), 0),
        "depth 0, both forms");
    BOOST_CHECK_EQUAL(rep.files.size(), 5u);

    // What ec says, recorded as it is rather than as one would like it to be: ec says whether
    // run_in_thread handed the walk over (YYASIO_OK leaves 0, anything else becomes ECANCELED), so
    // it is 0 for all four calls above -- including the one
    // for a directory that does not exist. It says nothing about the listing, because
    // get_file_list swallows its std::error_code: "cannot read this directory" and "nothing
    // in here" both arrive as ec == 0 with an empty list, which is how a caller ends up
    // treating an unreadable journal directory as a freshly bootstrapped node.
    BOOST_CHECK_EQUAL(rep.ec_files, 0);
    BOOST_CHECK_EQUAL(rep.ec_dirs, 0);
    BOOST_CHECK_EQUAL(rep.ec_depth0, 0);
    BOOST_CHECK_EQUAL(rep.ec_missing, 0);
    BOOST_CHECK(rep.missing.empty());
}

// Nothing is cached between calls: a caller that creates a journal file and then asks
// again has to see it. Each call gets its own worker, so a stale list is not some
// process-wide state that a second call could trip over either.
BOOST_AUTO_TEST_CASE(test_get_file_list_async_sees_entries_created_in_between)
{
    ScratchDir dir("fl_async_live");
    dir.touch("journal_1");

    struct Report
    {
        FileList first;
        FileList second;
        FileList third;
    } rep;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        int ec = -1;
        rep.first = co_await yyraft::tool::get_file_list_async(s, dir.root_str(), &ec);
        s->stop();
        co_return;
    });

    dir.touch("journal_2");
    dir.touch("sub/journal_3");

    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        int ec = -1;
        rep.second = co_await yyraft::tool::get_file_list_async(s, dir.root_str(), &ec);
        s->stop();
        co_return;
    });

    expect_list(rep.first, FileList {"journal_1"}, "list before anything was created");
    expect_list(rep.second, FileList {"journal_1", "journal_2", "sub/journal_3"},
        "list after two more files appeared");

    // and a directory_only walk of the same tree still refuses to mix the two kinds
    RingRunner dirs_runner;
    dirs_runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        int ec = -1;
        rep.third = co_await yyraft::tool::get_file_list_async(s, dir.root_str(), &ec, -1, true);
        s->stop();
        co_return;
    });
    expect_list(rep.third, FileList {"sub"}, "directory_only walk of the same tree");
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================= get_file_list(dirfd) --
BOOST_AUTO_TEST_SUITE(GetFileListByFdTests)

// one directory, regular files only: what readdir() hands back here is the whole list, so
// nothing under sub/ or sub/deep/ may appear, and the order is sorted rather than the
// directory's own
BOOST_AUTO_TEST_CASE(test_by_fd_lists_the_top_level_files)
{
    ScratchDir dir("fl_fd_top");
    build_standard_tree(dir);

    DirFd fd(dir.root());
    const std::size_t fds_before = open_fd_count();
    const FileList files = yyraft::tool::get_file_list(fd.get());
    expect_list(files, FileList {"a.txt", "b.bin"}, "one level, files only");

    // the path form with max_depth 0 is the same listing, and the two must not drift
    expect_list(files, yyraft::tool::get_file_list(dir.root_str(), 0), "fd form vs path form");
    expect_no_fd_leak(fds_before, "one level, files only");
}

// fdopendir() takes ownership of the descriptor it is handed, so the caller's has to come
// back usable: listing twice through the same one is the simplest proof of that
BOOST_AUTO_TEST_CASE(test_by_fd_keeps_the_callers_descriptor)
{
    ScratchDir dir("fl_fd_keep");
    dir.touch("a.txt");

    DirFd fd(dir.root());
    expect_list(yyraft::tool::get_file_list(fd.get()), FileList {"a.txt"}, "first listing");
    expect_list(yyraft::tool::get_file_list(fd.get()), FileList {"a.txt"},
        "second listing through the same descriptor");
    BOOST_CHECK_NE(::fcntl(fd.get(), F_GETFD), -1);

    // and it still names the directory: an entry can be opened relative to it
    const int file_fd = ::openat(fd.get(), "a.txt", O_RDONLY | O_CLOEXEC);
    BOOST_CHECK_GE(file_fd, 0);
    if (file_fd >= 0)
        ::close(file_fd);
}

// the entry kind filter is the path form's: a directory is not a file, and a symlink is not
// followed into the list under its target's name the way fs::relative() does
BOOST_AUTO_TEST_CASE(test_by_fd_keeps_regular_files_only)
{
    ScratchDir dir("fl_fd_kind");
    dir.touch("a.txt");
    dir.mkdir("sub");
    dir.touch("sub/c.txt");
    dir.symlink_to("a.txt", "link.txt");
    dir.symlink_to("sub", "linkdir");

    DirFd fd(dir.root());
    expect_list(yyraft::tool::get_file_list(fd.get()), FileList {"a.txt"},
        "directories and symlinks are not regular files");
}

// nothing to list is not a failure: an empty directory, a descriptor that is not one, and a
// descriptor that is already closed all come back empty -- the path form swallows its error
// the same way, and callers tell the two states apart by other means
BOOST_AUTO_TEST_CASE(test_by_fd_empty_and_bad_descriptor)
{
    ScratchDir empty_dir("fl_fd_empty");
    DirFd fd(empty_dir.root());
    const std::size_t fds_before = open_fd_count();
    BOOST_CHECK(yyraft::tool::get_file_list(fd.get()).empty());

    BOOST_CHECK_NO_THROW(yyraft::tool::get_file_list(-1));
    BOOST_CHECK(yyraft::tool::get_file_list(-1).empty());

    const int closed_fd = ::open(empty_dir.root().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    BOOST_REQUIRE_GE(closed_fd, 0);
    ::close(closed_fd);
    BOOST_CHECK(yyraft::tool::get_file_list(closed_fd).empty());

    // an empty directory and a descriptor that cannot be used at all both come back empty, and
    // neither path may leave a descriptor behind
    expect_no_fd_leak(fds_before, "empty and unusable descriptors");
}

// nothing is cached between calls: a file created after one listing shows up in the next
BOOST_AUTO_TEST_CASE(test_by_fd_sees_entries_created_in_between)
{
    ScratchDir dir("fl_fd_live");
    DirFd fd(dir.root());

    BOOST_CHECK(yyraft::tool::get_file_list(fd.get()).empty());
    dir.touch("journal_1");
    dir.touch("sub/journal_2");
    expect_list(yyraft::tool::get_file_list(fd.get()), FileList {"journal_1"},
        "what appeared at the top level since the previous listing");
}

BOOST_AUTO_TEST_SUITE_END()

// ==================================================== get_file_list_by_fd_async --
BOOST_AUTO_TEST_SUITE(GetFileListByFdAsyncTests)

// The descriptor forms answer one directory, so the tree the path form walks is the right
// comparison: every kind comes back by default -- files *and* directories -- and anything
// below the top level is named relative to the descriptor, exactly as the path form names
// it. The union assertion at the end is what keeps the two from drifting.
BOOST_AUTO_TEST_CASE(test_by_fd_async_default_lists_both_kinds)
{
    ScratchDir dir("fl_fd_async_default");
    build_standard_tree(dir);
    DirFd fd(dir.root());

    struct Report
    {
        FileList got;
        int ec = -1;
    } rep;

    const std::size_t fds_before = open_fd_count();

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        rep.got = co_await yyraft::tool::get_file_list_by_fd_async(s, fd.get(), &rep.ec);
        s->stop();
        co_return;
    });

    expect_list(rep.got,
        FileList {"a.txt", "b.bin", "e", "e/f.abc", "other", "sub", "sub/c.txt", "sub/deep",
            "sub/deep/d.txt"},
        "files and directories, whole tree");

    // the path form splits the two kinds, so the union of its two walks is what the
    // descriptor form claims to be
    FileList expected = yyraft::tool::get_file_list(dir.root_str());
    for (const std::string& name : yyraft::tool::get_file_list(dir.root_str(), -1, true))
        expected.push_back(name);
    std::sort(expected.begin(), expected.end());
    expect_list(rep.got, expected, "descriptor form vs the union of the path form's two walks");

    BOOST_CHECK_EQUAL(rep.ec, 0);
    expect_no_fd_leak(fds_before, "files and directories, whole tree");
}

// directory_only picks one kind out, the way it does in the path form
BOOST_AUTO_TEST_CASE(test_by_fd_async_directory_only_keeps_directories)
{
    ScratchDir dir("fl_fd_async_dirs");
    build_standard_tree(dir);
    DirFd fd(dir.root());

    struct Report
    {
        FileList got;
        int ec = -1;
    } rep;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        rep.got = co_await yyraft::tool::get_file_list_by_fd_async(s, fd.get(), &rep.ec, -1, true);
        s->stop();
        co_return;
    });

    expect_list(rep.got, FileList {"e", "other", "sub", "sub/deep"}, "directories only");
    BOOST_CHECK_EQUAL(rep.ec, 0);
}

// A tree three directories deep, one deeper than the standard one: each limit has to stop
// exactly at its own level, so a limit of 2 and a limit of 3 must not produce the same
// list. depth counts from the entries directly inside the descriptor.
BOOST_AUTO_TEST_CASE(test_by_fd_async_depth_limit_stops_at_the_level)
{
    ScratchDir dir("fl_fd_async_depth");
    build_standard_tree(dir);
    dir.touch("sub/deep/more/x.txt");
    DirFd fd(dir.root());

    struct Report
    {
        FileList depth0;
        FileList depth1;
        FileList depth2;
        FileList depth3;
        FileList unlimited;
    } rep;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        int ec = 0;
        rep.depth0 = co_await yyraft::tool::get_file_list_by_fd_async(s, fd.get(), &ec, 0);
        rep.depth1 = co_await yyraft::tool::get_file_list_by_fd_async(s, fd.get(), &ec, 1);
        rep.depth2 = co_await yyraft::tool::get_file_list_by_fd_async(s, fd.get(), &ec, 2);
        rep.depth3 = co_await yyraft::tool::get_file_list_by_fd_async(s, fd.get(), &ec, 3);
        rep.unlimited = co_await yyraft::tool::get_file_list_by_fd_async(s, fd.get(), &ec);
        s->stop();
        co_return;
    });

    expect_list(rep.depth0, FileList {"a.txt", "b.bin", "e", "other", "sub"}, "depth 0");
    expect_list(rep.depth1,
        FileList {"a.txt", "b.bin", "e", "e/f.abc", "other", "sub", "sub/c.txt", "sub/deep"},
        "depth 1");
    expect_list(rep.depth2,
        FileList {"a.txt", "b.bin", "e", "e/f.abc", "other", "sub", "sub/c.txt", "sub/deep",
            "sub/deep/d.txt", "sub/deep/more"},
        "depth 2");
    expect_list(rep.depth3,
        FileList {"a.txt", "b.bin", "e", "e/f.abc", "other", "sub", "sub/c.txt", "sub/deep",
            "sub/deep/d.txt", "sub/deep/more", "sub/deep/more/x.txt"},
        "depth 3");
    expect_list(rep.unlimited, rep.depth3, "a negative limit is the whole tree, same as 3 here");
}

// A tree deeper than any caller should build: d1 .. d100 with one file at every level, so the
// k-th directory sits at depth k - 1 and the file beside it at depth k. That puts the interesting
// limits exactly where the answer changes -- 99 reaches the deepest directory and stops there,
// 100 adds the file inside it, 101 and 1000 have nothing left to reach.
BOOST_AUTO_TEST_CASE(test_by_fd_async_hundred_level_tree)
{
    constexpr int levels = 100;

    ScratchDir dir("fl_fd_async_100");
    std::string level_dir;
    for (int level = 1; level <= levels; ++level)
    {
        if (!level_dir.empty())
            level_dir += "/";
        level_dir += "d" + std::to_string(level);
        dir.touch(level_dir + "/f" + std::to_string(level));
    }

    // what each combination has to return, built the way the tree is: a directory at depth
    // level - 1, the file beside it at depth level
    const auto expected = [=](int max_depth, bool directory_only) {
        FileList names;
        std::string path;
        for (int level = 1; level <= levels; ++level)
        {
            path += (path.empty() ? "" : "/") + ("d" + std::to_string(level));
            if (max_depth < 0 || level - 1 <= max_depth)
                names.push_back(path);
            if (!directory_only && (max_depth < 0 || level <= max_depth))
                names.push_back(path + "/f" + std::to_string(level));
        }
        std::sort(names.begin(), names.end());
        return names;
    };

    const int limits[6] = {0, 1, 99, 100, 101, 1000};

    struct Report
    {
        FileList got[6][2]; // [limit][directory_only]
        int ec[6][2] = {};
    } rep;

    DirFd fd(dir.root());
    const std::size_t fds_before = open_fd_count();
    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        for (int i = 0; i < 6; ++i)
        {
            rep.got[i][0] =
                co_await yyraft::tool::get_file_list_by_fd_async(s, fd.get(), &rep.ec[i][0], limits[i]);
            rep.got[i][1] = co_await yyraft::tool::get_file_list_by_fd_async(
                s, fd.get(), &rep.ec[i][1], limits[i], true);
        }
        s->stop();
        co_return;
    });

    for (int i = 0; i < 6; ++i)
    {
        BOOST_TEST_CONTEXT("max_depth=" << limits[i])
        {
            expect_list(rep.got[i][0], expected(limits[i], false), "files and directories");
            expect_list(rep.got[i][1], expected(limits[i], true), "directories only");
            BOOST_CHECK_EQUAL(rep.ec[i][0], 0);
            BOOST_CHECK_EQUAL(rep.ec[i][1], 0);
        }
    }

    // the counts the generated lists stand on, written out so a bug in the expectation cannot
    // vouch for a bug in the walk: f<k> sits at depth k, so a limit of k keeps the first k files
    // and every directory down to d<k+1>
    BOOST_CHECK_EQUAL(rep.got[0][0].size(), 1u);   // d1 only, depth 0 holds no file
    BOOST_CHECK_EQUAL(rep.got[0][1].size(), 1u);
    BOOST_CHECK_EQUAL(rep.got[1][0].size(), 3u);   // d1, d1/d2 and d1/f1
    BOOST_CHECK_EQUAL(rep.got[1][1].size(), 2u);   // d1 and d1/d2
    BOOST_CHECK_EQUAL(rep.got[2][0].size(), 199u); // all 100 directories and f1 .. f99
    BOOST_CHECK_EQUAL(rep.got[2][1].size(), 100u); // every directory, not one file
    BOOST_CHECK_EQUAL(rep.got[3][0].size(), 200u); // f100 fills the last level
    BOOST_CHECK_EQUAL(rep.got[3][1].size(), 100u);
    BOOST_CHECK_EQUAL(rep.got[4][0].size(), 200u); // nothing exists deeper than 100
    BOOST_CHECK_EQUAL(rep.got[4][1].size(), 100u);
    BOOST_CHECK_EQUAL(rep.got[5][0].size(), 200u);
    BOOST_CHECK_EQUAL(rep.got[5][1].size(), 100u);

    // and the far end is reached exactly when the limit says so
    const std::string deepest_dir = level_dir;
    const std::string deepest_file = deepest_dir + "/f100";
    const auto lists = [](const FileList& names, const std::string& name) {
        return std::find(names.begin(), names.end(), name) != names.end();
    };
    BOOST_CHECK(lists(rep.got[2][1], deepest_dir)); // 99 still names the deepest directory
    BOOST_CHECK(!lists(rep.got[2][0], deepest_file)); // but not the file inside it
    BOOST_CHECK(lists(rep.got[3][0], deepest_file));  // 100 does

    // 100 directories were opened along the way, up to 12 walks deep: not one of them may still
    // be open now, and neither may the one the walk started from
    expect_no_fd_leak(fds_before, "hundred level tree");
}

// the entry kind filter never follows a link: a symlink to a file and one to a directory are
// both left out, where the path form lists them under their target's name
BOOST_AUTO_TEST_CASE(test_by_fd_async_leaves_symlinks_out)
{
    ScratchDir dir("fl_fd_async_symlinks");
    dir.touch("a.txt");
    dir.mkdir("sub");
    dir.touch("sub/c.txt");
    dir.symlink_to("a.txt", "link.txt");
    dir.symlink_to("sub", "linkdir");
    DirFd fd(dir.root());

    struct Report
    {
        FileList got;
        int ec = -1;
    } rep;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        rep.got = co_await yyraft::tool::get_file_list_by_fd_async(s, fd.get(), &rep.ec);
        s->stop();
        co_return;
    });

    expect_list(rep.got, FileList {"a.txt", "sub", "sub/c.txt"},
        "neither the link nor what it points at is listed twice");
    BOOST_CHECK_EQUAL(rep.ec, 0);
}

// Listing twice through one descriptor has to work, the second time including what appeared
// in between: the walk opens a descriptor of its own from the caller's, rather than dup'ing
// it, because dup shares the read offset and a second walk would start where the first ended.
BOOST_AUTO_TEST_CASE(test_by_fd_async_keeps_the_callers_descriptor)
{
    ScratchDir dir("fl_fd_async_keep");
    dir.touch("a.txt");
    DirFd fd(dir.root());

    struct Report
    {
        FileList first;
        FileList second;
        int ec_first = -1;
        int ec_second = -1;
    } rep;

    const std::size_t fds_before = open_fd_count();

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        rep.first = co_await yyraft::tool::get_file_list_by_fd_async(s, fd.get(), &rep.ec_first);
        s->stop();
        co_return;
    });

    dir.touch("b.txt");
    dir.touch("sub/c.txt");

    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        rep.second = co_await yyraft::tool::get_file_list_by_fd_async(s, fd.get(), &rep.ec_second);
        s->stop();
        co_return;
    });

    expect_list(rep.first, FileList {"a.txt"}, "first walk");
    expect_list(rep.second, FileList {"a.txt", "b.txt", "sub", "sub/c.txt"}, "second walk");
    BOOST_CHECK_EQUAL(rep.ec_first, 0);
    BOOST_CHECK_EQUAL(rep.ec_second, 0);

    // and the descriptor still names the directory afterwards
    BOOST_CHECK_NE(::fcntl(fd.get(), F_GETFD), -1);
    const int file_fd = ::openat(fd.get(), "a.txt", O_RDONLY | O_CLOEXEC);
    BOOST_CHECK_GE(file_fd, 0);
    if (file_fd >= 0)
        ::close(file_fd);

    expect_no_fd_leak(fds_before, "two walks through the same descriptor");
}

// a descriptor that cannot be opened is an error here, not an empty directory: the two
// states callers have to tell apart arrive as an empty list with ec == 0 and an empty list
// with ec == EBADF
BOOST_AUTO_TEST_CASE(test_by_fd_async_reports_a_bad_descriptor)
{
    struct Report
    {
        FileList got;
        int ec = 0;
    } rep;

    const std::size_t fds_before = open_fd_count();

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        rep.got = co_await yyraft::tool::get_file_list_by_fd_async(s, -1, &rep.ec);
        s->stop();
        co_return;
    });

    BOOST_CHECK(rep.got.empty());
    BOOST_CHECK_EQUAL(rep.ec, EBADF);
    expect_no_fd_leak(fds_before, "a descriptor that cannot be opened");
}

BOOST_AUTO_TEST_SUITE_END()

// ========================================================================= CleanupGuard --
BOOST_AUTO_TEST_SUITE(CleanupGuardTests)

struct GuardReport
{
    bool registered_fd_closed = false;
    bool other_fd_still_open = false;
    std::size_t fd_count_before = 0;
    std::size_t fd_count_after = 0;
};

// everything registered gets released, nothing unregistered gets touched, and a run with
// nothing to complain about stays silent
BOOST_AUTO_TEST_CASE(test_cleanup_closes_fds_and_removes_registered_dirs)
{
    ScratchDir dir("cg_basic");
    dir.touch("keep/keep.txt");
    dir.touch("gone/a.txt");
    dir.touch("gone/inner/b.txt");

    const int gone_fd = ::open((dir.root() / "keep/keep.txt").c_str(), O_RDONLY);
    BOOST_REQUIRE(gone_fd >= 0);
    const int kept_fd = ::open((dir.root() / "keep/keep.txt").c_str(), O_RDONLY);
    BOOST_REQUIRE(kept_fd >= 0);

    const std::string gone = (dir.root() / "gone").string();
    GuardReport rep;
    rep.fd_count_before = open_fd_count();

    ScopedCerrCapture capture;
    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        CleanupGuard guard(s);
        guard.add_fd_to_close(gone_fd);
        guard.add_dir_to_remove(gone);
        co_await guard.cleanup();
        rep.registered_fd_closed = (::fcntl(gone_fd, F_GETFD) == -1 && errno == EBADF);
        rep.other_fd_still_open = (::fcntl(kept_fd, F_GETFD) != -1);
        s->stop();
        co_return;
    });
    rep.fd_count_after = open_fd_count();
    ::close(kept_fd);

    BOOST_CHECK_MESSAGE(rep.registered_fd_closed, "the registered descriptor was left open");
    BOOST_CHECK_MESSAGE(rep.other_fd_still_open,
        "cleanup() closed a descriptor nobody registered (it belongs to someone else)");
    BOOST_CHECK_MESSAGE(!dir.exists("gone"), "the registered directory is still on disk");
    BOOST_CHECK_MESSAGE(dir.exists("keep/keep.txt"),
        "cleanup() removed a sibling the guard was never told about");
    BOOST_CHECK_LE(rep.fd_count_after, rep.fd_count_before);
    BOOST_CHECK_MESSAGE(capture.text().empty(),
        "a cleanup() with nothing wrong reported: " << capture.text());
}

// cleanup() hands the registrations over to the run it starts, so a second call cannot
// close the same descriptor twice. A double close is the dangerous kind of silent: by then
// the number may have been handed to unrelated code, and that code's descriptor would be
// freed here, far away from wherever it went wrong.
BOOST_AUTO_TEST_CASE(test_cleanup_drains_its_registrations)
{
    ScratchDir dir("cg_drain");
    dir.touch("keep.txt");          // only ever referenced by the registered fd
    dir.touch("gone/a.txt");
    const std::string kept = (dir.root() / "keep.txt").string();
    const std::string doomed = (dir.root() / "gone").string();

    const int fd = ::open(kept.c_str(), O_RDONLY);
    BOOST_REQUIRE(fd >= 0);

    struct Report
    {
        bool closed_by_first = false;
        bool probe_is_the_same_number = false;
        bool probe_alive_after_second = false;
    } rep;

    std::string captured;
    {
        ScopedCerrCapture capture;
        RingRunner runner;
        runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
            CleanupGuard guard(s);
            guard.add_fd_to_close(fd);
            guard.add_dir_to_remove(doomed);

            co_await guard.cleanup();
            rep.closed_by_first = (::fcntl(fd, F_GETFD) == -1 && errno == EBADF);
            // the reopen takes the lowest free descriptor, which is exactly the number a
            // guard that had kept its registration would close a second time
            const int probe = ::open(kept.c_str(), O_RDONLY);
            rep.probe_is_the_same_number = (probe == fd);

            co_await guard.cleanup();
            rep.probe_alive_after_second = (probe >= 0 && ::fcntl(probe, F_GETFD) != -1);
            if (probe >= 0)
                ::close(probe);
            s->stop();
            co_return;
        });
        captured = capture.text();
    }

    BOOST_CHECK_MESSAGE(rep.closed_by_first, "the first cleanup() did not release the fd");
    BOOST_CHECK_MESSAGE(rep.probe_is_the_same_number,
        "the reopen did not take the released descriptor number back, so a double close "
        "could not be observed here");
    BOOST_CHECK_MESSAGE(rep.probe_alive_after_second,
        "the second cleanup() closed a descriptor it had already closed, which by now "
        "belongs to an unrelated open file");
    // and the second run had nothing left to do: re-removing the directory it already
    // removed would have shown up here as "No such file or directory"
    BOOST_CHECK_MESSAGE(captured.empty(),
        "the second cleanup() reported something: " << captured);
}

// close() releases the descriptor whether or not it reports an error, so a failing close
// is reported and skipped rather than retried -- re-closing would free whatever reused the
// number. The rest of the batch still has to be released.
BOOST_AUTO_TEST_CASE(test_cleanup_reports_a_failed_close_and_keeps_going)
{
    ScratchDir dir("cg_close_error");
    dir.touch("a.txt");
    const int good_fd = ::open((dir.root() / "a.txt").c_str(), O_RDONLY);
    BOOST_REQUIRE(good_fd >= 0);

    struct Report
    {
        bool good_closed = false;
    } rep;

    std::string captured;
    {
        ScopedCerrCapture capture;
        RingRunner runner;
        runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
            CleanupGuard guard(s);
            guard.add_fd_to_close(good_fd);
            guard.add_fd_to_close(-1);   // EBADF is the only reliable failure
            co_await guard.cleanup();
            rep.good_closed = (::fcntl(good_fd, F_GETFD) == -1 && errno == EBADF);
            s->stop();
            co_return;
        });
        captured = capture.text();
    }

    BOOST_CHECK_MESSAGE(rep.good_closed, "a batch with one bad fd stopped closing the rest");
    BOOST_CHECK_MESSAGE(captured.find("close fd -1") != std::string::npos, captured);
    BOOST_CHECK_MESSAGE(captured.find("Bad file descriptor") != std::string::npos, captured);
}

// a successful publish leaves the build directory renamed away, so the removal the guard
// registered is expected to delete nothing: that case must stay quiet, otherwise every
// take_snapshot() would print a failure it does not have
BOOST_AUTO_TEST_CASE(test_cleanup_is_quiet_about_a_path_that_is_already_gone)
{
    ScratchDir dir("cg_missing_dir");
    dir.touch("keep.txt");
    const std::string absent = (dir.root() / "never_existed").string();
    const std::string present = (dir.root() / "doomed").string();
    dir.touch("doomed/a.txt");

    RingRunner runner;
    ScopedCerrCapture capture;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        CleanupGuard guard(s);
        guard.add_dir_to_remove(absent);
        guard.add_dir_to_remove(present);
        co_await guard.cleanup();
        s->stop();
        co_return;
    });

    BOOST_CHECK_MESSAGE(!dir.exists("doomed"),
        "a guard holding one absent path stopped removing the one that was there");
    BOOST_CHECK_MESSAGE(capture.text().empty(),
        "removing a path that is not there was reported as a failure: " << capture.text());
}

// remove_all deletes the contents before the directory itself, so a refusal at the last
// step still costs the children. What matters for the caller is that the failure is
// reported and that the rest of the batch keeps running -- a stuck cleanup would leave
// every descriptor of the failed operation open for the life of the process.
BOOST_AUTO_TEST_CASE(test_cleanup_reports_a_failed_removal_and_continues)
{
    if (::geteuid() == 0)
    {
        BOOST_TEST_MESSAGE("skipped: running as root, permission bits are not enforced");
        return;
    }
    ScratchDir dir("cg_remove_error");
    dir.touch("locked/inner/b.txt");
    dir.touch("doomed/a.txt");
    dir.make_readonly("locked");

    const std::string blocked = (dir.root() / "locked/inner").string();
    const std::string removable = (dir.root() / "doomed").string();

    std::string captured;
    {
        ScopedCerrCapture capture;
        RingRunner runner;
        runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
            CleanupGuard guard(s);
            guard.add_dir_to_remove(blocked);    // the failing one first, on purpose
            guard.add_dir_to_remove(removable);
            co_await guard.cleanup();
            s->stop();
            co_return;
        });
        captured = capture.text();
    }

    BOOST_CHECK_MESSAGE(dir.exists("locked/inner"),
        "the directory whose removal was refused is gone anyway");
    BOOST_CHECK_MESSAGE(!dir.exists("doomed"),
        "one refused removal stopped the rest of the batch");
    BOOST_CHECK_MESSAGE(captured.find("remove") != std::string::npos, captured);
    BOOST_CHECK_MESSAGE(captured.find("Permission denied") != std::string::npos, captured);
}

// an empty guard must be a no-op that says nothing: take_snapshot() builds one for every
// attempt, and the successful path only ever registers the descriptors and the build
// directory name it then renames away
BOOST_AUTO_TEST_CASE(test_empty_guard_cleanup_does_nothing)
{
    const std::size_t before = open_fd_count();
    std::string captured;
    {
        ScopedCerrCapture capture;
        RingRunner runner;
        runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
            CleanupGuard guard(s);
            co_await guard.cleanup();
            co_await guard.cleanup();
            s->stop();
            co_return;
        });
        captured = capture.text();
    }

    BOOST_CHECK_MESSAGE(captured.empty(), "an empty cleanup() reported: " << captured);
    BOOST_CHECK_EQUAL(open_fd_count(), before);
}

// The remove-at form names its entry through a descriptor the caller owns: the guard has to
// reach the directory behind that descriptor and take the whole subtree, while leaving the
// descriptor itself alone -- it was only handed over to be read through.
BOOST_AUTO_TEST_CASE(test_cleanup_removes_a_directory_named_through_its_parent_fd)
{
    ScratchDir dir("cg_rm_at");
    dir.touch("gone/a.txt");
    dir.touch("gone/inner/b.txt");
    dir.touch("keep.txt");

    const int parent_fd = ::open(dir.root().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    BOOST_REQUIRE(parent_fd >= 0);

    struct Report
    {
        bool parent_still_open = false;
    } rep;

    std::string captured;
    {
        ScopedCerrCapture capture;
        RingRunner runner;
        runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
            CleanupGuard guard(s);
            guard.add_dir_to_remove_at(parent_fd, "gone");
            co_await guard.cleanup();
            rep.parent_still_open = (::fcntl(parent_fd, F_GETFD) != -1);
            s->stop();
            co_return;
        });
        captured = capture.text();
    }

    BOOST_CHECK_MESSAGE(!dir.exists("gone"),
        "the subtree named through the descriptor is still on disk");
    BOOST_CHECK_MESSAGE(dir.exists("keep.txt"),
        "cleanup() removed a sibling it was never given");
    BOOST_CHECK_MESSAGE(rep.parent_still_open,
        "the guard closed a descriptor it had only been given to read through");
    BOOST_CHECK_MESSAGE(captured.empty(), "a removal that worked reported: " << captured);
    ::close(parent_fd);
}

// What it refuses, and why it has to: remove_all() treated as success the two cases that
// mean the guard and the disk no longer agree. "Nothing there" would otherwise look like
// a directory that was deleted, and a file where a directory was registered would be
// deleted by the same call that was supposed to remove a tree.
BOOST_AUTO_TEST_CASE(test_cleanup_refuses_missing_and_non_directory_entries)
{
    ScratchDir dir("cg_rm_at_bad");
    dir.touch("plain.txt");
    dir.touch("gone/a.txt");

    const int parent_fd = ::open(dir.root().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    BOOST_REQUIRE(parent_fd >= 0);

    std::string captured;
    {
        ScopedCerrCapture capture;
        RingRunner runner;
        runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
            CleanupGuard guard(s);
            guard.add_dir_to_remove_at(parent_fd, "never_there");
            guard.add_dir_to_remove_at(parent_fd, "plain.txt");
            // and a descriptor that names nothing at all, so the readlink itself fails
            guard.add_dir_to_remove_at(-1, "gone");
            co_await guard.cleanup();
            s->stop();
            co_return;
        });
        captured = capture.text();
    }

    // one line each, named: a batch that reports through a single message could not tell
    // which of the three was refused
    BOOST_CHECK_MESSAGE(captured.find("never_there") != std::string::npos, captured);
    BOOST_CHECK_MESSAGE(captured.find("No such file or directory") != std::string::npos, captured);
    BOOST_CHECK_MESSAGE(captured.find("plain.txt") != std::string::npos, captured);
    BOOST_CHECK_MESSAGE(captured.find("Not a directory") != std::string::npos, captured);
    BOOST_CHECK_MESSAGE(captured.find("in fd -1") != std::string::npos, captured);

    BOOST_CHECK_MESSAGE(dir.exists("plain.txt"),
        "the regular file registered as a directory was removed anyway");
    BOOST_CHECK_MESSAGE(dir.exists("gone/a.txt"),
        "a registration that failed took an unrelated directory with it");
    ::close(parent_fd);
}

BOOST_AUTO_TEST_SUITE_END()

// =========================================================================== open_path --
namespace
{

// the relative path a list of component names spells, for the on-disk checks below
std::string under_root(const FileList& names)
{
    std::string rel;
    for (const std::string& name : names)
    {
        if (!rel.empty())
            rel += '/';
        rel += name;
    }
    return rel;
}

// One open_path walk, driven on its own ring thread: what the call answered, what each
// descriptor it handed out was opened on, and whether the descriptor table came back to where
// it started. Every case below runs the walk with both values of create_if_not_exist -- the
// pair is the point -- so the walk itself lives here and a case only compares two of these.
struct Walk
{
    yyraft::ErrCode code = yyraft::ErrCode::Invalid;
    int err = 0;
    std::size_t count = 0;           // descriptors handed out, 0 unless the call succeeded
    FileList names;                  // the name behind each of them, in component order
    bool dirs_above_last = true;     // every component above the last came back a directory
    bool last_is_dir = false;
    bool last_is_file = false;
    bool all_held_at_once = false;   // the whole result was open at the same time
    bool nothing_left_open = false;  // the count inside the walk came back to its start
    bool leaked = false;             // ... and so did the one outside it
    bool parent_in_result = false;   // the caller's own descriptor came back as a result
    bool parent_alive = false;
};

Walk run_walk(int parent_fd, const std::vector<std::string>& components, bool create,
    int open_flags = O_DIRECTORY | O_RDONLY)
{
    Walk walk;
    const std::size_t before = open_fd_count();
    {
        RingRunner runner;
        runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
            const std::size_t ring_before = open_fd_count();
            const yyraft::Result<std::vector<int>> opened =
                co_await yyraft::tool::open_path(s, parent_fd, components, create, open_flags);
            walk.code = opened.code();
            walk.err = opened.err();
            if (opened.ok())
            {
                walk.count = opened->size();
                for (std::size_t i = 0; i < opened->size(); ++i)
                {
                    const int fd = (*opened)[i];
                    struct stat st = {};
                    const bool got = (::fstat(fd, &st) == 0);
                    const bool is_dir = got && S_ISDIR(st.st_mode);
                    walk.names.push_back(fd_name(fd));
                    if (fd == parent_fd)
                        walk.parent_in_result = true;
                    if (i + 1 == opened->size())
                    {
                        walk.last_is_dir = is_dir;
                        walk.last_is_file = got && S_ISREG(st.st_mode);
                    }
                    else if (!is_dir)
                    {
                        walk.dirs_above_last = false;
                    }
                }
                walk.all_held_at_once = (open_fd_count() == ring_before + opened->size());
                for (const int fd : *opened)
                    ::close(fd);
            }
            walk.nothing_left_open = (open_fd_count() == ring_before);
            s->stop();
            co_return;
        });
    }
    walk.leaked = (open_fd_count() != before);
    walk.parent_alive = (::fcntl(parent_fd, F_GETFD) != -1);
    return walk;
}

} // namespace

BOOST_AUTO_TEST_SUITE(OpenPathTests)

// No components: the walk has nothing to open, so both values of create_if_not_exist answer with
// an empty list. Nothing is handed out, so there is nothing to close either -- and in particular
// the caller's own descriptor is not handed back as if it were a result.
BOOST_AUTO_TEST_CASE(test_no_components_answer_with_an_empty_list)
{
    ScratchDir dir("op_empty");
    DirFd parent(dir.root());
    const std::vector<std::string> none;

    for (const bool create : { true, false })
    {
        const Walk walk = run_walk(parent.get(), none, create);
        BOOST_CHECK(walk.code == yyraft::ErrCode::Success);
        BOOST_CHECK_EQUAL(walk.count, 0u);
        BOOST_CHECK_MESSAGE(walk.names.empty(), "an empty component list named a descriptor");
        BOOST_CHECK_MESSAGE(!walk.parent_in_result,
            "the caller's own descriptor came back in the result");
        BOOST_CHECK_MESSAGE(walk.parent_alive, "the walk closed the caller's descriptor");
        BOOST_CHECK_MESSAGE(walk.nothing_left_open, "an empty component list opened something");
        BOOST_CHECK_MESSAGE(!walk.leaked, "the walk leaked outside its own count");
    }
}

// The last component ends up a regular file, and that is the flags' doing: with O_CREAT and
// without O_DIRECTORY a missing last component is created by the open itself. The pair below
// starts with the one that must create anyway, because create_if_not_exist says nothing about
// O_CREAT -- it only decides whether mkdirat runs.
BOOST_AUTO_TEST_CASE(test_the_last_component_may_be_a_file)
{
    ScratchDir dir("op_last_file");
    dir.mkdir("p/q");
    DirFd parent(dir.root());
    const std::vector<std::string> components { "p", "q", "f.dat" };
    const int file_flags = O_CREAT | O_RDWR | O_CLOEXEC;

    for (const bool create : { false, true })
    {
        const Walk walk = run_walk(parent.get(), components, create, file_flags);
        BOOST_CHECK(walk.code == yyraft::ErrCode::Success);
        BOOST_CHECK_EQUAL(walk.count, 3u);
        expect_list(walk.names, { "p", "q", "f.dat" },
            "the file is not the last descriptor named");
        BOOST_CHECK_MESSAGE(walk.dirs_above_last,
            "a directory above the file came back as something else");
        BOOST_CHECK_MESSAGE(walk.last_is_file,
            "the last descriptor is not the regular file O_CREAT asked for");
        BOOST_CHECK_MESSAGE(walk.all_held_at_once, "the result was not open all at once");
        BOOST_CHECK_MESSAGE(!walk.leaked, "the walk leaked outside its own count");
        BOOST_CHECK_MESSAGE(dir.exists("p/q/f.dat"),
            "O_CREAT did not create the file with create_if_not_exist "
                << (create ? "on" : "off"));
    }
}

// The same walk with the default flags -- O_DIRECTORY | O_RDONLY -- and a last component that is
// not there yet. Now create_if_not_exist is the only thing that can make it: with the flag off the
// missing leaf is an answer, with it on mkdirat runs and the leaf comes back a directory like the
// two components above it.
BOOST_AUTO_TEST_CASE(test_the_last_component_may_be_a_directory)
{
    ScratchDir dir("op_last_dir");
    dir.mkdir("p/q");
    DirFd parent(dir.root());
    const std::vector<std::string> components { "p", "q", "leaf" };

    // creation off first, while the leaf is still missing
    const Walk off = run_walk(parent.get(), components, false);
    BOOST_CHECK(off.code == yyraft::ErrCode::NotFound);
    BOOST_CHECK_EQUAL(off.count, 0u);
    BOOST_CHECK_MESSAGE(!dir.exists("p/q/leaf"), "a directory was made with creation off");
    BOOST_CHECK_MESSAGE(off.nothing_left_open,
        "the refused walk kept the directories it had already opened");
    BOOST_CHECK_MESSAGE(!off.leaked, "the refused walk leaked outside its own count");

    const Walk on = run_walk(parent.get(), components, true);
    BOOST_CHECK(on.code == yyraft::ErrCode::Success);
    BOOST_CHECK_EQUAL(on.count, 3u);
    expect_list(on.names, { "p", "q", "leaf" }, "the made leaf is not the last descriptor named");
    BOOST_CHECK_MESSAGE(on.dirs_above_last,
        "a component above the leaf came back as something else");
    BOOST_CHECK_MESSAGE(on.last_is_dir, "the made leaf did not come back a directory");
    BOOST_CHECK_MESSAGE(on.all_held_at_once, "the result was not open all at once");
    BOOST_CHECK_MESSAGE(!on.leaked, "the walk leaked outside its own count");
    BOOST_CHECK_MESSAGE(dir.exists("p/q/leaf"), "the directory creation was asked for is not on disk");
}

// Depth is not special-cased anywhere: a hundred components are a hundred iterations, a hundred
// mkdirat calls and a hundred descriptors, all of them open at the same time and in order.
BOOST_AUTO_TEST_CASE(test_a_hundred_levels_are_created)
{
    ScratchDir dir("op_hundred");
    DirFd parent(dir.root());

    std::vector<std::string> components;
    for (int level = 0; level < 100; ++level)
        components.push_back("l" + std::to_string(level));

    const Walk walk = run_walk(parent.get(), components, true);
    BOOST_CHECK(walk.code == yyraft::ErrCode::Success);
    BOOST_CHECK_EQUAL(walk.count, 100u);
    expect_list(walk.names, components, "the hundred levels did not come back in order");
    BOOST_CHECK_MESSAGE(walk.dirs_above_last, "a level above the last came back as something else");
    BOOST_CHECK_MESSAGE(walk.last_is_dir, "the last level did not come back a directory");
    BOOST_CHECK_MESSAGE(walk.all_held_at_once, "the hundred levels were not open together");
    BOOST_CHECK_MESSAGE(!walk.leaked, "the walk leaked outside its own count");
    BOOST_CHECK_MESSAGE(dir.exists(under_root(components)), "the hundred level chain is not on disk");
}

// The same hundred levels, already there, walked with creation off: nothing is created, and the
// order still follows the components -- the depth is the only thing that changed.
BOOST_AUTO_TEST_CASE(test_a_hundred_levels_are_walked_with_creation_off)
{
    ScratchDir dir("op_hundred_off");
    DirFd parent(dir.root());

    std::vector<std::string> components;
    for (int level = 0; level < 100; ++level)
        components.push_back("l" + std::to_string(level));
    dir.mkdir(under_root(components));

    const Walk walk = run_walk(parent.get(), components, false);
    BOOST_CHECK(walk.code == yyraft::ErrCode::Success);
    BOOST_CHECK_EQUAL(walk.count, 100u);
    expect_list(walk.names, components, "the hundred levels did not come back in order");
    BOOST_CHECK_MESSAGE(walk.dirs_above_last, "a level above the last came back as something else");
    BOOST_CHECK_MESSAGE(walk.last_is_dir, "the last level did not come back a directory");
    BOOST_CHECK_MESSAGE(walk.all_held_at_once, "the hundred levels were not open together");
    BOOST_CHECK_MESSAGE(!walk.leaked, "the walk leaked outside its own count");
}

// A file where a directory has to be: the walk opens the component above it and then has
// nowhere to descend, so the descriptor it opened has to go back. create_if_not_exist cannot
// help -- the refusal is ENOTDIR, not NotFound, so mkdirat is never reached -- and the file is
// not the walk's to remove either.
BOOST_AUTO_TEST_CASE(test_a_component_in_the_middle_may_be_a_file)
{
    ScratchDir dir("op_middle_file");
    dir.touch("a/plain");
    DirFd parent(dir.root());
    const std::vector<std::string> components { "a", "plain", "r" };

    for (const bool create : { true, false })
    {
        const Walk walk = run_walk(parent.get(), components, create);
        BOOST_CHECK(walk.code == yyraft::ErrCode::IOError);
        BOOST_CHECK_EQUAL(walk.err, -ENOTDIR);
        BOOST_CHECK_EQUAL(walk.count, 0u);
        BOOST_CHECK_MESSAGE(walk.nothing_left_open,
            "the refused walk kept the directories it had opened");
        BOOST_CHECK_MESSAGE(!walk.leaked, "the refused walk leaked outside its own count");
        BOOST_CHECK_MESSAGE(dir.exists("a/plain"), "the walk removed the file in the middle");
        BOOST_CHECK_MESSAGE(!dir.exists("a/plain/r"),
            "the walk went on past the file in the middle");
    }
}

// A last component that is a file, opened with flags that insist on a directory: O_DIRECTORY is
// what refuses it, and mkdirat cannot rescue an entry that is already there. Both values of
// create_if_not_exist land on the same refusal, with the directories above it released.
BOOST_AUTO_TEST_CASE(test_a_file_cannot_answer_flags_that_ask_for_a_directory)
{
    ScratchDir dir("op_file_as_dir");
    dir.touch("p/q/f.dat");
    DirFd parent(dir.root());
    const std::vector<std::string> components { "p", "q", "f.dat" };

    for (const bool create : { true, false })
    {
        const Walk walk = run_walk(parent.get(), components, create);
        BOOST_CHECK(walk.code == yyraft::ErrCode::IOError);
        BOOST_CHECK_EQUAL(walk.err, -ENOTDIR);
        BOOST_CHECK_EQUAL(walk.count, 0u);
        BOOST_CHECK_MESSAGE(walk.nothing_left_open, "p and q were opened and then kept");
        BOOST_CHECK_MESSAGE(!walk.leaked, "the refused walk leaked outside its own count");
        BOOST_CHECK_MESSAGE(dir.exists("p/q/f.dat"), "the file the flags refused was removed");
    }
}

// The other way round: O_RDONLY and nothing else, on a last component that is a directory. A
// directory opens fine without O_DIRECTORY, so the walk succeeds and the caller gets a directory
// it never asked to be told about -- which is why the mode belongs to whoever reads from it.
BOOST_AUTO_TEST_CASE(test_a_directory_can_answer_flags_that_did_not_ask_for_one)
{
    ScratchDir dir("op_dir_plain_flags");
    dir.mkdir("p/q/leaf");
    DirFd parent(dir.root());
    const std::vector<std::string> components { "p", "q", "leaf" };

    for (const bool create : { true, false })
    {
        const Walk walk = run_walk(parent.get(), components, create, O_RDONLY);
        BOOST_CHECK(walk.code == yyraft::ErrCode::Success);
        BOOST_CHECK_EQUAL(walk.count, 3u);
        expect_list(walk.names, { "p", "q", "leaf" },
            "the directory is not the last descriptor named");
        BOOST_CHECK_MESSAGE(walk.dirs_above_last, "a component above the leaf is not a directory");
        BOOST_CHECK_MESSAGE(walk.last_is_dir, "the directory did not come back a directory");
        BOOST_CHECK_MESSAGE(walk.all_held_at_once, "the result was not open all at once");
        BOOST_CHECK_MESSAGE(!walk.leaked, "the walk leaked outside its own count");
    }

    // and a missing last component with the same flags is refused even with creation on: the flags
    // never asked for a directory, so mkdirat is not reached
    const std::vector<std::string> missing { "p", "q", "absent" };
    const Walk refused = run_walk(parent.get(), missing, true, O_RDONLY);
    BOOST_CHECK(refused.code == yyraft::ErrCode::NotFound);
    BOOST_CHECK_EQUAL(refused.count, 0u);
    BOOST_CHECK_MESSAGE(!dir.exists("p/q/absent"),
        "a directory was made for flags that did not ask for one");
    BOOST_CHECK_MESSAGE(refused.nothing_left_open,
        "the refused walk kept the directories it had opened");
    BOOST_CHECK_MESSAGE(!refused.leaked, "the refused walk leaked outside its own count");
}

BOOST_AUTO_TEST_SUITE_END()

// ========================================================================= RangeRecord --
BOOST_AUTO_TEST_SUITE(RangeRecordTests)

// An empty file has nothing to receive, so it is complete before any chunk arrives. This is
// not academic: a zero length file is a legitimate thing to copy, and a caller that loops
// "while (!is_complete()) request the next chunk" would ask for byte 0 forever if this were
// the other way round.
BOOST_AUTO_TEST_CASE(test_empty_file_is_complete_at_once)
{
    RangeRecord rec(0);
    BOOST_CHECK(rec.is_complete());

    // and the chunks a sender might still hand over for it change nothing
    rec.on_received(0, 0);
    rec.on_received(0, 1);
    rec.on_received(5, 9);
    BOOST_CHECK(rec.is_complete());
}

// In order, one ring/two chunks: adjacent ranges have to merge, so is_complete() flips on
// the last chunk and never before it
BOOST_AUTO_TEST_CASE(test_in_order_chunks)
{
    RangeRecord rec(20);
    BOOST_CHECK(!rec.is_complete());

    rec.on_received(0, 10);
    BOOST_CHECK_MESSAGE(!rec.is_complete(),
        "half the file was reported complete");

    rec.on_received(10, 20);
    BOOST_CHECK_MESSAGE(rec.is_complete(),
        "[0,10) and [10,20) did not merge into the whole file");
}

// Out of order, overlapping, contained and repeated ranges: the merge has to absorb all of
// them without ever double counting, which here means "the hole still has to be filled".
BOOST_AUTO_TEST_CASE(test_out_of_order_and_overlapping_ranges)
{
    RangeRecord backwards(8);
    for (std::uint64_t i = 8; i-- > 0; )
        backwards.on_received(i, i + 1);
    BOOST_CHECK_MESSAGE(backwards.is_complete(), "one byte at a time, from the end");

    RangeRecord overlapping(15);
    overlapping.on_received(0, 10);
    overlapping.on_received(5, 15);
    BOOST_CHECK(overlapping.is_complete());

    RangeRecord contained(20);
    contained.on_received(0, 20);
    contained.on_received(5, 6);        // repeats what is already there
    BOOST_CHECK(contained.is_complete());

    // a hole is a hole, however many ranges sit on either side of it
    RangeRecord holed(30);
    holed.on_received(0, 10);
    holed.on_received(20, 30);
    BOOST_CHECK_MESSAGE(!holed.is_complete(), "a gap between two ranges was credited");
    holed.on_received(20, 30);          // re-sending the right hand side changes nothing
    BOOST_CHECK(!holed.is_complete());
    holed.on_received(10, 20);
    BOOST_CHECK(holed.is_complete());
}

// Empty and reversed ranges are not data: they must be ignored rather than recorded, which
// here is visible as "the file still needs its first byte".
BOOST_AUTO_TEST_CASE(test_empty_and_reversed_ranges_are_ignored)
{
    RangeRecord rec(10);
    rec.on_received(5, 5);
    rec.on_received(8, 3);
    rec.on_received(10, 10);
    BOOST_CHECK(!rec.is_complete());

    rec.on_received(0, 10);
    BOOST_CHECK(rec.is_complete());
}

// What an out of bounds end means: on_received() clamps <end> to the file size first, so the
// part of the chunk that really is inside the file gets credited. A sender that rounds its
// last chunk up to a fixed block size therefore completes the file instead of waiting on a
// range it can never satisfy -- and the credited bytes did arrive, so this cannot claim data
// that is missing. A range that starts past the end of the file clamps to an empty one and is
// dropped.
BOOST_AUTO_TEST_CASE(test_a_chunk_past_the_end_is_clamped_to_the_file)
{
    RangeRecord tail(30);
    tail.on_received(25, 40);       // the sender's padded last chunk
    BOOST_CHECK_MESSAGE(!tail.is_complete(), "the clamp credited a file whose start is missing");
    tail.on_received(0, 25);
    BOOST_CHECK_MESSAGE(tail.is_complete(),
        "the clamped tail chunk was not credited as [25,30)");

    RangeRecord past(30);
    past.on_received(30, 40);        // clamps to [30,30): nothing arrived
    past.on_received(35, 40);        // starts past the file
    BOOST_CHECK(!past.is_complete());
    past.on_received(0, 30);
    BOOST_CHECK(past.is_complete());
}

// Large files must not overflow the merge arithmetic (merged_end, and the >= _size test in
// is_complete()), and the last chunk of a real transfer usually overshoots
BOOST_AUTO_TEST_CASE(test_large_offsets)
{
    RangeRecord rec(1ULL << 40);
    rec.on_received(0, 1ULL << 39);
    BOOST_CHECK(!rec.is_complete());
    rec.on_received(1ULL << 39, (1ULL << 40) + 12345);
    BOOST_CHECK_MESSAGE(rec.is_complete(), "a clamped chunk past 2^40 did not complete the file");
}

// The property the whole class exists for, checked against the dumbest possible model: a byte
// array. is_complete() has to agree with "every byte has been covered" after every single
// chunk -- that catches both ways of getting the merge wrong (glue two ranges across a hole
// and call it complete; fail to glue two that touch and never report complete). Ranges are
// also required to be monotonic: received data is never forgotten.
BOOST_AUTO_TEST_CASE(test_matches_a_byte_array_under_random_chunks)
{
    std::mt19937_64 rng(20261019);

    for (int round = 0; round < 400; ++round)
    {
        const std::uint64_t size = 1 + rng() % 48;
        RangeRecord rec(size);
        std::vector<char> arrived(size, 0);
        bool was_complete = false;

        for (int chunk = 0; chunk < 25; ++chunk)
        {
            const std::uint64_t start = rng() % size;
            // half the chunks deliberately overshoot the end of the file, so the clamp is
            // walked through as well; the model below clamps the same way and is_complete()
            // still has to agree with the byte array
            std::uint64_t end = start + 1 + rng() % (size - start);
            if (rng() % 2 == 0)
                end += 1 + rng() % 8;

            rec.on_received(start, end);
            for (std::uint64_t i = start; i < std::min(end, size); ++i)
                arrived[i] = 1;

            bool all_arrived = true;
            for (const char byte : arrived)
                if (!byte)
                {
                    all_arrived = false;
                    break;
                }

            BOOST_TEST_CONTEXT("round " << round << " chunk " << chunk << " size " << size
                << " range [" << start << "," << end << ")")
            {
                BOOST_CHECK_EQUAL(rec.is_complete(), all_arrived);
                BOOST_CHECK_MESSAGE(!was_complete || rec.is_complete(),
                    "a range received earlier was forgotten");
            }
            was_complete = rec.is_complete();
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()

// ==============================================================================
// The header + crc file format, and the whole-file crc32 reader -- the three
// functions that moved out of snapshot.cpp into tool.cpp.
//
// They drive io_uring, so every case runs on a ring thread of its own. Two rules are
// worth stating because breaking them is silent rather than loud:
//
//   * a string handed to openat/read as a char* must outlive the suspension point, so every
//     path used across a co_await is a named local, never dir.root_str().c_str();
//   * only non-throwing assertions inside the driver coroutine -- an exception escaping a
//     coroutine frame reaches std::terminate().
// ==============================================================================
namespace
{

constexpr std::uint32_t kMagic = 0x59595454;    // "YYTT", arbitrary but not any other magic

std::uint32_t expected_crc32(const std::string& data)
{
    auto crc = yyraft::encryption::crc32_init();
    crc = yyraft::encryption::crc32_update(crc, data.data(), data.size());
    return yyraft::encryption::crc32_final(crc);
}

// read a file as the test thread, bypassing everything under test
std::string read_raw(const std::filesystem::path& p)
{
    std::ifstream in(p, std::ios::binary);
    BOOST_REQUIRE_MESSAGE(in.is_open(), "cannot open " << p);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void write_raw(const std::filesystem::path& p, const std::string& data)
{
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    BOOST_REQUIRE(out.is_open());
    out << data;
    BOOST_REQUIRE(out.good());
}

std::size_t count_entries(const std::filesystem::path& dir)
{
    std::error_code ec;
    return static_cast<std::size_t>(
        std::distance(std::filesystem::directory_iterator(dir, ec),
                      std::filesystem::directory_iterator()));
}

// a payload big enough to run the 256 KiB read loop more than once, with a pattern that changes
// with the offset so a shuffled or dropped buffer cannot pass for it
std::string large_payload(std::size_t size)
{
    std::string out(size, '\0');
    for (std::size_t i = 0; i < size; ++i)
        out[i] = static_cast<char>('a' + (i % 26));
    return out;
}

} // anonymous namespace

BOOST_AUTO_TEST_SUITE(ToolHeaderCrcFileTests)

// the pair is meant to be used together: what save writes, load reads back unchanged
BOOST_AUTO_TEST_CASE(test_save_then_load_round_trips_the_payload)
{
    ScratchDir dir("hcf_roundtrip");
    const std::string content = large_payload(3000);
    std::string loaded;
    bool saved = false, loaded_ok = false;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "state.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        saved = co_await yyraft::tool::save_file_with_header_and_crc(s, dirfd, name, kMagic, content);
        loaded_ok = (co_await yyraft::tool::load_file_with_header_and_crc(s, dirfd, name, kMagic, &loaded)).ok();
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    BOOST_CHECK(saved);
    BOOST_CHECK(loaded_ok);
    BOOST_CHECK_EQUAL(loaded, content);
}

// the bytes on disk are 4-byte magic, 4-byte crc32 of the payload, then the payload -- the format
// is a contract with every reader, so it is pinned literally rather than through the writer
BOOST_AUTO_TEST_CASE(test_the_on_disk_layout_is_magic_then_crc_then_payload)
{
    ScratchDir dir("hcf_layout");
    const std::string content = "layout matters";
    bool saved = false;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "inventory.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        saved = co_await yyraft::tool::save_file_with_header_and_crc(s, dirfd, name, kMagic, content);
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });
    BOOST_REQUIRE(saved);

    const std::string raw = read_raw(dir.root() / "inventory.bin");
    BOOST_CHECK_EQUAL(raw.size(), content.size() + 8);
    std::istringstream is(raw);
    std::uint32_t magic = 0, crc = 0;
    BOOST_REQUIRE(yyraft::message::unpack(is, &magic));
    BOOST_REQUIRE(yyraft::message::unpack(is, &crc));
    BOOST_CHECK_EQUAL(magic, kMagic);
    BOOST_CHECK_EQUAL(crc, expected_crc32(content));   // the digest covers the payload only
    // the payload straight from the bytes: extracting it as a string would stop at a space
    BOOST_CHECK_EQUAL(raw.substr(8), content);
}

// the name only appears once the content is whole: no temporary is left behind, so a directory
// listing after a successful save is exactly the files that exist
BOOST_AUTO_TEST_CASE(test_save_leaves_no_temporary_behind)
{
    ScratchDir dir("hcf_no_tmp");
    const std::string content = "one file only";

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "clean.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        BOOST_TEST(co_await yyraft::tool::save_file_with_header_and_crc(s, dirfd, name, kMagic, content));
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    BOOST_CHECK_EQUAL(count_entries(dir.root()), 1u);
    BOOST_CHECK(dir.exists("clean.bin"));
}

// saving the same name again replaces it, and the reader sees the newest content
BOOST_AUTO_TEST_CASE(test_save_replaces_the_previous_content)
{
    ScratchDir dir("hcf_replace");
    const std::string first = "the first version";
    const std::string second = "and then a different one";
    std::string loaded;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "versioned.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        BOOST_TEST(co_await yyraft::tool::save_file_with_header_and_crc(s, dirfd, name, kMagic, first));
        BOOST_TEST(co_await yyraft::tool::save_file_with_header_and_crc(s, dirfd, name, kMagic, second));
        BOOST_TEST((co_await yyraft::tool::load_file_with_header_and_crc(s, dirfd, name, kMagic, &loaded)).ok());
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    BOOST_CHECK_EQUAL(loaded, second);
    BOOST_CHECK_EQUAL(count_entries(dir.root()), 1u);
}

// the magic is what tells two kinds of file apart; reading one with the other's magic must say no,
// must leave the caller's string alone, and must say which refusal it was
BOOST_AUTO_TEST_CASE(test_load_rejects_a_foreign_magic)
{
    ScratchDir dir("hcf_magic");
    const std::string content = "a state file";
    std::string loaded = "keep me";
    yyraft::ErrCode refused_code = yyraft::ErrCode::Success;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "raft.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        BOOST_TEST(co_await yyraft::tool::save_file_with_header_and_crc(s, dirfd, name, kMagic, content));
        refused_code =
            (co_await yyraft::tool::load_file_with_header_and_crc(s, dirfd, name, kMagic + 1, &loaded)).code();
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    // another file's magic is a mismatch in the bytes, not a missing or unreadable file
    BOOST_CHECK(refused_code == yyraft::ErrCode::DataCorrupt);
    BOOST_CHECK_EQUAL(loaded, "keep me");
}

// one flipped byte in the payload is caught by the digest, and the caller gets nothing rather
// than half a file it would go on to trust
BOOST_AUTO_TEST_CASE(test_load_rejects_a_corrupted_payload)
{
    ScratchDir dir("hcf_corrupt");
    const std::string content = large_payload(2000);
    std::string loaded = "keep me";
    bool intact_ok = false;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "damaged.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        BOOST_TEST(co_await yyraft::tool::save_file_with_header_and_crc(s, dirfd, name, kMagic, content));
        intact_ok = (co_await yyraft::tool::load_file_with_header_and_crc(s, dirfd, name, kMagic, &loaded)).ok();
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });
    BOOST_REQUIRE(intact_ok);            // the file is fine until the byte is flipped
    BOOST_CHECK_EQUAL(loaded, content);

    std::string raw = read_raw(dir.root() / "damaged.bin");
    raw[8 + 500] = static_cast<char>(raw[8 + 500] ^ 0xff);
    write_raw(dir.root() / "damaged.bin", raw);

    // a fresh output string: the one above already holds a verified payload, so reusing it could
    // not tell "untouched" apart from "filled in by the run that succeeded"
    std::string untouched = "keep me";
    yyraft::ErrCode damaged_code = yyraft::ErrCode::Success;
    RingRunner second;
    second.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "damaged.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        damaged_code =
            (co_await yyraft::tool::load_file_with_header_and_crc(s, dirfd, name, kMagic, &untouched)).code();
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    BOOST_CHECK(damaged_code == yyraft::ErrCode::DataCorrupt);
    BOOST_CHECK_EQUAL(untouched, "keep me");   // the verified payload is only assigned on success
}

// a file that stops inside the header is not a truncated payload, it is nothing: reading must
// refuse it instead of reporting an empty or partial body
BOOST_AUTO_TEST_CASE(test_load_rejects_a_short_header)
{
    ScratchDir dir("hcf_short");
    dir.touch("tiny.bin", "abc");                    // three bytes, header needs eight
    std::string loaded = "keep me";
    yyraft::ErrCode short_code = yyraft::ErrCode::Success;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "tiny.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        short_code =
            (co_await yyraft::tool::load_file_with_header_and_crc(s, dirfd, name, kMagic, &loaded)).code();
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    BOOST_CHECK(short_code == yyraft::ErrCode::DataCorrupt);
    BOOST_CHECK_EQUAL(loaded, "keep me");
}

// a missing file is the ordinary first-run case, and it has to come back as its own code: the
// caller writes a fresh file on NotFound, while DataCorrupt means something is there and broken
BOOST_AUTO_TEST_CASE(test_load_reports_a_missing_file_as_not_found)
{
    ScratchDir dir("hcf_missing");
    std::string loaded = "keep me";
    yyraft::ErrCode missing_code = yyraft::ErrCode::Success;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "never.written.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        missing_code =
            (co_await yyraft::tool::load_file_with_header_and_crc(s, dirfd, name, kMagic, &loaded)).code();
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    BOOST_CHECK(missing_code == yyraft::ErrCode::NotFound);
    BOOST_CHECK_EQUAL(loaded, "keep me");
}

// an empty payload is a legitimate file: the header is the whole thing, and the read loop has to
// treat the immediate EOF as success rather than as a short read
BOOST_AUTO_TEST_CASE(test_an_empty_payload_round_trips)
{
    ScratchDir dir("hcf_empty");
    const std::string content;
    std::string loaded = "keep me";
    bool saved = false, loaded_ok = false;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "empty.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        saved = co_await yyraft::tool::save_file_with_header_and_crc(s, dirfd, name, kMagic, content);
        loaded_ok = (co_await yyraft::tool::load_file_with_header_and_crc(s, dirfd, name, kMagic, &loaded)).ok();
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    BOOST_CHECK(saved);
    BOOST_CHECK(loaded_ok);
    BOOST_CHECK_EQUAL(loaded.size(), 0u);
    BOOST_CHECK_EQUAL(read_raw(dir.root() / "empty.bin").size(), 8u);
}

// the payload reader has its own loop over 256 KiB buffers, so a file that needs several rounds is
// worth checking on its own: one dropped or reordered buffer would change the digest
BOOST_AUTO_TEST_CASE(test_a_payload_spanning_many_reads_round_trips)
{
    ScratchDir dir("hcf_big");
    const std::string content = large_payload(1024 * 1024 + 7);
    std::string loaded;
    bool saved = false, loaded_ok = false;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "big.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        saved = co_await yyraft::tool::save_file_with_header_and_crc(s, dirfd, name, kMagic, content);
        loaded_ok = (co_await yyraft::tool::load_file_with_header_and_crc(s, dirfd, name, kMagic, &loaded)).ok();
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    BOOST_CHECK(saved);
    BOOST_CHECK(loaded_ok);
    BOOST_CHECK_EQUAL(loaded.size(), content.size());
    BOOST_CHECK_EQUAL(loaded, content);
}

// a directory that refuses new entries has to be reported, not silently turned into a saved file:
// save returns false and the final name never appears. A file that is already there stays
// readable, because the reader only asks the directory for a name lookup -- which is the whole
// reason the two verdicts are checked in the same run over the same permissions.
BOOST_AUTO_TEST_CASE(test_save_reports_failure_when_the_directory_refuses_writes)
{
    ScratchDir dir("hcf_readonly");
    dir.mkdir("locked");
    const std::string existing = "there";

    // put a well formed file there while the directory still accepts entries -- touch would have
    // written a body with no header, and load is right to refuse that
    RingRunner setup;
    setup.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = (dir.root() / "locked").string();
        const std::string name = "already.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        BOOST_TEST(co_await yyraft::tool::save_file_with_header_and_crc(s, dirfd, name, kMagic, existing));
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    dir.make_readonly("locked");
    const std::string content = "cannot land here";
    bool saved = true, loaded_ok = false;
    std::string loaded;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = (dir.root() / "locked").string();
        const std::string refused_name = "refused.bin";
        const std::string existing_name = "already.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        saved = co_await yyraft::tool::save_file_with_header_and_crc(s, dirfd, refused_name, kMagic, content);
        loaded_ok = (co_await yyraft::tool::load_file_with_header_and_crc(s, dirfd, existing_name, kMagic, &loaded)).ok();
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    BOOST_CHECK(!saved);
    BOOST_CHECK(!dir.exists("locked/refused.bin"));
    BOOST_CHECK(loaded_ok);
    BOOST_CHECK_EQUAL(loaded, existing);
}

BOOST_AUTO_TEST_SUITE_END()

// ================================================================= get_file_crc32 --
BOOST_AUTO_TEST_SUITE(ToolFileCrcTests)

// the reader is used both to check a freshly written file and to size it, so the byte count it
// reports matters as much as the digest
BOOST_AUTO_TEST_CASE(test_returns_the_length_and_the_digest)
{
    ScratchDir dir("crc_small");
    const std::string content = large_payload(5000);
    dir.touch("file.bin", content);
    std::uint32_t crc = 0;
    ssize_t bytes = -1;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "file.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        int fd = co_await yyasio::openat(s, dirfd, name.c_str(), O_RDONLY);
        BOOST_TEST_REQUIRE(fd >= 0);
        bytes = co_await yyraft::tool::get_file_crc32(s, fd, &crc);
        co_await yyasio::close(s, fd);
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    BOOST_CHECK_EQUAL(bytes, static_cast<ssize_t>(content.size()));
    BOOST_CHECK_EQUAL(crc, expected_crc32(content));
}

// a file spanning several 256 KiB buffers must digest the same as the same bytes in memory, which
// is what says the loop neither skips nor repeats a buffer
BOOST_AUTO_TEST_CASE(test_a_large_file_digests_like_its_memory_image)
{
    ScratchDir dir("crc_big");
    const std::string content = large_payload(3 * 256 * 1024 + 123);
    dir.touch("big.bin", content);
    std::uint32_t crc = 0;
    ssize_t bytes = -1;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "big.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        int fd = co_await yyasio::openat(s, dirfd, name.c_str(), O_RDONLY);
        BOOST_TEST_REQUIRE(fd >= 0);
        bytes = co_await yyraft::tool::get_file_crc32(s, fd, &crc);
        co_await yyasio::close(s, fd);
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    BOOST_CHECK_EQUAL(bytes, static_cast<ssize_t>(content.size()));
    BOOST_CHECK_EQUAL(crc, expected_crc32(content));
    // the same helper over one byte less has to disagree, which is what says the check above is
    // not simply comparing two halves of the same mistake
    BOOST_CHECK(crc != expected_crc32(content.substr(0, content.size() - 1)));
}

// an empty file is readable and has a digest of its own; what matters is that it is not reported
// as a failure, since callers compare the count against an expected size
BOOST_AUTO_TEST_CASE(test_an_empty_file_reads_zero_bytes_and_still_succeeds)
{
    ScratchDir dir("crc_empty");
    dir.touch("empty.bin", "");
    std::uint32_t crc = 0xdeadbeef;
    ssize_t bytes = -1;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = dir.root_str();
        const std::string name = "empty.bin";
        int dirfd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY);
        BOOST_TEST_REQUIRE(dirfd >= 0);
        int fd = co_await yyasio::openat(s, dirfd, name.c_str(), O_RDONLY);
        BOOST_TEST_REQUIRE(fd >= 0);
        bytes = co_await yyraft::tool::get_file_crc32(s, fd, &crc);
        co_await yyasio::close(s, fd);
        co_await yyasio::close(s, dirfd);
        s->stop();
        co_return;
    });

    BOOST_CHECK_EQUAL(bytes, 0);
    BOOST_CHECK_EQUAL(crc, expected_crc32(std::string()));
}

// a failed read reports the negated errno and leaves the output alone -- the caller has to be
// able to tell "no digest" from "the digest of nothing"
BOOST_AUTO_TEST_CASE(test_a_bad_fd_reports_errno_and_does_not_write_the_output)
{
    std::uint32_t crc = 0;
    ssize_t bytes = 0;
    const std::uint32_t sentinel = expected_crc32("something else entirely");
    crc = sentinel;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        bytes = co_await yyraft::tool::get_file_crc32(s, -1, &crc);
        s->stop();
        co_return;
    });

    BOOST_CHECK_EQUAL(bytes, -EBADF);
    BOOST_CHECK_EQUAL(crc, sentinel);
}

// a directory is not a file: reading it fails with EISDIR rather than returning zero bytes, which
// would otherwise look like an empty file that digests fine
BOOST_AUTO_TEST_CASE(test_a_directory_fd_is_reported_as_an_error)
{
    ScratchDir dir("crc_dir");
    dir.mkdir("sub");
    std::uint32_t crc = 0;
    ssize_t bytes = 0;

    RingRunner runner;
    runner.run([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string path = (dir.root() / "sub").string();
        int fd = co_await yyasio::openat(s, AT_FDCWD, path.c_str(), O_RDONLY);
        BOOST_TEST_REQUIRE(fd >= 0);
        bytes = co_await yyraft::tool::get_file_crc32(s, fd, &crc);
        co_await yyasio::close(s, fd);
        s->stop();
        co_return;
    });

    BOOST_CHECK_EQUAL(bytes, -EISDIR);
}

BOOST_AUTO_TEST_SUITE_END()
