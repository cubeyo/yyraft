// Unit tests for yyraft::io (src/io.h, src/io.cpp).
//
// Every function there is "one syscall, made complete": a short read is continued, EINTR is
// retried, and the answer keeps the errno that stopped it. So the cases below are about the three
// outcomes (the whole request, an end of file, a refusal) and about a buffer big enough that the
// kernel will not take it in one go -- not about any file format.
//
// The harness is the same shape as the other io_uring tests in this tree: one scheduler owned by
// one ring thread (the scheduler is SINGLE_ISSUER, so init, run and every resumption stay on that
// thread), one driver coroutine per run, and results handed back to the test thread through
// captured references -- which is also why nothing that throws is used inside a driver.
//
// Descriptors are opened and closed on the test thread on purpose: io.h never owns or closes one,
// and a test that let the ring thread close it would be checking something else.

#define BOOST_TEST_MODULE IoTest
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <future>
#include <memory>
#include <string>
#include <thread>

#include <cerrno>
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/stat.h>
#include <unistd.h>

#include "io.h"
#include "yyasio.h"

namespace fs = std::filesystem;

using yyraft::ErrCode;
using yyraft::Result;
using yyraft::io::fdatasync;
using yyraft::io::read_exact;
using yyraft::io::write_exact;

// The name-level half (open, rename, unlink, mkdir, stat) is spelled with the qualifier, because
// ::open, ::close, ::unlink and ::stat are what the test itself uses on the test thread.
namespace iofs = yyraft::io;

namespace
{

const fs::path& ut_root()
{
    static const fs::path root = [] {
        const char* override_dir = ::getenv("YYRAFT_UT_TMPDIR");
        fs::path p = override_dir && override_dir[0] != '\0'
            ? fs::path(override_dir)
            : fs::current_path() / "io_ut_tmp";
        std::error_code ec;
        fs::create_directories(p, ec);
        return p;
    }();
    return root;
}

// One case's directory, removed before and after: a case that leaves a file behind must not
// change what the next run of the same case sees.
class CaseDir
{
public:
    explicit CaseDir(const std::string& name)
        : _root(ut_root() / name)
    {
        std::error_code ec;
        fs::remove_all(_root, ec);
        ec.clear();
        fs::create_directories(_root, ec);
        BOOST_REQUIRE_MESSAGE(!ec, "create " << _root << " failed: " << ec.message());
    }

    ~CaseDir()
    {
        std::error_code ec;
        fs::remove_all(_root, ec);
    }

    CaseDir(const CaseDir&) = delete;
    CaseDir& operator=(const CaseDir&) = delete;

    fs::path file(const std::string& name) const { return _root / name; }

    const fs::path& root() const { return _root; }

private:
    fs::path _root;
};

// Owns one scheduler and the thread running it, and blocks in run() until the driver coroutine is
// done. The driver has to end with scheduler->stop(); a deadline turns a wedged await into a
// reported failure instead of a hung test run.
class RingRunner
{
public:
    RingRunner() = default;
    RingRunner(const RingRunner&) = delete;
    RingRunner& operator=(const RingRunner&) = delete;

    ~RingRunner() { join(); }

    template <typename Fn>
    void run(Fn fn, int timeout_sec = 60)
    {
        // The coroutine frame keeps a pointer to the closure, so the closure has to outlive the
        // loop: pin it in a shared_ptr owned by the thread lambda.
        auto fn_keep = std::make_shared<Fn>(std::move(fn));
        auto started = std::make_shared<std::promise<void>>();
        _finished = std::make_shared<std::promise<void>>();

        _thread = std::thread([this, fn_keep, started, finished = _finished] {
            _init_error = _sched->init(64);
            if (_init_error == yyasio::YYASIO_OK)
            {
                // run_in_thread's worker pool, built on the ring thread before any coroutine starts
                _sched->create_thread_pool(5);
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
                << "s: the io_uring request it is waiting for never completed");
            _sched->stop();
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

// Runs `fn` (a coroutine taking the scheduler) on a ring thread of its own, and waits.
template <typename Fn>
void run_on_ring(Fn fn, int timeout_sec = 60)
{
    RingRunner runner;
    runner.run([fn](yyasio::Scheduler* s) mutable -> yyasio::Task<void> {
        co_await fn(s);
        s->stop();
        co_return;
    }, timeout_sec);
}

int open_file(const fs::path& p, int flags)
{
    const int fd = ::open(p.c_str(), flags | O_CLOEXEC, 0644);
    BOOST_REQUIRE_MESSAGE(fd >= 0, "open " << p << " failed: " << strerror(errno));
    return fd;
}

// The independent oracle for what actually reached the file: plain pread, read until it reports
// the end, no size known up front (one of the cases below is larger than any single read).
std::string read_whole(int fd)
{
    std::string data;
    char chunk[4096];
    for (;;)
    {
        const ssize_t ret =
            ::pread(fd, chunk, sizeof(chunk), static_cast<off_t>(data.size()));
        if (ret <= 0)
            break;
        data.append(chunk, static_cast<std::size_t>(ret));
    }
    return data;
}

// Creates a file with <content> on the test thread and returns its descriptor: the cases below are
// about the calls in io.h, so the fixture they start from must not itself depend on them.
int make_file(const fs::path& p, const std::string& content)
{
    const int fd = open_file(p, O_RDWR | O_CREAT | O_TRUNC);
    BOOST_REQUIRE_MESSAGE(::write(fd, content.data(), content.size())
            == static_cast<ssize_t>(content.size()),
        "write to " << p << " failed: " << strerror(errno));
    return fd;
}

} // namespace

// ------------------------------------------------------------------ the exact read/write pair --

BOOST_AUTO_TEST_SUITE(IoExactTests)

BOOST_AUTO_TEST_CASE(test_write_then_read_round_trip)
{
    CaseDir cd("io_round_trip");
    const int fd = open_file(cd.file("data"), O_RDWR | O_CREAT | O_TRUNC);

    Result<std::size_t> head_write;
    Result<std::size_t> tail_write;
    Result<std::size_t> whole_read;
    Result<std::size_t> tail_read;
    std::string whole;
    std::string tail;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const std::string head = "abcde";
        const std::string tail_str = "fghij";

        head_write = co_await write_exact(s, fd, head.data(), head.size(), 0);
        // the second write lands after the first, which is what makes the offset worth a case:
        // a write that ignored it would still produce ten right bytes on an empty file
        tail_write = co_await write_exact(s, fd, tail_str.data(), tail_str.size(), head.size());

        whole.assign(10, '\0');
        whole_read = co_await read_exact(s, fd, whole.data(), whole.size(), 0);

        tail.assign(5, '\0');
        tail_read = co_await read_exact(s, fd, tail.data(), tail.size(), 5);
        co_return;
    });

    ::close(fd);

    BOOST_REQUIRE(head_write.ok());
    BOOST_TEST(*head_write == 5u);
    BOOST_REQUIRE(tail_write.ok());
    BOOST_TEST(*tail_write == 5u);
    BOOST_REQUIRE(whole_read.ok());
    BOOST_TEST(*whole_read == 10u);
    BOOST_TEST(whole == "abcdefghij", "read back [" << whole << "]");
    BOOST_REQUIRE(tail_read.ok());
    BOOST_TEST(*tail_read == 5u);
    BOOST_TEST(tail == "fghij", "read back [" << tail << "]");
}

// The end of a file is not a failure and not a short write: read_exact says how much of the
// request the file could answer, and the caller decides what that means.
BOOST_AUTO_TEST_CASE(test_read_exact_reports_what_the_file_had)
{
    CaseDir cd("io_short_read");
    const int fd = open_file(cd.file("data"), O_RDWR | O_CREAT | O_TRUNC);
    BOOST_REQUIRE(::write(fd, "abcde", 5) == 5);

    Result<std::size_t> result;
    std::string buffer;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        buffer.assign(10, '\0');
        result = co_await read_exact(s, fd, buffer.data(), buffer.size(), 0);
        co_return;
    });

    ::close(fd);

    BOOST_REQUIRE(result.ok());
    BOOST_TEST(*result == 5u);
    BOOST_TEST(std::string(buffer.data(), *result) == "abcde");
}

// Bigger than one request the kernel will take in a single go, on purpose: the loop inside
// write_exact is what this case is for, and it has to come back with every byte accounted for.
BOOST_AUTO_TEST_CASE(test_a_large_buffer_goes_through_in_one_call)
{
    CaseDir cd("io_large");
    const int fd = open_file(cd.file("data"), O_RDWR | O_CREAT | O_TRUNC);

    constexpr std::size_t kSize = 1024 * 1024 + 7;
    std::string payload(kSize, '\0');
    for (std::size_t i = 0; i < payload.size(); ++i)
        payload[i] = static_cast<char>(i * 31 + 7);

    Result<std::size_t> wrote;
    Result<std::size_t> got;
    std::string read_back;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        wrote = co_await write_exact(s, fd, payload.data(), payload.size(), 0);
        read_back.assign(kSize, '\0');
        got = co_await read_exact(s, fd, read_back.data(), read_back.size(), 0);
        co_return;
    });

    BOOST_REQUIRE(wrote.ok());
    BOOST_TEST(*wrote == kSize);
    BOOST_REQUIRE(got.ok());
    BOOST_TEST(*got == kSize);
    BOOST_TEST(std::memcmp(payload.data(), read_back.data(), kSize) == 0,
        "the bytes read back are not the bytes written");

    BOOST_TEST(read_whole(fd) == payload, "the file on disk holds something else");
    ::close(fd);
}

// A refusal keeps the errno, which is the whole point of not answering with a bool: EBADF here
// means the descriptor, and a caller can tell it from EIO without a log line to read.
BOOST_AUTO_TEST_CASE(test_a_broken_descriptor_keeps_its_errno)
{
    Result<std::size_t> read_result;
    Result<std::size_t> write_result;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        char buffer[4] {};
        read_result = co_await read_exact(s, -1, buffer, sizeof(buffer), 0);
        write_result = co_await write_exact(s, -1, buffer, sizeof(buffer), 0);
        co_return;
    });

    BOOST_REQUIRE(!read_result.ok());
    // compared as ints: ErrCode deliberately has no stream operator (error_code.h stays free of
    // <ostream>), which is also how journal_unittest spells these assertions
    BOOST_TEST(static_cast<int>(read_result.code()) == static_cast<int>(ErrCode::IOError));
    BOOST_TEST(read_result.err() == -EBADF);

    BOOST_REQUIRE(!write_result.ok());
    BOOST_TEST(static_cast<int>(write_result.code()) == static_cast<int>(ErrCode::IOError));
    BOOST_TEST(write_result.err() == -EBADF);
}

BOOST_AUTO_TEST_CASE(test_writing_through_a_read_only_descriptor_is_refused)
{
    CaseDir cd("io_read_only");
    const int fd = open_file(cd.file("data"), O_RDWR | O_CREAT | O_TRUNC);
    BOOST_REQUIRE(::write(fd, "abcde", 5) == 5);

    const int read_only_fd = open_file(cd.file("data"), O_RDONLY);

    Result<std::size_t> result;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        result = co_await write_exact(s, read_only_fd, "x", 1, 0);
        co_return;
    });

    BOOST_REQUIRE(!result.ok());
    BOOST_TEST(static_cast<int>(result.code()) == static_cast<int>(ErrCode::IOError));
    BOOST_TEST(result.err() == -EBADF);
    BOOST_TEST(read_whole(fd) == "abcde", "the refused write changed the file");

    ::close(read_only_fd);
    ::close(fd);
}

BOOST_AUTO_TEST_SUITE_END()

// ------------------------------------------------------------------------------ sync + truncate --

BOOST_AUTO_TEST_SUITE(IoSyncTests)

// The durability pair: the bytes are pushed out, the file is cut back to what the caller wants
// kept, and both answer with the same Result<void> shape so a caller does not have to remember
// which of them returns a length.
BOOST_AUTO_TEST_CASE(test_fdatasync_and_truncate)
{
    CaseDir cd("io_sync");
    const int fd = open_file(cd.file("data"), O_RDWR | O_CREAT | O_TRUNC);
    const int dir_fd = open_file(cd.root(), O_RDONLY | O_DIRECTORY);
    BOOST_REQUIRE(::write(fd, "abcdefghij", 10) == 10);

    Result<void> synced;
    Result<void> synced_dir;
    Result<void> truncated;
    Result<std::size_t> after_cut;
    std::string tail;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        synced = co_await fdatasync(s, fd);
        // spelled out rather than pulled in with a using-declaration: ::fsync and ::ftruncate are
        // what <unistd.h> also names, and the two would make every call ambiguous
        truncated = co_await yyraft::io::ftruncate(s, fd, 4);
        synced_dir = co_await yyraft::io::fsync(s, dir_fd);

        tail.assign(10, '\0');
        after_cut = co_await read_exact(s, fd, tail.data(), tail.size(), 0);
        co_return;
    });

    BOOST_REQUIRE(synced.ok());
    BOOST_REQUIRE(truncated.ok());
    BOOST_REQUIRE(synced_dir.ok());

    BOOST_REQUIRE(after_cut.ok());
    BOOST_TEST(*after_cut == 4u);
    BOOST_TEST(std::string(tail.data(), *after_cut) == "abcd");
    BOOST_TEST(fs::file_size(cd.file("data")) == 4u,
        "the file on disk is " << fs::file_size(cd.file("data")) << " bytes");

    ::close(dir_fd);
    ::close(fd);
}

BOOST_AUTO_TEST_CASE(test_sync_through_a_broken_descriptor_keeps_its_errno)
{
    Result<void> synced;
    Result<void> truncated;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        synced = co_await fdatasync(s, -1);
        truncated = co_await yyraft::io::ftruncate(s, -1, 0);
        co_return;
    });

    BOOST_REQUIRE(!synced.ok());
    BOOST_TEST(static_cast<int>(synced.code()) == static_cast<int>(ErrCode::IOError));
    BOOST_TEST(synced.err() == -EBADF);

    BOOST_REQUIRE(!truncated.ok());
    BOOST_TEST(static_cast<int>(truncated.code()) == static_cast<int>(ErrCode::IOError));
    BOOST_TEST(truncated.err() == -EBADF);
}

BOOST_AUTO_TEST_SUITE_END()

// ------------------------------------------------------------------------------- by name --

BOOST_AUTO_TEST_SUITE(IoNamesTests)

// The two refusals a caller creates files against: the name is free (ok), or it is taken. The
// second one is the point -- it used to be a negative int compared with -EEXIST at every call site.
BOOST_AUTO_TEST_CASE(test_open_says_whether_the_name_is_free)
{
    CaseDir cd("io_names_open");
    int created = -1;
    Result<int> taken;
    Result<int> missing;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const Result<int> first = co_await iofs::open(s, AT_FDCWD, cd.file("data").string(),
            O_RDWR | O_CREAT | O_EXCL, 0644);
        if (first.ok())
        {
            created = *first;
            // the same name with O_EXCL: the kernel answers EEXIST, which is a name that is taken
            taken = co_await iofs::open(s, AT_FDCWD, cd.file("data").string(),
                O_RDWR | O_CREAT | O_EXCL, 0644);
        }
        missing = co_await iofs::open(s, AT_FDCWD, cd.file("absent").string(), O_RDONLY);
        co_return;
    });

    BOOST_REQUIRE(created >= 0);
    BOOST_REQUIRE(!taken.ok());
    BOOST_TEST(static_cast<int>(taken.code()) == static_cast<int>(ErrCode::AlreadyExist));
    BOOST_TEST(taken.err() == -EEXIST);

    BOOST_REQUIRE(!missing.ok());
    BOOST_TEST(static_cast<int>(missing.code()) == static_cast<int>(ErrCode::NotFound));
    BOOST_TEST(missing.err() == -ENOENT);

    ::close(created);
}

BOOST_AUTO_TEST_CASE(test_close_reports_the_second_attempt)
{
    CaseDir cd("io_names_close");
    const int fd = make_file(cd.file("data"), "abc");

    Result<void> first;
    Result<void> second;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        first = co_await iofs::close(s, fd);
        second = co_await iofs::close(s, fd);
        co_return;
    });

    BOOST_REQUIRE(first.ok());
    BOOST_REQUIRE(!second.ok());
    BOOST_TEST(static_cast<int>(second.code()) == static_cast<int>(ErrCode::IOError));
    BOOST_TEST(second.err() == -EBADF);
}

BOOST_AUTO_TEST_CASE(test_rename_noreplace_refuses_to_take_a_name)
{
    CaseDir cd("io_names_rename");
    const int a = make_file(cd.file("a"), "aaa");
    const int b = make_file(cd.file("b"), "bb");
    ::close(b);

    Result<void> taken;
    Result<void> moved;
    Result<void> from_missing;
    Result<struct statx> landed;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        taken = co_await iofs::rename(s, AT_FDCWD, cd.file("a").string(), AT_FDCWD,
            cd.file("b").string(), RENAME_NOREPLACE);
        moved = co_await iofs::rename(s, AT_FDCWD, cd.file("a").string(), AT_FDCWD,
            cd.file("c").string(), RENAME_NOREPLACE);
        from_missing = co_await iofs::rename(s, AT_FDCWD, cd.file("absent").string(), AT_FDCWD,
            cd.file("d").string(), RENAME_NOREPLACE);
        landed = co_await iofs::stat(s, AT_FDCWD, cd.file("c").string());
        co_return;
    });

    ::close(a);

    // the name that was already there keeps its content, and the caller is told why
    BOOST_REQUIRE(!taken.ok());
    BOOST_TEST(static_cast<int>(taken.code()) == static_cast<int>(ErrCode::AlreadyExist));
    BOOST_TEST(taken.err() == -EEXIST);
    const int b_again = ::open(cd.file("b").c_str(), O_RDONLY | O_CLOEXEC);
    BOOST_REQUIRE(b_again >= 0);
    BOOST_TEST(read_whole(b_again) == "bb", "the refused rename changed the file it could not take");
    ::close(b_again);

    BOOST_REQUIRE(moved.ok());
    BOOST_TEST(!fs::exists(cd.file("a")));
    BOOST_REQUIRE(landed.ok());
    BOOST_TEST(landed->stx_size == 3u);

    BOOST_REQUIRE(!from_missing.ok());
    BOOST_TEST(static_cast<int>(from_missing.code()) == static_cast<int>(ErrCode::NotFound));
    BOOST_TEST(from_missing.err() == -ENOENT);
}

BOOST_AUTO_TEST_CASE(test_unlink_reports_a_name_that_is_already_gone)
{
    CaseDir cd("io_names_unlink");
    const int fd = make_file(cd.file("data"), "abc");
    ::close(fd);

    Result<void> first;
    Result<void> second;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        first = co_await iofs::unlink(s, AT_FDCWD, cd.file("data").string());
        second = co_await iofs::unlink(s, AT_FDCWD, cd.file("data").string());
        co_return;
    });

    BOOST_REQUIRE(first.ok());
    BOOST_TEST(!fs::exists(cd.file("data")));

    BOOST_REQUIRE(!second.ok());
    BOOST_TEST(static_cast<int>(second.code()) == static_cast<int>(ErrCode::NotFound));
    BOOST_TEST(second.err() == -ENOENT);
}

// "it is already there" is not a failure here: whether the caller created it or found it is a
// decision it makes, and both answers come back as themselves.
BOOST_AUTO_TEST_CASE(test_make_dir_says_what_was_there)
{
    CaseDir cd("io_names_mkdir");
    Result<void> created;
    Result<void> again;
    Result<void> under_missing;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        created = co_await iofs::make_dir(s, AT_FDCWD, cd.file("sub").string(), 0755);
        again = co_await iofs::make_dir(s, AT_FDCWD, cd.file("sub").string(), 0755);
        under_missing = co_await iofs::make_dir(s, AT_FDCWD, cd.file("nope/sub").string(), 0755);
        co_return;
    });

    BOOST_REQUIRE(created.ok());
    BOOST_TEST(fs::is_directory(cd.file("sub")));

    BOOST_REQUIRE(!again.ok());
    BOOST_TEST(static_cast<int>(again.code()) == static_cast<int>(ErrCode::AlreadyExist));
    BOOST_TEST(again.err() == -EEXIST);

    BOOST_REQUIRE(!under_missing.ok());
    BOOST_TEST(static_cast<int>(under_missing.code()) == static_cast<int>(ErrCode::NotFound));
    BOOST_TEST(under_missing.err() == -ENOENT);
}

BOOST_AUTO_TEST_CASE(test_stat_answers_with_size_and_kind)
{
    CaseDir cd("io_names_stat");
    const int fd = make_file(cd.file("data"), "abcde");
    ::close(fd);

    Result<struct statx> file;
    Result<struct statx> directory;
    Result<struct statx> missing;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        file = co_await iofs::stat(s, AT_FDCWD, cd.file("data").string());
        directory = co_await iofs::stat(s, AT_FDCWD, cd.root().string());
        missing = co_await iofs::stat(s, AT_FDCWD, cd.file("absent").string());
        co_return;
    });

    BOOST_REQUIRE(file.ok());
    BOOST_TEST(S_ISREG(file->stx_mode));
    BOOST_TEST(file->stx_size == 5u);

    BOOST_REQUIRE(directory.ok());
    BOOST_TEST(S_ISDIR(directory->stx_mode));

    BOOST_REQUIRE(!missing.ok());
    BOOST_TEST(static_cast<int>(missing.code()) == static_cast<int>(ErrCode::NotFound));
    BOOST_TEST(missing.err() == -ENOENT);
}

// ------------------------------------------------------------------------------ exist --

// The kind of the entry is what the second half of the answer is for: a caller that only asked
// "is it there" would have to stat the name a second time to learn it, by which point the name
// could be something else. Both kinds are asked about by name under one directory descriptor, so
// the fd-relative walk is on show as well.
BOOST_AUTO_TEST_CASE(test_exist_tells_a_directory_from_a_file)
{
    CaseDir cd("io_names_exist_kind");
    fs::create_directories(cd.file("sub/deeper"));
    const int file_fd = make_file(cd.file("data"), "abc");
    ::close(file_fd);
    const int dir_fd = open_file(cd.root(), O_RDONLY | O_DIRECTORY);

    Result<bool> directory;
    Result<bool> nested;
    Result<bool> regular_file;
    bool directory_is_dir = false;
    bool nested_is_dir = false;
    // written only when the answer is true, so a false here is the call having left it alone
    bool file_is_dir = true;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        directory = co_await iofs::exist(s, dir_fd, "sub", &directory_is_dir);
        nested = co_await iofs::exist(s, dir_fd, "sub/deeper", &nested_is_dir);
        regular_file = co_await iofs::exist(s, dir_fd, "data", &file_is_dir);
        co_return;
    });

    BOOST_REQUIRE(directory.ok());
    BOOST_TEST(*directory);
    BOOST_TEST(directory_is_dir);

    BOOST_REQUIRE(nested.ok());
    BOOST_TEST(*nested);
    BOOST_TEST(nested_is_dir);

    BOOST_REQUIRE(regular_file.ok());
    BOOST_TEST(*regular_file);
    BOOST_TEST(!file_is_dir, "a regular file was reported as a directory");

    ::close(dir_fd);
}

// A name that is not there is the answer "no" rather than a refusal -- that is the whole reason
// this call exists -- and the flag has nothing to say about a name that is not there, so it is not
// written. A symlink is whatever it resolves to, which statx decides: the directory it names, or
// nothing at all.
BOOST_AUTO_TEST_CASE(test_exist_answers_no_for_a_name_that_is_not_there)
{
    CaseDir cd("io_names_exist_absent");
    fs::create_directories(cd.file("sub"));
    fs::create_symlink("sub", cd.file("link_to_sub"));
    fs::create_symlink("nowhere", cd.file("dangling"));
    const int dir_fd = open_file(cd.root(), O_RDONLY | O_DIRECTORY);

    Result<bool> missing;
    Result<bool> linked;
    Result<bool> dangling;
    bool missing_is_dir = true;
    bool linked_is_dir = false;
    bool dangling_is_dir = true;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        missing = co_await iofs::exist(s, dir_fd, "absent", &missing_is_dir);
        linked = co_await iofs::exist(s, dir_fd, "link_to_sub", &linked_is_dir);
        dangling = co_await iofs::exist(s, dir_fd, "dangling", &dangling_is_dir);
        co_return;
    });

    BOOST_REQUIRE(missing.ok());
    BOOST_TEST(!*missing);
    BOOST_TEST(missing_is_dir, "is_directory was written for a name that is not there");

    BOOST_REQUIRE(linked.ok());
    BOOST_TEST(*linked);
    BOOST_TEST(linked_is_dir, "the directory behind the link was not reported as one");

    BOOST_REQUIRE(dangling.ok());
    BOOST_TEST(!*dangling);
    BOOST_TEST(dangling_is_dir, "is_directory was written for a link that resolves to nothing");

    ::close(dir_fd);
}

// And a refusal is not an absence: ENOTDIR says the walk could not look at the name at all, while
// false says it looked and found nothing. Folding the first into the second is how a caller ends
// up creating over something it was never able to see.
BOOST_AUTO_TEST_CASE(test_exist_keeps_a_refusal_apart_from_an_absence)
{
    CaseDir cd("io_names_exist_refused");
    const int file_fd = make_file(cd.file("data"), "abc");
    ::close(file_fd);
    const int dir_fd = open_file(cd.root(), O_RDONLY | O_DIRECTORY);

    Result<bool> through_a_file;
    bool is_dir = true;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        through_a_file = co_await iofs::exist(s, dir_fd, "data/inside", &is_dir);
        co_return;
    });

    BOOST_REQUIRE(!through_a_file.ok());
    BOOST_TEST(static_cast<int>(through_a_file.code()) == static_cast<int>(ErrCode::IOError));
    BOOST_TEST(through_a_file.err() == -ENOTDIR);
    BOOST_TEST(is_dir, "is_directory was written for a name the call could not reach");

    ::close(dir_fd);
}

BOOST_AUTO_TEST_SUITE_END()
