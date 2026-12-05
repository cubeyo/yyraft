#define BOOST_TEST_MODULE RecycleTest
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <set>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "recycle.h"
#include "tool.h"

namespace fs = std::filesystem;
using yyasio::Scheduler;
using yyasio::Task;
using yyraft::RecycleBin;
using yyraft::RecycleHandler;

// ============================================================================
// Where the cases live
//
// Next to the binary rather than /tmp, same convention as journal/snapshot: a
// leftover is then easy to inspect, and nothing depends on TMPDIR. The whole tree
// is removed once per run, and each case gets its own subdirectory so a failure
// there cannot look like a failure somewhere else.
// ============================================================================
// Next to the test binary rather than in /tmp, so the suite stays runnable in sandboxes that
// keep /tmp read-only (same convention as journal/snapshot).
const fs::path& ut_root()
{
    static const fs::path root = [] {
        const char* override_dir = ::getenv("YYRAFT_UT_TMPDIR");
        fs::path p = override_dir && override_dir[0] != '\0'
            ? fs::path(override_dir) / "recycle_ut_tmp"
            : fs::current_path() / "recycle_ut_tmp";
        std::error_code ec;
        fs::create_directories(p, ec);
        return p;
    }();
    return root;
}

// ============================================================================
// Filesystem helpers (plain syscalls: these run on the main thread, never on the
// ring thread, which is where the module's own blocking work is not allowed)
// ============================================================================
void write_file(const fs::path& p, const std::string& data)
{
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary);
    out << data;
    BOOST_REQUIRE_MESSAGE(out.good(), "cannot write " << p.string());
}

std::string read_file(const fs::path& p)
{
    std::ifstream in(p, std::ios::binary);
    if (!in)
        return std::string();
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

int64_t size_of(const fs::path& p)
{
    std::error_code ec;
    const auto size = fs::file_size(p, ec);
    return ec ? -1 : static_cast<int64_t>(size);
}

std::vector<std::string> list_plain(const fs::path& dir, bool directories = false)
{
    std::vector<std::string> names;
    std::error_code ec;
    if (!fs::exists(dir, ec))
        return names;
    for (const auto& entry : fs::directory_iterator(dir, ec))
    {
        if (directories ? entry.is_directory(ec) : entry.is_regular_file(ec))
            names.push_back(entry.path().filename().string());
    }
    std::sort(names.begin(), names.end());
    return names;
}

// run a shell command and report whether it exited 0; used to ask gzip/tar themselves
// whether the archives this module produced are readable
bool shell_ok(const std::string& command)
{
    const int status = std::system(command.c_str());
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// the stdout of a command, for asking it what a file really holds ("gzip -dc | wc -c")
std::string shell_capture(const std::string& command)
{
    std::string out;
    std::unique_ptr<FILE, decltype(&pclose)> pipe(popen(command.c_str(), "r"), pclose);
    if (!pipe)
        return out;
    char buffer[128];
    while (fgets(buffer, sizeof(buffer), pipe.get()) != nullptr)
        out += buffer;
    return out;
}

std::string single_quote(const std::string& arg)
{
    std::string quoted = "'";
    for (const char c : arg)
        quoted += (c == '\'') ? std::string("'\\''") : std::string(1, c);
    quoted += "'";
    return quoted;
}

// The name grammar this module promises:
//
//   <base>.<stamp>[.<seq>][.tar].gz        after compression
//   <base>.<stamp>[.<seq>]                 before it
//
// Deliberately re-implemented here instead of calling the module's own parser: a test that
// shares the implementation's blind spots cannot find them. `stamp` comes out as the 10 digit
// field, `archive` says whether the .gz suffix is there, and `ok` is false when the name does
// not fit the grammar at all.
struct ParsedName
{
    bool ok = false;
    std::string base;
    std::string stamp;
    std::string seq;
    bool archive = false;
    bool tar = false;
};

ParsedName parse_recycled_name(const std::string& name)
{
    std::vector<std::string> fields;
    std::string::size_type begin = 0;
    while (true)
    {
        const std::string::size_type dot = name.find('.', begin);
        fields.push_back(name.substr(begin, dot == std::string::npos ? std::string::npos : dot - begin));
        if (dot == std::string::npos)
            break;
        begin = dot + 1;
    }

    ParsedName parsed;
    const auto is_digits = [](const std::string& field)
    { return !field.empty() && field.find_first_not_of("0123456789") == std::string::npos; };

    if (fields.size() >= 3 && fields.back() == "gz")
    {
        fields.pop_back();
        parsed.archive = true;
        if (fields.back() == "tar")
        {
            fields.pop_back();
            parsed.tar = true;
        }
    }
    if (fields.size() < 2)
        return parsed;

    // a stamp is exactly ten digits; a shorter all-digit field after it is the sequence
    if (is_digits(fields.back()) && fields.back().size() != 10)
    {
        parsed.seq = fields.back();
        fields.pop_back();
    }
    if (fields.size() < 2 || !is_digits(fields.back()) || fields.back().size() != 10)
        return parsed;

    parsed.stamp = fields.back();
    fields.pop_back();
    std::string base;
    for (const std::string& field : fields)
        base += (base.empty() ? std::string() : std::string(".")) + field;
    if (base.empty())
        return parsed;

    parsed.base = base;
    parsed.ok = true;
    return parsed;
}

// ============================================================================
// Small naming/collection helpers shared by the cases
// ============================================================================
bool is_archive(const std::string& name)
{
    return name.size() > 3 && name.compare(name.size() - 3, 3, ".gz") == 0;
}

int count_archives(const std::vector<std::string>& names)
{
    int count = 0;
    for (const std::string& name : names)
        if (is_archive(name))
            ++count;
    return count;
}

std::string join_lines(const std::vector<std::string>& items)
{
    std::string out;
    for (const std::string& item : items)
        out += (out.empty() ? std::string() : std::string(" ")) + item;
    return out;
}

std::set<std::string> as_set(const std::vector<std::string>& items)
{
    return std::set<std::string>(items.begin(), items.end());
}

// true when every listed entry is an archive, which is what separates "the archives were
// pruned" from "not everything has been compressed yet" -- both give a small archive count
bool only_archives(const std::vector<std::string>& names)
{
    for (const std::string& name : names)
        if (!is_archive(name))
            return false;
    return !names.empty();
}

// std::filesystem::path has no operator+, and "dir / name + \".gz\"" parses as a path plus a
// literal, which does not compile -- appending to the name is a string operation
fs::path with_appended(const fs::path& base, const std::string& suffix)
{
    return fs::path(base.string() + suffix);
}

// ============================================================================
// A scheduler with a driver coroutine running on its ring thread
//
// Same shape as journal_unittest's RingRunner, with one rule the recycle cases need
// badly: inside the driver only non-throwing assertions may be used. BOOST_REQUIRE and
// BOOST_FAIL throw, and an exception leaving a coroutine frame lands in
// Task::promise_type::unhandled_exception(), which is std::terminate() -- so a fatal
// check inside the driver would abort the test binary instead of reporting a failure.
// Anything fatal is recorded into a variable and asserted by the main thread after
// run() returns.
// ============================================================================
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
    void run(Fn fn, int timeout_sec = 120)
    {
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

        const auto status = _finished->get_future().wait_for(std::chrono::seconds(timeout_sec));
        if (status != std::future_status::ready)
        {
            BOOST_ERROR("driver coroutine did not finish within " << timeout_sec
                << "s: an io_uring request it waits for never completed");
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

    std::shared_ptr<Scheduler> _sched = std::make_shared<Scheduler>();
    std::shared_ptr<std::promise<void>> _finished;
    std::thread _thread;
    yyasio::ErrorCode _init_error = yyasio::YYASIO_OK;
};

// Runs `fn` on a ring thread of its own and waits. The stop() at the end is not decoration:
// Scheduler::run() only returns once it has been told to, so a driver that simply co_returns
// would leave the runner sitting in its timeout and report a hang that never happened.
template <typename Fn>
void run_on_ring(Fn fn, int timeout_sec = 30)
{
    RingRunner runner;
    runner.run([fn](Scheduler* s) mutable -> Task<void> {
        co_await fn(s);
        s->stop();
        co_return;
    }, timeout_sec);
}

// ============================================================================
// One case's directory tree, and the small awaitable helpers the driver uses
// ============================================================================
class RecycleCase
{
public:
    // every background round is on this clock: 1s keeps the whole file fast enough to wait
    // for real behaviour instead of poking private methods
    static constexpr int kIntervalSeconds = 1;

    explicit RecycleCase(const std::string& name)
        : _root(ut_root() / name)
    {
        std::error_code ec;
        fs::remove_all(_root, ec);
        fs::create_directories(_root / "data", ec);
        BOOST_REQUIRE_MESSAGE(!ec, "cannot create " << (_root / "data").string() << ": " << ec.message());
    }

    ~RecycleCase()
    {
        // keep the tree of a failed case around by re-running with KEEP_RECYCLE_TMP set
        if (std::getenv("KEEP_RECYCLE_TMP"))
            return;
        std::error_code ec;
        fs::remove_all(_root, ec);
    }

    const fs::path& root() const { return _root; }
    // by value: operator/ yields a prvalue path, so returning it as a const reference would
    // hand out a reference to a temporary that dies at the return
    fs::path data() const { return _root / "data"; }
    fs::path recycle() const { return _root / "recycle"; }

    fs::path module_dir(const std::string& module) const { return recycle() / module; }

private:
    const fs::path _root;
};

// delete_path borrows the directory its entry lives in instead of being registered with one, so
// a case that deletes has to hand one over. Plain ::open/::close on the test side: the descriptor
// only ever travels into the coroutine as an argument, and nothing here awaits.
class DirFd
{
public:
    explicit DirFd(const fs::path& dir)
        : _fd(::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC))
    {}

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

// listing through the module's own worker-thread route, so the ring thread never blocks
Task<std::vector<std::string>> list_on_ring(Scheduler* s, const std::string& dir)
{
    std::vector<std::string> all;
    int ec = 0;
    for (const std::string& name : co_await yyraft::tool::get_file_list_async(s, dir, &ec, 0, false))
        all.push_back(name);
    for (const std::string& name : co_await yyraft::tool::get_file_list_async(s, dir, &ec, 0, true))
        all.push_back(name + "/");
    std::sort(all.begin(), all.end());
    co_return all;
}

// poll until <pred> accepts the listing, or the deadline passes. Everything here is awaited
// (a plain sleep would park the ring thread and its pending completions).
Task<bool> wait_for_listing(Scheduler* s,
                            const std::string& dir,
                            const std::function<bool(const std::vector<std::string>&)>& pred,
                            std::vector<std::string>* seen,
                            int timeout_ms)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline)
    {
        std::vector<std::string> listing = co_await list_on_ring(s, dir);
        if (pred(listing))
        {
            if (seen)
                *seen = std::move(listing);
            co_return true;
        }
        co_await yyasio::sleep(s, std::chrono::milliseconds(50));
    }
    if (seen)
        *seen = co_await list_on_ring(s, dir);
    co_return false;
}

// the fds of this process pointing inside the case tree, which is how the cached
// directory fds of a handler are observed; /proc/self/fd is a directory read, so again
// through the worker thread
Task<std::vector<std::string>> open_fds_under(Scheduler* s, const std::string& prefix)
{
    auto [start_error, names] = co_await yyasio::run_in_thread<std::vector<std::string>>(
        s, [&prefix]() -> std::vector<std::string> {
            std::vector<std::string> out;
            std::error_code ec;
            fs::directory_iterator it("/proc/self/fd", fs::directory_options::skip_permission_denied, ec);
            for (const fs::directory_iterator end; !ec && it != end; it.increment(ec))
            {
                std::error_code link_ec;
                const std::string target = fs::read_symlink(it->path(), link_ec).string();
                if (!link_ec && target.rfind(prefix, 0) == 0)
                    out.push_back(target);
            }
            std::sort(out.begin(), out.end());
            return out;
        });
    BOOST_CHECK_MESSAGE(start_error == yyasio::YYASIO_OK,
        "fd listing did not run: " << static_cast<int>(start_error));
    co_return names;
}

// ============================================================================
// Deleting: the front-end contract
// ============================================================================
BOOST_AUTO_TEST_SUITE(DeleteTests)

// a delete moves the item out of the work directory and names it after the grammar; the
// rejections must leave the work directory exactly as it was, because a false return is the
// caller's signal to decide what to do with the path, and that only holds if the path is
// still there
BOOST_AUTO_TEST_CASE(test_a_deleted_file_moves_out_with_the_promised_name)
{
    RecycleCase dirs("delete_one_file");
    write_file(dirs.data() / "ledger.state", std::string(4096, 'L'));

    bool deleted = false;
    std::vector<std::string> seen;
    int64_t content_before_compress = -1;
    // the work directory is the caller's now, so it lives here rather than in the handler and
    // stays open across the coroutine that deletes through it
    DirFd parent(dirs.data());
    BOOST_REQUIRE_MESSAGE(parent.get() >= 0, "cannot open " << dirs.data().string());
    run_on_ring([&](Scheduler* s) -> Task<void> {
        RecycleBin bin(s, dirs.recycle().string(), RecycleCase::kIntervalSeconds);
        RecycleHandler* handler = bin.register_handler("demo", 3);
        bin.run();

        deleted = co_await handler->delete_path(parent.get(), "ledger.state");
        seen = list_plain(dirs.module_dir("demo"));
        // read it here: the compress worker is one signal away, and by the time the main thread
        // looks, this name has become <name>.gz
        if (!seen.empty())
            content_before_compress = size_of(dirs.module_dir("demo") / seen[0]);

        co_await bin.stop();
        co_return;
    });

    BOOST_CHECK_MESSAGE(deleted, "delete_path refused a regular file in the work directory");
    BOOST_REQUIRE_EQUAL(seen.size(), 1u);
    const ParsedName parsed = parse_recycled_name(seen[0]);
    BOOST_CHECK_MESSAGE(parsed.ok, "recycled name does not fit the grammar: " + seen[0]);
    BOOST_CHECK_EQUAL(parsed.base, "ledger.state");
    BOOST_CHECK_MESSAGE(!parsed.archive, "the item was compressed before any round ran: " + seen[0]);
    BOOST_CHECK_EQUAL(list_plain(dirs.data()).size(), 0u);
    BOOST_CHECK_EQUAL(content_before_compress, 4096);
}

// two shapes of rejection, with different traces, so they are checked separately: a path that
// is not a name at all is turned away before any io, while a name whose file is simply not
// there gets as far as the destination directory (opening it happens before the rename that
// then fails). Neither may move anything.
BOOST_AUTO_TEST_CASE(test_paths_that_are_not_a_name_are_rejected)
{
    RecycleCase dirs("delete_bad_paths");
    write_file(dirs.data() / "keep.dat", "keep me");

    std::vector<std::pair<std::string, bool>> results;
    bool dir_after_nameless = true;
    DirFd parent(dirs.data());
    BOOST_REQUIRE_MESSAGE(parent.get() >= 0, "cannot open " << dirs.data().string());
    run_on_ring([&](Scheduler* s) -> Task<void> {
        RecycleBin bin(s, dirs.recycle().string(), RecycleCase::kIntervalSeconds);
        RecycleHandler* handler = bin.register_handler("demo", 3);
        bin.run();

        for (const std::string& path : {std::string(), std::string("x/"), std::string("sub/")})
            results.emplace_back(path, co_await handler->delete_path(parent.get(), path));
        dir_after_nameless = fs::exists(dirs.module_dir("demo"));

        // a name that is valid but has no file behind it: refused, and the destination may
        // already exist by then because opening it comes first
        results.emplace_back("nope.dat", co_await handler->delete_path(parent.get(), "nope.dat"));

        co_await bin.stop();
        co_return;
    });

    BOOST_REQUIRE_EQUAL(results.size(), 4u);
    for (const auto& [path, accepted] : results)
        BOOST_CHECK_MESSAGE(!accepted, "delete_path accepted <" << path << ">");

    BOOST_CHECK_MESSAGE(!dir_after_nameless,
        "a path rejected on its name still created the module directory");
    BOOST_CHECK_EQUAL(list_plain(dirs.data()).size(), 1u);
    BOOST_CHECK_EQUAL(read_file(dirs.data() / "keep.dat"), "keep me");
    // nothing moved, so at most the empty destination directory was made
    BOOST_CHECK_EQUAL(list_plain(dirs.module_dir("demo")).size(), 0u);
}

// two different paths sharing a last component are the collision the sequence suffix exists
// for. Whether they also share a stamp depends on the clock, so the assertion is the
// invariant that holds either way: two distinct names, each keeping the bytes it was given.
BOOST_AUTO_TEST_CASE(test_same_last_component_twice_keeps_both_payloads)
{
    RecycleCase dirs("delete_same_name_twice");
    fs::create_directories(dirs.data() / "first");
    fs::create_directories(dirs.data() / "second");
    write_file(dirs.data() / "first" / "dup.dat", "A");
    write_file(dirs.data() / "second" / "dup.dat", "BB");

    bool first = false, second = false;
    std::vector<std::string> seen;
    std::set<std::string> payloads;
    DirFd parent(dirs.data());
    BOOST_REQUIRE_MESSAGE(parent.get() >= 0, "cannot open " << dirs.data().string());
    run_on_ring([&](Scheduler* s) -> Task<void> {
        RecycleBin bin(s, dirs.recycle().string(), RecycleCase::kIntervalSeconds);
        RecycleHandler* handler = bin.register_handler("demo", 3);
        bin.run();

        // both are paths relative to the one parent fd, which is why the last component collides
        first = co_await handler->delete_path(parent.get(), "first/dup.dat");
        second = co_await handler->delete_path(parent.get(), "second/dup.dat");
        seen = list_plain(dirs.module_dir("demo"));
        for (const std::string& name : seen)
            payloads.insert(read_file(dirs.module_dir("demo") / name));

        co_await bin.stop();
        co_return;
    });
    BOOST_CHECK(first);
    BOOST_CHECK(second);
    BOOST_REQUIRE_EQUAL(seen.size(), 2u);
    BOOST_CHECK_MESSAGE(seen[0] != seen[1], "both deletes landed on the same name: " + seen[0]);
    std::set<std::string> bases;
    for (const std::string& name : seen)
    {
        const ParsedName parsed = parse_recycled_name(name);
        BOOST_CHECK_MESSAGE(parsed.ok, "recycled name does not fit the grammar: " + name);
        bases.insert(parsed.base);
        // the last component is what survives, and it is shared by both deletes
        BOOST_CHECK_MESSAGE(parsed.base == "dup.dat", "expected the last component as the name: " + name);
    }
    BOOST_CHECK_EQUAL(bases.size(), 1u);
    BOOST_CHECK_MESSAGE(payloads.size() == 2u && payloads.count("A") && payloads.count("BB"),
        "one payload was lost or overwritten: " + seen[0] + ", " + seen[1]);

    // if both landed in the same second, the grammar says the second carries .1
    if (parse_recycled_name(seen[0]).stamp == parse_recycled_name(seen[1]).stamp)
    {
        const bool one_has_seq = !parse_recycled_name(seen[0]).seq.empty() || !parse_recycled_name(seen[1]).seq.empty();
        BOOST_CHECK_MESSAGE(one_has_seq,
            "same stamp twice without a sequence suffix: " << seen[0] << ", " << seen[1]);
    }
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// Compression and retention: what the background rounds do
// ============================================================================
BOOST_AUTO_TEST_SUITE(CompressTests)

// a regular file becomes .gz, a directory becomes .tar.gz, and a name that is a shell
// argument's worst case goes through both tools with its bytes intact. Verified by asking
// gzip and tar themselves, so nothing here trusts the module's own idea of success.
BOOST_AUTO_TEST_CASE(test_files_become_gz_and_directories_become_tar_gz)
{
    RecycleCase dirs("compress_kinds");
    const std::string big_name = "big.dat";
    const std::string weird_name = "wei rd'q.dat";
    write_file(dirs.data() / big_name, std::string(200000, 'X'));
    write_file(dirs.data() / weird_name, std::string(1000, 'W'));
    write_file(dirs.data() / "tree" / "inner.txt", "inside the tree");

    std::vector<std::string> seen;
    bool all_three = false;
    DirFd parent(dirs.data());
    BOOST_REQUIRE_MESSAGE(parent.get() >= 0, "cannot open " << dirs.data().string());
    run_on_ring([&](Scheduler* s) -> Task<void> {
        RecycleBin bin(s, dirs.recycle().string(), RecycleCase::kIntervalSeconds);
        RecycleHandler* handler = bin.register_handler("demo", 5);
        bin.run();

        BOOST_CHECK(co_await handler->delete_path(parent.get(), big_name));
        BOOST_CHECK(co_await handler->delete_path(parent.get(), weird_name));
        BOOST_CHECK(co_await handler->delete_path(parent.get(), "tree"));

        all_three = co_await wait_for_listing(s, dirs.module_dir("demo").string(),
            [](const std::vector<std::string>& listing) {
                int archives = 0;
                for (const std::string& name : listing)
                    if (name.size() > 3 && name.compare(name.size() - 3, 3, ".gz") == 0)
                        ++archives;
                return archives == 3;
            }, &seen, 30000);

        co_await bin.stop();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(all_three, "three items did not become three archives: listing has "
        << seen.size() << " entries");
    BOOST_CHECK_EQUAL(list_plain(dirs.data()).size(), 0u);

    int plain = 0, tar = 0;
    for (const std::string& name : seen)
    {
        if (name.size() < 3 || name.compare(name.size() - 3, 3, ".gz") != 0)
            continue;
        const fs::path archive = dirs.module_dir("demo") / name;
        const ParsedName parsed = parse_recycled_name(name);
        BOOST_CHECK_MESSAGE(parsed.ok && parsed.archive,
            "archive name does not fit the grammar: " + name);
        if (name.size() > 7 && name.compare(name.size() - 7, 7, ".tar.gz") == 0)
        {
            ++tar;
            BOOST_CHECK_MESSAGE(shell_ok("tar -tzf " + single_quote(archive.string()) + " > /dev/null"),
                "tar cannot read back " + name);
            BOOST_CHECK_MESSAGE(shell_ok("tar -tzf " + single_quote(archive.string())
                    + " | grep -q inner.txt"), "inner.txt is not in " + name);
        }
        else
        {
            ++plain;
            BOOST_CHECK_MESSAGE(shell_ok("gzip -t " + single_quote(archive.string())),
                "gzip cannot read back " + name);
        }
    }
    BOOST_CHECK_EQUAL(tar, 1);
    BOOST_CHECK_EQUAL(plain, 2);

    // the bytes that came out of the archive are the bytes that went in, for the name with
    // spaces and a quote included
    int64_t recovered = -1;
    for (const std::string& name : seen)
    {
        if (name.rfind("big.dat.", 0) != 0)
            continue;
        recovered = std::atoll((shell_capture("gzip -dc " + single_quote(
            (dirs.module_dir("demo") / name).string()) + " | wc -c")).c_str());
    }
    BOOST_CHECK_EQUAL(recovered, 200000);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// The scan pass, which is the backstop
//
// The pending queue lives in memory, so items an earlier process left uncompressed are only
// reachable through scan_loop. These cases therefore never call delete_path: whatever gets
// compressed here proves the scan found it on its own.
// ============================================================================
BOOST_AUTO_TEST_SUITE(ScanTests)

BOOST_AUTO_TEST_CASE(test_scan_complements_the_queue_and_leaves_archives_alone)
{
    RecycleCase dirs("scan_backlog");

    // what a previous process would have left behind: an uncompressed file and directory, both
    // already named by the grammar, plus an archive that is not ours to touch
    const std::string raw_file = "old_journal.1699999999";
    const std::string raw_dir = "old_snapshot.1700000000";
    const std::string foreign_archive = "keepme.gz";
    write_file(dirs.module_dir("demo") / raw_file, "journal tail");
    write_file(dirs.module_dir("demo") / raw_dir / "state.txt", "old but valid");
    write_file(dirs.module_dir("demo") / foreign_archive, "not produced by this module");

    bool both_compressed = false;
    std::vector<std::string> seen;
    run_on_ring([&](Scheduler* s) -> Task<void> {
        RecycleBin bin(s, dirs.recycle().string(), RecycleCase::kIntervalSeconds);
        bin.register_handler("demo", /*preserve_cnt=*/10);
        bin.run();

        both_compressed = co_await wait_for_listing(s, dirs.module_dir("demo").string(),
            [&](const std::vector<std::string>& listing) {
                const auto has = [&listing](const std::string& name)
                { return std::find(listing.begin(), listing.end(), name) != listing.end(); };
                return has(raw_file + ".gz")
                    && has(raw_dir + ".tar.gz")
                    && !has(raw_dir + "/");          // the directory is gone once it is inside the tar
            }, &seen, 30000);

        co_await bin.stop();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(both_compressed,
        "the backlog was not compressed by the scan pass; saw " << seen.size() << " entries");
    BOOST_CHECK_MESSAGE(!fs::exists(dirs.module_dir("demo") / raw_file), "the raw file survived");
    BOOST_CHECK_MESSAGE(!fs::exists(dirs.module_dir("demo") / raw_dir), "the raw directory survived");
    BOOST_CHECK_MESSAGE(shell_ok("gzip -t " + single_quote(
        with_appended(dirs.module_dir("demo") / raw_file, ".gz").string())),
        "the archive of the backlog file does not read back");
    BOOST_CHECK_MESSAGE(shell_ok("tar -tzf " + single_quote(
        with_appended(dirs.module_dir("demo") / raw_dir, ".tar.gz").string())
            + " | grep -q state.txt"), "state.txt is not in the archive of the backlog directory");

    // an archive is never compressed again, and is never counted as an item owed one
    BOOST_CHECK_EQUAL(read_file(dirs.module_dir("demo") / foreign_archive), "not produced by this module");
    BOOST_CHECK_MESSAGE(std::find(seen.begin(), seen.end(), foreign_archive + ".gz") == seen.end(),
        "keepme.gz was compressed into keepme.gz.gz");
}

// a raw item whose archive already exists means an earlier round compressed it and then failed
// to remove the original; the fix is to finish the removal, not to produce a second archive
BOOST_AUTO_TEST_CASE(test_a_raw_item_with_its_archive_present_only_loses_the_item)
{
    RecycleCase dirs("scan_half_done");
    const std::string raw = "half_done.1699000000";
    write_file(dirs.module_dir("demo") / raw, "bytes");
    write_file(dirs.module_dir("demo") / (raw + ".gz"), "preexisting archive");

    bool gone = false;
    std::vector<std::string> seen;
    run_on_ring([&](Scheduler* s) -> Task<void> {
        RecycleBin bin(s, dirs.recycle().string(), RecycleCase::kIntervalSeconds);
        bin.register_handler("demo", /*preserve_cnt=*/10);
        bin.run();

        gone = co_await wait_for_listing(s, dirs.module_dir("demo").string(),
            [&](const std::vector<std::string>& listing) {
                return std::find(listing.begin(), listing.end(), raw) == listing.end();
            }, &seen, 30000);

        co_await bin.stop();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(gone, "the leftover raw item was never removed: " + raw);
    BOOST_CHECK_EQUAL(read_file(dirs.module_dir("demo") / (raw + ".gz")), "preexisting archive");
    BOOST_CHECK_MESSAGE(std::find(seen.begin(), seen.end(), raw + ".gz.gz") == seen.end(),
        "the module compressed an archive it had already made");
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// Retention
// ============================================================================
BOOST_AUTO_TEST_SUITE(RetentionTests)

// the delete pass keeps the newest preserve_cnt archives of a module and drops the oldest.
// The two pairs are separated by more than one interval so their stamps differ, which is what
// makes "newest" a claim rather than a tie broken by name.
BOOST_AUTO_TEST_CASE(test_only_the_newest_archives_survive)
{
    RecycleCase dirs("retention");
    for (const char* name : {"a.dat", "b.dat", "c.dat", "d.dat"})
        write_file(dirs.data() / name, std::string(2000, name[0]));

    bool all_four = false;
    bool pruned = false;
    std::vector<std::string> seen;
    DirFd parent(dirs.data());
    BOOST_REQUIRE_MESSAGE(parent.get() >= 0, "cannot open " << dirs.data().string());
    run_on_ring([&](Scheduler* s) -> Task<void> {
        RecycleBin bin(s, dirs.recycle().string(), RecycleCase::kIntervalSeconds);
        RecycleHandler* handler = bin.register_handler("demo", /*preserve_cnt=*/2);
        bin.run();

        BOOST_CHECK(co_await handler->delete_path(parent.get(), "a.dat") == true);
        BOOST_CHECK(co_await handler->delete_path(parent.get(), "b.dat") == true);

        // cross a second boundary so the next pair carries a later stamp
        co_await yyasio::sleep(s, std::chrono::milliseconds(1100));

        BOOST_CHECK(co_await handler->delete_path(parent.get(), "c.dat") == true);
        BOOST_CHECK(co_await handler->delete_path(parent.get(), "d.dat") == true);

        // the intermediate state has to be pinned explicitly: two archives with the rest still
        // raw looks exactly like the pruned end state if the archive count alone decides
        all_four = co_await wait_for_listing(s, dirs.module_dir("demo").string(),
            [](const std::vector<std::string>& listing) {
                return count_archives(listing) == 4 && only_archives(listing);
            }, &seen, 30000);

        pruned = co_await wait_for_listing(s, dirs.module_dir("demo").string(),
            [](const std::vector<std::string>& listing) {
                return count_archives(listing) == 2 && only_archives(listing);
            }, &seen, 30000);
        co_await bin.stop();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(all_four, "four items never became four archives; saw "
        << seen.size() << " entries: " << join_lines(seen));
    BOOST_REQUIRE_MESSAGE(pruned, "the archive count never came down to preserve_cnt; saw "
        << seen.size() << " entries: " << join_lines(seen));
    BOOST_CHECK_EQUAL(count_archives(seen), 2);

    std::vector<std::string> survivors;
    for (const std::string& name : seen)
    {
        if (is_archive(name))
            survivors.push_back(parse_recycled_name(name).base);
    }
    BOOST_REQUIRE_EQUAL(survivors.size(), 2u);
    for (const std::string& base : survivors)
    {
        BOOST_CHECK_MESSAGE(base == "c.dat" || base == "d.dat",
            "an archive of the older pair survived: " << base << " (all: " << join_lines(survivors) << ")");
    }
    // retention only ever touches this module's archives, so the work dir stays as it was
    BOOST_CHECK_EQUAL(list_plain(dirs.data()).size(), 0u);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// Registration rules and the cached module fd
// ============================================================================
BOOST_AUTO_TEST_SUITE(HandlerTests)

// registering needs no io, so the scheduler is deliberately null: constructing a RecycleBin
// only stores the pointer in three TimeoutEvents, and this case never starts a round
BOOST_AUTO_TEST_CASE(test_registering_twice_keeps_the_first_policy)
{
    RecycleCase dirs("register_twice");

    RecycleBin bin(nullptr, dirs.recycle().string(), 60);
    RecycleHandler* first = bin.register_handler("demo", 3);
    // the work directory is not part of a registration any more, so the second call has nothing
    // to disagree about: the module keeps the handler and the policy it was first given
    RecycleHandler* again = bin.register_handler("demo", 7);

    BOOST_CHECK_MESSAGE(first == again, "re-registering a module handed out a different handler");
    BOOST_CHECK_EQUAL(first->module_name(), std::string("demo"));
    BOOST_CHECK_EQUAL(first->preserve_cnt(), 3);

    // a module must not get to keep a zero retention either: zero would mean "delete every
    // archive I recycle", which is the opposite of what this module is for
    RecycleHandler* clamped = bin.register_handler("other", 0);
    BOOST_CHECK_EQUAL(clamped->preserve_cnt(), 1);

    // registering opens nothing: no directory created, and no fd held
    BOOST_CHECK_MESSAGE(!fs::exists(dirs.module_dir("demo")),
        "register_handler created the module directory");
}

// the cached fd is the whole reason to keep it, and stop() is what gives it back. The module
// directory is the only one left: the work directory arrives with every delete instead of being
// held, so the caller's own fd is scoped to the deletes and is gone before either snapshot
// is compared. The set of targets is compared rather than a count, because the scan pass opens
// this same module directory through a worker thread: same string, not a new entry.
BOOST_AUTO_TEST_CASE(test_handler_caches_the_module_fd_and_stop_gives_it_back)
{
    RecycleCase dirs("cached_fds");
    std::vector<std::string> names;
    for (int i = 0; i < 6; ++i)
    {
        names.push_back("file" + std::to_string(i) + ".dat");
        write_file(dirs.data() / names.back(), "content");
    }

    std::set<std::string> before, during, after;
    bool all_deleted = true;
    run_on_ring([&](Scheduler* s) -> Task<void> {
        const std::string prefix = dirs.root().string();
        before = as_set(co_await open_fds_under(s, prefix));

        RecycleBin bin(s, dirs.recycle().string(), RecycleCase::kIntervalSeconds);
        RecycleHandler* handler = bin.register_handler("demo", /*preserve_cnt=*/10);
        bin.run();

        {
            DirFd parent(dirs.data());
            for (const std::string& name : names)
                all_deleted = all_deleted && co_await handler->delete_path(parent.get(), name);
            during = as_set(co_await open_fds_under(s, prefix));
        }

        co_await bin.stop();
        after = as_set(co_await open_fds_under(s, prefix));
        co_return;
    });

    BOOST_CHECK_MESSAGE(all_deleted, "one of six deletes was refused");
    BOOST_CHECK_MESSAGE(before.empty(), "fds pointed at the case tree before anything was deleted: "
        << join_lines(std::vector<std::string>(before.begin(), before.end())));

    // the caller's fd is in this set while it is open, the handler's module fd is the one that
    // outlives the deletes -- and that is what stop() has to give back
    const std::set<std::string> expected = {dirs.data().string(), dirs.module_dir("demo").string()};
    BOOST_CHECK_MESSAGE(during == expected, "six deletes did not settle on the caller's fd and the "
        "one cached module fd: " << join_lines(std::vector<std::string>(during.begin(), during.end())));
    BOOST_CHECK_MESSAGE(after.empty(),
        "stop() left fds open: " << join_lines(std::vector<std::string>(after.begin(), after.end())));
}

// a bin destroyed without stop() must still not leak the cached fd: that is the destructor's
// fallback. Reaching it is a shutdown order bug in the caller, but the leak is the observable
// consequence, so it is pinned. run() is deliberately not called here.
BOOST_AUTO_TEST_CASE(test_handler_destructor_closes_the_fd_when_stop_is_skipped)
{
    RecycleCase dirs("dtor_fallback");
    write_file(dirs.data() / "x.dat", "content");

    std::set<std::string> while_open, after_scope;
    bool deleted = false;
    run_on_ring([&](Scheduler* s) -> Task<void> {
        {
            RecycleBin bin(s, dirs.recycle().string(), RecycleCase::kIntervalSeconds);
            RecycleHandler* handler = bin.register_handler("demo", 3);
            {
                // the caller's fd, closed before the snapshot so what is left is the handler's
                DirFd parent(dirs.data());
                deleted = co_await handler->delete_path(parent.get(), "x.dat");
            }
            while_open = as_set(co_await open_fds_under(s, dirs.root().string()));
        }
        after_scope = as_set(co_await open_fds_under(s, dirs.root().string()));
        co_return;
    });

    BOOST_CHECK_MESSAGE(deleted, "delete_path refused a regular file");
    const std::set<std::string> expected = {dirs.module_dir("demo").string()};
    BOOST_CHECK_MESSAGE(while_open == expected, "the module directory fd was not cached: "
        << join_lines(std::vector<std::string>(while_open.begin(), while_open.end())));
    BOOST_CHECK_MESSAGE(after_scope.empty(), "the handler destructor left an fd open: "
        << join_lines(std::vector<std::string>(after_scope.begin(), after_scope.end())));
}

// stop() must be safe before run() (nothing was started, so there is nothing to wait for -- and
// a default Task's done flag is null, which would spin forever if it were treated as "not yet
// finished") and cheap to call twice (the loops are already gone).
BOOST_AUTO_TEST_CASE(test_stop_before_run_and_stop_twice)
{
    RecycleCase dirs("stop_edges");
    write_file(dirs.data() / "y.dat", "content");

    bool stopped_early = false;
    bool second_stop_was_immediate = false;
    run_on_ring([&](Scheduler* s) -> Task<void> {
        {
            RecycleBin bin(s, dirs.recycle().string(), RecycleCase::kIntervalSeconds);
            const auto begin = std::chrono::steady_clock::now();
            co_await bin.stop();                       // run() never called
            stopped_early = std::chrono::steady_clock::now() - begin < std::chrono::milliseconds(500);
        }
        {
            RecycleBin bin(s, dirs.recycle().string(), RecycleCase::kIntervalSeconds);
            RecycleHandler* handler = bin.register_handler("demo", 3);
            bin.run();
            DirFd parent(dirs.data());
            BOOST_CHECK(co_await handler->delete_path(parent.get(), "y.dat") == true);
            co_await bin.stop();
            const auto begin = std::chrono::steady_clock::now();
            co_await bin.stop();
            second_stop_was_immediate =
                std::chrono::steady_clock::now() - begin < std::chrono::milliseconds(500);
        }
        co_return;
    });

    BOOST_CHECK_MESSAGE(stopped_early, "stop() before run() waited for loops that never started");
    BOOST_CHECK_MESSAGE(second_stop_was_immediate, "the second stop() waited on already finished loops");
}

BOOST_AUTO_TEST_SUITE_END()
