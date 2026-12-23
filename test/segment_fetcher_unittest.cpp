// Unit tests for src/segment_fetcher.h and src/segment_fetcher.cpp: FileContentBitmap -- the window
// that records which chunks of one file have arrived -- and SegmentFetcher, the state machine that
// fetches a segment from one peer into <working_dir>/segment.tmp.
//
// The bitmap half is pure bookkeeping (two bitmaps, a section window and a cursor), so those cases
// run on the test thread with (start, end) pairs as their only input. The fetcher half drives real
// io_uring, real files and a real recycle bin; the driver coroutine only records results, because an
// assertion that fired inside a ring thread would unwind through a coroutine frame.
//
// What the cases pin down, because it is the design and not the arithmetic:
//
//   * the bitmaps describe the section being acquired right now, and a chunk index inside them is
//     window relative while every offset that crosses the API is file absolute;
//   * a section only ends when every one of its chunks is credited, so a range that ends mid chunk
//     must not credit that chunk, and a range that arrives twice must not be counted twice -- both
//     would complete a file that is still missing bytes;
//   * "get_next_to_acquire() returned false" is not "the file is complete", it also means
//     "everything left in this window is in somebody's hands"; on_acquire_failed() is what turns
//     that state back into progress, and it has to rewind the scan cursor to do so;
//   * memory per file is one pair of bitmaps however long the file is, which is the reason the
//     window exists at all;
//   * the end-to-end path -- meta, file chunks, publish, verify, install -- is only "done" once
//     every byte on disk matches the manifest the peer described, and a chunk that does not match
//     is asked for again rather than written.
//
// Not covered on purpose: the two `assert`s on a range that does not start on a chunk boundary.
// Feeding those in a debug build aborts the test binary rather than failing a case, and the release
// behaviour -- drop the range -- is the same early return as any other unusable range.

#define BOOST_TEST_MODULE SegmentFetcherTest
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "config.h"
#include "encryption.h"
#include "io.h"
#include "message.h"
#include "recycle.h"
#include "segment.h"
#include "segment_fetcher.h"
#include "state.h"
#include "tool.h"
#include "yyasio.h"

namespace fs = std::filesystem;

using yyraft::Config;
using yyraft::ErrCode;
using yyraft::RecycleBin;
using yyraft::Result;
using yyraft::UserNode;
using yyraft::encryption::pubkey_t;
using yyraft::message::FileDesc;
using yyraft::message::SegmentFileDataDesc;
using yyraft::message::SegmentFileDataMessage;
using yyraft::message::SegmentMessage;
using yyraft::message::Transaction;
using yyraft::raft::FileContentBitmap;
using yyraft::raft::SegmentFetcher;
using yyraft::raft::SegmentHelper;
using yyraft::raft::State;
using yyraft::raft::TxSegment;

namespace yyraft
{
// Boost.Test prints both sides of a failed comparison, and an enum of ours has no operator<<
inline std::ostream& operator<<(std::ostream& os, ErrCode err)
{
    switch (err)
    {
    case ErrCode::Success: return os << "Success";
    case ErrCode::AlreadyExist: return os << "AlreadyExist";
    case ErrCode::IOError: return os << "IOError";
    case ErrCode::NotFound: return os << "NotFound";
    case ErrCode::DataCorrupt: return os << "DataCorrupt";
    case ErrCode::Invalid: return os << "Invalid";
    case ErrCode::NotLeader: return os << "NotLeader";
    case ErrCode::UserError: return os << "UserError";
    case ErrCode::Busy: return os << "Busy";
    case ErrCode::NotRunning: return os << "NotRunning";
    case ErrCode::Timeout: return os << "Timeout";
    case ErrCode::NotApplied: return os << "NotApplied";
    case ErrCode::Failed: return os << "Failed";
    }
    return os << "unknown";
}
} // namespace yyraft

namespace
{

// the cases below reach for the message namespace by its short name, the same way the library does
namespace message = yyraft::message;

// ------------------------------------------------------------------ scratch fixtures --

// Next to the test binary rather than in /tmp, so the suite stays runnable in sandboxes that keep
// /tmp read-only.
const fs::path& ut_root()
{
    static const fs::path root = [] {
        const char* override_dir = ::getenv("YYRAFT_UT_TMPDIR");
        fs::path p = override_dir && override_dir[0] != '\0'
            ? fs::path(override_dir)
            : fs::current_path() / "segment_fetcher_ut_tmp";
        std::error_code ec;
        fs::create_directories(p, ec);
        return p;
    }();
    return root;
}

// One root per case, holding the four directories a fetch touches: the working directory the
// fetcher runs in, the directory a finished segment is installed into, the source tree the peer
// would have served, and the recycle bin.
class CaseDir
{
public:
    explicit CaseDir(const std::string& name)
        : _root(ut_root() / name)
    {
        std::error_code ec;
        fs::remove_all(_root, ec);
        ec.clear();
        for (const fs::path& dir : {root(), work(), work2(), target(), source(), recycle()})
            fs::create_directories(dir, ec);
        BOOST_REQUIRE_MESSAGE(!ec, "create the case tree failed: " << ec.message());
    }

    ~CaseDir()
    {
        std::error_code ec;
        fs::remove_all(_root, ec);
    }

    CaseDir(const CaseDir&) = delete;
    CaseDir& operator=(const CaseDir&) = delete;

    fs::path root() const { return _root; }
    fs::path work() const { return _root / "work"; }
    // a second working directory, for the cases that need two fetches alive side by side
    fs::path work2() const { return _root / "work2"; }
    fs::path target() const { return _root / "target"; }
    fs::path source() const { return _root / "source"; }
    fs::path recycle() const { return _root / "recycle"; }
    // where the fetcher keeps its own tree, relative to work()
    fs::path tmp() const { return work() / "segment.tmp"; }
    fs::path transferred() const { return tmp() / "transferred"; }
    fs::path installing(std::uint64_t index) const
    {
        return target() / SegmentHelper::segment_dir_name(index);
    }

private:
    fs::path _root;
};

// An O_DIRECTORY descriptor opened on the test thread and only ever used as the dirfd of an io_uring
// operation (same reasoning as the other suites: the ring owns the call, not the fd).
class DirFd
{
public:
    explicit DirFd(const fs::path& dir)
        : _fd(::open(dir.c_str(), O_RDONLY | O_DIRECTORY))
    {
        BOOST_REQUIRE_MESSAGE(_fd >= 0, "open " << dir << " failed: " << ::strerror(errno));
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
    int _fd = -1;
};

// ---------------------------------------------------------------------- ring harness --

// One scheduler owned by one thread: the scheduler is SINGLE_ISSUER, so init, run and every
// coroutine resumption stay on that thread.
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

// ------------------------------------------------------------- the user state machine stub --

// A segment only ever asks the user node for a snapshot directory; nothing in here may BOOST_,
// because take_snapshot runs on a worker thread and its answer is the outcome.
class TestUserNode : public UserNode
{
public:
    static constexpr const char* kBalanceFileName = "balance.dat";
    static constexpr const char* kLedgerFileName = "ledger.dat";

    yyraft::ApplyStatus apply(const std::string& encoded_op) override
    {
        _applied_ops.push_back(encoded_op);
        return yyraft::ApplyStatus::Applied;
    }

    bool take_snapshot(const std::string& snapshot_dir) override
    {
        const fs::path dir(snapshot_dir);
        std::error_code ec;
        fs::create_directories(dir, ec);
        bool wrote = write_file_quiet(dir / kBalanceFileName, _balance);
        wrote = write_file_quiet(dir / kLedgerFileName, _ledger) && wrote;
        return wrote;
    }

    bool load_snapshot(const std::string& snapshot_dir) override
    {
        _load_dirs.push_back(snapshot_dir);
        std::error_code ec;
        return fs::is_directory(fs::path(snapshot_dir), ec);
    }

    const std::vector<std::string>& applied_ops() const { return _applied_ops; }
    void set_balance(std::string balance) { _balance = std::move(balance); }

private:
    static bool write_file_quiet(const fs::path& p, const std::string& data)
    {
        std::ofstream os(p, std::ios::binary | std::ios::trunc);
        if (!os.is_open())
            return false;
        os.write(data.data(), static_cast<std::streamsize>(data.size()));
        return os.good();
    }

    std::vector<std::string> _load_dirs;
    std::vector<std::string> _applied_ops;
    std::string _balance = "balance: 1000\n";
    std::string _ledger = "ledger: opened\n";
};

// A state a segment snapshot can stand for: leader in place, index as given, no nonces. State has no
// setter for any of that, so the bytes its own pack() would write are unpacked into a fresh one.
State make_state(TestUserNode& node, std::uint64_t index)
{
    pubkey_t leader {};
    leader[0] = 1; // any non-zero key: is_initialized() compares against the all-zero one

    std::ostringstream os;
    yyraft::message::pack(os, index);
    yyraft::message::pack(os, leader);
    yyraft::message::pack(os, std::set<pubkey_t> {leader});
    yyraft::message::pack(os, std::map<std::uint64_t, std::set<std::uint64_t>> {});

    State state(&node);
    BOOST_REQUIRE_MESSAGE(state.unpack(os.str()), "the hand-built state bytes do not unpack");
    BOOST_REQUIRE_MESSAGE(state.is_initialized(), "the hand-built state is not initialized");
    return state;
}

// Write a segment at <index> through the module itself, so its snapshot/snapshot files carry the
// header + crc framing a real one has.
bool create_source_segment(TestUserNode& node, int parent_fd, std::uint64_t index)
{
    bool ok = false;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        State state = make_state(node, index);
        SegmentHelper helper(s, parent_fd);
        ok = (co_await helper.create_segment(state)).ok();
        co_return;
    });
    return ok;
}

// The file list a peer would serve for <dir>: every regular file below it, named relative to it,
// with the crc32 over its bytes. Built here rather than through TxSegment::list_files() on purpose --
// this is the independent half of the contract the fetch is checked against.
class SourceTree
{
public:
    explicit SourceTree(const fs::path& dir)
        : _dir(dir)
    {
        std::error_code ec;
        for (fs::recursive_directory_iterator it(dir, ec), end; it != end && !ec; it.increment(ec))
        {
            const fs::path& path = it->path();
            const std::string name = fs::relative(path, dir, ec).generic_string();
            if (ec)
                break;
            if (it->is_directory())
            {
                FileDesc desc;
                desc.file_name = name;
                desc.is_directory = true;
                desc.crc32 = 0;
                desc.file_size = 0;
                _files[name] = std::move(desc);
                continue;
            }
            std::string bytes;
            if (!read_all(path, &bytes))
                return;
            FileDesc desc;
            desc.file_name = name;
            desc.is_directory = false;
            desc.crc32 = yyraft::encryption::crc32(bytes);
            desc.file_size = bytes.size();
            _bytes[name] = std::move(bytes);
            _files[name] = std::move(desc);
        }
        _ok = !ec;
    }

    bool ok() const { return _ok; }
    const fs::path& dir() const { return _dir; }

    // files only, in path order: what the manifest a peer sends carries
    std::vector<FileDesc> file_descs() const
    {
        std::vector<FileDesc> out;
        for (const auto& [name, desc] : _files)
        {
            if (!desc.is_directory)
                out.push_back(desc);
        }
        return out;
    }

    const std::string& bytes(const std::string& name) const
    {
        static const std::string empty;
        const auto iter = _bytes.find(name);
        return iter == _bytes.end() ? empty : iter->second;
    }

    bool has_file(const std::string& name) const { return _bytes.find(name) != _bytes.end(); }

private:
    static bool read_all(const fs::path& path, std::string* out)
    {
        std::ifstream is(path, std::ios::binary);
        if (!is.is_open())
            return false;
        std::ostringstream os;
        os << is.rdbuf();
        *out = os.str();
        return is.good() || is.eof();
    }

    fs::path _dir;
    std::map<std::string, FileDesc> _files;
    std::map<std::string, std::string> _bytes;
    bool _ok = false;
};

std::string read_file(const fs::path& path)
{
    std::ifstream is(path, std::ios::binary);
    std::ostringstream os;
    os << is.rdbuf();
    return os.str();
}

// The same crc32 the module computes for one chunk; the peer side of a reply uses it.
std::uint32_t crc_of(const std::string& data)
{
    return yyraft::encryption::crc32(data);
}

// =========================================================== FileContentBitmap tests ==

// A file of `chunks` chunks, exactly, so no case depends on a tail chunk being short.
std::uint64_t exact_size(unsigned chunks)
{
    return static_cast<std::uint64_t>(chunks) * FileContentBitmap::chunk_size();
}

BOOST_AUTO_TEST_SUITE(FileContentBitmapTests)

BOOST_AUTO_TEST_CASE(test_constants_describe_one_chunk_and_one_window)
{
    BOOST_TEST(FileContentBitmap::chunk_size() == 65536u);
    BOOST_TEST(FileContentBitmap::chunk_size() == (std::uint64_t {1} << 16));
}

BOOST_AUTO_TEST_CASE(test_an_empty_file_is_complete_before_anything_arrives)
{
    FileContentBitmap bitmap(0);
    BOOST_TEST(bitmap.is_complete());
    BOOST_TEST(bitmap.file_size() == 0u);
    std::uint64_t start = 0;
    std::uint64_t end = 0;
    BOOST_TEST(!bitmap.get_next_to_acquire(&start, &end));
}

BOOST_AUTO_TEST_CASE(test_a_fresh_file_hands_out_its_first_chunk)
{
    FileContentBitmap bitmap(exact_size(4));
    BOOST_TEST(!bitmap.is_complete());

    std::uint64_t start = 0;
    std::uint64_t end = 0;
    BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));
    BOOST_TEST(start == 0u);
    BOOST_TEST(end == FileContentBitmap::chunk_size());

    // and the same chunk is not handed out again while it is in flight
    std::uint64_t other_start = 0;
    std::uint64_t other_end = 0;
    BOOST_REQUIRE(bitmap.get_next_to_acquire(&other_start, &other_end));
    BOOST_TEST(other_start == FileContentBitmap::chunk_size());
}

BOOST_AUTO_TEST_CASE(test_the_last_chunk_ends_at_the_file_size)
{
    // one chunk and a half: the tail range is short, and asking past the end must not invent bytes
    const std::uint64_t size = FileContentBitmap::chunk_size() + 100;
    FileContentBitmap bitmap(size);
    std::uint64_t start = 0;
    std::uint64_t end = 0;
    BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));
    BOOST_TEST(end == FileContentBitmap::chunk_size());
    BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));
    BOOST_TEST(start == FileContentBitmap::chunk_size());
    BOOST_TEST(end == size);
}

BOOST_AUTO_TEST_CASE(test_every_chunk_arriving_completes_the_file)
{
    FileContentBitmap bitmap(exact_size(3));
    for (unsigned i = 0; i < 3; ++i)
    {
        std::uint64_t start = 0;
        std::uint64_t end = 0;
        BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));
        bitmap.on_received(start, end);
    }
    BOOST_TEST(bitmap.is_complete());
}

BOOST_AUTO_TEST_CASE(test_a_range_ending_mid_chunk_does_not_credit_it)
{
    FileContentBitmap bitmap(exact_size(1));
    std::uint64_t start = 0;
    std::uint64_t end = 0;
    BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));

    // half the first chunk: the other half was never asked for, so the chunk is still missing bytes
    bitmap.on_received(start, start + FileContentBitmap::chunk_size() / 2);
    BOOST_TEST(!bitmap.is_complete());

    // a range that covers the whole chunk is what credits it
    bitmap.on_received(start, end);
    BOOST_TEST(bitmap.is_complete());
}

BOOST_AUTO_TEST_CASE(test_a_duplicate_range_is_not_counted_twice)
{
    // a whole window is one section: a range credited twice must not stand for two chunks, or the
    // section would look complete with bytes still missing
    FileContentBitmap bitmap(exact_size(2));

    std::uint64_t start = 0;
    std::uint64_t end = 0;
    BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));
    bitmap.on_received(start, end);
    bitmap.on_received(start, end);
    BOOST_TEST(!bitmap.is_complete());

    BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));
    bitmap.on_received(start, end);
    BOOST_TEST(bitmap.is_complete());
}

BOOST_AUTO_TEST_CASE(test_a_released_chunk_is_handed_out_again)
{
    FileContentBitmap bitmap(exact_size(2));

    std::uint64_t start = 0;
    std::uint64_t end = 0;
    BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));
    const std::uint64_t first_start = start;
    const std::uint64_t first_end = end;

    // nothing is free to hand out while the first chunk is in flight and the second is credited
    BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));
    bitmap.on_received(start, end);
    BOOST_TEST(!bitmap.get_next_to_acquire(&start, &end));

    // the peer refused the first chunk: it goes back to being handable, cursor and all
    bitmap.on_acquire_failed(first_start, first_end);
    BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));
    BOOST_TEST(start == first_start);
    BOOST_TEST(end == first_end);

    bitmap.on_received(start, end);
    BOOST_TEST(bitmap.is_complete());
}

BOOST_AUTO_TEST_CASE(test_a_range_outside_the_window_is_ignored)
{
    // a range that lies entirely above the current section names no bit this window holds
    FileContentBitmap bitmap(exact_size(4));
    bitmap.on_received(FileContentBitmap::chunk_size() * 1024, FileContentBitmap::chunk_size() * 1025);
    BOOST_TEST(!bitmap.is_complete());

    std::uint64_t start = 0;
    std::uint64_t end = 0;
    BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));
    BOOST_TEST(start == 0u);
}

BOOST_AUTO_TEST_CASE(test_a_range_running_past_the_end_still_credits_what_is_inside)
{
    // one full chunk plus a short tail chunk
    const std::uint64_t size = FileContentBitmap::chunk_size() + 10;
    FileContentBitmap bitmap(size);
    std::uint64_t start = 0;
    std::uint64_t end = 0;
    BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));

    // the reply reaches past the end of the file: the excess is clamped away, and every chunk it
    // fully covers inside the file is still credited
    bitmap.on_received(start, size + FileContentBitmap::chunk_size());
    BOOST_TEST(bitmap.is_complete());
}

BOOST_AUTO_TEST_CASE(test_memory_does_not_grow_with_the_file)
{
    // the window is what makes the memory per file constant: a file far larger than one section
    // still walks it in section-sized steps, and only its last chunk is short.
    // one section is one bitmap of 32 KiB bits covering 64 KiB chunks; the header keeps that length
    // private, so it is recomputed here from the one constant the API exposes.
    const std::uint64_t chunks_in_section = 32u * 1024u * 8u;
    const std::uint64_t section_length = chunks_in_section * FileContentBitmap::chunk_size();
    const std::uint64_t size = exact_size(chunks_in_section * 2 + 3);
    FileContentBitmap bitmap(size);
    BOOST_TEST(bitmap.file_size() == size);

    // every chunk of the first section is handed out, one per call
    for (std::uint64_t i = 0; i < chunks_in_section; ++i)
    {
        std::uint64_t start = 0;
        std::uint64_t end = 0;
        BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));
        BOOST_TEST(start == i * FileContentBitmap::chunk_size());
        bitmap.on_received(start, end);
    }

    // the window moved on: the next chunk it hands out is the first one of the second section
    std::uint64_t start = 0;
    std::uint64_t end = 0;
    BOOST_REQUIRE(bitmap.get_next_to_acquire(&start, &end));
    BOOST_TEST(start == section_length);
    BOOST_TEST(!bitmap.is_complete());
}

BOOST_AUTO_TEST_SUITE_END()

// ====================================================== SegmentFetcherMeta round trip ==

BOOST_AUTO_TEST_SUITE(SegmentFetcherMetaTests)

BOOST_AUTO_TEST_CASE(test_the_meta_survives_a_pack_and_unpack)
{
    yyraft::message::SegmentFetcherMeta meta;
    meta.peer_id[0] = 0x5a;
    meta.peer_id[31] = 0x01;
    meta.segment_meta.index = 42;
    meta.segment_meta.files.push_back(FileDesc {"snapshot/raft.bin", false, 0x1234, 17});
    meta.segment_meta.files.push_back(FileDesc {"journal", true, 0, 0});

    std::ostringstream os;
    yyraft::message::pack(os, meta);

    std::istringstream is(os.str());
    yyraft::message::SegmentFetcherMeta back;
    BOOST_REQUIRE(yyraft::message::unpack(is, &back));
    BOOST_TEST(back.peer_id == meta.peer_id);
    BOOST_TEST(back.segment_meta.index == 42u);
    BOOST_REQUIRE_EQUAL(back.segment_meta.files.size(), 2u);
    BOOST_TEST(back.segment_meta.files[0].file_name == "snapshot/raft.bin");
    BOOST_TEST(back.segment_meta.files[0].crc32 == 0x1234u);
    BOOST_TEST(back.segment_meta.files[0].file_size == 17u);
    BOOST_TEST(back.segment_meta.files[1].is_directory);
}

BOOST_AUTO_TEST_CASE(test_a_truncated_meta_is_refused)
{
    yyraft::message::SegmentFetcherMeta meta;
    meta.segment_meta.index = 7;
    std::ostringstream os;
    yyraft::message::pack(os, meta);

    std::string bytes = os.str();
    bytes.resize(bytes.size() / 2);
    std::istringstream is(bytes);
    yyraft::message::SegmentFetcherMeta back;
    BOOST_TEST(!yyraft::message::unpack(is, &back));
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================ SegmentFetcher end to end ==

// One fetcher run against a source tree that plays the peer. The driver answers inside the message
// callback, so every state transition of run() is driven by the same thread that waits on it.
struct FetchOutcome
{
    bool loaded = false;
    bool run_ok = false;
    SegmentFetcher::Status status = SegmentFetcher::Status::Idle;
    bool installed = false;
    std::size_t meta_requests = 0;
    std::size_t file_requests = 0;
    std::size_t chunk_replies = 0;
    // replies the driver sent with a deliberately wrong crc before the right one
    std::size_t corrupted_replies = 0;
};

// Serve one fetch. <corrupt_first_attempt> makes the driver lie about the first chunk of every file
// once, which is what a transport that damaged a byte looks like to the receiver.
FetchOutcome serve_one_fetch(CaseDir& dirs, const SourceTree& source, std::uint64_t index,
                            message::NodeId peer, bool corrupt_first_attempt = false,
                            std::uint32_t chunk_timeout_seconds = 60)
{
    FetchOutcome out;
    Config config;
    config.raft.segment_fetch_chunk_timeout = chunk_timeout_seconds;

    const std::vector<FileDesc> manifest = source.file_descs();

    DirFd parent_fd(dirs.root());
    DirFd target_fd(dirs.target());

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        SegmentFetcher fetcher(s, &bin, config);

        const Result<void> loaded = co_await fetcher.load(parent_fd.get(), "work");
        out.loaded = loaded.ok();
        if (!out.loaded)
            co_return;

        fetcher.set_target(peer, index);

        std::set<std::string> corrupted;

        auto answer = [&](const message::MessageBody& body) {
            if (const auto* acquire = std::get_if<message::AcquireSegmentMessage>(&body))
            {
                out.meta_requests++;
                SegmentMessage meta;
                meta.index = acquire->index;
                meta.files = manifest;
                fetcher.on_segment_message_received(meta);
                return;
            }

            const auto* wanted = std::get_if<message::AcquireSegmentFileMessage>(&body);
            if (!wanted)
                return;

            out.file_requests++;
            for (const SegmentFileDataDesc& desc : wanted->desc)
            {
                SegmentFileDataMessage reply;
                reply.desc = desc;
                const std::string& bytes = source.bytes(desc.file_name);
                if (!source.has_file(desc.file_name)
                    || desc.offset + desc.length > bytes.size())
                {
                    reply.success = 0;
                    reply.crc32 = 0;
                    fetcher.on_file_data_received(reply);
                    continue;
                }

                reply.success = 1;
                reply.data = bytes.substr(desc.offset, desc.length);
                reply.crc32 = crc_of(reply.data);

                // lie about the first attempt at this file once: the bytes reach the receiver
                // damaged while the crc still describes what was sent, which is exactly what a
                // damaged transport looks like to the receiver
                if (corrupt_first_attempt && corrupted.insert(desc.file_name).second)
                {
                    reply.data[0] = static_cast<char>(reply.data[0] ^ 0x5a);
                    out.corrupted_replies++;
                }

                out.chunk_replies++;
                fetcher.on_file_data_received(reply);
            }
        };

        out.run_ok = co_await fetcher.run([&](const message::NodeId&, message::MessageBody&& body) {
            answer(body);
        });
        out.status = fetcher.get_status();

        if (out.run_ok && out.status == SegmentFetcher::Status::VerifiedFiles)
        {
            out.installed = co_await fetcher.install(
                target_fd.get(), SegmentHelper::segment_dir_name(index));
        }

        co_await fetcher.unload();
        co_return;
    });
    return out;
}

BOOST_AUTO_TEST_SUITE(SegmentFetcherFetchTests)

BOOST_AUTO_TEST_CASE(test_load_on_an_empty_working_dir_starts_idle)
{
    CaseDir dirs("fetcher_load_empty");
    Config config;

    DirFd parent_fd(dirs.root());
    bool loaded = false;
    message::NodeId peer {};
    std::uint64_t index = 0;
    bool tmp_created = false;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        SegmentFetcher fetcher(s, &bin, config);
        loaded = (co_await fetcher.load(parent_fd.get(), "work")).ok();
        peer = fetcher.peer_id();
        index = fetcher.index();
        std::error_code ec;
        tmp_created = fs::is_directory(dirs.tmp(), ec);
        co_await fetcher.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "load() on a fresh working directory failed");
    // an empty fetch has no target: the caller has to pick one with set_target()
    BOOST_TEST(peer == message::NodeId {});
    BOOST_TEST(index == std::numeric_limits<std::uint64_t>::max());
    BOOST_TEST(tmp_created, "load() did not create segment.tmp");
}

BOOST_AUTO_TEST_CASE(test_run_fetches_every_file_and_installs_it)
{
    TestUserNode node;
    CaseDir dirs("fetcher_full");

    // a real segment to serve: snapshot/, user_data/ and an empty journal/ directory
    DirFd source_fd(dirs.source());
    BOOST_REQUIRE(create_source_segment(node, source_fd.get(), 12));

    const SourceTree source(dirs.source() / SegmentHelper::segment_dir_name(12));
    BOOST_REQUIRE_MESSAGE(source.ok(), "the source tree could not be read back");
    BOOST_REQUIRE(!source.file_descs().empty());

    message::NodeId peer {};
    peer[0] = 7;
    const FetchOutcome outcome = serve_one_fetch(dirs, source, 12, peer);

    BOOST_REQUIRE_MESSAGE(outcome.loaded, "load() failed");
    BOOST_REQUIRE_MESSAGE(outcome.run_ok, "run() did not reach the verified state");
    BOOST_TEST(outcome.status == SegmentFetcher::Status::VerifiedFiles);
    BOOST_TEST(outcome.meta_requests == 1u);
    BOOST_TEST(outcome.chunk_replies > 0u);
    BOOST_TEST(outcome.corrupted_replies == 0u);
    BOOST_REQUIRE_MESSAGE(outcome.installed, "install() failed");

    // the installed tree is the source tree, byte for byte, under the name the fetch was for
    const fs::path installed = dirs.installing(12);
    for (const FileDesc& desc : source.file_descs())
    {
        const fs::path path = installed / desc.file_name;
        BOOST_REQUIRE_MESSAGE(fs::is_regular_file(path), "missing file: " << desc.file_name);
        BOOST_TEST(read_file(path) == source.bytes(desc.file_name));
        BOOST_TEST(static_cast<std::uint64_t>(fs::file_size(path)) == desc.file_size);
    }

    // and the working tree is gone: a finished fetch leaves nothing behind
    std::error_code ec;
    BOOST_TEST(!fs::exists(dirs.tmp(), ec));
}

BOOST_AUTO_TEST_CASE(test_a_corrupted_chunk_is_asked_for_again_instead_of_published)
{
    TestUserNode node;
    CaseDir dirs("fetcher_corrupt_chunk");

    DirFd source_fd(dirs.source());
    BOOST_REQUIRE(create_source_segment(node, source_fd.get(), 20));

    const SourceTree source(dirs.source() / SegmentHelper::segment_dir_name(20));
    BOOST_REQUIRE(source.ok());

    message::NodeId peer {};
    peer[0] = 8;
    const FetchOutcome outcome = serve_one_fetch(dirs, source, 20, peer, /*corrupt_first_attempt=*/true);

    BOOST_REQUIRE(outcome.run_ok);
    BOOST_TEST(outcome.status == SegmentFetcher::Status::VerifiedFiles);
    // every file was lied about once, and every one of those chunks had to be asked for again
    BOOST_TEST(outcome.corrupted_replies == source.file_descs().size());
    BOOST_TEST(outcome.chunk_replies > outcome.corrupted_replies);
    BOOST_REQUIRE(outcome.installed);

    // what landed is the good copy, not the damaged one
    for (const FileDesc& desc : source.file_descs())
    {
        const fs::path path = dirs.installing(20) / desc.file_name;
        BOOST_REQUIRE_MESSAGE(fs::is_regular_file(path), "missing file: " << desc.file_name);
        BOOST_TEST(read_file(path) == source.bytes(desc.file_name));
    }
}

BOOST_AUTO_TEST_CASE(test_a_multi_chunk_file_is_reassembled_in_order)
{
    TestUserNode node;
    CaseDir dirs("fetcher_multi_chunk");

    // three chunks and a bit: enough that the window hands out more than one range per file
    std::string big(FileContentBitmap::chunk_size() * 3 + 100, '\0');
    for (std::size_t i = 0; i < big.size(); ++i)
        big[i] = static_cast<char>((i * 31) & 0xff);
    node.set_balance(big);

    DirFd source_fd(dirs.source());
    BOOST_REQUIRE(create_source_segment(node, source_fd.get(), 33));

    const SourceTree source(dirs.source() / SegmentHelper::segment_dir_name(33));
    BOOST_REQUIRE(source.ok());
    const std::string expected = source.bytes(
        std::string("snapshot/user_data/") + TestUserNode::kBalanceFileName);
    BOOST_TEST(expected.size() == big.size());

    message::NodeId peer {};
    peer[0] = 9;
    const FetchOutcome outcome = serve_one_fetch(dirs, source, 33, peer);

    BOOST_REQUIRE(outcome.run_ok);
    BOOST_REQUIRE(outcome.installed);
    // the file is longer than one chunk, so the fetch has to ask for more than one range
    BOOST_TEST(outcome.chunk_replies >= 4u);

    const fs::path path =
        dirs.installing(33) / "snapshot" / "user_data" / TestUserNode::kBalanceFileName;
    BOOST_REQUIRE(fs::is_regular_file(path));
    BOOST_TEST(read_file(path) == big);
}

BOOST_AUTO_TEST_CASE(test_an_error_message_from_the_peer_ends_the_run)
{
    CaseDir dirs("fetcher_peer_error");
    Config config;

    DirFd parent_fd(dirs.root());
    bool run_ok = true;
    SegmentFetcher::Status status = SegmentFetcher::Status::Idle;
    std::size_t meta_requests = 0;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        SegmentFetcher fetcher(s, &bin, config);
        if (!(co_await fetcher.load(parent_fd.get(), "work")).ok())
            co_return;

        message::NodeId peer {};
        peer[0] = 11;
        fetcher.set_target(peer, 5);

        run_ok = co_await fetcher.run([&](const message::NodeId&, message::MessageBody&& body) {
            if (!std::holds_alternative<message::AcquireSegmentMessage>(body))
                return;
            meta_requests++;
            // the peer does not hold that index any more
            message::SegmentErrorMessage err;
            err.type = message::SegmentErrorMessage::INDEX_NOT_FOUND;
            err.index = 5;
            fetcher.on_segment_error_message_received(err);
        });
        status = fetcher.get_status();
        co_await fetcher.unload();
        co_return;
    });

    BOOST_TEST(meta_requests == 1u);
    BOOST_TEST(!run_ok, "an error from the peer has to end the run as a failure");
}

BOOST_AUTO_TEST_CASE(test_install_refuses_a_name_that_is_already_taken)
{
    TestUserNode node;
    CaseDir dirs("fetcher_install_conflict");

    DirFd source_fd(dirs.source());
    BOOST_REQUIRE(create_source_segment(node, source_fd.get(), 40));
    const SourceTree source(dirs.source() / SegmentHelper::segment_dir_name(40));
    BOOST_REQUIRE(source.ok());

    message::NodeId peer {};
    peer[0] = 12;
    FetchOutcome outcome = serve_one_fetch(dirs, source, 40, peer);
    BOOST_REQUIRE(outcome.run_ok);
    BOOST_REQUIRE(outcome.installed);

    // a second fetch, in its own working directory, and this time the install has to be refused:
    // the name under target/ is occupied, and rename(2) with NOREPLACE is what has to say so
    DirFd parent_fd(dirs.root());
    DirFd target_fd(dirs.target());
    bool second_install = true;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        SegmentFetcher fetcher(s, &bin, Config {});
        if (!(co_await fetcher.load(parent_fd.get(), "work2")).ok())
            co_return;

        // install() only needs segment.tmp/transferred to exist, because that directory is what it
        // moves; the fetch that would have filled it is not what this case is about
        std::error_code ec;
        fs::create_directories(dirs.work2() / "segment.tmp" / "transferred", ec);
        if (ec)
            co_return;

        second_install = co_await fetcher.install(
            target_fd.get(), SegmentHelper::segment_dir_name(40));
        co_await fetcher.unload();
        co_return;
    });
    BOOST_TEST(!second_install, "install() replaced a segment directory that was already there");

    // the first copy is intact
    for (const FileDesc& desc : source.file_descs())
        BOOST_TEST(read_file(dirs.installing(40) / desc.file_name) == source.bytes(desc.file_name));
}

BOOST_AUTO_TEST_CASE(test_a_resumed_fetch_takes_over_the_peer_and_the_index)
{
    TestUserNode node;
    CaseDir dirs("fetcher_resume_meta");

    DirFd source_fd(dirs.source());
    BOOST_REQUIRE(create_source_segment(node, source_fd.get(), 50));
    const SourceTree source(dirs.source() / SegmentHelper::segment_dir_name(50));
    BOOST_REQUIRE(source.ok());

    DirFd parent_fd(dirs.root());
    Config config;
    // run() wakes every second to look at the idle clock, so a two second idle timeout is enough and
    // keeps this case from waiting out the one minute production default
    config.raft.segment_fetch_max_idle_seconds = 2;
    message::NodeId peer {};
    peer[0] = 13;

    // first run: the peer answers the meta request and then goes quiet, so the fetch stops part way
    // but the meta it took over was persisted by prepare_fetching
    bool persisted = false;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        SegmentFetcher fetcher(s, &bin, config);
        if (!(co_await fetcher.load(parent_fd.get(), "work")).ok())
            co_return;
        fetcher.set_target(peer, 50);

        bool run_ok = co_await fetcher.run([&](const message::NodeId&, message::MessageBody&& body) {
            if (std::holds_alternative<message::AcquireSegmentMessage>(body))
            {
                SegmentMessage meta;
                meta.index = 50;
                meta.files = source.file_descs();
                fetcher.on_segment_message_received(meta);
                return;
            }
            // every file request is left unanswered: the run has to notice the idle timeout
        });
        BOOST_TEST(!run_ok);
        std::error_code ec;
        persisted = fs::is_regular_file(dirs.tmp() / "meta", ec);
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(persisted, "the meta was not persisted, the fetch cannot be resumed");
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace
