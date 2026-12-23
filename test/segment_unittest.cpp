// Unit tests for src/segment.h / src/segment.cpp, in three layers:
//
//   * SegmentHelper -- the on-disk layout: one create publishes exactly the directory a load reads
//     back, list_segments() reports the published names and nothing else, and removal hands the
//     whole directory over rather than deleting it;
//   * TxSegment -- one segment read back (load), written to (append), described (list_files), read
//     from (get_data) and replayed into a State (setup);
//   * SegmentManager -- the window of segments a node keeps: load_segments() and its continuity
//     rule, setup_latest_segment(), the three answers a peer fetch needs (get_segment_meta,
//     get_segment_data, prepare_for_install) and the one write path (add_transaction).
//
// Every case lays a real directory out under the test binary and drives it through real io_uring;
// nothing here fakes the file system. The driver coroutine only records results, because an
// assertion that fired inside a ring thread would unwind through a coroutine frame.
//
// Two producers fill a segment: create_segment() (the snapshot half: raft.bin, inventory.bin,
// user_data/) and write_journal() (JournalHelper::create + append, i.e. how a journal file
// that later loads clean is produced). Corruption cases build on top of those with plain POSIX and
// std::filesystem on the test thread.
//
// Not covered on purpose:
//   * a create interrupted between mkdirat and the publish rename, and every other mid-write crash:
//     that needs a kill at an exact step, which this harness cannot stage.

#define BOOST_TEST_MODULE SegmentTest
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "config.h"
#include "journal.h"
#include "message.h"
#include "recycle.h"
#include "segment.h"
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
using yyraft::message::SegmentMessage;
using yyraft::message::Transaction;
using yyraft::raft::JournalFile;
using yyraft::raft::JournalHelper;
using yyraft::raft::SegmentHelper;
using yyraft::raft::SegmentManager;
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
            : fs::current_path() / "segment_ut_tmp";
        std::error_code ec;
        fs::create_directories(p, ec);
        return p;
    }();
    return root;
}

// One root per case, holding the data directory a manager opens and the recycle bin removals move
// things into.
class CaseDir
{
public:
    explicit CaseDir(const std::string& name)
        : _root(ut_root() / name)
    {
        std::error_code ec;
        fs::remove_all(_root, ec);
        ec.clear();
        for (const fs::path& dir : {_root, data(), recycle()})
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

    const fs::path& root() const { return _root; }
    fs::path data() const { return _root / "data"; }
    fs::path recycle() const { return _root / "recycle"; }
    fs::path segment(std::uint64_t index) const
    {
        return data() / SegmentHelper::segment_dir_name(index);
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
    void run(Fn fn, int timeout_sec = 120)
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
void run_on_ring(Fn fn, int timeout_sec = 120)
{
    RingRunner runner;
    runner.run([fn](yyasio::Scheduler* s) mutable -> yyasio::Task<void> {
        co_await fn(s);
        s->stop();
        co_return;
    }, timeout_sec);
}

// ------------------------------------------------------------- the user state machine stub --

// A segment asks the user node for a snapshot directory and reads one back; nothing in here may
// BOOST_, because both run on a worker thread and their answer is the outcome.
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
        if (_refuse_take)
            return false;
        const fs::path dir(snapshot_dir);
        std::error_code ec;
        fs::create_directories(dir, ec);
        bool wrote = write_file_quiet(dir / kBalanceFileName, _balance);
        wrote = write_file_quiet(dir / kLedgerFileName, _ledger) && wrote;
        return wrote;
    }

    bool load_snapshot(const std::string& snapshot_dir) override
    {
        _loaded_dirs.push_back(snapshot_dir);
        std::error_code ec;
        return !_refuse_load && fs::is_directory(fs::path(snapshot_dir), ec);
    }

    void refuse_take(bool refuse) { _refuse_take = refuse; }
    void refuse_load(bool refuse) { _refuse_load = refuse; }
    const std::vector<std::string>& applied_ops() const { return _applied_ops; }
    const std::vector<std::string>& loaded_dirs() const { return _loaded_dirs; }

private:
    static bool write_file_quiet(const fs::path& p, const std::string& data)
    {
        std::ofstream os(p, std::ios::binary | std::ios::trunc);
        if (!os.is_open())
            return false;
        os.write(data.data(), static_cast<std::streamsize>(data.size()));
        return os.good();
    }

    std::vector<std::string> _loaded_dirs;
    std::vector<std::string> _applied_ops;
    std::string _balance = "balance: 1000\n";
    std::string _ledger = "ledger: opened\n";
    bool _refuse_take = false;
    bool _refuse_load = false;
};

// --------------------------------------------------------------- the two producers --

Transaction make_tx(std::uint64_t index)
{
    Transaction tx;
    tx.index = index;
    message::UserOp op;
    op.nonce = static_cast<std::uint32_t>(index);
    // far enough out that remove_expired_nonce() never drops it: the state's index is the
    // transaction's own index while the nonce is recorded
    op.expire_index = index + 1000;
    op.encoded = "op-" + std::to_string(index);
    tx.operations.emplace_back(op);
    return tx;
}

// A state that stands at <index>: State has no setter for any of the fields its own pack() writes,
// so the bytes are hand-built and unpacked into a fresh state.
State make_state(TestUserNode& node, std::uint64_t index)
{
    pubkey_t leader {};
    leader[0] = 1; // any non-zero key: is_initialized() compares against the all-zero one

    std::ostringstream os;
    message::pack(os, index);
    message::pack(os, leader);
    message::pack(os, std::set<pubkey_t> {leader});
    message::pack(os, std::map<std::uint64_t, std::set<std::uint64_t>> {});

    State state(&node);
    BOOST_REQUIRE_MESSAGE(state.unpack(os.str()), "the hand-built state bytes do not unpack");
    BOOST_REQUIRE_MESSAGE(state.is_initialized(), "the hand-built state is not initialized");
    return state;
}

// A record appended before consensus signs it off carries no signatures.
const message::SigSet& no_signatures()
{
    static const message::SigSet empty;
    return empty;
}

// --------------------------------------------------------------- driver helpers --

// What one create_segment() left behind.
ErrCode create_segment_at(int parent_fd, const State& state)
{
    ErrCode code = ErrCode::IOError;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        SegmentHelper helper(s, parent_fd);
        const Result<void> created = co_await helper.create_segment(state);
        code = created.ok() ? ErrCode::Success : created.code();
        co_return;
    });
    return code;
}

// What load() followed by a list of appends left behind.
struct AppendFacts
{
    ErrCode load_err = ErrCode::IOError;
    std::vector<ErrCode> append_errs;
    std::uint64_t first_index = 0;
    std::uint64_t next_index = 0;
    std::size_t tx_count = 0;
};

AppendFacts append_transactions(int parent_fd, std::uint64_t index,
                                const std::vector<Transaction>& txs,
                                std::uint32_t tx_per_file = TxSegment::kDefaultTxPerFile)
{
    AppendFacts facts;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TxSegment segment(s, tx_per_file);
        const Result<void> loaded =
            co_await segment.load(parent_fd, SegmentHelper::segment_dir_name(index));
        facts.load_err = loaded.ok() ? ErrCode::Success : loaded.code();
        if (!loaded.ok())
            co_return;

        for (const Transaction& tx : txs)
        {
            const Result<void> appended = co_await segment.append(tx, no_signatures());
            facts.append_errs.push_back(appended.ok() ? ErrCode::Success : appended.code());
        }

        facts.first_index = segment.journal().first_index();
        facts.next_index = segment.next_index();
        facts.tx_count = segment.transaction_count();
        co_return;
    });
    return facts;
}

struct ListFacts
{
    ErrCode err = ErrCode::Invalid;
    std::vector<FileDesc> files;
};

ListFacts list_segment_files(int parent_fd, std::uint64_t index)
{
    ListFacts facts;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TxSegment segment(s);
        if (!(co_await segment.load(parent_fd, SegmentHelper::segment_dir_name(index))).ok())
            co_return;
        const Result<std::vector<FileDesc>> listed = co_await segment.list_files();
        facts.err = listed.ok() ? ErrCode::Success : listed.code();
        if (listed.ok())
            facts.files = *listed;
        co_return;
    });
    return facts;
}

struct ReadFacts
{
    ErrCode err = ErrCode::Invalid;
    std::string bytes;
};

ReadFacts read_range(int parent_fd, std::uint64_t index, const std::string& name,
                     std::uint64_t offset, std::uint64_t length)
{
    ReadFacts facts;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TxSegment segment(s);
        if (!(co_await segment.load(parent_fd, SegmentHelper::segment_dir_name(index))).ok())
            co_return;

        std::string buf(static_cast<std::size_t>(length), '\0');
        const Result<void> read = co_await segment.get_data(name, offset, length, buf.data());
        facts.err = read.ok() ? ErrCode::Success : read.code();
        if (read.ok())
            facts.bytes = std::move(buf);
        co_return;
    });
    return facts;
}

struct SetupFacts
{
    // what load() said before setup() was ever asked: a segment that cannot be read never gets there
    ErrCode load_err = ErrCode::Success;
    ErrCode err = ErrCode::Invalid;
    std::uint64_t index = 0;
};

SetupFacts setup_segment(int parent_fd, std::uint64_t index, TestUserNode& node)
{
    SetupFacts facts;
    State state(&node);
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TxSegment segment(s);
        const Result<void> loaded =
            co_await segment.load(parent_fd, SegmentHelper::segment_dir_name(index));
        if (!loaded.ok())
        {
            facts.load_err = loaded.code();
            co_return;
        }
        const Result<void> setup = co_await segment.setup(&state);
        facts.err = setup.ok() ? ErrCode::Success : setup.code();
        if (setup.ok())
            facts.index = state.index();
        co_return;
    });
    return facts;
}

// Create a journal file the way the writer does -- header through JournalHelper::create, records
// through append -- so a case that loads it is looking at a file that was published, not at bytes this
// test made up. The file is named after <start_index>: that name is where the set reads the index the
// file starts at from, so a case cannot call the file something else.
bool write_journal(const fs::path& journal_dir, std::uint64_t start_index,
                   const std::vector<Transaction>& txs,
                   std::uint32_t capacity = TxSegment::kDefaultTxPerFile)
{
    bool ok = false;
    DirFd dir_fd(journal_dir);
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        const Result<void> created =
            co_await JournalHelper(s).create(dir_fd.get(), start_index, capacity);
        if (!created.ok())
            co_return;

        JournalFile file(s);
        const Result<void> loaded =
            co_await file.load(dir_fd.get(), JournalHelper::journal_file_name(start_index), false);
        if (!loaded.ok())
            co_return;

        ok = true;
        for (const Transaction& tx : txs)
        {
            if (!(co_await file.append(tx, std::set<yyraft::encryption::signature_t> {})).ok())
            {
                ok = false;
                break;
            }
        }
        co_await file.unload();
        co_return;
    });
    return ok;
}

// ------------------------------------------------------------------ small file helpers --

std::vector<std::string> list_entries(const fs::path& dir)
{
    std::vector<std::string> out;
    std::error_code ec;
    for (fs::directory_iterator it(dir, ec), end; it != end && !ec; it.increment(ec))
        out.push_back(it->path().filename().string());
    std::sort(out.begin(), out.end());
    return out;
}

std::string read_file(const fs::path& path)
{
    std::ifstream is(path, std::ios::binary);
    std::ostringstream os;
    os << is.rdbuf();
    return os.str();
}

bool has_file(const std::vector<FileDesc>& files, const std::string& name)
{
    return std::any_of(files.begin(), files.end(),
        [&](const FileDesc& desc) { return desc.file_name == name; });
}

// ============================================================ SegmentHelper on-disk layout ==

BOOST_AUTO_TEST_SUITE(SegmentHelperTests)

BOOST_AUTO_TEST_CASE(test_segment_dir_name_is_the_prefix_and_a_twenty_digit_index)
{
    BOOST_TEST(SegmentHelper::segment_dir_name(0) == std::string("segment_00000000000000000000"));
    BOOST_TEST(SegmentHelper::segment_dir_name(5) == std::string("segment_00000000000000000005"));
    BOOST_TEST(SegmentHelper::segment_dir_name(123456789) ==
        std::string("segment_00000000000123456789"));
}

BOOST_AUTO_TEST_CASE(test_create_publishes_the_whole_directory_at_the_state_index)
{
    TestUserNode node;
    CaseDir dirs("helper_create");
    DirFd data_fd(dirs.data());
    State state = make_state(node, 7);

    BOOST_REQUIRE_MESSAGE(create_segment_at(data_fd.get(), state) == ErrCode::Success,
        "create_segment() refused a state it should accept");

    // the published name, and the two halves below it
    const fs::path segment = dirs.segment(7);
    BOOST_REQUIRE(fs::is_directory(segment));
    BOOST_TEST(list_entries(dirs.data()) == std::vector<std::string> {
        SegmentHelper::segment_dir_name(7)});
    BOOST_TEST(list_entries(segment) == (std::vector<std::string> {"journal", "snapshot"}));

    // the snapshot half: the raft state, the inventory, and what the user machine wrote
    const fs::path snapshot = segment / "snapshot";
    BOOST_TEST(fs::is_regular_file(snapshot / "raft.bin"));
    BOOST_TEST(fs::is_regular_file(snapshot / "inventory.bin"));
    BOOST_TEST(list_entries(snapshot) ==
        (std::vector<std::string> {"inventory.bin", "raft.bin", "user_data"}));
    BOOST_TEST(list_entries(snapshot / "user_data") ==
        (std::vector<std::string> {TestUserNode::kBalanceFileName, TestUserNode::kLedgerFileName}));
    BOOST_TEST(read_file(snapshot / "user_data" / TestUserNode::kBalanceFileName) ==
        std::string("balance: 1000\n"));

    // a fresh segment has an empty journal: the transactions start with the first append
    BOOST_TEST(list_entries(segment / "journal").empty());
}

BOOST_AUTO_TEST_CASE(test_create_refuses_a_leftover_build_directory)
{
    TestUserNode node;
    CaseDir dirs("helper_create_leftover");
    DirFd data_fd(dirs.data());

    // a crashed create leaves "segment_<index>.tmp" behind; a second create must not adopt it
    const fs::path leftover = dirs.data() / (SegmentHelper::segment_dir_name(9) + ".tmp");
    std::error_code ec;
    fs::create_directories(leftover, ec);
    BOOST_REQUIRE(!ec);

    State state = make_state(node, 9);
    BOOST_TEST(create_segment_at(data_fd.get(), state) == ErrCode::AlreadyExist);
    BOOST_TEST(!fs::exists(dirs.segment(9)));
}

BOOST_AUTO_TEST_CASE(test_create_reports_a_failed_user_snapshot)
{
    CaseDir dirs("helper_create_user_refusal");
    DirFd data_fd(dirs.data());

    // a create that cannot get the user snapshot publishes nothing and leaves no build directory
    TestUserNode node;
    node.refuse_take(true);
    State state = make_state(node, 3);

    BOOST_TEST(create_segment_at(data_fd.get(), state) == ErrCode::IOError);
    BOOST_TEST(!fs::exists(dirs.segment(3)));
    BOOST_TEST(!fs::exists(dirs.data() / (SegmentHelper::segment_dir_name(3) + ".tmp")));
}

BOOST_AUTO_TEST_CASE(test_list_segments_reports_only_published_names)
{
    TestUserNode node;
    CaseDir dirs("helper_list");
    DirFd data_fd(dirs.data());

    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 0)) == ErrCode::Success);
    State state20 = make_state(node, 20);
    BOOST_REQUIRE(create_segment_at(data_fd.get(), state20) == ErrCode::Success);

    std::error_code ec;
    // names this module never wrote: an unpadded index, a build directory, an unrelated entry, and
    // a file wearing a segment's name
    fs::create_directories(dirs.data() / "segment_5", ec);
    fs::create_directories(dirs.data() / (SegmentHelper::segment_dir_name(6) + ".tmp"), ec);
    fs::create_directories(dirs.data() / "junk", ec);
    fs::create_directories(dirs.data() / (SegmentHelper::segment_dir_name(8) + "x"), ec);
    BOOST_REQUIRE(!ec);

    std::set<std::uint64_t> listed;
    ErrCode list_err = ErrCode::IOError;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        SegmentHelper helper(s, data_fd.get());
        const Result<std::set<std::uint64_t>> listed_result = co_await helper.list_segments();
        list_err = listed_result.ok() ? ErrCode::Success : listed_result.code();
        if (listed_result.ok())
            listed = *listed_result;
        co_return;
    });

    BOOST_TEST(list_err == ErrCode::Success);
    BOOST_TEST(listed == (std::set<std::uint64_t> {0, 20}));
}

BOOST_AUTO_TEST_CASE(test_remove_segment_hands_the_directory_to_the_recycle_bin)
{
    TestUserNode node;
    CaseDir dirs("helper_remove");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 1)) == ErrCode::Success);

    ErrCode remove_err = ErrCode::Invalid;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        auto* handler = bin.register_handler("Segment", 3);
        SegmentHelper helper(s, data_fd.get());
        const Result<void> removed = co_await helper.remove_segment(1, handler);
        remove_err = removed.ok() ? ErrCode::Success : removed.code();
        co_return;
    });

    BOOST_TEST(remove_err == ErrCode::Success);
    BOOST_TEST(!fs::exists(dirs.segment(1)));
}

BOOST_AUTO_TEST_CASE(test_remove_segment_reports_a_name_that_is_not_there)
{
    TestUserNode node;
    CaseDir dirs("helper_remove_missing");
    DirFd data_fd(dirs.data());

    ErrCode remove_err = ErrCode::Success;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        auto* handler = bin.register_handler("Segment", 3);
        SegmentHelper helper(s, data_fd.get());
        const Result<void> removed = co_await helper.remove_segment(2, handler);
        remove_err = removed.ok() ? ErrCode::Success : removed.code();
        co_return;
    });

    BOOST_TEST(remove_err == ErrCode::NotFound);
}

BOOST_AUTO_TEST_CASE(test_remove_segment_leaves_a_file_wearing_a_segment_name_alone)
{
    TestUserNode node;
    CaseDir dirs("helper_remove_file");
    DirFd data_fd(dirs.data());

    const fs::path impostor = dirs.segment(4);
    { std::ofstream os(impostor); os << "not a segment"; }
    BOOST_REQUIRE(fs::is_regular_file(impostor));

    ErrCode remove_err = ErrCode::Success;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        auto* handler = bin.register_handler("Segment", 3);
        SegmentHelper helper(s, data_fd.get());
        const Result<void> removed = co_await helper.remove_segment(4, handler);
        remove_err = removed.ok() ? ErrCode::Success : removed.code();
        co_return;
    });

    BOOST_TEST(remove_err != ErrCode::Success);
    BOOST_TEST(fs::is_regular_file(impostor));
}

BOOST_AUTO_TEST_CASE(test_remove_unpublished_collects_the_build_directories)
{
    TestUserNode node;
    CaseDir dirs("helper_remove_unpublished");
    DirFd data_fd(dirs.data());

    std::error_code ec;
    for (const std::uint64_t index : {11u, 12u})
        fs::create_directories(dirs.data() / (SegmentHelper::segment_dir_name(index) + ".tmp"), ec);
    BOOST_REQUIRE(!ec);

    ErrCode remove_err = ErrCode::Invalid;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        auto* handler = bin.register_handler("Segment", 3);
        SegmentHelper helper(s, data_fd.get());
        const Result<void> removed = co_await helper.remove_unpublished(handler);
        remove_err = removed.ok() ? ErrCode::Success : removed.code();
        co_return;
    });

    BOOST_TEST(remove_err == ErrCode::Success);
    BOOST_TEST(!fs::exists(dirs.data() / (SegmentHelper::segment_dir_name(11) + ".tmp")));
    BOOST_TEST(!fs::exists(dirs.data() / (SegmentHelper::segment_dir_name(12) + ".tmp")));
}

BOOST_AUTO_TEST_SUITE_END()

// ================================================================ TxSegment: one segment ==

BOOST_AUTO_TEST_SUITE(TxSegmentTests)

BOOST_AUTO_TEST_CASE(test_load_reads_back_the_snapshot_and_an_empty_journal)
{
    TestUserNode node;
    CaseDir dirs("segment_load_empty_journal");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 10)) == ErrCode::Success);

    const AppendFacts facts = append_transactions(data_fd.get(), 10, {});
    BOOST_TEST(facts.load_err == ErrCode::Success);
    BOOST_TEST(facts.tx_count == 0u);
    // a journal that has not started yet holds no index: the log continues after the snapshot
    BOOST_TEST(facts.first_index == std::numeric_limits<std::uint64_t>::max());
    BOOST_TEST(facts.next_index == 11u);
}

BOOST_AUTO_TEST_CASE(test_append_starts_the_log_at_the_index_after_the_snapshot)
{
    TestUserNode node;
    CaseDir dirs("segment_append_start");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 10)) == ErrCode::Success);

    const AppendFacts facts =
        append_transactions(data_fd.get(), 10, {make_tx(11), make_tx(12)});
    BOOST_TEST(facts.load_err == ErrCode::Success);
    BOOST_REQUIRE_EQUAL(facts.append_errs.size(), 2u);
    BOOST_TEST(facts.append_errs[0] == ErrCode::Success);
    BOOST_TEST(facts.append_errs[1] == ErrCode::Success);
    BOOST_TEST(facts.first_index == 11u);
    BOOST_TEST(facts.next_index == 13u);
    BOOST_TEST(facts.tx_count == 2u);
}

BOOST_AUTO_TEST_CASE(test_append_refuses_an_index_that_is_not_the_next_one)
{
    TestUserNode node;
    CaseDir dirs("segment_append_wrong_index");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 10)) == ErrCode::Success);

    // the log continues at 11: a record for 12 is not this segment's to store, and refusing it
    // leaves the next index where it was
    const AppendFacts facts = append_transactions(data_fd.get(), 10, {make_tx(12)});
    BOOST_REQUIRE_EQUAL(facts.append_errs.size(), 1u);
    BOOST_TEST(facts.append_errs[0] == ErrCode::Invalid);
    BOOST_TEST(facts.next_index == 11u);
    BOOST_TEST(facts.tx_count == 0u);
}

BOOST_AUTO_TEST_CASE(test_append_rolls_over_to_a_new_journal_file_when_the_current_one_is_full)
{
    TestUserNode node;
    CaseDir dirs("segment_append_rollover");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 10)) == ErrCode::Success);

    // two records per file: the third append has to open a file of its own
    const AppendFacts facts = append_transactions(
        data_fd.get(), 10, {make_tx(11), make_tx(12), make_tx(13)}, /*tx_per_file=*/2);
    BOOST_TEST(facts.load_err == ErrCode::Success);
    BOOST_TEST(facts.append_errs == (std::vector<ErrCode> {
        ErrCode::Success, ErrCode::Success, ErrCode::Success}));
    BOOST_TEST(facts.next_index == 14u);
    BOOST_TEST(facts.tx_count == 3u);

    BOOST_TEST(list_entries(dirs.segment(10) / "journal") ==
        (std::vector<std::string> {
            JournalHelper::journal_file_name(11), JournalHelper::journal_file_name(13)}));
}

BOOST_AUTO_TEST_CASE(test_load_does_not_read_a_second_time)
{
    TestUserNode node;
    CaseDir dirs("segment_load_twice");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 10)) == ErrCode::Success);

    ErrCode first = ErrCode::IOError;
    ErrCode second = ErrCode::Success;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TxSegment segment(s);
        first = (co_await segment.load(data_fd.get(), SegmentHelper::segment_dir_name(10))).code();
        // redoing the work would mean closing the descriptors in place; load() asks for unload first
        second = (co_await segment.load(data_fd.get(), SegmentHelper::segment_dir_name(10))).code();
        co_return;
    });

    BOOST_TEST(first == ErrCode::Success);
    BOOST_TEST(second == ErrCode::Invalid);
}

BOOST_AUTO_TEST_CASE(test_load_reports_a_segment_that_is_not_there)
{
    CaseDir dirs("segment_load_missing");
    DirFd data_fd(dirs.data());

    ErrCode load_err = ErrCode::Success;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TxSegment segment(s);
        load_err = (co_await segment.load(data_fd.get(), SegmentHelper::segment_dir_name(99))).code();
        co_return;
    });

    BOOST_TEST(load_err != ErrCode::Success);
}

BOOST_AUTO_TEST_CASE(test_load_refuses_a_journal_that_starts_after_the_snapshot)
{
    TestUserNode node;
    CaseDir dirs("segment_load_journal_gap");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 30)) == ErrCode::Success);

    // the snapshot stops at 30, so the log has to start at 31; a file that starts at 35 would mean
    // the transactions in between are missing from a segment that claims to be intact
    BOOST_REQUIRE(write_journal(dirs.segment(30) / "journal", 35, {make_tx(35)}));

    const AppendFacts facts = append_transactions(data_fd.get(), 30, {});
    BOOST_TEST(facts.load_err == ErrCode::DataCorrupt);
}

BOOST_AUTO_TEST_CASE(test_load_refuses_a_hole_between_journal_files)
{
    TestUserNode node;
    CaseDir dirs("segment_load_journal_hole");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 40)) == ErrCode::Success);

    // 41-42 in the first file, then nothing until 45: 43 and 44 were committed and are gone
    BOOST_REQUIRE(write_journal(
        dirs.segment(40) / "journal", 41, {make_tx(41), make_tx(42)}, /*capacity=*/2));
    BOOST_REQUIRE(write_journal(dirs.segment(40) / "journal", 45, {make_tx(45)}));

    const AppendFacts facts = append_transactions(data_fd.get(), 40, {});
    BOOST_TEST(facts.load_err == ErrCode::DataCorrupt);
}

BOOST_AUTO_TEST_CASE(test_list_files_names_every_file_below_the_segment_directory)
{
    TestUserNode node;
    CaseDir dirs("segment_list_files");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 50)) == ErrCode::Success);
    BOOST_REQUIRE(append_transactions(data_fd.get(), 50, {make_tx(51)}).load_err == ErrCode::Success);

    const ListFacts facts = list_segment_files(data_fd.get(), 50);
    BOOST_TEST(facts.err == ErrCode::Success);

    // the two files the snapshot is made of, and the user data the inventory names
    BOOST_TEST(has_file(facts.files, "snapshot/raft.bin"));
    BOOST_TEST(has_file(facts.files, "snapshot/inventory.bin"));
    BOOST_TEST(has_file(facts.files,
        std::string("snapshot/user_data/") + TestUserNode::kBalanceFileName));
    BOOST_TEST(has_file(facts.files,
        std::string("snapshot/user_data/") + TestUserNode::kLedgerFileName));

    // the journal file is still being appended to, so it is not part of a settled listing
    BOOST_TEST(!has_file(facts.files, "journal/" + JournalHelper::journal_file_name(51)));

    for (const FileDesc& desc : facts.files)
    {
        const fs::path path = dirs.segment(50) / desc.file_name;
        // the listing carries the segment's directories as well, so a receiver puts back a tree that
        // load() can open even when nothing was written below one of them
        if (desc.is_directory)
        {
            BOOST_REQUIRE_MESSAGE(fs::is_directory(path), "missing directory: " << desc.file_name);
            BOOST_TEST(desc.file_size == 0u);
            continue;
        }
        BOOST_REQUIRE_MESSAGE(fs::is_regular_file(path), "missing file: " << desc.file_name);
        BOOST_TEST(static_cast<std::uint64_t>(fs::file_size(path)) == desc.file_size);
    }
}

BOOST_AUTO_TEST_CASE(test_list_files_includes_a_full_journal_file)
{
    TestUserNode node;
    CaseDir dirs("segment_list_full_journal");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 50)) == ErrCode::Success);
    BOOST_REQUIRE(append_transactions(data_fd.get(), 50, {make_tx(51)}, /*tx_per_file=*/1)
                      .load_err == ErrCode::Success);

    const ListFacts facts = list_segment_files(data_fd.get(), 50);
    BOOST_TEST(facts.err == ErrCode::Success);
    // the file is full, so no append can still change its bytes and a fetch may copy it
    BOOST_TEST(has_file(facts.files, "journal/" + JournalHelper::journal_file_name(51)));
}

BOOST_AUTO_TEST_CASE(test_get_data_reads_a_range_of_a_named_file)
{
    TestUserNode node;
    CaseDir dirs("segment_get_data");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 60)) == ErrCode::Success);

    const std::string whole = read_file(dirs.segment(60) / "snapshot" / "raft.bin");
    BOOST_REQUIRE(!whole.empty());

    const ReadFacts all = read_range(data_fd.get(), 60, "snapshot/raft.bin", 0, whole.size());
    BOOST_TEST(all.err == ErrCode::Success);
    BOOST_TEST(all.bytes == whole);

    // and a range inside it, which is what a peer actually asks for
    const ReadFacts tail = read_range(data_fd.get(), 60, "snapshot/raft.bin", 1, whole.size() - 1);
    BOOST_TEST(tail.err == ErrCode::Success);
    BOOST_TEST(tail.bytes == whole.substr(1));
}

BOOST_AUTO_TEST_CASE(test_get_data_refuses_a_name_or_a_range_it_must_not_serve)
{
    TestUserNode node;
    CaseDir dirs("segment_get_data_refusals");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 70)) == ErrCode::Success);

    // a name off the wire may only pick a place inside this segment
    BOOST_TEST(read_range(data_fd.get(), 70, "../raft.bin", 0, 4).err == ErrCode::Invalid);
    BOOST_TEST(read_range(data_fd.get(), 70, "/etc/passwd", 0, 4).err == ErrCode::Invalid);
    BOOST_TEST(read_range(data_fd.get(), 70, "", 0, 4).err == ErrCode::Invalid);

    // a range past the end of the file is a refusal, not a short answer
    const std::uint64_t size = fs::file_size(dirs.segment(70) / "snapshot" / "raft.bin");
    BOOST_TEST(read_range(data_fd.get(), 70, "snapshot/raft.bin", size, 1).err == ErrCode::Invalid);
    BOOST_TEST(read_range(data_fd.get(), 70, "snapshot/raft.bin", 0, 0).err == ErrCode::Invalid);
}

// a segment nobody has been promised anything about is free to go at once: unload() gives the
// directory and the journal back, and what is left refuses the calls that need a loaded segment
BOOST_AUTO_TEST_CASE(test_unload_gives_back_the_directory_and_the_journal)
{
    TestUserNode node;
    CaseDir dirs("segment_unload");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 100)) == ErrCode::Success);
    BOOST_REQUIRE(append_transactions(data_fd.get(), 100, {make_tx(101)}).load_err ==
        ErrCode::Success);

    bool loaded = false;
    bool unloaded = false;
    std::vector<FileDesc> listed;
    Result<void> appended_on_unloaded(ErrCode::DataCorrupt);
    bool reloaded = false;
    bool reads_back = false;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TxSegment segment(s);
        loaded = (co_await segment.load(data_fd.get(), SegmentHelper::segment_dir_name(100))).ok();
        if (!loaded)
            co_return;

        co_await segment.unload();
        unloaded = !segment.is_loaded();

        // the three that need the files it just gave back all refuse instead of reaching for them
        const Result<std::vector<FileDesc>> files = co_await segment.list_files();
        if (files.ok())
            listed = *files;
        appended_on_unloaded =
            co_await segment.append(make_tx(102), std::set<yyraft::encryption::signature_t> {});

        // and the same object can read the segment back in
        reloaded = (co_await segment.load(data_fd.get(), SegmentHelper::segment_dir_name(100))).ok();
        if (reloaded)
        {
            const Result<std::vector<FileDesc>> again = co_await segment.list_files();
            reads_back = again.ok() && !again->empty();
        }
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "the segment did not load");
    BOOST_CHECK_MESSAGE(unloaded, "unload() left the segment reporting itself as loaded");
    BOOST_CHECK_MESSAGE(listed.empty(), "list_files() answered for an unloaded segment");
    BOOST_CHECK_MESSAGE(appended_on_unloaded.code() == ErrCode::Invalid,
        "append on an unloaded segment should be Invalid, got "
            << appended_on_unloaded.code());

    BOOST_REQUIRE_MESSAGE(reloaded, "the segment did not load again after unload()");
    BOOST_CHECK_MESSAGE(reads_back, "the reloaded segment lists nothing");
}

BOOST_AUTO_TEST_CASE(test_setup_replays_the_journal_on_top_of_the_snapshot)
{
    TestUserNode node;
    CaseDir dirs("segment_setup");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 80)) == ErrCode::Success);
    BOOST_REQUIRE(append_transactions(data_fd.get(), 80, {make_tx(81), make_tx(82)}).load_err ==
        ErrCode::Success);

    const SetupFacts facts = setup_segment(data_fd.get(), 80, node);
    BOOST_TEST(facts.err == ErrCode::Success);
    // the snapshot's index with both records applied on top
    BOOST_TEST(facts.index == 82u);

    // the user machine was handed the segment's own user_data directory, and every replayed
    // operation went through it
    BOOST_REQUIRE(!node.loaded_dirs().empty());
    BOOST_TEST(node.loaded_dirs().back().find("user_data") != std::string::npos);
    BOOST_TEST(node.applied_ops() == (std::vector<std::string> {"op-81", "op-82"}));
}

// a segment whose journal has not started yet: the snapshot is the whole of the state, and the user
// machine still reads its own half
BOOST_AUTO_TEST_CASE(test_setup_over_an_empty_journal_rebuilds_just_the_snapshot)
{
    TestUserNode node;
    CaseDir dirs("segment_setup_empty_journal");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 90)) == ErrCode::Success);

    const SetupFacts facts = setup_segment(data_fd.get(), 90, node);
    BOOST_TEST(facts.err == ErrCode::Success);
    BOOST_TEST(facts.index == 90u);
    BOOST_REQUIRE(!node.loaded_dirs().empty());
    // nothing was replayed, because there was nothing to replay
    BOOST_TEST(node.applied_ops().empty());
}

// a segment whose user half is gone cannot even be read back: load() is what carries the inventory
// and the files it names, so setup() never gets to ask the user machine
BOOST_AUTO_TEST_CASE(test_a_segment_whose_user_data_is_gone_cannot_be_loaded)
{
    TestUserNode node;
    CaseDir dirs("segment_setup_no_user_data");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 91)) == ErrCode::Success);

    std::error_code ec;
    fs::remove_all(dirs.segment(91) / "snapshot" / "user_data", ec);
    BOOST_REQUIRE(!ec);

    const SetupFacts facts = setup_segment(data_fd.get(), 91, node);
    BOOST_TEST(facts.load_err == ErrCode::DataCorrupt);
    BOOST_TEST(node.loaded_dirs().empty());
}

// a user machine that cannot read the snapshot it was handed is its own verdict: the segment is fine,
// the caller is not
BOOST_AUTO_TEST_CASE(test_setup_reports_a_user_machine_that_refuses_the_snapshot)
{
    TestUserNode node;
    CaseDir dirs("segment_setup_user_refusal");
    DirFd data_fd(dirs.data());
    BOOST_REQUIRE(create_segment_at(data_fd.get(), make_state(node, 92)) == ErrCode::Success);

    node.refuse_load(true);

    const SetupFacts facts = setup_segment(data_fd.get(), 92, node);
    BOOST_TEST(facts.err == ErrCode::UserError);
}

// setup() reads a segment that has been loaded, so one that never was has nothing to replay
BOOST_AUTO_TEST_CASE(test_setup_refuses_a_segment_that_is_not_loaded)
{
    TestUserNode node;
    State state(&node);

    Result<void> setup_res {};
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TxSegment segment(s);
        setup_res = co_await segment.setup(&state);
        co_return;
    });

    BOOST_TEST(setup_res.code() == ErrCode::Invalid);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================ SegmentManager: the window ==

BOOST_AUTO_TEST_SUITE(SegmentManagerTests)

// A segment whose snapshot stands at <index> and whose journal holds <tx_count> consecutive
// records from <index> + 1 on.
bool build_segment(TestUserNode& node, int data_fd, std::uint64_t index, std::uint64_t tx_count,
                   std::uint32_t tx_per_file = TxSegment::kDefaultTxPerFile)
{
    if (create_segment_at(data_fd, make_state(node, index)) != ErrCode::Success)
        return false;

    std::vector<Transaction> txs;
    for (std::uint64_t i = 1; i <= tx_count; ++i)
        txs.push_back(make_tx(index + i));

    const AppendFacts facts = append_transactions(data_fd, index, txs, tx_per_file);
    return facts.load_err == ErrCode::Success
        && std::all_of(facts.append_errs.begin(), facts.append_errs.end(),
            [](ErrCode err) { return err == ErrCode::Success; });
}

// ask the manager about a segment it may or may not hold -- the only way to tell "loaded but past
// the window" from "never loaded", since the window itself stops at the first gap
constexpr std::uint64_t kNoProbe = std::numeric_limits<std::uint64_t>::max();

// What one open + load_segments() session saw.
struct ManagerView
{
    ErrCode open_err = ErrCode::IOError;
    ErrCode load_err = ErrCode::IOError;
    ErrCode setup_err = ErrCode::Invalid;
    bool empty = true;
    bool probe_ok = false;
    std::uint64_t smallest = 0;
    std::uint64_t largest = 0;
    std::uint64_t largest_journal = 0;
    std::uint64_t state_index = 0;
    int dirfd = -1;
};

ManagerView open_and_load(int data_fd, State* state, const fs::path& recycle_dir,
                          const Config& config, bool setup = false,
                          std::uint64_t probe = kNoProbe)
{
    ManagerView view;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, recycle_dir.string());
        SegmentManager mgr(s, state, &bin, config);

        const Result<void> opened = co_await mgr.open(data_fd, ".");
        view.open_err = opened.ok() ? ErrCode::Success : opened.code();
        if (!opened.ok())
            co_return;

        const Result<void> loaded = co_await mgr.load_segments();
        view.load_err = loaded.ok() ? ErrCode::Success : loaded.code();
        view.empty = mgr.empty();
        view.dirfd = mgr.dirfd();
        if (!mgr.empty())
        {
            view.smallest = mgr.smallest_index();
            view.largest = mgr.largest_index();
            view.largest_journal = mgr.largest_journal_index();
        }

        if (probe != kNoProbe)
        {
            message::SegmentMessage meta;
            view.probe_ok = co_await mgr.get_segment_meta(probe, &meta);
        }

        if (setup && !mgr.empty())
        {
            const Result<void> setup_res = co_await mgr.setup_latest_segment();
            view.setup_err = setup_res.ok() ? ErrCode::Success : setup_res.code();
            if (state->is_initialized())
                view.state_index = state->index();
        }
        co_return;
    });
    return view;
}

BOOST_AUTO_TEST_CASE(test_load_segments_of_an_empty_directory_is_empty)
{
    TestUserNode node;
    CaseDir dirs("manager_empty");
    DirFd data_fd(dirs.data());
    State state(&node);

    const ManagerView view = open_and_load(data_fd.get(), &state, dirs.recycle(), Config {});
    BOOST_TEST(view.open_err == ErrCode::Success);
    BOOST_TEST(view.load_err == ErrCode::Success);
    BOOST_TEST(view.empty);
}

BOOST_AUTO_TEST_CASE(test_load_segments_follows_a_connected_chain)
{
    TestUserNode node;
    CaseDir dirs("manager_connected");
    DirFd data_fd(dirs.data());

    // 10 + records 11..16 continues at 17, which is where the next segment's log starts
    BOOST_REQUIRE(build_segment(node, data_fd.get(), 10, 6));
    BOOST_REQUIRE(build_segment(node, data_fd.get(), 16, 2));

    State state(&node);
    const ManagerView view = open_and_load(data_fd.get(), &state, dirs.recycle(), Config {});
    BOOST_TEST(view.open_err == ErrCode::Success);
    BOOST_TEST(view.load_err == ErrCode::Success);
    BOOST_TEST(!view.empty);
    BOOST_TEST(view.largest == 16u);
    BOOST_TEST(view.largest_journal == 18u);
    // both segments are connected, so the window reaches back to the older one
    BOOST_TEST(view.smallest == 10u);
}

// A segment that does not connect to the one above it is dropped and the walk stops there: what the
// node serves is the newest run of segments that do connect, because a snapshot in the middle of a
// hole is not something a peer could be given a consistent view from.
BOOST_AUTO_TEST_CASE(test_load_segments_stops_at_a_gap)
{
    TestUserNode node;
    CaseDir dirs("manager_gap");
    DirFd data_fd(dirs.data());

    // 10 + records 11..16 continues at 17; the next segment's log starts at 19, so 17-18 are gone
    BOOST_REQUIRE(build_segment(node, data_fd.get(), 10, 6));
    BOOST_REQUIRE(build_segment(node, data_fd.get(), 18, 2));

    State state(&node);
    const ManagerView view = open_and_load(data_fd.get(), &state, dirs.recycle(), Config {},
        /*setup=*/false, /*probe=*/10);
    BOOST_TEST(view.load_err == ErrCode::Success);
    BOOST_TEST(!view.empty);

    // the newest segment is the one that stays: it was read first, and the older one that does not
    // connect to it never made it into the map
    BOOST_TEST(view.largest == 18u);
    BOOST_TEST(view.largest_journal == 20u);
    BOOST_TEST(view.smallest == 18u);
    BOOST_TEST(!view.probe_ok);
}

BOOST_AUTO_TEST_CASE(test_setup_latest_segment_rebuilds_the_state)
{
    TestUserNode node;
    CaseDir dirs("manager_setup");
    DirFd data_fd(dirs.data());

    BOOST_REQUIRE(build_segment(node, data_fd.get(), 10, 6));
    BOOST_REQUIRE(build_segment(node, data_fd.get(), 16, 2));

    State state(&node);
    const ManagerView view =
        open_and_load(data_fd.get(), &state, dirs.recycle(), Config {}, /*setup=*/true);
    BOOST_TEST(view.setup_err == ErrCode::Success);
    // the newest segment's snapshot (16) with its own records (17, 18) on top
    BOOST_TEST(view.state_index == 18u);
}

BOOST_AUTO_TEST_CASE(test_get_segment_meta_describes_the_files_of_the_index)
{
    TestUserNode node;
    CaseDir dirs("manager_meta");
    DirFd data_fd(dirs.data());

    BOOST_REQUIRE(build_segment(node, data_fd.get(), 20, 1));

    State state(&node);
    SegmentMessage meta;
    bool known_ok = false;
    bool unknown_ok = true;
    bool null_ok = true;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        SegmentManager mgr(s, &state, &bin, Config {});
        if (!(co_await mgr.open(data_fd.get(), ".")).ok())
            co_return;
        if (!(co_await mgr.load_segments()).ok())
            co_return;

        const Result<void> ignored;
        (void)ignored;
        known_ok = co_await mgr.get_segment_meta(20, &meta);
        unknown_ok = co_await mgr.get_segment_meta(99, &meta);
        null_ok = co_await mgr.get_segment_meta(20, nullptr);
        co_return;
    });

    BOOST_TEST(known_ok);
    BOOST_TEST(meta.index == 20u);
    BOOST_TEST(has_file(meta.files, "snapshot/raft.bin"));
    BOOST_TEST(has_file(meta.files, "snapshot/inventory.bin"));
    BOOST_TEST(has_file(meta.files,
        std::string("snapshot/user_data/") + TestUserNode::kBalanceFileName));
    BOOST_TEST(!unknown_ok);
    BOOST_TEST(!null_ok);
}

BOOST_AUTO_TEST_CASE(test_get_segment_data_serves_a_range_and_refuses_the_rest)
{
    TestUserNode node;
    CaseDir dirs("manager_data");
    DirFd data_fd(dirs.data());

    BOOST_REQUIRE(build_segment(node, data_fd.get(), 30, 0));
    const std::string whole = read_file(dirs.segment(30) / "snapshot" / "raft.bin");
    BOOST_REQUIRE(!whole.empty());

    SegmentFileDataDesc desc;
    desc.index = 30;
    desc.file_name = "snapshot/raft.bin";
    desc.offset = 0;
    desc.length = whole.size();

    std::string served;
    SegmentFileDataDesc missing_index = desc;
    missing_index.index = 99;
    SegmentFileDataDesc too_large = desc;
    too_large.length = 256 * 1024 + 1;
    SegmentFileDataDesc unsafe = desc;
    unsafe.file_name = "../raft.bin";

    State state(&node);
    bool ok = false;
    bool missing_ok = true;
    bool large_ok = true;
    bool unsafe_ok = true;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        SegmentManager mgr(s, &state, &bin, Config {});
        if (!(co_await mgr.open(data_fd.get(), ".")).ok())
            co_return;
        if (!(co_await mgr.load_segments()).ok())
            co_return;

        ok = co_await mgr.get_segment_data(desc, &served);
        missing_ok = co_await mgr.get_segment_data(missing_index, &served);
        large_ok = co_await mgr.get_segment_data(too_large, &served);
        unsafe_ok = co_await mgr.get_segment_data(unsafe, &served);
        co_return;
    });

    BOOST_TEST(ok);
    BOOST_TEST(served == whole);
    BOOST_TEST(!missing_ok);
    BOOST_TEST(!large_ok);
    BOOST_TEST(!unsafe_ok);
}

BOOST_AUTO_TEST_CASE(test_prepare_for_install_refuses_a_segment_that_is_loaded)
{
    TestUserNode node;
    CaseDir dirs("manager_install_loaded");
    DirFd data_fd(dirs.data());

    BOOST_REQUIRE(build_segment(node, data_fd.get(), 40, 0));

    State state(&node);
    ErrCode prepared = ErrCode::Success;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        SegmentManager mgr(s, &state, &bin, Config {});
        if (!(co_await mgr.open(data_fd.get(), ".")).ok())
            co_return;
        if (!(co_await mgr.load_segments()).ok())
            co_return;
        // the directory is what this manager's own descriptors are open on: moving it away would
        // leave them pointing at an unlinked tree
        const Result<std::tuple<int, std::string>> result = co_await mgr.prepare_for_install(40);
        prepared = result.ok() ? ErrCode::Success : result.code();
        co_return;
    });

    BOOST_TEST(prepared == ErrCode::Invalid);
    BOOST_TEST(fs::is_directory(dirs.segment(40)));
}

BOOST_AUTO_TEST_CASE(test_prepare_for_install_moves_a_leftover_directory_away)
{
    TestUserNode node;
    CaseDir dirs("manager_install_leftover");
    DirFd data_fd(dirs.data());

    // a build that never became usable: the name is taken, the content is not a segment
    const fs::path leftover = dirs.segment(50);
    std::error_code ec;
    fs::create_directories(leftover, ec);
    BOOST_REQUIRE(!ec);
    { std::ofstream os(leftover / "junk"); os << "not a segment"; }

    State state(&node);
    ErrCode prepared = ErrCode::Success;
    int prepared_fd = -1;
    std::string prepared_name;
    int manager_fd = -1;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        SegmentManager mgr(s, &state, &bin, Config {});
        if (!(co_await mgr.open(data_fd.get(), ".")).ok())
            co_return;
        if (!(co_await mgr.load_segments()).ok())
            co_return;

        manager_fd = mgr.dirfd();
        const Result<std::tuple<int, std::string>> result = co_await mgr.prepare_for_install(50);
        prepared = result.ok() ? ErrCode::Success : result.code();
        if (result.ok())
        {
            prepared_fd = std::get<0>(*result);
            prepared_name = std::get<1>(*result);
        }
        co_return;
    });

    BOOST_TEST(prepared == ErrCode::Success);
    // the answer is the manager's own directory and the name the fetched tree is to take
    BOOST_TEST(prepared_fd == manager_fd);
    BOOST_TEST(prepared_name == SegmentHelper::segment_dir_name(50));
    BOOST_TEST(!fs::exists(leftover));
}

BOOST_AUTO_TEST_CASE(test_add_transaction_rolls_a_new_segment_at_the_gap)
{
    TestUserNode node;
    CaseDir dirs("manager_add_transaction");
    DirFd data_fd(dirs.data());

    // a snapshot gap of two: the third record is the one that closes the segment
    Config config;
    config.raft.segment_gap = 2;
    config.raft.segment_preserve_count = 10;
    config.raft.transaction_per_journal_file = 100;

    BOOST_REQUIRE(build_segment(node, data_fd.get(), 0, 0));

    State state(&node);
    ErrCode load_err = ErrCode::IOError;
    ErrCode setup_err = ErrCode::Invalid;
    std::uint64_t largest = 0;
    std::uint64_t largest_journal = 0;
    std::uint64_t state_index = 0;
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, dirs.recycle().string());
        SegmentManager mgr(s, &state, &bin, config);
        if (!(co_await mgr.open(data_fd.get(), ".")).ok())
            co_return;
        load_err = (co_await mgr.load_segments()).code();
        if (load_err != ErrCode::Success)
            co_return;
        setup_err = (co_await mgr.setup_latest_segment()).code();
        if (setup_err != ErrCode::Success)
            co_return;

        // the caller applies after the append returns, which is what the snapshot taken below
        // stands for: the state as it was before the record it is about to take
        for (std::uint64_t index = 1; index <= 3; ++index)
        {
            const Transaction tx = make_tx(index);
            co_await mgr.add_transaction(tx, no_signatures());
            co_await state.apply(tx, s);
        }

        largest = mgr.largest_index();
        largest_journal = mgr.largest_journal_index();
        state_index = state.index();
        co_return;
    });

    BOOST_TEST(load_err == ErrCode::Success);
    BOOST_TEST(setup_err == ErrCode::Success);
    // records 1 and 2 live in segment 0; at the gap the state (index 2) is snapshotted into
    // segment 2, which is where record 3 lands
    BOOST_TEST(largest == 2u);
    BOOST_TEST(largest_journal == 3u);
    BOOST_TEST(state_index == 3u);
    BOOST_TEST(fs::is_directory(dirs.segment(2)));
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace
