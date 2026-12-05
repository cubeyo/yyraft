// Unit tests for yyraft::raft::JournalFile (src/journal.h, src/journal.cpp).
//
// JournalFile is io_uring driven (its reader is a tool::RingStreamBuffer over the journal
// descriptor), so the harness is the same shape as tool_unittest.cpp and
// snapshot_unittest.cpp: one scheduler owned by one thread (the scheduler is
// SINGLE_ISSUER, so init, run and every coroutine resumption have to stay on that thread),
// one driver coroutine per run, results handed back to the test thread through captured
// references. Every assertion therefore runs on the test thread, and every JournalFile is
// created and destroyed inside the driver so its descriptor is closed on the ring thread.
//
// Files are built by two producers, on purpose:
//   * the class itself (JournalHelper::create + JournalFile::load + append), so what the writer
//     publishes has to be what the reader accepts, and
//   * hand written bytes on the test thread (write_journal_file / build_block), which is
//     the only way to place corruption exactly where a checksum or a length field is
//     supposed to be noticed.
//
// Not covered on purpose:
//   * append() before load() and create() with tx_capacity == 0: both call
//     std::terminate()/assert(), which would kill the test binary rather than fail a case.
//     (a zero capacity *header read back* is a different matter: load() refuses it, and that
//     is covered by the refusal table in JournalFileOpenTests.)
//   * the rollback after a failed write (cut_failed_run) and after a failed fsync: both
//     need an injected IO error, which this harness cannot produce without a failing device.
//   * a set that holds a file whose header disagrees with its own name, and any other refusal
//     that is only reachable by writing a file no create() would produce: the name rules are
//     covered through the duplicate and staging names below, and the header rules belong to
//     JournalFile itself.

#define BOOST_TEST_MODULE JournalTest
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <limits>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <variant>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "encryption.h"
#include "crash_assert.h"
#include "journal.h"
#include "message.h"
#include "recycle.h"
#include "tool.h"
#include "yyasio.h"

namespace fs = std::filesystem;
using yyraft::ErrCode;
using yyraft::Result;
using yyraft::RecycleBin;
using yyraft::RecycleHandler;
using yyraft::encryption::signature_t;
using yyraft::message::Transaction;
using yyraft::raft::BlockHeader;
using yyraft::raft::FileHeader;
using yyraft::raft::JournalFile;
using yyraft::raft::JournalHelper;
using yyraft::raft::JournalSet;
using yyraft::tool::get_tx_id;
using yyraft::tool::hexlify;

namespace
{

// ------------------------------------------------------------------ scratch fixtures --

// Next to the test binary rather than in /tmp, so the suites stay runnable in sandboxes
// that keep /tmp read-only.
const fs::path& ut_root()
{
    static const fs::path root = [] {
        const char* override_dir = ::getenv("YYRAFT_UT_TMPDIR");
        fs::path p = override_dir && override_dir[0] != '\0'
            ? fs::path(override_dir)
            : fs::current_path() / "journal_ut_tmp";
        std::error_code ec;
        fs::create_directories(p, ec);
        return p;
    }();
    return root;
}

// One directory per case; <case>/journal is the directory journal files are created in,
// which is also the parent_fd every JournalFile call is resolved against.
class CaseDir
{
public:
    explicit CaseDir(const std::string& name)
        : _root(ut_root() / name)
    {
        std::error_code ec;
        restore_permissions();
        fs::remove_all(_root, ec);
        ec.clear();
        fs::create_directories(journal(), ec);
        BOOST_REQUIRE_MESSAGE(!ec, "create " << journal() << " failed: " << ec.message());
    }

    ~CaseDir()
    {
        restore_permissions();
        std::error_code ec;
        fs::remove_all(_root, ec);
    }

    CaseDir(const CaseDir&) = delete;
    CaseDir& operator=(const CaseDir&) = delete;

    const fs::path& root() const { return _root; }
    fs::path journal() const { return _root / "journal"; }

private:
    void restore_permissions()
    {
        std::error_code ec;
        if (!fs::is_directory(_root, ec))
            return;
        fs::permissions(_root, fs::perms::owner_all, ec);
        for (fs::recursive_directory_iterator it(_root, fs::directory_options::skip_permission_denied, ec), end;
             !ec && it != end; it.increment(ec))
        {
            std::error_code one_ec;
            fs::permissions(it->path(), fs::perms::owner_all, one_ec);
        }
    }

    fs::path _root;
};

// The parent directory handle, opened and closed on the test thread: JournalFile only
// ever uses it as the dirfd of an io_uring operation, and an O_DIRECTORY fd costs nothing
// to open or release.
class ParentFd
{
public:
    explicit ParentFd(const fs::path& dir)
        : _fd(::open(dir.c_str(), O_RDONLY | O_DIRECTORY))
    {
        BOOST_REQUIRE_MESSAGE(_fd >= 0, "open " << dir << " failed: " << ::strerror(errno));
    }

    ~ParentFd()
    {
        if (_fd >= 0)
            ::close(_fd);
    }

    ParentFd(const ParentFd&) = delete;
    ParentFd& operator=(const ParentFd&) = delete;

    int get() const { return _fd; }

private:
    int _fd = -1;
};

// ----------------------------------------------------------------- byte level plumbing --

char pattern_byte(uint64_t seed)
{
    return static_cast<char>((seed * 137u + 41u) & 0xffu);
}

std::string pattern_string(uint64_t seed, size_t len)
{
    std::string out(len, '\0');
    for (size_t i = 0; i < len; ++i)
        out[i] = pattern_byte(seed + i);
    return out;
}

std::string read_file(const fs::path& p)
{
    std::ifstream is(p, std::ios::binary);
    BOOST_TEST_REQUIRE(is.is_open(), "cannot open " << p);
    std::ostringstream oss;
    oss << is.rdbuf();
    return oss.str();
}

void write_file(const fs::path& p, const std::string& data)
{
    std::ofstream os(p, std::ios::binary | std::ios::trunc);
    BOOST_TEST_REQUIRE(os.is_open(), "cannot create " << p);
    os.write(data.data(), static_cast<std::streamsize>(data.size()));
    BOOST_TEST_REQUIRE(os.good(), "cannot write " << p);
}

void append_to_file(const fs::path& p, const std::string& data)
{
    std::ofstream os(p, std::ios::binary | std::ios::app);
    BOOST_TEST_REQUIRE(os.is_open(), "cannot open " << p << " to append");
    os.write(data.data(), static_cast<std::streamsize>(data.size()));
    BOOST_TEST_REQUIRE(os.good(), "cannot append to " << p);
}

void patch_file(const fs::path& p, size_t offset, const std::string& bytes)
{
    std::fstream io(p, std::ios::binary | std::ios::in | std::ios::out);
    BOOST_TEST_REQUIRE(io.is_open(), "cannot open " << p << " for patching");
    io.seekp(static_cast<std::streamoff>(offset));
    BOOST_TEST_REQUIRE(io.good(), "seek past the end of " << p);
    io.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    BOOST_TEST_REQUIRE(io.good(), "cannot patch " << p);
}

// the same patch without BOOST checks, for tampering that happens inside a ring thread run
// while a JournalFile has the file open: an assertion would unwind through a coroutine frame
bool patch_file_quiet(const fs::path& p, size_t offset, const std::string& bytes)
{
    std::fstream io(p, std::ios::binary | std::ios::in | std::ios::out);
    if (!io.is_open())
        return false;
    io.seekp(static_cast<std::streamoff>(offset));
    if (!io.good())
        return false;
    io.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    return io.good();
}

void truncate_file(const fs::path& p, size_t len)
{
    BOOST_TEST_REQUIRE(::truncate(p.c_str(), static_cast<off_t>(len)) == 0, "cannot truncate " << p);
}

int64_t size_of(const fs::path& p)
{
    std::error_code ec;
    const auto size = fs::file_size(p, ec);
    BOOST_TEST_REQUIRE(!ec, "cannot stat " << p);
    return static_cast<int64_t>(size);
}

// the same measurement without BOOST checks, for a size read inside a ring thread run
int64_t size_quiet(const fs::path& p)
{
    std::error_code ec;
    const auto size = fs::file_size(p, ec);
    return ec ? -1 : static_cast<int64_t>(size);
}

std::vector<std::string> list_entries(const fs::path& dir)
{
    std::vector<std::string> names;
    std::error_code ec;
    if (!fs::is_directory(dir, ec))
        return names;
    for (fs::directory_iterator it(dir, ec), end; it != end; it.increment(ec))
    {
        BOOST_TEST_REQUIRE(!ec, "listing " << dir << ": " << ec.message());
        names.push_back(it->path().filename().string());
    }
    std::sort(names.begin(), names.end());
    return names;
}

// a list of names, spelled out inside an assertion message (Boost cannot print a vector)
std::string join(const std::vector<std::string>& names)
{
    std::string out;
    for (const auto& name : names)
        out += (out.empty() ? "" : ", ") + name;
    return out;
}

// how many descriptors this process holds open right now, for the leak checks
std::size_t open_fd_count()
{
    std::error_code ec;
    std::size_t count = 0;
    for (fs::directory_iterator it("/proc/self/fd", ec), end; it != end; it.increment(ec))
    {
        if (ec)
            break;
        ++count;
    }
    return count;
}

// ------------------------------------------------------------------- journal records --

Transaction make_tx(std::uint64_t index, std::uint64_t seed)
{
    Transaction tx;
    tx.index = index;
    yyraft::message::UserOp op;
    op.nonce = static_cast<std::uint32_t>(seed);
    op.expire_index = index + 100;
    // a varying length, so a truncated or shifted body cannot accidentally parse
    op.encoded = pattern_string(seed, 12 + (seed % 17));
    tx.operations.emplace_back(op);
    return tx;
}

std::set<signature_t> make_sigs(std::uint64_t seed, std::size_t count)
{
    std::set<signature_t> sigs;
    for (std::size_t i = 0; i < count; ++i)
    {
        signature_t sig {};
        const std::string bytes = pattern_string(seed * 31 + i, sig.size());
        std::copy(bytes.begin(), bytes.end(), sig.begin());
        sigs.insert(sig);
    }
    return sigs;
}

std::string packed_header(const FileHeader& header)
{
    std::ostringstream os;
    yyraft::message::pack(os, header);
    return os.str();
}

// FileHeader bytes as create() writes them: the magic, the version and the capacity the file was
// created for. Where a file's records start is no longer in the header -- the file's name carries
// it, which is what lets a set name a file after the index it begins at -- so <start_index> only
// documents the caller's intent here
std::string journal_header(std::uint64_t start_index, std::uint32_t tx_capacity)
{
    (void)start_index;
    FileHeader header {};
    header.magic = FileHeader::kMagic;
    header.version = FileHeader::kVersion;
    header.tx_capacity = tx_capacity;
    return packed_header(header);
}

std::string packed_tx(const Transaction& tx)
{
    std::ostringstream os;
    yyraft::message::pack(os, tx);
    return os.str();
}

std::string packed_sigs(const std::set<signature_t>& sigs)
{
    std::ostringstream os;
    yyraft::message::pack(os, sigs);
    return os.str();
}

// One whole block, laid out exactly the way JournalHelper::add_transaction writes it: BlockHeader
// (magic, sha256 of the packed transaction, crc32 of the packed signatures, body length, signature
// length) then the packed transaction and the packed signature set.
std::string build_block(const Transaction& tx, const std::set<signature_t>& sigs)
{
    const std::string body = packed_tx(tx);
    const std::string signature = packed_sigs(sigs);
    BlockHeader header {
        BlockHeader::kBlockHeaderMagic,
        get_tx_id(tx),
        yyraft::encryption::crc32(signature),
        static_cast<std::uint32_t>(body.size()),
        static_cast<std::uint32_t>(signature.size())
    };
    std::ostringstream header_os;
    yyraft::message::pack(header_os, header);
    return header_os.str() + body + signature;
}

// byte offset inside a file where the blocks start: magic [0,4), version [4,8), tx_capacity [8,12)
constexpr std::size_t kFileHeaderSize = 12;
// magic [0,4), tx_id [4,36), sig_crc [36,40), body_length [40,44), sig_length [44,48)
constexpr std::size_t kBlockHeaderSize = 48;

// big endian u32, the way the on-disk lengths are stored
std::string packed_uint32(std::uint32_t value)
{
    std::ostringstream os;
    yyraft::message::pack(os, value);
    return os.str();
}

// The name a file starting at <index> is published under: the formatter zero pads it, so a test
// that spells one out by hand is only right by accident
std::string journal_name(std::uint64_t index)
{
    return JournalHelper::journal_file_name(index);
}

// A whole journal file: header plus the given blocks, nothing else. The name is where the file
// starts, so <start_index> has to be the index <p> is named after
void write_journal_file(const fs::path& p, std::uint64_t start_index,
                        const std::vector<std::string>& blocks,
                        std::uint32_t tx_capacity = 50)
{
    BOOST_TEST_REQUIRE(p.filename().string() == JournalHelper::journal_file_name(start_index),
        p << " is not named after the index " << start_index);
    std::string data = journal_header(start_index, tx_capacity);
    for (const auto& block : blocks)
        data += block;
    write_file(p, data);
}

FileHeader parse_header(const std::string& raw)
{
    BOOST_TEST_REQUIRE(raw.size() >= kFileHeaderSize, raw.size() << " bytes, too short for a header");
    std::istringstream is(std::string(raw.data(), kFileHeaderSize));
    FileHeader header;
    BOOST_TEST_REQUIRE(yyraft::message::unpack(is, &header));
    return header;
}

// -------------------------------------------------------------------------- ring thread --

// Owns one scheduler and the thread that runs it, and blocks in run() until the driver
// coroutine is done. The coroutine has to end with scheduler->stop(); a deadline turns a
// wedged await into a reported failure instead of a hung test run.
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

// ------------------------------------------------------------- the two entry sequences --

// kIndexNotExist spelled out: what a file answers when it holds no record at all
constexpr std::uint64_t kNoIndex = std::numeric_limits<std::uint64_t>::max();

// the index a file continues at: one above its last record, kIndexNotExist while it holds none
std::uint64_t next_index_of(const JournalFile& file)
{
    const std::uint64_t last = file.last_index();
    return last == JournalFile::kIndexNotExist ? JournalFile::kIndexNotExist : last + 1;
}

// What one create + (optionally) load + append sequence left behind.
struct CreateResult
{
    bool created = false;
    bool loaded = false;
    std::vector<bool> appended;
    std::uint64_t next_index_after = kNoIndex;
    std::size_t tx_count_after = 0;
    std::int64_t size_after = -1;
    bool is_full_after = false;
};

CreateResult create_journal(const fs::path& journal_dir, const std::string& filename,
                            std::uint64_t start_index, std::uint32_t tx_capacity,
                            const std::vector<Transaction>& txs,
                            const std::vector<std::set<signature_t>>& sigs,
                            bool load_first = true)
{
    BOOST_TEST_REQUIRE(txs.size() == sigs.size(), "test bug: one signature set per transaction");
    // create() names the file after the index it begins at, so a caller cannot name it otherwise
    BOOST_TEST_REQUIRE(filename == JournalHelper::journal_file_name(start_index),
        filename << " is not the name a file starting at " << start_index << " is published under");
    CreateResult result;
    ParentFd parent(journal_dir);
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        result.created = (co_await JournalHelper(s).create(parent.get(), start_index, tx_capacity)).ok();
        if (!result.created)
            co_return;

        // create() publishes the header alone, so the records are appended here, through the same
        // load() a reader goes through -- <load_first> only documents that a caller may want the
        // header on disk before anything is appended, which a published file always is
        (void)load_first;
        JournalFile file(s);
        result.loaded = (co_await file.load(parent.get(), filename)).ok();
        if (result.loaded)
        {
            for (std::size_t i = 0; i < txs.size(); ++i)
                result.appended.push_back((co_await file.append(txs[i], sigs[i])).ok());
            result.next_index_after = next_index_of(file);
            result.tx_count_after = file.transaction_count();
            result.is_full_after = file.is_full();
        }
        co_await file.unload();
        co_return;
    });
    // the bytes the sequence left behind, read from the test thread once the ring is done
    std::error_code ec;
    if (result.created && fs::is_regular_file(journal_dir / filename, ec))
        result.size_after = size_of(journal_dir / filename);
    return result;
}

struct LoadResult
{
    bool loaded = false;
    bool counted = false;   // first/last/next_index(), is_full() and transaction_count() read
    ErrCode code = ErrCode::Success;   // why load() refused, when it did
    std::uint64_t first_index = kNoIndex;
    std::uint64_t last_index = kNoIndex;
    std::uint64_t next_index = kNoIndex;
    std::size_t tx_count = 0;
    bool is_full = false;
    bool is_consecutive = false;   // whether the records the file holds are one dense run
    std::int64_t size_after = -1;
};

LoadResult open_and_load(const fs::path& journal_dir, const std::string& filename,
                         bool allow_partial = false)
{
    LoadResult result;
    ParentFd parent(journal_dir);
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        // load() is the whole opening sequence: it takes the descriptor, checks the header and walks
        // the records, so there is no half built handle to set up afterwards and nothing to fail
        // between an open and a load
        JournalFile file(s);
        const Result<void> loaded = co_await file.load(parent.get(), filename, allow_partial);
        result.loaded = loaded.ok();
        result.code = loaded.ok() ? ErrCode::Success : loaded.code();
        if (result.loaded)
        {
            result.counted = true;
            result.first_index = file.first_index();
            result.last_index = file.last_index();
            result.next_index = next_index_of(file);
            result.tx_count = file.transaction_count();
            result.is_full = file.is_full();
            result.is_consecutive = file.is_consecutive();
        }
        co_await file.unload();
        co_return;
    });
    std::error_code ec;
    if (fs::is_regular_file(journal_dir / filename, ec))
        result.size_after = size_of(journal_dir / filename);
    return result;
}

// reads a list of records out of one file, in order, and reports what came back
struct ReadResult
{
    bool loaded = false;
    std::vector<bool> ok;
    std::vector<std::string> tx_bytes;                 // packed form, for byte exact compare
    std::vector<std::size_t> sig_counts;
    bool missing_before = false;    // the index below the file's window is not in the record table
    bool refused_after = false;     // no record at or past the end of the requested range
};

ReadResult read_records(const fs::path& journal_dir, const std::string& filename,
                        std::uint64_t first_index, std::size_t count)
{
    ReadResult result;
    ParentFd parent(journal_dir);
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalFile file(s);
        result.loaded = (co_await file.load(parent.get(), filename)).ok();
        if (!result.loaded)
            co_return;
        // the index right before the stored range is not in the record table at all, and nothing
        // is stored at or past the end of the range
        result.missing_before = file.get_pos(first_index - 1) < 0;
        for (std::size_t i = 0; i < count; ++i)
        {
            const int32_t pos = file.get_pos(first_index + i);
            if (pos < 0)
            {
                result.ok.push_back(false);
                continue;
            }

            Transaction tx;
            std::set<signature_t> sigs;
            const bool ok = (co_await file.get_by_pos(static_cast<std::uint32_t>(pos), &tx, &sigs)).ok();
            result.ok.push_back(ok);
            if (ok)
            {
                result.tx_bytes.push_back(packed_tx(tx));
                result.sig_counts.push_back(sigs.size());
            }
        }
        result.refused_after = file.lower_bound_pos(first_index + count) < 0;
        co_await file.unload();
        co_return;
    });
    return result;
}

} // anonymous namespace

// ======================================================================== file format --
BOOST_AUTO_TEST_SUITE(JournalFileFormatTests)

// The on-disk sizes are computed by packing the structs, so this is a stability check on
// the layout documented at the top of journal.h: widening a field or adding one changes the
// offsets load() scans at, and must be a deliberate decision.
BOOST_AUTO_TEST_CASE(test_header_wire_sizes_and_round_trip)
{
    BOOST_CHECK_EQUAL(yyraft::raft::file_header_wire_length(), kFileHeaderSize);
    BOOST_CHECK_EQUAL(yyraft::raft::block_header_wire_length(), kBlockHeaderSize);

    FileHeader header {};
    header.tx_capacity = 4321;
    const std::string header_bytes = packed_header(header);
    BOOST_CHECK_EQUAL(header_bytes.size(), kFileHeaderSize);
    // big endian: the magic is recognizable with a hex dump
    BOOST_CHECK_EQUAL(static_cast<unsigned char>(header_bytes[0]),
        static_cast<unsigned char>((FileHeader::kMagic >> 24) & 0xffu));
    FileHeader parsed = parse_header(header_bytes);
    BOOST_CHECK_EQUAL(parsed.magic, FileHeader::kMagic);
    BOOST_CHECK_EQUAL(parsed.version, FileHeader::kVersion);
    BOOST_CHECK_EQUAL(parsed.tx_capacity, 4321u);

    const Transaction tx = make_tx(7, 3);
    const std::set<signature_t> sigs = make_sigs(1, 2);
    const std::string body = packed_tx(tx);
    const std::string signature = packed_sigs(sigs);
    BlockHeader block_header {
        BlockHeader::kBlockHeaderMagic, get_tx_id(tx), yyraft::encryption::crc32(signature),
        static_cast<std::uint32_t>(body.size()), static_cast<std::uint32_t>(signature.size())
    };
    std::ostringstream os;
    yyraft::message::pack(os, block_header);
    BOOST_CHECK_EQUAL(os.str().size(), kBlockHeaderSize);
    std::istringstream is(os.str());
    BlockHeader parsed_block;
    BOOST_REQUIRE(yyraft::message::unpack(is, &parsed_block));
    BOOST_CHECK_EQUAL(parsed_block.magic, BlockHeader::kBlockHeaderMagic);
    BOOST_CHECK_EQUAL(hexlify(parsed_block.tx_id), hexlify(block_header.tx_id));
    BOOST_CHECK_EQUAL(parsed_block.body_length, body.size());
    // the signature crc covers the packed signature section alone, so the signatures can be
    // attached (or re-attached) without moving the digest of the body
    BOOST_CHECK_EQUAL(parsed_block.sig_crc, yyraft::encryption::crc32(signature));
    // the transaction id is the digest of the body alone: signatures are attached later and
    // must not move it, or the same transaction would have a different id per follower
    BOOST_CHECK_EQUAL(hexlify(parsed_block.tx_id), hexlify(get_tx_id(tx)));
}

BOOST_AUTO_TEST_SUITE_END()

// =========================================================================== creation ==
BOOST_AUTO_TEST_SUITE(JournalFileCreateTests)

// a created file holds exactly the header, is loadable as empty, and the temporary name it
// was built under is gone
BOOST_AUTO_TEST_CASE(test_create_writes_header_and_publishes_one_file)
{
    CaseDir dir("create_writes_header");
    const fs::path file = dir.journal() / journal_name(10);

    CreateResult result = create_journal(dir.journal(), journal_name(10), 10, 100, {}, {}, false);

    BOOST_CHECK_MESSAGE(result.created, "create() published no file");
    BOOST_CHECK_MESSAGE(result.loaded, "a freshly created file must load as empty");
    // where the file begins is its name: the record table is empty, so nothing in it says 10
    BOOST_CHECK_EQUAL(result.next_index_after, kNoIndex);
    BOOST_CHECK_EQUAL(result.size_after, static_cast<int64_t>(kFileHeaderSize));
    BOOST_CHECK(!result.is_full_after);

    BOOST_REQUIRE(fs::is_regular_file(file));
    const std::string raw = read_file(file);
    BOOST_CHECK_EQUAL(raw.size(), kFileHeaderSize);
    const FileHeader header = parse_header(raw);
    BOOST_CHECK_EQUAL(header.magic, FileHeader::kMagic);
    BOOST_CHECK_EQUAL(header.version, FileHeader::kVersion);
    // the capacity the file was created for, and nothing about where it starts
    BOOST_CHECK_EQUAL(header.tx_capacity, 100u);

    // nothing else may be lying around: neither the .<timestamp>.tmp name it was written
    // under, nor a second published file
    BOOST_CHECK_MESSAGE(list_entries(dir.journal()) == std::vector<std::string> { journal_name(10) },
        "unexpected files after create: [" << join(list_entries(dir.journal())) << "]");
}

BOOST_AUTO_TEST_CASE(test_create_refuses_an_existing_name)
{
    CaseDir dir("create_refuses_existing");
    const fs::path file = dir.journal() / journal_name(5);

    BOOST_CHECK(create_journal(dir.journal(), journal_name(5), 5, 10, {}, {}, false).created);
    const std::string original = read_file(file);

    // a second create at the same name, asking for a different capacity: the existing file is the
    // one that is authoritative, it must not be touched
    CreateResult again = create_journal(dir.journal(), journal_name(5), 5, 7, {}, {}, false);

    BOOST_CHECK_MESSAGE(!again.created, "create() replaced an existing journal file");
    BOOST_CHECK_EQUAL(read_file(file), original);
    BOOST_CHECK_MESSAGE(list_entries(dir.journal()) == std::vector<std::string> { journal_name(5) },
        "a refused create left files behind: [" << join(list_entries(dir.journal())) << "]");
}

// a parent directory that cannot be written into has to fail the create without publishing
// anything: no new file, and no temporary left to be mistaken for a journal
BOOST_AUTO_TEST_CASE(test_create_fails_without_write_permission)
{
    if (::geteuid() == 0)
    {
        BOOST_TEST_MESSAGE("skipped: running as root, permission bits are not enforced");
        return;
    }
    CaseDir dir("create_without_permission");
    BOOST_REQUIRE_EQUAL(::chmod(dir.journal().c_str(), S_IRUSR | S_IXUSR), 0);

    CreateResult result = create_journal(dir.journal(), journal_name(30), 30, 10, {}, {}, false);

    BOOST_CHECK_MESSAGE(!result.created, "create() succeeded in a read-only directory");
    BOOST_CHECK(list_entries(dir.journal()).empty());
    // CaseDir restores the permissions before removing the tree
}

BOOST_AUTO_TEST_SUITE_END()

// =========================================================================== opening ==
BOOST_AUTO_TEST_SUITE(JournalFileOpenTests)

// load() reads the header first and refuses the file when it does not mean what this build writes;
// bytes after it are the scan's business, and a file that is merely junk behind a good header shows
// up in JournalFileCorruptionTests instead
BOOST_AUTO_TEST_CASE(test_open_refuses_what_it_cannot_trust)
{
    struct Variant
    {
        const char* name;
        std::function<void(const fs::path&, std::uint64_t)> prepare;   // (file, start index)
    };
    const std::vector<Variant> variants {
        { "no such file", [](const fs::path&, std::uint64_t) {
            // nothing created at all
        }},
        { "empty file", [](const fs::path& file, std::uint64_t) {
            write_file(file, "");
        }},
        { "header cut short", [](const fs::path& file, std::uint64_t start) {
            write_file(file, journal_header(start, 10).substr(0, 5));
        }},
        { "wrong magic", [](const fs::path& file, std::uint64_t start) {
            write_file(file, journal_header(start, 10));
            patch_file(file, 0, "xxxx");
        }},
        // create() asserts that it never writes a zero capacity header, so a file that
        // carries one was not written by this build: take it as a broken header, not as a file
        // that happens to be full from the start
        { "zero transaction capacity", [](const fs::path& file, std::uint64_t start) {
            write_file(file, journal_header(start, 0));
        }},
        { "header of another file's shape", [](const fs::path& file, std::uint64_t start) {
            write_file(file, std::string(kFileHeaderSize, '\x7f') + journal_header(start, 10));
        }},
    };

    for (std::size_t i = 0; i < variants.size(); ++i)
    {
        BOOST_TEST_CONTEXT(variants[i].name)
        {
            CaseDir dir("open_refuses_" + std::to_string(i));
            const std::uint64_t start = 40;
            const fs::path file = dir.journal() / journal_name(start);
            variants[i].prepare(file, start);

            LoadResult result = open_and_load(dir.journal(), file.filename().string());

            BOOST_CHECK_MESSAGE(!result.loaded, "load() accepted a file whose header it cannot trust");
        }
    }
}

// the capacity check is "== 0", not "small": a file that holds a single transaction is a legal
// one, and it has to keep loading like any other
BOOST_AUTO_TEST_CASE(test_open_accepts_a_single_transaction_capacity)
{
    CaseDir dir("open_capacity_one");
    const std::uint64_t start = 43;
    const fs::path file = dir.journal() / journal_name(start);
    write_file(file, journal_header(start, 1));

    LoadResult result = open_and_load(dir.journal(), file.filename().string());

    BOOST_CHECK_MESSAGE(result.loaded, "a header claiming room for one transaction does not load");
    BOOST_CHECK_EQUAL(result.tx_count, 0u);
    BOOST_CHECK(!result.is_full);
}

// A handle owns its own descriptor, so the old "a second open would overwrite _fd and _header and
// drop the descriptor still in use" hazard is gone by construction: two handles on the same file
// are independent, and unloading one leaves the other usable. That is the property worth pinning.
BOOST_AUTO_TEST_CASE(test_opens_are_independent_handles)
{
    CaseDir dir("open_twice");
    BOOST_CHECK(create_journal(dir.journal(), journal_name(41), 41, 10, {}, {}, false).created);

    bool first = false;
    bool second = false;
    std::size_t first_count = 9;
    std::size_t second_count = 9;
    bool first_still_usable = false;
    ParentFd parent(dir.journal());
    // counted after the parent handle exists, so the baseline is what the two handles add to
    const std::size_t before = open_fd_count();
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalFile a(s);
        first = (co_await a.load(parent.get(), journal_name(41))).ok();
        if (!first)
            co_return;

        JournalFile b(s);
        second = (co_await b.load(parent.get(), journal_name(41))).ok();
        if (!second)
        {
            co_await a.unload();
            co_return;
        }
        // both handles read the same empty file, and each counts it from its own descriptor
        first_count = a.transaction_count();
        second_count = b.transaction_count();
        // the second handle has its own descriptor: unloading it must not disturb the first
        co_await b.unload();
        first_still_usable = a.is_loaded() &&
            (co_await a.append(make_tx(41, 41), make_sigs(41, 1))).ok();
        co_await a.unload();
        co_return;
    });

    BOOST_CHECK(first);
    BOOST_CHECK(second);
    BOOST_CHECK_EQUAL(first_count, 0u);
    BOOST_CHECK_EQUAL(second_count, 0u);
    BOOST_CHECK_MESSAGE(first_still_usable, "unloading one handle made the other unusable");
    BOOST_CHECK_MESSAGE(open_fd_count() <= before,
        "two handles and their unloads left " << (open_fd_count() - before) << " descriptors behind");
}

// the refused opens above all opened the file before noticing it was unusable: those
// descriptors have to be back
BOOST_AUTO_TEST_CASE(test_failed_opens_do_not_leak_descriptors)
{
    CaseDir dir("open_fd_leak");
    const std::size_t before = open_fd_count();
    for (std::size_t i = 0; i < 5; ++i)
    {
        const std::string name = journal_name(50 + i);
        write_file(dir.journal() / name, journal_header(50 + i, 4).substr(0, 3));   // truncated
        open_and_load(dir.journal(), name);
    }
    const std::size_t after = open_fd_count();

    BOOST_CHECK_MESSAGE(after <= before,
        "5 refused opens left " << (after - before) << " descriptors open");

    // and the descriptor table is still usable afterwards
    BOOST_CHECK(create_journal(dir.journal(), journal_name(60), 60, 4, {}, {}, false).created);
}

// unload() gives the descriptor up before it waits for the close to come back, and a second one
// finds nothing left to close. The handle is deliberately kept alive past the ring run so that
// its destructor really does run afterwards: the descriptors taken in between stand in for
// "somebody else's fd" -- if the destructor still believed it owned a number, the lowest free
// one is exactly what it would hit.
BOOST_AUTO_TEST_CASE(test_close_leaves_nothing_for_the_destructor)
{
    CaseDir dir("close_once");
    const fs::path path = dir.journal() / journal_name(61);
    BOOST_REQUIRE(create_journal(dir.journal(), journal_name(61), 61, 10, {}, {}, false).created);

    std::unique_ptr<JournalFile> file;
    bool loaded = false;
    bool loaded_after_close = true;
    ParentFd parent(dir.journal());
    const std::size_t before = open_fd_count();
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        file = std::make_unique<JournalFile>(s);
        loaded = (co_await file->load(parent.get(), journal_name(61))).ok();
        if (!loaded)
            co_return;
        co_await file->unload();
        loaded_after_close = file->is_loaded();
        // idempotent: no stale descriptor number behind the state that was already dropped
        co_await file->unload();
        co_return;
    });

    BOOST_CHECK_MESSAGE(loaded, "load() refused a file this test just created");
    BOOST_CHECK_MESSAGE(!loaded_after_close, "unload() left the file reporting itself as loaded");

    std::vector<int> taken;
    for (int i = 0; i < 4; ++i)
        taken.push_back(::open(path.c_str(), O_RDONLY));
    file.reset();
    for (int fd : taken)
    {
        if (fd < 0)
            continue;
        struct stat st {};
        BOOST_CHECK_MESSAGE(::fstat(fd, &st) == 0,
            "the destructor closed descriptor " << fd << ", which close() had already given up");
        ::close(fd);
    }
    BOOST_CHECK_MESSAGE(open_fd_count() <= before,
        "a closed file and its destructor left " << (open_fd_count() - before) << " descriptors behind");
}

BOOST_AUTO_TEST_SUITE_END()

// ================================================================== write and read back --
BOOST_AUTO_TEST_SUITE(JournalFileAppendLoadTests)

// what append() writes has to be what load() accepts, and the two have to agree on where the
// next transaction goes. the file is also reopened from scratch in between, so the offsets
// are proven to come off the disk and not out of the writer's own bookkeeping.
BOOST_AUTO_TEST_CASE(test_append_then_reload_sees_the_same_window)
{
    CaseDir dir("append_reload_window");
    const std::string name = journal_name(20);
    const std::vector<Transaction> txs { make_tx(20, 1), make_tx(21, 2), make_tx(22, 3) };
    const std::vector<std::set<signature_t>> sigs {
        make_sigs(1, 0), make_sigs(2, 1), make_sigs(3, 2) };

    CreateResult created = create_journal(dir.journal(), name, 20, 100, txs, sigs);
    BOOST_REQUIRE(created.created);
    BOOST_REQUIRE(created.loaded);
    BOOST_TEST_REQUIRE(created.appended.size() == 3u);
    for (std::size_t i = 0; i < created.appended.size(); ++i)
        BOOST_CHECK_MESSAGE(created.appended[i], "append of index " << (20 + i) << " failed");
    BOOST_CHECK_EQUAL(created.next_index_after, 23u);
    BOOST_CHECK(!created.is_full_after);

    const std::int64_t written_size = size_of(dir.journal() / name);
    BOOST_CHECK_GT(written_size, static_cast<std::int64_t>(kFileHeaderSize));

    LoadResult reloaded = open_and_load(dir.journal(), name);
    BOOST_CHECK_MESSAGE(reloaded.loaded, "a journal written by append() cannot be loaded back");
    BOOST_CHECK_EQUAL(reloaded.next_index, 23u);
    BOOST_CHECK_MESSAGE(reloaded.is_consecutive,
        "a file written one record after another reports itself discontinuous");
    BOOST_CHECK_EQUAL(reloaded.size_after, written_size);

    // continuing the same file. An index that does not follow the last record is refused rather
    // than aborting the process, which is what lets this case ask the question in process
    bool loaded = false;
    bool appended_after_reload = false;
    std::uint64_t next_index_at_end = 0;
    ParentFd parent(dir.journal());
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalFile file(s);
        loaded = (co_await file.load(parent.get(), name)).ok();
        if (loaded)
        {
            appended_after_reload = (co_await file.append(make_tx(23, 5), make_sigs(5, 1))).ok();
            next_index_at_end = next_index_of(file);
            co_await file.unload();
        }
        co_return;
    });

    BOOST_CHECK(loaded);
    BOOST_CHECK_MESSAGE(appended_after_reload, "append() onto a reloaded journal failed");
    BOOST_CHECK_EQUAL(next_index_at_end, 24u);

    // ...and the four records survive another restart
    LoadResult again = open_and_load(dir.journal(), name);
    BOOST_CHECK(again.loaded);
    BOOST_CHECK_EQUAL(again.next_index, 24u);
}

// tx_capacity is read off the header and is what tells the manager to rotate; is_full() is
// the only thing it can ask the file
BOOST_AUTO_TEST_CASE(test_is_full_follows_the_capacity)
{
    CaseDir dir("is_full_capacity");
    const std::vector<Transaction> one { make_tx(100, 1) };
    const std::vector<std::set<signature_t>> one_sig { make_sigs(1, 1) };
    const std::vector<Transaction> two { make_tx(100, 1), make_tx(101, 2) };
    const std::vector<std::set<signature_t>> two_sig { make_sigs(1, 1), make_sigs(2, 1) };

    CreateResult first = create_journal(dir.journal(), journal_name(100), 100, 2, one, one_sig);
    BOOST_REQUIRE(first.loaded);
    BOOST_CHECK_EQUAL(first.next_index_after, 101u);
    BOOST_CHECK_MESSAGE(!first.is_full_after, "a file with 1 of 2 slots used reports itself full");

    CreateResult second = create_journal(dir.journal(), journal_name(100), 100, 2, {}, {}, false);
    BOOST_CHECK_MESSAGE(!second.created, "the first file was not really published under that name");

    CaseDir dir2("is_full_capacity_two");
    CreateResult filled = create_journal(dir2.journal(), journal_name(100), 100, 2, two, two_sig);
    BOOST_REQUIRE(filled.created);
    BOOST_TEST_REQUIRE(filled.appended.size() == 2u);
    BOOST_CHECK(filled.appended[0]);
    BOOST_CHECK(filled.appended[1]);
    BOOST_CHECK_EQUAL(filled.next_index_after, 102u);
    BOOST_CHECK_MESSAGE(filled.is_full_after, "2 of 2 slots used and is_full() says otherwise");

    // and after a reload the file still knows it is full, which is what stops the manager
    // from appending a third transaction into it
    LoadResult reloaded = open_and_load(dir2.journal(), journal_name(100));
    BOOST_CHECK(reloaded.loaded);
    BOOST_CHECK(reloaded.is_full);
    BOOST_CHECK_EQUAL(reloaded.next_index, 102u);
}

// load() may run again over the same file once the handle has given its descriptor back (the
// manager can hand a file away and re-scan it): the scan has to be repeatable and land on the same
// window
BOOST_AUTO_TEST_CASE(test_load_is_repeatable)
{
    CaseDir dir("load_repeatable");
    const std::string name = journal_name(110);
    const std::vector<Transaction> txs { make_tx(110, 1), make_tx(111, 2) };
    const std::vector<std::set<signature_t>> sigs { make_sigs(1, 1), make_sigs(2, 3) };
    BOOST_REQUIRE(create_journal(dir.journal(), name, 110, 50, txs, sigs).loaded);

    bool first_load = false;
    bool second_load = false;
    std::uint64_t next_after_first = 0;
    std::uint64_t next_after_second = 0;
    std::size_t count_after_second = 0;
    ParentFd parent(dir.journal());
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalFile file(s);
        first_load = (co_await file.load(parent.get(), name)).ok();
        next_after_first = next_index_of(file);
        co_await file.unload();

        second_load = (co_await file.load(parent.get(), name)).ok();
        next_after_second = next_index_of(file);
        count_after_second = file.transaction_count();
        co_await file.unload();
        co_return;
    });

    BOOST_CHECK(first_load);
    BOOST_CHECK_MESSAGE(second_load, "a second load() refused a file the first one accepted");
    BOOST_CHECK_EQUAL(next_after_first, 112u);
    BOOST_CHECK_EQUAL(next_after_second, next_after_first);
    BOOST_CHECK_EQUAL(count_after_second, 2u);
}

// transaction_count() is the offset table seen from another side: the same table last_index()
// counts forward from, and the one is_full() measures against the capacity. A file that holds
// only its header counts zero, a record moves both the count and the window by one, and a
// reload counts the records on disk rather than trusting what the writer remembered.
BOOST_AUTO_TEST_CASE(test_transaction_count_matches_the_records)
{
    // nothing but a header: zero records, so no record names the index the file would continue at
    CaseDir empty_dir("tx_count_empty");
    const CreateResult empty = create_journal(empty_dir.journal(), journal_name(120), 120, 8, {}, {});
    BOOST_REQUIRE(empty.created);
    BOOST_REQUIRE(empty.loaded);
    BOOST_CHECK_EQUAL(empty.tx_count_after, 0u);
    BOOST_CHECK_EQUAL(empty.next_index_after, kNoIndex);

    CaseDir dir("tx_count_records");
    const std::string name = journal_name(120);
    const std::vector<Transaction> txs { make_tx(120, 1), make_tx(121, 2), make_tx(122, 3) };
    const std::vector<std::set<signature_t>> sigs { make_sigs(1, 0), make_sigs(2, 1), make_sigs(3, 2) };

    const CreateResult created = create_journal(dir.journal(), name, 120, 8, txs, sigs);
    BOOST_REQUIRE(created.loaded);
    BOOST_CHECK_EQUAL(created.tx_count_after, 3u);
    BOOST_CHECK_EQUAL(created.next_index_after, 123u);

    const LoadResult reloaded = open_and_load(dir.journal(), name);
    BOOST_REQUIRE(reloaded.loaded);
    BOOST_CHECK_EQUAL(reloaded.tx_count, 3u);
    // for a file written record after record the span and the count agree -- which is what
    // is_consecutive() reports. A sparse file would cover more indices than it holds records
    BOOST_CHECK(reloaded.is_consecutive);
    BOOST_CHECK_EQUAL(reloaded.next_index, 120u + reloaded.tx_count);
    BOOST_CHECK_MESSAGE(!reloaded.is_full, "3 of 8 slots used and is_full() says otherwise");

    // append() keeps the two in step, on a handle that scans the file on disk
    bool loaded = false;
    bool appended = false;
    std::size_t count_after_append = 0;
    std::uint64_t next_index_after_append = 0;
    ParentFd parent(dir.journal());
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalFile file(s);
        loaded = (co_await file.load(parent.get(), name)).ok();
        if (loaded)
        {
            appended = (co_await file.append(make_tx(123, 4), make_sigs(4, 1))).ok();
            count_after_append = file.transaction_count();
            next_index_after_append = next_index_of(file);
            co_await file.unload();
        }
        co_return;
    });

    BOOST_CHECK(loaded);
    BOOST_CHECK_MESSAGE(appended, "append() onto the reloaded file failed");
    BOOST_CHECK_EQUAL(count_after_append, 4u);
    BOOST_CHECK_EQUAL(next_index_after_append, 124u);
}

// A file whose records skip ahead is a legal file: the format promises increasing indices, not a
// dense run, and is_consecutive() is what a caller that reads the log as "every index from here on"
// asks after loading it. What a gap must still do is read back as a miss, not as its neighbour.
BOOST_AUTO_TEST_CASE(test_load_accepts_a_gap_and_reports_it)
{
    CaseDir dir("gap_in_one_file");
    const std::uint64_t start = 60;
    const std::string name = journal_name(60);
    write_journal_file(dir.journal() / name, start,
        { build_block(make_tx(start, 1), make_sigs(1, 1)),
          build_block(make_tx(start + 2, 2), make_sigs(2, 2)) });

    const LoadResult loaded = open_and_load(dir.journal(), name);
    BOOST_REQUIRE_MESSAGE(loaded.loaded, "load() refused a file that only skips an index");
    BOOST_CHECK_EQUAL(loaded.tx_count, 2u);
    // the span is three indices wide and holds two records, which is the gap
    BOOST_CHECK_EQUAL(loaded.next_index, start + 3);
    BOOST_CHECK_MESSAGE(!loaded.is_consecutive, "a file with a gap reports itself continuous");

    bool missed = false;
    bool read_above = false;
    std::uint64_t index_above = 0;
    ParentFd parent(dir.journal());
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalFile file(s);
        if ((co_await file.load(parent.get(), name)).ok())
        {
            // the gap is no position in the table, and the record above it is
            missed = file.get_pos(start + 1) < 0;
            const int32_t pos = file.get_pos(start + 2);
            Transaction tx;
            std::set<signature_t> sigs;
            read_above = pos >= 0 &&
                (co_await file.get_by_pos(static_cast<std::uint32_t>(pos), &tx, &sigs)).ok();
            index_above = read_above ? tx.index : 0;
            co_await file.unload();
        }
        co_return;
    });

    BOOST_CHECK_MESSAGE(missed, "get_pos() answered for an index the file does not store");
    BOOST_CHECK_MESSAGE(read_above, "get_by_pos() missed the record above the gap");
    BOOST_CHECK_EQUAL(index_above, start + 2);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================ corruption --
BOOST_AUTO_TEST_SUITE(JournalFileCorruptionTests)

// every way a block can stop meaning what its header says, and load() has to say no rather
// than hand back a window that is not there
BOOST_AUTO_TEST_CASE(test_load_rejects_damaged_records)
{
    const std::uint64_t start = 30;
    const Transaction tx0 = make_tx(start, 1);
    const Transaction tx1 = make_tx(start + 1, 2);
    const std::set<signature_t> sigs0 = make_sigs(1, 1);
    const std::set<signature_t> sigs1 = make_sigs(2, 2);
    const std::string block0 = build_block(tx0, sigs0);
    const std::string block1 = build_block(tx1, sigs1);

    struct Variant
    {
        const char* name;
        std::function<void(const fs::path&)> corrupt;
    };
    const std::vector<Variant> variants {
        // the block magic is the only thing standing between a record and leftover bytes
        { "block magic", [&](const fs::path& f) { patch_file(f, kFileHeaderSize, "xxxx"); }},
        { "recorded tx id", [&](const fs::path& f) { patch_file(f, kFileHeaderSize + 8, "\x2a"); }},
        // the body still parses, only the digest of it no longer matches
        { "transaction body", [&](const fs::path& f) {
            patch_file(f, kFileHeaderSize + kBlockHeaderSize + 3, "\x2a");
        }},
        // a gap is a legal log now (see test_load_accepts_a_gap_and_reports_it), but two records
        // cannot share one index or step backwards: the offset table would no longer be sorted by
        // index, and "which record is at index N" would stop having one answer
        { "index goes backwards", [&](const fs::path& f) {
            write_journal_file(f, start, { build_block(tx1, sigs0), build_block(tx0, sigs1) });
        }},
        { "garbage after the last record", [&](const fs::path& f) { append_to_file(f, "not a block"); }},
        { "record cut in the middle", [&](const fs::path& f) {
            truncate_file(f, kFileHeaderSize + block0.size() + 7);
        }},
        { "signature block cut short", [&](const fs::path& f) {
            truncate_file(f, kFileHeaderSize + block0.size() + kBlockHeaderSize
                + packed_tx(tx1).size() + 2);
        }},
    };

    for (std::size_t i = 0; i < variants.size(); ++i)
    {
        BOOST_TEST_CONTEXT(variants[i].name)
        {
            CaseDir dir("corrupt_" + std::to_string(i));
            const fs::path file = dir.journal() / journal_name(start);
            write_journal_file(file, start, { block0, block1 });
            variants[i].corrupt(file);

            LoadResult result = open_and_load(dir.journal(), file.filename().string());

            BOOST_CHECK_MESSAGE(!result.loaded, "load() accepted damaged journal data");
            BOOST_CHECK_EQUAL(result.size_after, size_of(file));   // refusing must not rewrite
        }
    }
}

// a torn tail is the one corruption a journal is allowed to lose, and only the tail: the
// strict scan has to reject it, the recovery scan has to cut it away and leave a file that
// can be appended to again
BOOST_AUTO_TEST_CASE(test_partial_load_recovers_a_torn_tail)
{
    const std::uint64_t start = 200;
    const Transaction tx0 = make_tx(start, 1);
    const Transaction tx1 = make_tx(start + 1, 2);
    const Transaction tx2 = make_tx(start + 2, 3);
    const std::string block0 = build_block(tx0, make_sigs(1, 1));
    const std::string block1 = build_block(tx1, make_sigs(2, 1));
    const std::string block2 = build_block(tx2, make_sigs(3, 1));
    const std::int64_t intact_size = kFileHeaderSize + block0.size() + block1.size();

    const std::string torn = block2.substr(0, block2.size() / 2);

    CaseDir dir("partial_torn_tail");
    const fs::path file = dir.journal() / journal_name(start);
    write_journal_file(file, start, { block0, block1 });
    append_to_file(file, torn);
    const std::int64_t damaged_size = size_of(file);
    BOOST_REQUIRE_GT(damaged_size, intact_size);

    // default: a half record is damage, and nothing on disk gets touched
    LoadResult strict = open_and_load(dir.journal(), file.filename().string(), false);
    BOOST_CHECK_MESSAGE(!strict.loaded, "load() silently accepted a half written record");
    BOOST_CHECK_EQUAL(size_of(file), damaged_size);

    // recovery mode: the two complete records are kept, the torn one is removed physically
    // (leaving it past the end would make the next load() read it as a block header)
    bool loaded = false;
    bool appended = false;
    std::uint64_t next_index_after_load = 0;
    std::size_t tx_count_after_load = 0;
    std::int64_t size_after_load = -1;
    std::uint64_t next_index_after_append = 0;
    ParentFd parent(dir.journal());
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalFile file_to_load(s);
        loaded = (co_await file_to_load.load(parent.get(), file.filename().string(), true)).ok();
        if (loaded)
        {
            next_index_after_load = next_index_of(file_to_load);
            tx_count_after_load = file_to_load.transaction_count();
            // load() cut the torn tail away before it returned, so what is left is the records
            size_after_load = size_quiet(file);
            appended = (co_await file_to_load.append(tx2, make_sigs(3, 1))).ok();
            next_index_after_append = next_index_of(file_to_load);
            co_await file_to_load.unload();
        }
        co_return;
    });

    BOOST_CHECK_MESSAGE(loaded, "load(allow_partial) refused a file with one complete record torn");
    BOOST_CHECK_EQUAL(next_index_after_load, start + 2);
    // the half written record was never accepted, so the file's own count does not include it
    BOOST_CHECK_EQUAL(tx_count_after_load, 2u);
    BOOST_CHECK_MESSAGE(size_after_load == intact_size,
        "the torn tail was not truncated away: file is " << size_after_load << " bytes");
    BOOST_CHECK_MESSAGE(appended, "a journal could not be continued after recovering its tail");
    BOOST_CHECK_EQUAL(next_index_after_append, start + 3);
    // the record that was torn, rewritten whole, lands exactly where the truncation cut the
    // file off: anything left of the tail would sit behind it as garbage
    BOOST_CHECK_EQUAL(size_of(file), intact_size + static_cast<std::int64_t>(block2.size()));

    // the recovered file, read by a fresh process, has all three records and no leftovers;
    // a strict load() passing is itself the proof, since it compares the scanned length
    // against the file size
    LoadResult reloaded = open_and_load(dir.journal(), file.filename().string(), false);
    BOOST_CHECK(reloaded.loaded);
    BOOST_CHECK_EQUAL(reloaded.next_index, start + 3);
    BOOST_CHECK_EQUAL(reloaded.size_after, intact_size + static_cast<std::int64_t>(block2.size()));
}

// the length fields carry no checksum of their own (journal.cpp marks the missing check with
// a TODO): a record that claims more body than there is cannot be told apart from a torn
// tail, so recovery drops it and everything behind it. pinned here so that adding a crc, or
// not, is a deliberate choice with a visible consequence.
BOOST_AUTO_TEST_CASE(test_a_lying_body_length_looks_like_a_torn_tail)
{
    const std::uint64_t start = 300;
    const Transaction tx0 = make_tx(start, 1);
    const std::string block0 = build_block(tx0, make_sigs(1, 1));

    CaseDir dir("lying_body_length");
    const fs::path file = dir.journal() / journal_name(start);
    write_journal_file(file, start, { block0 });
    // body_length lives at [40,44) of the block header, big endian: claim 8 bytes more
    const std::size_t body_length_offset = kFileHeaderSize + 40;
    patch_file(file, body_length_offset, packed_uint32(packed_tx(tx0).size() + 8));

    LoadResult strict = open_and_load(dir.journal(), file.filename().string(), false);
    BOOST_CHECK_MESSAGE(!strict.loaded, "a record longer than the file was not rejected");

    LoadResult partial = open_and_load(dir.journal(), file.filename().string(), true);
    BOOST_CHECK_MESSAGE(partial.loaded,
        "recovery treated a lying length as something worse than a torn tail");
    BOOST_CHECK_EQUAL(partial.tx_count, 0u);   // the record was dropped, not half kept
    BOOST_CHECK_EQUAL(size_of(file), static_cast<std::int64_t>(kFileHeaderSize));
}

BOOST_AUTO_TEST_SUITE_END()

// ==================================================================== reading records ==
BOOST_AUTO_TEST_SUITE(JournalFileReadTests)

// what append() put in is what get_by_pos() gives back, byte for byte, together with the
// signatures stored beside it; the index below the window is no position, and nothing is stored at
// or past the end of the range
BOOST_AUTO_TEST_CASE(test_get_returns_what_was_appended)
{
    CaseDir dir("get_round_trip");
    const std::vector<Transaction> txs { make_tx(20, 1), make_tx(21, 2), make_tx(22, 3) };
    const std::vector<std::set<signature_t>> sigs {
        make_sigs(1, 0), make_sigs(2, 1), make_sigs(3, 3) };

    CreateResult created = create_journal(dir.journal(), journal_name(20), 20, 100, txs, sigs);
    BOOST_REQUIRE(created.created);
    BOOST_REQUIRE(created.loaded);
    BOOST_TEST_REQUIRE(created.appended.size() == 3u);
    for (std::size_t i = 0; i < created.appended.size(); ++i)
        BOOST_REQUIRE_MESSAGE(created.appended[i], "append of index " << (20 + i) << " failed");

    ReadResult read = read_records(dir.journal(), journal_name(20), 20, 3);
    BOOST_REQUIRE_MESSAGE(read.loaded, "the file append() wrote could not be loaded back");
    BOOST_TEST_REQUIRE(read.ok.size() == 3u);
    for (std::size_t i = 0; i < 3; ++i)
    {
        BOOST_TEST_CONTEXT("index " << (20 + i))
        {
            BOOST_CHECK_MESSAGE(read.ok[i], "get_by_pos() refused a record append() accepted");
            if (i < read.tx_bytes.size())
            {
                BOOST_CHECK_EQUAL(read.tx_bytes[i], packed_tx(txs[i]));
                BOOST_CHECK_EQUAL(read.sig_counts[i], sigs[i].size());
            }
        }
    }
    BOOST_CHECK_MESSAGE(read.missing_before, "get_pos() answered an index below the file's window");
    BOOST_CHECK_MESSAGE(read.refused_after, "a record was found past the last one the file holds");
}

// a record can stop being trustworthy after load() ever looked at it: a bit flip on the
// device, or an external writer touching the file under a running node. get_by_pos() therefore
// re-verifies against the header the scan accepted, and one unreadable record must not make
// the records beside it unreadable.
BOOST_AUTO_TEST_CASE(test_get_re_verifies_after_the_scan)
{
    const std::uint64_t start = 40;
    const Transaction tx0 = make_tx(start, 1);
    const Transaction tx1 = make_tx(start + 1, 2);
    const std::set<signature_t> sigs = make_sigs(1, 1);
    const std::string block0 = build_block(tx0, sigs);
    const std::string block1 = build_block(tx1, sigs);

    CaseDir dir("get_reverify");
    const fs::path file = dir.journal() / journal_name(start);
    write_journal_file(file, start, { block0, block1 });

    bool loaded = false;
    bool read_before_tampering = false;
    bool digest_flip_refused = false;
    bool neighbour_still_readable = false;
    std::string neighbour_bytes;

    ParentFd parent(dir.journal());
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalFile journal(s);
        loaded = (co_await journal.load(parent.get(), file.filename().string())).ok();
        if (!loaded)
            co_return;

        {
            Transaction tx;
            std::set<signature_t> stored_sigs;
            read_before_tampering = (co_await journal.get_by_pos(0, &tx, &stored_sigs)).ok();
        }

        // one byte inside record 0's body: every length still adds up, so only the digest
        // recorded in its header can catch it
        patch_file_quiet(file, kFileHeaderSize + kBlockHeaderSize + 3, "\x2a");
        {
            Transaction tx;
            std::set<signature_t> stored_sigs;
            digest_flip_refused = !(co_await journal.get_by_pos(0, &tx, &stored_sigs)).ok();
        }

        // one bad record must not take the whole file down
        {
            Transaction tx;
            std::set<signature_t> stored_sigs;
            neighbour_still_readable = (co_await journal.get_by_pos(1, &tx, &stored_sigs)).ok();
            neighbour_bytes = packed_tx(tx);
        }

        co_await journal.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "the untampered fixture did not load, so nothing was tested");
    BOOST_CHECK_MESSAGE(read_before_tampering, "get_by_pos() refused a record the scan had accepted");
    BOOST_CHECK_MESSAGE(digest_flip_refused,
        "get_by_pos() handed back a body that no longer matches its recorded digest");
    BOOST_CHECK_MESSAGE(neighbour_still_readable, "a damaged record made its neighbour unreadable");
    BOOST_CHECK_EQUAL(neighbour_bytes, packed_tx(tx1));
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------- JournalFileSet as one log --

// One directory per case, holding the journal directory the set owns
class SetCase
{
public:
    explicit SetCase(const std::string& name)
        : _root(ut_root() / name)
    {
        std::error_code ec;
        fs::remove_all(_root, ec);
        ec.clear();
        fs::create_directories(journal(), ec);
        BOOST_REQUIRE_MESSAGE(!ec, "create " << journal() << " failed: " << ec.message());
    }

    ~SetCase()
    {
        std::error_code ec;
        fs::remove_all(_root, ec);
    }

    SetCase(const SetCase&) = delete;
    SetCase& operator=(const SetCase&) = delete;

    fs::path root() const { return _root; }
    fs::path journal() const { return _root / "journal"; }

private:
    fs::path _root;
};

// The descriptor such a set owns: opened here, on the test thread, and only ever used as the dirfd of
// an io_uring operation (same reasoning as ParentFd above)
std::unique_ptr<int> journal_dir_fd(const fs::path& dir)
{
    const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY);
    BOOST_REQUIRE_MESSAGE(fd >= 0, "open " << dir << " failed: " << ::strerror(errno));
    return std::make_unique<int>(fd);
}

// append [first, last) to a set that is loaded and empty, one signature set each: what a record read
// back through the cursor is compared against
yyasio::Task<bool> fill_set(JournalSet* set, std::uint64_t first, std::uint64_t last)
{
    for (std::uint64_t i = first; i < last; ++i)
    {
        if (!(co_await set->append(make_tx(i, i), make_sigs(i, 1))).ok())
            co_return false;
    }
    co_return true;
}

// the index a set continues at: one above its last record, which for a set that holds no file is
// the base index it was loaded with plus one
std::uint64_t next_index_of(const JournalSet& set)
{
    const std::uint64_t last = set.last_index();
    return last == JournalFile::kIndexNotExist ? kNoIndex : last + 1;
}

// one transaction, read back through the cursor the set hands out for its index
yyasio::Task<bool> reads_index(JournalSet* set, std::uint64_t index)
{
    auto iter = set->find(index);
    if (iter == set->end())
        co_return false;

    Transaction stored;
    std::set<signature_t> stored_sigs;
    co_await iter.get(&stored, &stored_sigs);
    co_return stored.index == index;
}

// every index in [first, last) reads back, and the one past it is not stored at all
yyasio::Task<bool> reads_range(JournalSet* set, std::uint64_t first, std::uint64_t last)
{
    for (std::uint64_t i = first; i < last; ++i)
    {
        if (!co_await reads_index(set, i))
            co_return false;
    }
    co_return set->find(last) == set->end();
}

// A transaction whose payload spells its own index out: a record read back can then be checked
// against the bytes it was written with, not only against the number the cursor reports
Transaction make_tx_with_body(std::uint64_t index)
{
    Transaction tx;
    tx.index = index;
    yyraft::message::UserOp op;
    op.nonce = static_cast<std::uint32_t>(index);
    op.expire_index = index + 100;
    op.encoded = std::to_string(index);
    tx.operations.emplace_back(op);
    return tx;
}

// One batch ready to hand to append_batch(). The entries point into the vectors this object owns,
// so a batch must not be copied, moved, or outlive the records it was built from
class TxBatch
{
public:
    explicit TxBatch(const std::vector<std::uint64_t>& indices)
    {
        _txs.reserve(indices.size());
        _sigs.reserve(indices.size());
        for (const std::uint64_t index : indices)
        {
            _txs.push_back(make_tx_with_body(index));
            // one signature each, the way fill_set() writes them
            _sigs.push_back(make_sigs(index, 1));
        }
        _entries.reserve(indices.size());
        for (std::size_t i = 0; i < _txs.size(); ++i)
            _entries.emplace_back(&_txs[i], _sigs[i]);
    }

    TxBatch(const TxBatch&) = delete;
    TxBatch& operator=(const TxBatch&) = delete;

    const std::vector<yyraft::raft::TxWithSignatures>& entries() const { return _entries; }

private:
    std::vector<Transaction> _txs;
    std::vector<std::set<signature_t>> _sigs;
    std::vector<yyraft::raft::TxWithSignatures> _entries;
};

// append [first, last) one record at a time, each payload spelling its index out
yyasio::Task<bool> fill_set_with_bodies(JournalSet* set, std::uint64_t first, std::uint64_t last)
{
    for (std::uint64_t i = first; i < last; ++i)
    {
        if (!(co_await set->append(make_tx_with_body(i), make_sigs(i, 1))).ok())
            co_return false;
    }
    co_return true;
}

// one record read back through the cursor find() hands out for its index: the cursor has to be on
// the index, and the payload it reads has to be the one that index was written with
yyasio::Task<bool> reads_index_with_body(JournalSet* set, std::uint64_t index)
{
    auto iter = set->find(index);
    if (iter == set->end())
        co_return false;

    Transaction stored;
    std::set<signature_t> stored_sigs;
    if (!(co_await iter.get(&stored, &stored_sigs)).ok())
        co_return false;

    const auto* op = stored.operations.empty()
        ? nullptr
        : std::get_if<yyraft::message::UserOp>(&stored.operations.front());
    co_return stored.index == index && op != nullptr && op->encoded == std::to_string(index);
}

// the index a cursor points at, kNoIndex when it is end(): what the find() and lower_bound()
// cases compare, without spelling out the read for every probe. A cursor is neither copyable nor
// movable, which is why it is taken by reference
yyasio::Task<std::uint64_t> index_at(JournalSet::TxIterator& iter, JournalSet* set)
{
    if (iter == set->end())
        co_return kNoIndex;

    Transaction stored;
    std::set<signature_t> stored_sigs;
    if (!(co_await iter.get(&stored, &stored_sigs)).ok())
        co_return kNoIndex;
    co_return stored.index;
}

// what a walk visited, and whether it stopped on end() rather than on a record that would not read
struct WalkResult
{
    std::vector<std::uint64_t> indices;
    std::vector<std::string> bodies;
    bool finished = false;
};

// walk a cursor to the end of the set, collecting the index and the payload of every record it
// hands back; the cursor is left on end(), so the caller checks the same thing the walk does
yyasio::Task<bool> walk_to_end(JournalSet::TxIterator& iter, JournalSet* set, WalkResult* walked)
{
    while (iter != set->end())
    {
        Transaction stored;
        std::set<signature_t> stored_sigs;
        if (!(co_await iter.get(&stored, &stored_sigs)).ok())
            co_return false;

        walked->indices.push_back(stored.index);
        const auto* op = stored.operations.empty()
            ? nullptr
            : std::get_if<yyraft::message::UserOp>(&stored.operations.front());
        walked->bodies.push_back(op ? op->encoded : std::string("<not a user op>"));
        iter.forward();
    }
    walked->finished = true;
    co_return true;
}

// a list of indices, spelled out inside an assertion message (Boost cannot print a vector), with
// the "no index" spelling shown as end() because that is what a cursor answered
std::string join_indices(const std::vector<std::uint64_t>& indices)
{
    std::string out;
    for (const std::uint64_t index : indices)
        out += (out.empty() ? "" : ", ") + (index == kNoIndex ? std::string("end") : std::to_string(index));
    return out;
}

// what loading a directory as a set answered, and what the set reports when it did load: the
// refusal cases look at this instead of repeating the ring dance for every tree of bytes
struct SetLoadResult
{
    Result<void> loaded {};
    bool is_loaded = false;
    std::size_t file_count = 0;
    std::uint64_t first_index = kNoIndex;
    std::uint64_t last_index = 0;
    std::size_t tx_count = 0;
};

SetLoadResult load_set(const fs::path& parent_dir, bool force_consecutive, std::uint32_t tx_per_file,
                       std::uint64_t base_index)
{
    SetLoadResult result;
    std::unique_ptr<int> set_fd = journal_dir_fd(parent_dir);
    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, force_consecutive, tx_per_file);
        result.loaded = co_await set.load(*set_fd, "journal", base_index);
        result.is_loaded = set.is_loaded();
        if (result.loaded.ok())
        {
            result.file_count = set.journal_file_count();
            result.first_index = set.first_index();
            result.last_index = set.last_index();
            result.tx_count = set.transaction_count();
        }
        co_await set.unload();
        co_return;
    });
    return result;
}

// ------------------------------------------------------------------ JournalFileSet as one log --

// The set is the seam the segment's journal is read through: load() turns a directory back into one
// log, append() extends it, and first_index()/last_index() are what the owner compares its snapshot
// against.

BOOST_AUTO_TEST_SUITE(JournalFileSetTests)

// an empty journal directory is a set that is loaded and holds nothing: no file names a first
// record, so first_index() is the max value and last_index() answers the base index the caller
// loaded with -- it is the first append that puts a record in the log
BOOST_AUTO_TEST_CASE(test_an_empty_directory_loads_as_a_set_with_no_log_of_its_own)
{
    SetCase dirs("set_empty");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    bool is_loaded = false;
    bool find_misses = true;
    std::size_t file_count = 9;
    std::size_t tx_count = 9;
    std::uint64_t first = 0;
    std::uint64_t last = 0;
    std::uint64_t next = 0;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, 2);
        loaded = (co_await set.load(*set_fd, "journal", 0)).ok();
        if (!loaded)
            co_return;

        is_loaded = set.is_loaded();
        file_count = set.journal_file_count();
        tx_count = set.transaction_count();
        first = set.first_index();
        last = set.last_index();
        next = next_index_of(set);
        find_misses = (set.find(0) == set.end()) && (set.find(kNoIndex) == set.end());
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "an empty journal directory did not load");
    BOOST_CHECK_MESSAGE(is_loaded, "an empty set does not report itself as loaded");
    BOOST_CHECK_EQUAL(file_count, 0u);
    BOOST_CHECK_EQUAL(tx_count, 0u);
    BOOST_CHECK_EQUAL(first, kNoIndex);
    BOOST_CHECK_EQUAL(last, 0u);
    BOOST_CHECK_EQUAL(next, 1u);
    BOOST_CHECK_MESSAGE(find_misses, "an empty set answered a find()");
}

// the first record is what names the first file, so the index the caller passes to that append is the
// index the whole log starts at -- the set itself was loaded over the index just below it, which is
// what "continues the log" means here
BOOST_AUTO_TEST_CASE(test_the_first_append_decides_where_the_log_starts)
{
    SetCase dirs("set_first_append");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());
    std::unique_ptr<int> reload_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    bool appended = false;
    std::uint64_t first = 0;
    std::uint64_t last = 0;
    std::uint64_t next = 0;
    std::size_t tx_count = 0;
    std::size_t file_count = 0;
    std::vector<std::string> names;
    bool reloaded = false;
    bool reads_back = false;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        {
            JournalSet set(s, true, 2);
            loaded = (co_await set.load(*set_fd, "journal", 499)).ok();
            if (!loaded)
                co_return;

            appended = (co_await set.append(make_tx(500, 500), make_sigs(500, 2))).ok();
            if (!appended)
                co_return;

            first = set.first_index();
            last = set.last_index();
            next = next_index_of(set);
            tx_count = set.transaction_count();
            file_count = set.journal_file_count();
            names = list_entries(dirs.journal());
            co_await set.unload();
        }

        // what the append published is what a load() has to read back: the file is named after the
        // index it starts at, which is the one the caller chose
        {
            JournalSet set(s, true, 2);
            reloaded = (co_await set.load(*reload_fd, "journal", 499)).ok();
            if (reloaded)
                reads_back = co_await reads_index(&set, 500);
            co_await set.unload();
        }
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_REQUIRE_MESSAGE(appended, "the first append was refused");
    BOOST_CHECK_EQUAL(first, 500u);
    BOOST_CHECK_EQUAL(last, 500u);
    BOOST_CHECK_EQUAL(next, 501u);
    BOOST_CHECK_EQUAL(tx_count, 1u);
    BOOST_CHECK_EQUAL(file_count, 1u);
    BOOST_REQUIRE_EQUAL(names.size(), 1u);
    BOOST_CHECK_EQUAL(names[0], journal_name(500));

    BOOST_REQUIRE_MESSAGE(reloaded, "the file the first append created did not load back");
    BOOST_CHECK_MESSAGE(reads_back, "the record of the first append is not readable after a reload");
}

// one directory, three files: the set reads them in index order and answers across the whole range, so
// a caller only ever sees one log -- the rotation the appends did is invisible to it
BOOST_AUTO_TEST_CASE(test_load_reads_every_file_as_one_log)
{
    SetCase dirs("set_multi_file");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());
    std::unique_ptr<int> reload_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    bool filled = false;
    std::vector<std::string> names;
    bool reloaded = false;
    std::size_t file_count = 0;
    std::size_t tx_count = 0;
    std::uint64_t first = 0;
    std::uint64_t last = 0;
    std::uint64_t next = 0;
    bool reads_the_whole_range = false;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        {
            // two records per file over 4..9: journal_4 (4,5), journal_6 (6,7), journal_8 (8,9)
            JournalSet set(s, true, 2);
            loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
            if (!loaded)
                co_return;

            filled = co_await fill_set(&set, 4, 10);
            names = list_entries(dirs.journal());
            co_await set.unload();
        }

        {
            JournalSet set(s, true, 2);
            reloaded = (co_await set.load(*reload_fd, "journal", 3)).ok();
            if (!reloaded)
                co_return;

            file_count = set.journal_file_count();
            tx_count = set.transaction_count();
            first = set.first_index();
            last = set.last_index();
            next = next_index_of(set);
            // both ends of the range, and nothing outside it
            reads_the_whole_range = co_await reads_range(&set, 4, 10);
            co_await set.unload();
        }
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_REQUIRE_MESSAGE(filled, "filling the set across two rotations failed");
    BOOST_CHECK_MESSAGE(names == (std::vector<std::string> {journal_name(4), journal_name(6), journal_name(8)}),
        "unexpected files after the rotation: [" << join(names) << "]");

    BOOST_REQUIRE_MESSAGE(reloaded, "the rotated directory did not load back");
    BOOST_CHECK_EQUAL(file_count, 3u);
    BOOST_CHECK_EQUAL(tx_count, 6u);
    BOOST_CHECK_EQUAL(first, 4u);
    BOOST_CHECK_EQUAL(last, 9u);
    BOOST_CHECK_EQUAL(next, 10u);
    BOOST_CHECK_MESSAGE(reads_the_whole_range, "the reload does not answer for 4..9 only");
}

// the index answers a reload hands out are the ones an append continues from, and an index out of step
// is refused before anything is written -- the log keeps its next index either way
BOOST_AUTO_TEST_CASE(test_a_reload_continues_the_log_and_refuses_an_index_out_of_step)
{
    SetCase dirs("set_continue_after_reload");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());
    std::unique_ptr<int> reload_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    bool filled = false;
    bool reloaded = false;
    Result<void> in_step(ErrCode::DataCorrupt);
    // sentinel, so a record the append accepted is told apart from one that never ran
    Result<void> out_of_step(ErrCode::DataCorrupt);
    std::uint64_t next_after_refusal = 0;
    std::vector<std::string> names;
    bool reads_back = false;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        {
            JournalSet set(s, true, 2);
            loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
            if (!loaded)
                co_return;
            filled = co_await fill_set(&set, 4, 8);
            co_await set.unload();
        }

        {
            JournalSet set(s, true, 2);
            reloaded = (co_await set.load(*reload_fd, "journal", 3)).ok();
            if (!reloaded)
                co_return;

            // 8 is what next_index_of() reported, and journal_6 is full, so this one starts a file
            in_step = co_await set.append(make_tx(8, 8), make_sigs(8, 1));
            // 20 is not the index the log continues at: refused, and nothing is written for it
            out_of_step = co_await set.append(make_tx(20, 20), make_sigs(20, 1));
            next_after_refusal = next_index_of(set);
            names = list_entries(dirs.journal());
            reads_back = co_await reads_range(&set, 4, 9);
            co_await set.unload();
        }
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_REQUIRE_MESSAGE(filled, "filling the set across a rotation failed");
    BOOST_REQUIRE_MESSAGE(reloaded, "the directory did not load back");

    BOOST_CHECK_MESSAGE(in_step.ok(), "append at the reloaded next index: "
        << static_cast<int>(in_step.code()));
    BOOST_CHECK_MESSAGE(!out_of_step.ok(), "an index out of step was accepted");
    BOOST_CHECK_MESSAGE(out_of_step.code() == ErrCode::Invalid,
        "out of step should be Invalid, got " << static_cast<int>(out_of_step.code()));
    BOOST_CHECK_EQUAL(next_after_refusal, 9u);
    BOOST_CHECK_MESSAGE(reads_back, "the log does not hold 4..8 after the append");
    // no file was created for the refused record
    BOOST_CHECK_MESSAGE(names == (std::vector<std::string> {journal_name(4), journal_name(6), journal_name(8)}),
        "unexpected files after the refused append: [" << join(names) << "]");
}

// ----------------------------------------------------------- batches as one run of the log --

// One batch is one run of the log: it goes into the newest file while the whole of it fits there,
// and into a file of its own when it does not. Either way a reader finds every record where the
// batch put it, which is what makes a batch worth a single sync.
BOOST_AUTO_TEST_CASE(test_append_batch_writes_a_run_and_rotates_the_log)
{
    SetCase dirs("set_batch_rotate");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    // sentinels, so a batch that never ran is not mistaken for one that succeeded
    Result<void> fills_the_file(ErrCode::DataCorrupt);
    Result<void> fills_it_up(ErrCode::DataCorrupt);
    Result<void> rotates(ErrCode::DataCorrupt);
    std::vector<std::string> names;
    std::size_t file_count = 0;
    std::size_t tx_count = 0;
    std::uint64_t first = 0;
    std::uint64_t last = 0;
    bool payloads_read_back = true;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, 4);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;

        // two records into a file of four, then two more that fill it: no rotation yet
        TxBatch opening({4, 5});
        TxBatch finishing({6, 7});
        // the newest file has no room for two any more, so this batch gets a file of its own
        TxBatch next_file({8, 9});
        fills_the_file = co_await set.append_batch(opening.entries());
        fills_it_up = co_await set.append_batch(finishing.entries());
        rotates = co_await set.append_batch(next_file.entries());

        names = list_entries(dirs.journal());
        file_count = set.journal_file_count();
        tx_count = set.transaction_count();
        first = set.first_index();
        last = set.last_index();

        for (std::uint64_t i = 4; i < 10; ++i)
        {
            if (!co_await reads_index_with_body(&set, i))
                payloads_read_back = false;
        }
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_REQUIRE_MESSAGE(fills_the_file.ok(), "a two record batch into an empty file: "
        << static_cast<int>(fills_the_file.code()));
    BOOST_REQUIRE_MESSAGE(fills_it_up.ok(), "a batch that fills the newest file: "
        << static_cast<int>(fills_it_up.code()));
    BOOST_REQUIRE_MESSAGE(rotates.ok(), "a batch that has to start a file: "
        << static_cast<int>(rotates.code()));
    BOOST_CHECK_MESSAGE(names == (std::vector<std::string> {journal_name(4), journal_name(8)}),
        "unexpected files after the batches: [" << join(names) << "]");
    BOOST_CHECK_EQUAL(file_count, 2u);
    BOOST_CHECK_EQUAL(tx_count, 6u);
    BOOST_CHECK_EQUAL(first, 4u);
    BOOST_CHECK_EQUAL(last, 9u);
    BOOST_CHECK_MESSAGE(payloads_read_back, "the batch records do not read back as they were written");
}

// A batch is one run, so the records inside it have to follow each other: with a hole in it the log
// would be missing an index no later batch could fill. The refusal happens before the first byte is
// written, which is what lets the same batch be retried once it is spelled as one run.
BOOST_AUTO_TEST_CASE(test_append_batch_refuses_a_hole_inside_the_batch)
{
    SetCase dirs("set_batch_hole");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    Result<void> holed(ErrCode::DataCorrupt);
    std::vector<std::string> names_after_refusal;
    std::size_t files_after_refusal = 9;
    std::uint64_t last_after_refusal = 0;
    Result<void> dense(ErrCode::DataCorrupt);
    std::size_t tx_count = 0;
    std::uint64_t last = 0;
    bool reads_back = false;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, 8);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;

        TxBatch with_a_hole({4, 5, 7});
        holed = co_await set.append_batch(with_a_hole.entries());
        names_after_refusal = list_entries(dirs.journal());
        files_after_refusal = set.journal_file_count();
        last_after_refusal = set.last_index();

        // the same records as one dense run: what was refused was the hole, not the indices
        TxBatch as_one_run({4, 5, 6, 7});
        dense = co_await set.append_batch(as_one_run.entries());
        tx_count = set.transaction_count();
        last = set.last_index();
        reads_back = co_await reads_index_with_body(&set, 7);
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_CHECK_MESSAGE(!holed.ok(), "a batch with a hole inside it was accepted");
    BOOST_CHECK_MESSAGE(holed.code() == ErrCode::Invalid,
        "a hole inside a batch should be Invalid, got " << static_cast<int>(holed.code()));
    // nothing was written for it: no file, no record, and the log still continues at the base
    BOOST_CHECK_MESSAGE(names_after_refusal.empty(),
        "a refused batch left files behind: [" << join(names_after_refusal) << "]");
    BOOST_CHECK_EQUAL(files_after_refusal, 0u);
    BOOST_CHECK_EQUAL(last_after_refusal, 3u);
    BOOST_REQUIRE_MESSAGE(dense.ok(), "the dense version of the same batch was refused: "
        << static_cast<int>(dense.code()));
    BOOST_CHECK_EQUAL(tx_count, 4u);
    BOOST_CHECK_EQUAL(last, 7u);
    BOOST_CHECK_MESSAGE(reads_back, "the batch records do not read back with their payload");
}

// A batch is only checked against what the log holds at its first record, and each record after it
// against the one before: so a batch that starts out of step is refused the same way a single
// append would be, and the log keeps the index it continues at.
BOOST_AUTO_TEST_CASE(test_append_batch_refuses_a_batch_that_does_not_continue_the_log)
{
    SetCase dirs("set_batch_out_of_step");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    Result<void> refused_ahead(ErrCode::DataCorrupt);
    std::uint64_t last_after_ahead = 0;
    std::size_t files_after_ahead = 9;
    Result<void> accepted_opening(ErrCode::DataCorrupt);
    Result<void> refused_skipped(ErrCode::DataCorrupt);
    std::uint64_t last_after_skipped = 0;
    Result<void> accepted_next(ErrCode::DataCorrupt);
    std::size_t tx_count = 0;
    std::uint64_t last = 0;
    bool nothing_past_the_end = false;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, 8);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;

        // an empty log continues at base + 1
        TxBatch too_far_ahead({5, 6});
        refused_ahead = co_await set.append_batch(too_far_ahead.entries());
        last_after_ahead = set.last_index();
        files_after_ahead = set.journal_file_count();

        TxBatch opening({4, 5});
        accepted_opening = co_await set.append_batch(opening.entries());

        // the log continues at 6 now, and a batch from 8 would leave 6 and 7 unwritten for good
        TxBatch skips_records({8, 9});
        refused_skipped = co_await set.append_batch(skips_records.entries());
        last_after_skipped = set.last_index();

        TxBatch next_run({6, 7});
        accepted_next = co_await set.append_batch(next_run.entries());
        tx_count = set.transaction_count();
        last = set.last_index();
        nothing_past_the_end = (set.find(8) == set.end());
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_CHECK_MESSAGE(!refused_ahead.ok(), "a batch that starts past base + 1 was accepted");
    BOOST_CHECK_MESSAGE(refused_ahead.code() == ErrCode::Invalid,
        "a batch starting out of step should be Invalid, got " << static_cast<int>(refused_ahead.code()));
    BOOST_CHECK_EQUAL(last_after_ahead, 3u);
    BOOST_CHECK_EQUAL(files_after_ahead, 0u);
    BOOST_REQUIRE_MESSAGE(accepted_opening.ok(), "the batch at base + 1 was refused: "
        << static_cast<int>(accepted_opening.code()));
    BOOST_CHECK_MESSAGE(!refused_skipped.ok(), "a batch that skips records was accepted");
    BOOST_CHECK_MESSAGE(refused_skipped.code() == ErrCode::Invalid,
        "a batch that skips records should be Invalid, got " << static_cast<int>(refused_skipped.code()));
    BOOST_CHECK_EQUAL(last_after_skipped, 5u);
    BOOST_REQUIRE_MESSAGE(accepted_next.ok(), "the batch at the next index was refused: "
        << static_cast<int>(accepted_next.code()));
    BOOST_CHECK_EQUAL(tx_count, 4u);
    BOOST_CHECK_EQUAL(last, 7u);
    BOOST_CHECK_MESSAGE(nothing_past_the_end, "the refused batches left records behind");
}

// A batch is never split: one larger than a file holds is refused rather than spread over two
// files, because a part here and the rest there would be two syncs and two outcomes
BOOST_AUTO_TEST_CASE(test_append_batch_refuses_a_batch_that_does_not_fit_one_file)
{
    SetCase dirs("set_batch_too_large");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    Result<void> three(ErrCode::DataCorrupt);
    std::vector<std::string> names_after_refusal;
    std::uint64_t last_after_refusal = 0;
    Result<void> two(ErrCode::DataCorrupt);
    std::uint64_t last = 0;
    std::size_t tx_count = 0;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, 2);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;

        TxBatch one_file_of_three({4, 5, 6});
        three = co_await set.append_batch(one_file_of_three.entries());
        names_after_refusal = list_entries(dirs.journal());
        last_after_refusal = set.last_index();

        TxBatch one_file_of_two({4, 5});
        two = co_await set.append_batch(one_file_of_two.entries());
        last = set.last_index();
        tx_count = set.transaction_count();
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_CHECK_MESSAGE(!three.ok(), "a batch larger than a file holds was accepted");
    BOOST_CHECK_MESSAGE(three.code() == ErrCode::Invalid,
        "an oversized batch should be Invalid, got " << static_cast<int>(three.code()));
    BOOST_CHECK_MESSAGE(names_after_refusal.empty(),
        "an oversized batch left files behind: [" << join(names_after_refusal) << "]");
    BOOST_CHECK_EQUAL(last_after_refusal, 3u);
    BOOST_REQUIRE_MESSAGE(two.ok(), "a batch that fits one file was refused: "
        << static_cast<int>(two.code()));
    BOOST_CHECK_EQUAL(last, 5u);
    BOOST_CHECK_EQUAL(tx_count, 2u);
}

// a hole between two files answers "no such transaction" for an index that was written, which is
// missing data rather than an empty range: the load refuses the directory instead of reporting it
BOOST_AUTO_TEST_CASE(test_load_refuses_a_hole_between_files)
{
    SetCase dirs("set_hole");

    // journal_4 holds 4 and 5, so the log continues at 6 -- but the next file starts at 7
    write_journal_file(dirs.journal() / journal_name(4), 4,
        { build_block(make_tx(4, 4), make_sigs(4, 1)), build_block(make_tx(5, 5), make_sigs(5, 1)) },
        2);
    write_journal_file(dirs.journal() / journal_name(7), 7,
        { build_block(make_tx(7, 7), make_sigs(7, 1)) }, 2);

    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    Result<void> loaded {};
    bool still_unloaded = false;
    std::size_t file_count = 9;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, 2);
        loaded = co_await set.load(*set_fd, "journal", 3);
        still_unloaded = !set.is_loaded();
        file_count = set.journal_file_count();
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(!loaded.ok(), "a directory with a hole between two files loaded");
    BOOST_CHECK_MESSAGE(loaded.code() == ErrCode::DataCorrupt,
        "a hole should be DataCorrupt, got " << static_cast<int>(loaded.code()));
    // a refusal leaves the set unloaded and owning nothing, so the caller can retry with a fixed tree
    BOOST_CHECK_MESSAGE(still_unloaded, "a refused load left the set reporting itself as loaded");
    BOOST_CHECK_EQUAL(file_count, 0u);
}

// -------------------------------------------------- what else a consecutive log refuses --

// a file whose records skip an index is a hole inside the log, not a torn tail: the load refuses
// the directory rather than hand out a log that answers "no such record" for a record it stored
BOOST_AUTO_TEST_CASE(test_load_refuses_a_gap_inside_one_file)
{
    SetCase dirs("set_gap_inside_file");

    // one file that holds 4 and 5, and 7 with 6 missing between them
    write_journal_file(dirs.journal() / journal_name(4), 4,
        { build_block(make_tx_with_body(4), make_sigs(4, 1)),
          build_block(make_tx_with_body(5), make_sigs(5, 1)),
          build_block(make_tx_with_body(7), make_sigs(7, 1)) },
        4);

    const SetLoadResult loaded = load_set(dirs.root(), true, 4, 3);
    BOOST_REQUIRE_MESSAGE(!loaded.loaded.ok(), "a file with a hole between two records loaded");
    BOOST_CHECK_MESSAGE(loaded.loaded.code() == ErrCode::DataCorrupt,
        "a hole inside a file should be DataCorrupt, got " << static_cast<int>(loaded.loaded.code()));
    BOOST_CHECK_MESSAGE(!loaded.is_loaded, "a refused load left the set reporting itself as loaded");
    BOOST_CHECK_EQUAL(loaded.file_count, 0u);
}

// two files may not claim the same index: the log has one answer to "what is at index N", so an
// overlap is refused whatever either file holds on its own -- both here are dense and would pass
// as a file
BOOST_AUTO_TEST_CASE(test_load_refuses_files_that_overlap)
{
    SetCase dirs("set_overlapping_files");

    // journal_4 runs up to 6, and journal_6 starts at 6 again
    write_journal_file(dirs.journal() / journal_name(4), 4,
        { build_block(make_tx_with_body(4), make_sigs(4, 1)),
          build_block(make_tx_with_body(5), make_sigs(5, 1)),
          build_block(make_tx_with_body(6), make_sigs(6, 1)) },
        4);
    write_journal_file(dirs.journal() / journal_name(6), 6,
        { build_block(make_tx_with_body(6), make_sigs(6, 1)),
          build_block(make_tx_with_body(7), make_sigs(7, 1)) },
        2);

    const SetLoadResult loaded = load_set(dirs.root(), true, 4, 3);
    BOOST_REQUIRE_MESSAGE(!loaded.loaded.ok(), "two files claiming index 6 loaded as one log");
    BOOST_CHECK_MESSAGE(loaded.loaded.code() == ErrCode::DataCorrupt,
        "an overlap should be DataCorrupt, got " << static_cast<int>(loaded.loaded.code()));
    BOOST_CHECK_MESSAGE(!loaded.is_loaded, "a refused load left the set reporting itself as loaded");
    BOOST_CHECK_EQUAL(loaded.file_count, 0u);
}

// the log has to continue the base the caller loaded with: a first file at base + 2 leaves base + 1
// unwritten, and one at or below the base is behind what the caller already has
BOOST_AUTO_TEST_CASE(test_load_refuses_a_first_file_that_is_not_the_index_after_the_base)
{
    // a hole right at the start of the log
    SetCase ahead("set_first_file_ahead");
    write_journal_file(ahead.journal() / journal_name(5), 5,
        { build_block(make_tx_with_body(5), make_sigs(5, 1)),
          build_block(make_tx_with_body(6), make_sigs(6, 1)) },
        2);
    const SetLoadResult leap = load_set(ahead.root(), true, 2, 3);
    BOOST_REQUIRE_MESSAGE(!leap.loaded.ok(), "a log starting at base + 2 loaded");
    BOOST_CHECK_MESSAGE(leap.loaded.code() == ErrCode::DataCorrupt,
        "a first file out of step should be DataCorrupt, got " << static_cast<int>(leap.loaded.code()));
    BOOST_CHECK_EQUAL(leap.file_count, 0u);

    // and a first file the caller is already past: the log holds base itself, which the caller has
    // applied already
    SetCase behind("set_first_file_behind");
    write_journal_file(behind.journal() / journal_name(3), 3,
        { build_block(make_tx_with_body(3), make_sigs(3, 1)),
          build_block(make_tx_with_body(4), make_sigs(4, 1)) },
        2);
    const SetLoadResult stale = load_set(behind.root(), true, 2, 3);
    BOOST_REQUIRE_MESSAGE(!stale.loaded.ok(), "a log starting at the base loaded");
    BOOST_CHECK_MESSAGE(stale.loaded.code() == ErrCode::DataCorrupt,
        "a first file at the base should be DataCorrupt, got " << static_cast<int>(stale.loaded.code()));
    BOOST_CHECK_EQUAL(stale.file_count, 0u);
}

// only the newest file can be torn: a crash leaves the tail that was being written, never a file
// that was sealed and then written to again, so a torn file before the newest is damage and is
// refused -- and refused without rewriting it
BOOST_AUTO_TEST_CASE(test_load_refuses_a_torn_file_before_the_newest)
{
    SetCase dirs("set_torn_before_newest");

    const std::string block4 = build_block(make_tx_with_body(4), make_sigs(4, 1));
    const std::string block5 = build_block(make_tx_with_body(5), make_sigs(5, 1));
    const std::string block6 = build_block(make_tx_with_body(6), make_sigs(6, 1));
    const std::int64_t torn_size = static_cast<std::int64_t>(kFileHeaderSize + block4.size() + 7);
    const fs::path older = dirs.journal() / journal_name(4);
    write_journal_file(older, 4, { block4, block5 }, 4);
    truncate_file(older, static_cast<std::size_t>(torn_size));
    // the newest file is whole, so the torn one is not the tail a crash is allowed to lose
    write_journal_file(dirs.journal() / journal_name(6), 6, { block6 }, 4);

    const SetLoadResult loaded = load_set(dirs.root(), true, 4, 3);
    BOOST_REQUIRE_MESSAGE(!loaded.loaded.ok(), "a torn file before the newest did not stop the load");
    BOOST_CHECK_MESSAGE(loaded.loaded.code() == ErrCode::DataCorrupt,
        "a torn older file should be DataCorrupt, got " << static_cast<int>(loaded.loaded.code()));
    BOOST_CHECK_EQUAL(loaded.file_count, 0u);
    // the refusal is a read: the torn file is left exactly as it was
    BOOST_CHECK_EQUAL(size_of(older), torn_size);
}

// The newest file is the one a crash can leave torn, and recovering it is what makes the directory
// loadable again: the torn bytes are cut away, and the record they were meant to be can be appended
// afterwards -- a strict reload passing is the proof that nothing of the tail was left behind.
BOOST_AUTO_TEST_CASE(test_load_recovers_a_torn_newest_file)
{
    SetCase dirs("set_torn_newest");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());
    std::unique_ptr<int> reload_fd = journal_dir_fd(dirs.root());

    const std::string block4 = build_block(make_tx_with_body(4), make_sigs(4, 1));
    const std::string block5 = build_block(make_tx_with_body(5), make_sigs(5, 1));
    const std::string block6 = build_block(make_tx_with_body(6), make_sigs(6, 1));
    const std::string block7 = build_block(make_tx_with_body(7), make_sigs(7, 1));
    const std::int64_t intact_size = kFileHeaderSize + block6.size();

    write_journal_file(dirs.journal() / journal_name(4), 4, { block4, block5 }, 4);
    const fs::path newest = dirs.journal() / journal_name(6);
    write_journal_file(newest, 6, { block6 }, 4);
    append_to_file(newest, block7.substr(0, block7.size() / 2));
    BOOST_REQUIRE_GT(size_of(newest), intact_size);

    bool loaded = false;
    bool appended = false;
    bool payloads_read_back = true;
    std::size_t file_count = 0;
    std::size_t tx_count = 0;
    std::uint64_t first = 0;
    std::uint64_t last = 0;
    std::uint64_t next = 0;
    std::int64_t size_after_load = -1;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, 4);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;

        file_count = set.journal_file_count();
        tx_count = set.transaction_count();
        first = set.first_index();
        last = set.last_index();
        next = next_index_of(set);
        size_after_load = size_quiet(newest);

        for (std::uint64_t i = 4; i < 7; ++i)
        {
            if (!co_await reads_index_with_body(&set, i))
                payloads_read_back = false;
        }
        if (set.find(7) != set.end())
            payloads_read_back = false;

        // the record the torn bytes were meant to be goes back in whole, at the offset the
        // truncation cut the file off
        appended = (co_await set.append(make_tx_with_body(7), make_sigs(7, 1))).ok();
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a directory whose newest file is torn did not load");
    BOOST_CHECK_EQUAL(file_count, 2u);
    BOOST_CHECK_EQUAL(tx_count, 3u);
    BOOST_CHECK_EQUAL(first, 4u);
    BOOST_CHECK_EQUAL(last, 6u);
    BOOST_CHECK_EQUAL(next, 7u);
    BOOST_CHECK_EQUAL(size_after_load, intact_size);
    BOOST_CHECK_MESSAGE(payloads_read_back, "the recovered log does not hold 4..6 and nothing else");
    BOOST_CHECK_MESSAGE(appended, "a journal could not be continued after recovering its tail");

    bool reloaded = false;
    std::size_t tx_count_after = 0;
    std::uint64_t last_after = 0;
    bool reads_back_after_reload = true;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, 4);
        reloaded = (co_await set.load(*reload_fd, "journal", 3)).ok();
        if (!reloaded)
            co_return;

        tx_count_after = set.transaction_count();
        last_after = set.last_index();
        for (std::uint64_t i = 4; i < 8; ++i)
        {
            if (!co_await reads_index_with_body(&set, i))
                reads_back_after_reload = false;
        }
        co_await set.unload();
        co_return;
    });

    // the recovered directory loads strictly, so nothing of the torn tail is left behind it
    BOOST_REQUIRE_MESSAGE(reloaded, "the recovered directory did not load back strictly");
    BOOST_CHECK_EQUAL(tx_count_after, 4u);
    BOOST_CHECK_EQUAL(last_after, 7u);
    BOOST_CHECK_MESSAGE(reads_back_after_reload, "the record appended after recovery is not readable");
}

// a create that died before its rename leaves a staging name behind that already carries a valid
// header: only the name tells it apart from a published file, and it is skipped rather than refused
BOOST_AUTO_TEST_CASE(test_load_skips_a_name_that_is_not_a_journal_file)
{
    SetCase dirs("set_staging_name");

    write_journal_file(dirs.journal() / journal_name(4), 4,
        { build_block(make_tx(4, 4), make_sigs(4, 1)), build_block(make_tx(5, 5), make_sigs(5, 1)) },
        2);
    // the name a create in flight writes under: it carries a valid header, but it is not a name
    // the set reads as a published file
    write_file(dirs.journal() / (journal_name(4) + ".tmp"),
        journal_header(4, 2) + build_block(make_tx(4, 4), make_sigs(4, 1)));

    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    std::size_t file_count = 0;
    std::uint64_t first = 0;
    std::uint64_t last = 0;
    std::uint64_t next = 0;
    bool reads_back = false;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, 2);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;

        file_count = set.journal_file_count();
        first = set.first_index();
        last = set.last_index();
        next = next_index_of(set);
        reads_back = co_await reads_range(&set, 4, 6);
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a directory with one staging name did not load");
    BOOST_CHECK_EQUAL(file_count, 1u);
    BOOST_CHECK_EQUAL(first, 4u);
    BOOST_CHECK_EQUAL(last, 5u);
    BOOST_CHECK_EQUAL(next, 6u);
    BOOST_CHECK_MESSAGE(reads_back, "the published file does not answer for 4 and 5");
}

// a second load() over a set that already holds its directory is a no-op, not a re-read: what the
// caller asked for is already there. unload() is the step that gives it back, and after it the set
// holds no file -- an append on an unloaded set is a programming error, not a refusal to wait for
BOOST_AUTO_TEST_CASE(test_a_loaded_set_is_not_re_read_and_an_unloaded_one_holds_nothing)
{
    SetCase dirs("set_load_twice");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());
    std::unique_ptr<int> again_fd = journal_dir_fd(dirs.root());

    Result<void> first_load {};
    Result<void> second_load {ErrCode::DataCorrupt};
    std::uint64_t next_after_second = 0;
    std::size_t files_after_second = 9;
    bool unloaded = false;
    std::size_t files_after_unload = 9;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, 2);

        first_load = co_await set.load(*set_fd, "journal", 8);
        if (!first_load.ok())
            co_return;
        // one record, so a re-read would show up as a different file count or next index
        if (!(co_await set.append(make_tx(9, 9), make_sigs(9, 1))).ok())
            co_return;

        second_load = co_await set.load(*again_fd, "journal", 8);
        next_after_second = next_index_of(set);
        files_after_second = set.journal_file_count();

        co_await set.unload();
        unloaded = !set.is_loaded();
        files_after_unload = set.journal_file_count();

        // a second unload has nothing left to give back and has to stay quiet about it
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(first_load.ok(), "a fresh set did not load");
    BOOST_CHECK_MESSAGE(second_load.ok(), "a second load() over a loaded set was refused: "
        << static_cast<int>(second_load.code()));
    BOOST_CHECK_EQUAL(next_after_second, 10u);
    BOOST_CHECK_EQUAL(files_after_second, 1u);

    BOOST_CHECK_MESSAGE(unloaded, "the set still reports itself as loaded after unload()");
    BOOST_CHECK_EQUAL(files_after_unload, 0u);
}

// begin() is the other end of the walk: the first record the set stores, or end() when it stores none.
// Both halves matter, and so does what a walk does with it -- starting at begin() and forwarding has to
// visit every record in order and finish on end(), which is the whole claim the function makes
BOOST_AUTO_TEST_CASE(test_begin_is_the_first_record_or_end_when_there_is_none)
{
    SetCase dirs("set_begin");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    bool empty_begin_is_end = false;
    bool filled = false;
    std::uint64_t first = 0;
    std::uint64_t begin_index = 0;
    bool pinned_while_walking = false;
    std::vector<std::uint64_t> walked;
    bool walk_reached_end = false;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, 2);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;

        // a set that holds nothing has no first position, so begin() is end() rather than a cursor on
        // an index no record answers for
        empty_begin_is_end = (set.begin() == set.end());

        // 4..8 over three files (tx_per_file 2), so the walk crosses into a file twice
        filled = co_await fill_set(&set, 4, 9);
        if (!filled)
            co_return;

        first = set.first_index();

        {
            // a cursor has to be destroyed before unload(), which refuses to run while one is alive
            auto iter = set.begin();
            // a cursor begin() hands out is a cursor like any other: it is what keeps the owner of the set
            // from taking it away mid walk
            pinned_while_walking = set.is_pinned();
            while (iter != set.end())
            {
                Transaction stored;
                std::set<signature_t> stored_sigs;
                co_await iter.get(&stored, &stored_sigs);
                if (walked.empty())
                    begin_index = stored.index;
                walked.push_back(stored.index);
                iter.forward();
            }
            walk_reached_end = (iter == set.end());
        }

        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_CHECK_MESSAGE(empty_begin_is_end, "an empty set answered begin() with a position");
    BOOST_REQUIRE_MESSAGE(filled, "the set refused one of the appends");
    BOOST_CHECK_EQUAL(first, 4u);
    BOOST_CHECK_EQUAL(begin_index, first);
    BOOST_CHECK_MESSAGE(pinned_while_walking, "begin() handed out a cursor that does not pin the set");
    const std::vector<std::uint64_t> expected = {4, 5, 6, 7, 8};
    BOOST_CHECK_MESSAGE(walked == expected, "the walk from begin() visited " << walked.size()
        << " records instead of " << expected.size());
    BOOST_CHECK_MESSAGE(walk_reached_end, "the walk from begin() did not finish on end()");
}

// ------------------------------------------------------------- find and the walk --

// find() answers for the indices the set holds and for nothing else: below the first record, above
// the last, and at the value that spells "no index" are all end(). The set rotates, so this is
// asked at every file's first and last record as well.
BOOST_AUTO_TEST_CASE(test_find_answers_around_every_boundary)
{
    SetCase dirs("set_find_boundaries");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    bool filled = false;
    std::vector<std::uint64_t> answers;
    std::vector<std::uint64_t> lower_bound_indices;
    bool payloads_read_back = true;
    bool tx_id_matches = false;
    bool tx_id_absent = false;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        // two records per file: journal_4 (4,5), journal_6 (6,7), journal_8 (8,9)
        JournalSet set(s, true, 2);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;
        filled = co_await fill_set_with_bodies(&set, 4, 10);
        if (!filled)
            co_return;

        const std::vector<std::uint64_t> find_probes {0, 3, 4, 5, 6, 7, 8, 9, 10, kNoIndex};
        for (const std::uint64_t probe : find_probes)
        {
            auto iter = set.find(probe);
            answers.push_back(co_await index_at(iter, &set));
        }

        // lower_bound() answers with the first record at or after the index, which is what makes an
        // index the set does not hold step forward instead of running off the end
        for (const std::uint64_t probe : {0ull, 5ull, 6ull, 10ull})
        {
            auto iter = set.lower_bound(probe);
            lower_bound_indices.push_back(co_await index_at(iter, &set));
        }

        for (std::uint64_t i = 4; i < 10; ++i)
        {
            if (!co_await reads_index_with_body(&set, i))
                payloads_read_back = false;
        }

        // the digest the journal recorded is the digest of the transaction, and an index the set
        // does not hold has none
        tx_id_matches = set.get_tx_id(6) == get_tx_id(make_tx_with_body(6));
        tx_id_absent = !set.get_tx_id(10).has_value();

        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_REQUIRE_MESSAGE(filled, "filling the set across two rotations failed");
    const std::vector<std::uint64_t> expected_answers {
        kNoIndex, kNoIndex, 4, 5, 6, 7, 8, 9, kNoIndex, kNoIndex };
    BOOST_CHECK_MESSAGE(answers == expected_answers,
        "find() answered [" << join_indices(answers) << "]");
    const std::vector<std::uint64_t> expected_lower_bound { 4, 5, 6, kNoIndex };
    BOOST_CHECK_MESSAGE(lower_bound_indices == expected_lower_bound,
        "lower_bound() answered [" << join_indices(lower_bound_indices) << "]");
    BOOST_CHECK_MESSAGE(payloads_read_back, "a record does not read back with the payload it was written with");
    BOOST_CHECK_MESSAGE(tx_id_matches, "get_tx_id() does not report the digest the record was written with");
    BOOST_CHECK_MESSAGE(tx_id_absent, "get_tx_id() answered for an index the set does not hold");
}

// A cursor from find() is the middle of a walk, not a single read: forwarding it has to visit every
// record after the hit, in order, across file boundaries, and end on end() -- with the payload of
// each record intact, so a position that is right but reads the wrong bytes still fails.
BOOST_AUTO_TEST_CASE(test_a_walk_from_find_visits_every_record_with_its_payload)
{
    SetCase dirs("set_find_walk");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    bool filled = false;
    bool from_hit_ran = false;
    WalkResult from_hit;
    bool whole_ran = false;
    WalkResult whole;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, 2);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;
        filled = co_await fill_set_with_bodies(&set, 4, 10);
        if (!filled)
            co_return;

        // 6 is the first record of the middle file: the walk has to leave that file and enter the
        // last one, which is the step the cursor takes through lower_bound_pos()
        {
            auto iter = set.find(6);
            if (iter != set.end())
                from_hit_ran = co_await walk_to_end(iter, &set, &from_hit);
        }

        {
            auto first_iter = set.begin();
            whole_ran = co_await walk_to_end(first_iter, &set, &whole);
        }

        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_REQUIRE_MESSAGE(filled, "filling the set across two rotations failed");

    BOOST_CHECK_MESSAGE(from_hit_ran && from_hit.finished, "the walk from 6 did not finish on end()");
    BOOST_CHECK_MESSAGE(from_hit.indices == (std::vector<std::uint64_t> {6, 7, 8, 9}),
        "the walk from 6 visited [" << join_indices(from_hit.indices) << "]");
    BOOST_CHECK_MESSAGE(from_hit.bodies == (std::vector<std::string> {"6", "7", "8", "9"}),
        "the walk from 6 read a payload that is not the one its index was written with");

    BOOST_CHECK_MESSAGE(whole_ran && whole.finished, "the walk from begin() did not finish on end()");
    BOOST_CHECK_MESSAGE(whole.indices == (std::vector<std::uint64_t> {4, 5, 6, 7, 8, 9}),
        "the walk from begin() visited [" << join_indices(whole.indices) << "]");
    BOOST_CHECK_MESSAGE(whole.bodies == (std::vector<std::string> {"4", "5", "6", "7", "8", "9"}),
        "the walk from begin() read a payload that is not the one its index was written with");
}

// A walk over a log far longer than one rotation: 40 records over 14 files. It starts on the second
// record of a middle file -- neither that file's first nor its last, so the cursor advances inside a
// file before crossing the nine boundaries that remain -- and begin() has to visit all 40, payload
// included.
BOOST_AUTO_TEST_CASE(test_a_long_walk_crosses_every_file_from_the_middle_of_one)
{
    SetCase dirs("set_long_walk");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    constexpr std::uint64_t kFirst = 4;
    constexpr std::uint64_t kEnd = 44;  // exclusive: 4..43, the 40 records this case writes
    constexpr std::uint32_t kPerFile = 3;
    constexpr std::uint64_t kHit = 17;  // the second record of journal_16, the fifth file

    // what the two walks have to hand back, each payload spelled as its index was written
    std::vector<std::uint64_t> expected_whole;
    std::vector<std::string> expected_whole_bodies;
    std::vector<std::uint64_t> expected_from_hit;
    std::vector<std::string> expected_from_hit_bodies;
    for (std::uint64_t index = kFirst; index < kEnd; ++index)
    {
        expected_whole.push_back(index);
        expected_whole_bodies.push_back(std::to_string(index));
        if (index >= kHit)
        {
            expected_from_hit.push_back(index);
            expected_from_hit_bodies.push_back(std::to_string(index));
        }
    }

    // one file every kPerFile records, named after the record it starts with
    std::vector<std::string> expected_names;
    for (std::uint64_t start = kFirst; start < kEnd; start += kPerFile)
        expected_names.push_back(journal_name(start));
    std::sort(expected_names.begin(), expected_names.end());

    bool loaded = false;
    bool filled = false;
    std::size_t file_count = 0;
    std::vector<std::string> names;
    std::vector<std::uint64_t> find_answers;
    std::vector<std::uint64_t> lower_bound_indices;
    bool from_hit_ran = false;
    WalkResult from_hit;
    bool whole_ran = false;
    WalkResult whole;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, true, kPerFile);
        loaded = (co_await set.load(*set_fd, "journal", kFirst - 1)).ok();
        if (!loaded)
            co_return;
        filled = co_await fill_set_with_bodies(&set, kFirst, kEnd);
        if (!filled)
            co_return;

        file_count = set.journal_file_count();
        names = list_entries(dirs.journal());

        // below the log, either side of its first record, the hit, either side of its last record,
        // past the end, and the "no index" spelling
        const std::vector<std::uint64_t> find_probes {
            0, kFirst - 1, kFirst, kFirst + 2, kHit, kEnd - 2, kEnd - 1, kEnd, kNoIndex};
        for (const std::uint64_t probe : find_probes)
        {
            auto iter = set.find(probe);
            find_answers.push_back(co_await index_at(iter, &set));
        }

        // lower_bound() only has to step over the two ends here: every probe below the last record
        // is a record the log holds
        const std::vector<std::uint64_t> lower_bound_probes {
            0, kHit - 1, kHit, kEnd - 2, kEnd - 1, kEnd};
        for (const std::uint64_t probe : lower_bound_probes)
        {
            auto iter = set.lower_bound(probe);
            lower_bound_indices.push_back(co_await index_at(iter, &set));
        }

        {
            auto iter = set.find(kHit);
            if (iter != set.end())
                from_hit_ran = co_await walk_to_end(iter, &set, &from_hit);
        }

        {
            auto first_iter = set.begin();
            whole_ran = co_await walk_to_end(first_iter, &set, &whole);
        }

        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_REQUIRE_MESSAGE(filled, "filling 40 records over 14 files failed");
    BOOST_CHECK_EQUAL(file_count, 14u);
    BOOST_CHECK_MESSAGE(names == expected_names,
        "the 40 records are not the 14 files [" << join(names) << "]");

    const std::vector<std::uint64_t> expected_find {
        kNoIndex, kNoIndex, kFirst, kFirst + 2, kHit, kEnd - 2, kEnd - 1, kNoIndex, kNoIndex};
    BOOST_CHECK_MESSAGE(find_answers == expected_find,
        "find() answered [" << join_indices(find_answers) << "]");
    const std::vector<std::uint64_t> expected_lower_bound {
        kFirst, kHit - 1, kHit, kEnd - 2, kEnd - 1, kNoIndex};
    BOOST_CHECK_MESSAGE(lower_bound_indices == expected_lower_bound,
        "lower_bound() answered [" << join_indices(lower_bound_indices) << "]");

    BOOST_CHECK_MESSAGE(from_hit_ran && from_hit.finished, "the walk from 17 did not finish on end()");
    BOOST_CHECK_MESSAGE(from_hit.indices == expected_from_hit,
        "the walk from 17 visited " << from_hit.indices.size() << " records, expected "
            << expected_from_hit.size());
    BOOST_CHECK_MESSAGE(from_hit.bodies == expected_from_hit_bodies,
        "the walk from 17 read a payload that is not the one its index was written with");

    BOOST_CHECK_MESSAGE(whole_ran && whole.finished, "the walk from begin() did not finish on end()");
    BOOST_CHECK_MESSAGE(whole.indices == expected_whole,
        "the walk from begin() visited " << whole.indices.size() << " records, expected "
            << expected_whole.size());
    BOOST_CHECK_MESSAGE(whole.bodies == expected_whole_bodies,
        "the walk from begin() read a payload that is not the one its index was written with");
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================ an unconsecutive journal set ==

// A caller that only needs an ordered append-only store leaves consecutive off: records still have
// to advance, but they may step over indices and a file may hold a hole. What the set keeps
// refusing is what would let one index have two answers. The cases below are the ones the
// consecutive suite asks, answered by the weaker contract.
BOOST_AUTO_TEST_SUITE(JournalFileSetUnconsecutiveTests)

// A log with holes appends and loads: 10 then 20 fit in one file of two, 21 starts the next, and a
// reload gives the same window back -- where the consecutive set refuses the very same tree
BOOST_AUTO_TEST_CASE(test_an_unconsecutive_log_appends_and_loads_across_holes)
{
    SetCase dirs("set_unconsecutive_holes");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());
    std::unique_ptr<int> reload_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    bool appended_10 = false;
    bool appended_20 = false;
    bool appended_21 = false;
    std::vector<std::string> names;
    std::size_t file_count = 0;
    std::size_t tx_count = 0;
    std::uint64_t first = 0;
    std::uint64_t last = 0;
    bool hole_answers_end = false;
    std::uint64_t lower_bound_at_hole = 0;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, false, 2);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;

        appended_10 = (co_await set.append(make_tx_with_body(10), make_sigs(10, 1))).ok();
        // 20 joins the same file: it only has to be above 10, and the file holds two records
        appended_20 = (co_await set.append(make_tx_with_body(20), make_sigs(20, 1))).ok();
        // the file is full now, so 21 starts a file of its own
        appended_21 = (co_await set.append(make_tx_with_body(21), make_sigs(21, 1))).ok();

        names = list_entries(dirs.journal());
        file_count = set.journal_file_count();
        tx_count = set.transaction_count();
        first = set.first_index();
        last = set.last_index();

        hole_answers_end = (set.find(11) == set.end());
        // the cursor has to die before unload(), which refuses to run while one is alive
        {
            auto iter = set.lower_bound(11);
            lower_bound_at_hole = co_await index_at(iter, &set);
        }
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_REQUIRE_MESSAGE(appended_10, "append at 10 was refused");
    BOOST_REQUIRE_MESSAGE(appended_20, "append at 20 was refused");
    BOOST_REQUIRE_MESSAGE(appended_21, "append at 21 was refused");
    BOOST_CHECK_MESSAGE(names == (std::vector<std::string> {journal_name(10), journal_name(21)}),
        "unexpected files after the appends: [" << join(names) << "]");
    BOOST_CHECK_EQUAL(file_count, 2u);
    BOOST_CHECK_EQUAL(tx_count, 3u);
    BOOST_CHECK_EQUAL(first, 10u);
    BOOST_CHECK_EQUAL(last, 21u);
    BOOST_CHECK_MESSAGE(hole_answers_end, "find() answered for an index no record carries");
    BOOST_CHECK_EQUAL(lower_bound_at_hole, 20u);

    bool reloaded = false;
    std::size_t tx_count_after = 0;
    std::uint64_t first_after = 0;
    std::uint64_t last_after = 0;
    bool payloads_read_back = true;
    bool hole_after = false;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, false, 2);
        reloaded = (co_await set.load(*reload_fd, "journal", 3)).ok();
        if (!reloaded)
            co_return;

        tx_count_after = set.transaction_count();
        first_after = set.first_index();
        last_after = set.last_index();
        for (const std::uint64_t index : {10ull, 20ull, 21ull})
        {
            if (!co_await reads_index_with_body(&set, index))
                payloads_read_back = false;
        }
        hole_after = (set.find(11) == set.end());
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(reloaded, "a log with holes did not load as an unconsecutive set");
    BOOST_CHECK_EQUAL(tx_count_after, 3u);
    BOOST_CHECK_EQUAL(first_after, 10u);
    BOOST_CHECK_EQUAL(last_after, 21u);
    BOOST_CHECK_MESSAGE(payloads_read_back, "the reloaded records do not read back with their payloads");
    BOOST_CHECK_MESSAGE(hole_after, "the reloaded set answered find() for an index no record carries");
}

// Records only have to advance: an index at or below the last record is refused, and the log keeps
// the index it had -- the same refusal a consecutive set gives for an index that is not last + 1
BOOST_AUTO_TEST_CASE(test_an_unconsecutive_set_refuses_an_index_that_does_not_advance)
{
    SetCase dirs("set_unconsecutive_refusals");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    bool appended = false;
    Result<void> same_index(ErrCode::DataCorrupt);
    Result<void> behind(ErrCode::DataCorrupt);
    std::uint64_t last = 0;
    std::size_t tx_count = 0;
    std::size_t file_count = 0;
    bool still_answers = false;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, false, 4);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;

        appended = (co_await set.append(make_tx_with_body(10), make_sigs(10, 1))).ok();
        // neither a record at the last index nor one below it has a place in an ordered log
        same_index = co_await set.append(make_tx_with_body(10), make_sigs(11, 1));
        behind = co_await set.append(make_tx_with_body(9), make_sigs(9, 1));

        last = set.last_index();
        tx_count = set.transaction_count();
        file_count = set.journal_file_count();
        still_answers = co_await reads_index_with_body(&set, 10);
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_REQUIRE_MESSAGE(appended, "append at 10 was refused");
    BOOST_CHECK_MESSAGE(!same_index.ok(), "a record at the last index was accepted");
    BOOST_CHECK_MESSAGE(same_index.code() == ErrCode::Invalid,
        "a repeated index should be Invalid, got " << static_cast<int>(same_index.code()));
    BOOST_CHECK_MESSAGE(!behind.ok(), "a record below the last index was accepted");
    BOOST_CHECK_MESSAGE(behind.code() == ErrCode::Invalid,
        "an index going backwards should be Invalid, got " << static_cast<int>(behind.code()));
    BOOST_CHECK_EQUAL(last, 10u);
    BOOST_CHECK_EQUAL(tx_count, 1u);
    BOOST_CHECK_EQUAL(file_count, 1u);
    BOOST_CHECK_MESSAGE(still_answers, "the record before the refused appends does not read back");
}

// A batch may hold holes, because each record in it only has to follow the one before it, but it
// may not go backwards: a batch that repeats the log's last index is refused whole, and the next
// one that steps forward lands behind it
BOOST_AUTO_TEST_CASE(test_an_unconsecutive_batch_may_hold_holes_but_not_go_backwards)
{
    SetCase dirs("set_unconsecutive_batch");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    Result<void> holed(ErrCode::DataCorrupt);
    Result<void> backwards(ErrCode::DataCorrupt);
    std::uint64_t last_after_backwards = 0;
    Result<void> onwards(ErrCode::DataCorrupt);
    std::size_t tx_count = 0;
    std::uint64_t last = 0;
    bool payloads_read_back = true;
    bool holes_answer_end = false;
    bool walk_ran = false;
    WalkResult walked;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, false, 8);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;

        TxBatch with_holes({10, 20, 30});
        holed = co_await set.append_batch(with_holes.entries());
        if (!holed.ok())
            co_return;

        // 30 is the log's last index, so this batch cannot start there
        TxBatch going_back({30, 40});
        backwards = co_await set.append_batch(going_back.entries());
        last_after_backwards = set.last_index();

        TxBatch going_on({31, 40});
        onwards = co_await set.append_batch(going_on.entries());

        tx_count = set.transaction_count();
        last = set.last_index();
        for (const std::uint64_t index : {10ull, 20ull, 30ull, 31ull, 40ull})
        {
            if (!co_await reads_index_with_body(&set, index))
                payloads_read_back = false;
        }
        holes_answer_end = (set.find(15) == set.end()) && (set.find(35) == set.end());

        {
            auto first_iter = set.begin();
            walk_ran = co_await walk_to_end(first_iter, &set, &walked);
        }
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_REQUIRE_MESSAGE(holed.ok(), "a batch with holes was refused by an unconsecutive set: "
        << static_cast<int>(holed.code()));
    BOOST_CHECK_MESSAGE(!backwards.ok(), "a batch that starts at the last index was accepted");
    BOOST_CHECK_MESSAGE(backwards.code() == ErrCode::Invalid,
        "a batch going backwards should be Invalid, got " << static_cast<int>(backwards.code()));
    BOOST_CHECK_EQUAL(last_after_backwards, 30u);
    BOOST_REQUIRE_MESSAGE(onwards.ok(), "the batch that steps forward was refused: "
        << static_cast<int>(onwards.code()));
    BOOST_CHECK_EQUAL(tx_count, 5u);
    BOOST_CHECK_EQUAL(last, 40u);
    BOOST_CHECK_MESSAGE(payloads_read_back, "the batch records do not read back with their payloads");
    BOOST_CHECK_MESSAGE(holes_answer_end, "find() answered for an index no record carries");
    BOOST_CHECK_MESSAGE(walk_ran && walked.finished, "the walk over a log with holes did not finish on end()");
    BOOST_CHECK_MESSAGE(walked.indices == (std::vector<std::uint64_t> {10, 20, 30, 31, 40}),
        "the walk visited [" << join_indices(walked.indices) << "]");
    BOOST_CHECK_MESSAGE(walked.bodies == (std::vector<std::string> {"10", "20", "30", "31", "40"}),
        "the walk read a payload that is not the one its index was written with");
}

// An overlap is missing data whatever the set allows: two files cannot both claim index 20, so the
// directory is refused -- the file contents alone are legal here, since a hole inside a file is
// exactly what this store permits
BOOST_AUTO_TEST_CASE(test_an_unconsecutive_load_refuses_files_that_overlap)
{
    SetCase dirs("set_unconsecutive_overlap");

    write_journal_file(dirs.journal() / journal_name(10), 10,
        { build_block(make_tx_with_body(10), make_sigs(10, 1)),
          build_block(make_tx_with_body(20), make_sigs(20, 1)) },
        2);
    write_journal_file(dirs.journal() / journal_name(20), 20,
        { build_block(make_tx_with_body(20), make_sigs(21, 1)),
          build_block(make_tx_with_body(30), make_sigs(30, 1)) },
        2);

    const SetLoadResult loaded = load_set(dirs.root(), false, 2, 3);
    BOOST_REQUIRE_MESSAGE(!loaded.loaded.ok(), "two files claiming index 20 loaded as one log");
    BOOST_CHECK_MESSAGE(loaded.loaded.code() == ErrCode::DataCorrupt,
        "an overlap should be DataCorrupt, got " << static_cast<int>(loaded.loaded.code()));
    BOOST_CHECK_MESSAGE(!loaded.is_loaded, "a refused load left the set reporting itself as loaded");
    BOOST_CHECK_EQUAL(loaded.file_count, 0u);
}

// The base is a lower bound and nothing more: a first record at or below it is data the caller
// already has, and one above it is fine however far above -- that is the whole difference from the
// consecutive set, which asks for exactly base + 1
BOOST_AUTO_TEST_CASE(test_an_unconsecutive_load_needs_a_first_record_after_the_base)
{
    SetCase dirs("set_unconsecutive_base");

    write_journal_file(dirs.journal() / journal_name(9), 9,
        { build_block(make_tx_with_body(9), make_sigs(9, 1)) }, 2);

    // at the base: a record the caller has applied already
    const SetLoadResult at_base = load_set(dirs.root(), false, 2, 9);
    BOOST_REQUIRE_MESSAGE(!at_base.loaded.ok(), "a log starting at the base loaded");
    BOOST_CHECK_MESSAGE(at_base.loaded.code() == ErrCode::DataCorrupt,
        "a first record at the base should be DataCorrupt, got " << static_cast<int>(at_base.loaded.code()));
    BOOST_CHECK_EQUAL(at_base.file_count, 0u);

    // one below the base, and one above it: the second is the log this store is meant to read
    const SetLoadResult below_base = load_set(dirs.root(), false, 2, 10);
    BOOST_CHECK_MESSAGE(!below_base.loaded.ok(), "a log entirely below the base loaded");

    const SetLoadResult after_base = load_set(dirs.root(), false, 2, 8);
    BOOST_REQUIRE_MESSAGE(after_base.loaded.ok(), "a log one index after the base was refused: "
        << static_cast<int>(after_base.loaded.code()));
    BOOST_CHECK_EQUAL(after_base.file_count, 1u);
    BOOST_CHECK_EQUAL(after_base.first_index, 9u);
    BOOST_CHECK_EQUAL(after_base.last_index, 9u);
    BOOST_CHECK_EQUAL(after_base.tx_count, 1u);
}

// The recovery rule does not depend on continuity: the newest file is the one a crash can leave
// torn, and it is cut back the same way, with the record the torn bytes were meant to be appended
// afterwards
BOOST_AUTO_TEST_CASE(test_an_unconsecutive_load_recovers_a_torn_newest_file)
{
    SetCase dirs("set_unconsecutive_torn_newest");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    const std::string block10 = build_block(make_tx_with_body(10), make_sigs(10, 1));
    const std::string block20 = build_block(make_tx_with_body(20), make_sigs(20, 1));
    const std::string block30 = build_block(make_tx_with_body(30), make_sigs(30, 1));
    const std::string block31 = build_block(make_tx_with_body(31), make_sigs(31, 1));
    const std::int64_t intact_size = kFileHeaderSize + block30.size();

    write_journal_file(dirs.journal() / journal_name(10), 10, { block10, block20 }, 4);
    const fs::path newest = dirs.journal() / journal_name(30);
    write_journal_file(newest, 30, { block30 }, 4);
    append_to_file(newest, block31.substr(0, block31.size() / 2));
    BOOST_REQUIRE_GT(size_of(newest), intact_size);

    bool loaded = false;
    bool appended = false;
    bool payloads_read_back = true;
    bool torn_record_absent = false;
    std::size_t file_count = 0;
    std::size_t tx_count = 0;
    std::uint64_t first = 0;
    std::uint64_t last = 0;
    std::int64_t size_after_load = -1;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, false, 4);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;

        file_count = set.journal_file_count();
        tx_count = set.transaction_count();
        first = set.first_index();
        last = set.last_index();
        size_after_load = size_quiet(newest);

        for (const std::uint64_t index : {10ull, 20ull, 30ull})
        {
            if (!co_await reads_index_with_body(&set, index))
                payloads_read_back = false;
        }
        torn_record_absent = (set.find(31) == set.end());

        appended = (co_await set.append(make_tx_with_body(31), make_sigs(31, 1))).ok();
        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a directory whose newest file is torn did not load");
    BOOST_CHECK_EQUAL(file_count, 2u);
    BOOST_CHECK_EQUAL(tx_count, 3u);
    BOOST_CHECK_EQUAL(first, 10u);
    BOOST_CHECK_EQUAL(last, 30u);
    BOOST_CHECK_EQUAL(size_after_load, intact_size);
    BOOST_CHECK_MESSAGE(payloads_read_back, "the recovered log does not hold 10, 20 and 30");
    BOOST_CHECK_MESSAGE(torn_record_absent, "the torn record was counted after the recovery");
    BOOST_CHECK_MESSAGE(appended, "a journal could not be continued after recovering its tail");
}

// And a torn file before the newest is refused for an unconsecutive set too: recovery only ever
// belongs to the file a crash could still have been writing
BOOST_AUTO_TEST_CASE(test_an_unconsecutive_load_refuses_a_torn_file_before_the_newest)
{
    SetCase dirs("set_unconsecutive_torn_older");

    const std::string block10 = build_block(make_tx_with_body(10), make_sigs(10, 1));
    const std::string block20 = build_block(make_tx_with_body(20), make_sigs(20, 1));
    const std::string block30 = build_block(make_tx_with_body(30), make_sigs(30, 1));
    const std::int64_t torn_size = static_cast<std::int64_t>(kFileHeaderSize + block10.size() + 7);

    const fs::path older = dirs.journal() / journal_name(10);
    write_journal_file(older, 10, { block10, block20 }, 4);
    truncate_file(older, static_cast<std::size_t>(torn_size));
    write_journal_file(dirs.journal() / journal_name(30), 30, { block30 }, 4);

    const SetLoadResult loaded = load_set(dirs.root(), false, 4, 3);
    BOOST_REQUIRE_MESSAGE(!loaded.loaded.ok(), "a torn file before the newest did not stop the load");
    BOOST_CHECK_MESSAGE(loaded.loaded.code() == ErrCode::DataCorrupt,
        "a torn older file should be DataCorrupt, got " << static_cast<int>(loaded.loaded.code()));
    BOOST_CHECK_EQUAL(loaded.file_count, 0u);
    BOOST_CHECK_EQUAL(size_of(older), torn_size);
}

// ------------------------------------------------ find and the walk around every hole --

// find() says "no record" for an index a hole swallowed, lower_bound() steps over it to the next
// record, and a walk crosses both the holes inside a file and the hole between two files. That is
// the six positions a cursor can be asked about, plus the two ends.
BOOST_AUTO_TEST_CASE(test_an_unconsecutive_find_answers_around_every_hole)
{
    SetCase dirs("set_unconsecutive_find");
    // journal_10 holds 10 and 20, journal_40 holds 40 and 50: a hole inside each file, and one
    // between them
    write_journal_file(dirs.journal() / journal_name(10), 10,
        { build_block(make_tx_with_body(10), make_sigs(10, 1)),
          build_block(make_tx_with_body(20), make_sigs(20, 1)) },
        2);
    write_journal_file(dirs.journal() / journal_name(40), 40,
        { build_block(make_tx_with_body(40), make_sigs(40, 1)),
          build_block(make_tx_with_body(50), make_sigs(50, 1)) },
        2);

    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());

    bool loaded = false;
    std::vector<std::uint64_t> find_answers;
    std::vector<std::uint64_t> lower_bound_indices;
    bool payloads_read_back = true;
    bool from_hit_ran = false;
    WalkResult from_hit;
    bool whole_ran = false;
    WalkResult whole;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        JournalSet set(s, false, 2);
        loaded = (co_await set.load(*set_fd, "journal", 3)).ok();
        if (!loaded)
            co_return;

        // below the first record, the first file's first and last record, the hole inside the
        // first file, the hole between the files, the second file's first and last record, past
        // the end, and the "no index" spelling
        const std::vector<std::uint64_t> find_probes {
            0, 10, 15, 20, 25, 40, 50, 55, kNoIndex};
        for (const std::uint64_t probe : find_probes)
        {
            auto iter = set.find(probe);
            find_answers.push_back(co_await index_at(iter, &set));
        }

        for (const std::uint64_t probe : {0ull, 15ull, 25ull, 40ull, 50ull, 51ull})
        {
            auto iter = set.lower_bound(probe);
            lower_bound_indices.push_back(co_await index_at(iter, &set));
        }

        for (const std::uint64_t index : {10ull, 20ull, 40ull, 50ull})
        {
            if (!co_await reads_index_with_body(&set, index))
                payloads_read_back = false;
        }

        // a walk from a record find() reached crosses the hole between the two files, which is the
        // step the cursor takes through lower_bound_pos() of the next index
        {
            auto iter = set.find(20);
            if (iter != set.end())
                from_hit_ran = co_await walk_to_end(iter, &set, &from_hit);
        }

        {
            auto first_iter = set.begin();
            whole_ran = co_await walk_to_end(first_iter, &set, &whole);
        }

        co_await set.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a log with holes did not load as an unconsecutive set");
    const std::vector<std::uint64_t> expected_find {
        kNoIndex, 10, kNoIndex, 20, kNoIndex, 40, 50, kNoIndex, kNoIndex };
    BOOST_CHECK_MESSAGE(find_answers == expected_find,
        "find() answered [" << join_indices(find_answers) << "]");
    const std::vector<std::uint64_t> expected_lower_bound { 10, 20, 40, 40, 50, kNoIndex };
    BOOST_CHECK_MESSAGE(lower_bound_indices == expected_lower_bound,
        "lower_bound() answered [" << join_indices(lower_bound_indices) << "]");
    BOOST_CHECK_MESSAGE(payloads_read_back, "a record does not read back with the payload it was written with");

    BOOST_CHECK_MESSAGE(from_hit_ran && from_hit.finished, "the walk from 20 did not finish on end()");
    BOOST_CHECK_MESSAGE(from_hit.indices == (std::vector<std::uint64_t> {20, 40, 50}),
        "the walk from 20 visited [" << join_indices(from_hit.indices) << "]");
    BOOST_CHECK_MESSAGE(from_hit.bodies == (std::vector<std::string> {"20", "40", "50"}),
        "the walk from 20 read a payload that is not the one its index was written with");

    BOOST_CHECK_MESSAGE(whole_ran && whole.finished, "the walk from begin() did not finish on end()");
    BOOST_CHECK_MESSAGE(whole.indices == (std::vector<std::uint64_t> {10, 20, 40, 50}),
        "the walk from begin() visited [" << join_indices(whole.indices) << "]");
    BOOST_CHECK_MESSAGE(whole.bodies == (std::vector<std::string> {"10", "20", "40", "50"}),
        "the walk from begin() read a payload that is not the one its index was written with");
}

// The same span of files read the other way: 42 records over 14 files, three per file, with the
// file starts ten apart -- a hole sits inside every file and another one between every two files. A
// walk started on the second record of the fifth file still crosses the nine boundaries after it.
BOOST_AUTO_TEST_CASE(test_an_unconsecutive_long_walk_crosses_every_file)
{
    SetCase dirs("set_unconsecutive_long_walk");
    std::unique_ptr<int> set_fd = journal_dir_fd(dirs.root());
    std::unique_ptr<int> reload_fd = journal_dir_fd(dirs.root());

    constexpr std::uint64_t kBase = 3;
    constexpr std::uint64_t kFirst = 10;
    constexpr std::uint64_t kStep = 10;  // the seven-index hole between two files
    constexpr std::uint32_t kPerFile = 3;
    constexpr std::uint64_t kGroups = 14;
    constexpr std::uint64_t kHit = 51;  // the second record of journal_50, the fifth file
    constexpr std::uint64_t kLast = kFirst + (kGroups - 1) * kStep + (kPerFile - 1);

    // what the two walks have to hand back, each payload spelled as its index was written
    std::vector<std::uint64_t> expected_whole;
    std::vector<std::string> expected_whole_bodies;
    std::vector<std::uint64_t> expected_from_hit;
    std::vector<std::string> expected_from_hit_bodies;
    for (std::uint64_t group = 0; group < kGroups; ++group)
    {
        for (std::uint64_t offset = 0; offset < kPerFile; ++offset)
        {
            const std::uint64_t index = kFirst + group * kStep + offset;
            expected_whole.push_back(index);
            expected_whole_bodies.push_back(std::to_string(index));
            if (index >= kHit)
            {
                expected_from_hit.push_back(index);
                expected_from_hit_bodies.push_back(std::to_string(index));
            }
        }
    }

    bool loaded = false;
    bool appended = true;
    bool reloaded = false;
    std::size_t file_count = 0;
    std::size_t tx_count = 0;
    std::uint64_t first = 0;
    std::uint64_t last = 0;
    std::vector<std::uint64_t> find_answers;
    std::vector<std::uint64_t> lower_bound_indices;
    bool from_hit_ran = false;
    WalkResult from_hit;
    bool whole_ran = false;
    WalkResult whole;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        {
            JournalSet set(s, false, kPerFile);
            loaded = (co_await set.load(*set_fd, "journal", kBase)).ok();
            if (!loaded)
                co_return;

            for (std::uint64_t group = 0; group < kGroups; ++group)
            {
                for (std::uint64_t offset = 0; offset < kPerFile; ++offset)
                {
                    const std::uint64_t index = kFirst + group * kStep + offset;
                    if (!(co_await set.append(make_tx_with_body(index), make_sigs(index, 1))).ok())
                    {
                        appended = false;
                        co_return;
                    }
                }
            }

            co_await set.unload();
        }

        {
            JournalSet set(s, false, kPerFile);
            reloaded = (co_await set.load(*reload_fd, "journal", kBase)).ok();
            if (!reloaded)
                co_return;

            file_count = set.journal_file_count();
            tx_count = set.transaction_count();
            first = set.first_index();
            last = set.last_index();

            // below the log, its first record, the hole inside the first file, the hole between the
            // first two files, the second file's first record, the records around the hit, the hole
            // inside the fifth file, a hole further on, the last file's records, past the end, and
            // the "no index" spelling
            const std::vector<std::uint64_t> find_probes {
                0, kFirst - 1, kFirst, kFirst + 2, kFirst + 3, kFirst + kStep - 1,
                kFirst + kStep, kHit - 1, kHit, kHit + 2, 77, kLast - 2, kLast - 1, kLast,
                kLast + 1, kNoIndex};
            for (const std::uint64_t probe : find_probes)
            {
                auto iter = set.find(probe);
                find_answers.push_back(co_await index_at(iter, &set));
            }

            // lower_bound() steps over both kinds of hole: 13 and 19 answer 20, 53 answers 60, 77
            // answers 80
            const std::vector<std::uint64_t> lower_bound_probes {
                0, kFirst + 3, kFirst + kStep - 1, kHit + 2, 77, kLast, kLast + 1};
            for (const std::uint64_t probe : lower_bound_probes)
            {
                auto iter = set.lower_bound(probe);
                lower_bound_indices.push_back(co_await index_at(iter, &set));
            }

            {
                auto iter = set.find(kHit);
                if (iter != set.end())
                    from_hit_ran = co_await walk_to_end(iter, &set, &from_hit);
            }

            {
                auto first_iter = set.begin();
                whole_ran = co_await walk_to_end(first_iter, &set, &whole);
            }

            co_await set.unload();
        }
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh set did not load");
    BOOST_REQUIRE_MESSAGE(appended, "appending 42 records over 14 files failed");
    BOOST_REQUIRE_MESSAGE(reloaded, "the log did not load back as an unconsecutive set");
    BOOST_CHECK_EQUAL(file_count, 14u);
    BOOST_CHECK_EQUAL(tx_count, 42u);
    BOOST_CHECK_EQUAL(first, kFirst);
    BOOST_CHECK_EQUAL(last, kLast);

    const std::vector<std::uint64_t> expected_find {
        kNoIndex, kNoIndex, kFirst, kFirst + 2, kNoIndex, kNoIndex, kFirst + kStep, kHit - 1, kHit,
        kNoIndex, kNoIndex, kLast - 2, kLast - 1, kLast, kNoIndex, kNoIndex};
    BOOST_CHECK_MESSAGE(find_answers == expected_find,
        "find() answered [" << join_indices(find_answers) << "]");
    const std::vector<std::uint64_t> expected_lower_bound {kFirst, 20, 20, 60, 80, kLast, kNoIndex};
    BOOST_CHECK_MESSAGE(lower_bound_indices == expected_lower_bound,
        "lower_bound() answered [" << join_indices(lower_bound_indices) << "]");

    BOOST_CHECK_MESSAGE(from_hit_ran && from_hit.finished, "the walk from 51 did not finish on end()");
    BOOST_CHECK_MESSAGE(from_hit.indices == expected_from_hit,
        "the walk from 51 visited " << from_hit.indices.size() << " records, expected "
            << expected_from_hit.size());
    BOOST_CHECK_MESSAGE(from_hit.bodies == expected_from_hit_bodies,
        "the walk from 51 read a payload that is not the one its index was written with");

    BOOST_CHECK_MESSAGE(whole_ran && whole.finished, "the walk from begin() did not finish on end()");
    BOOST_CHECK_MESSAGE(whole.indices == expected_whole,
        "the walk from begin() visited " << whole.indices.size() << " records, expected "
            << expected_whole.size());
    BOOST_CHECK_MESSAGE(whole.bodies == expected_whole_bodies,
        "the walk from begin() read a payload that is not the one its index was written with");
}

BOOST_AUTO_TEST_SUITE_END()


