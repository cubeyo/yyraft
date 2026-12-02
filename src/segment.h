#pragma once

#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unistd.h>
#include <vector>

#include "state.h"
#include "config.h"
#include "error_code.h"
#include "journal.h"
#include "recycle.h"
#include "tool.h"
#include "yyasio.h"

namespace yyraft
{
namespace raft
{

/// \brief what the segment module reports to the status endpoint
/// Holds scalar fields and other status structs only: a report is a copy taken while the segments
/// stand still, so it stays valid after they have been unloaded or recycled
struct SegmentStatus
{
    /// \brief what one segment reports about itself
    struct TxSegmentStatus
    {
        /// the index of the snapshot this segment starts from
        std::uint64_t index = 0;

        /// how many readers hold this segment pinned right now
        std::uint32_t pin_cnt = 0;

        /// when the reservation window closes, in steady-clock ticks. compare it against the clock's
        /// current tick to tell whether the segment is still promised to a peer
        std::uint64_t reserve_until = 0;

        /// the user files the snapshot this segment was loaded from recorded
        std::vector<message::FileDesc> snapshot_files;

        /// the journal it was loaded with: loaded == false for a segment that is not loaded
        JournalFileSetStatus journal;
    };

    /// the trim's configuration: how far a segment may fall behind before it is dropped, how many
    /// are kept, and for how long a segment handed to a peer stays reserved
    std::uint32_t segment_gap = 0;
    std::uint32_t preserve_count = 0;
    std::uint32_t preserve_seconds = 0;

    /// one entry per segment the manager holds, in the order the log continues in
    std::vector<TxSegmentStatus> segments;
};

// Persistent data are splitted into segments
// Each segment contains a snapshot and a set of journal files
// Transactions are appended to journal files in index order
// The snapshot indicates the initial state of the segment
// The transactions are appended to the snapshot to form a new state
class TxSegment
{
public:
    /// directory tree:
    /// parent_dir
    /// ├── segment_00000000000000000000
    /// │   ├── snapshot
    /// │   |   ├── raft.bin
    /// │   |   ├── inventory.bin
    /// │   |   └── user_data
    /// │   |       └── ... user files ...
    /// │   └── journal
    /// │       ├── journal_000000000001
    /// │       ├── journal_000000001000
    /// │       └── ...
    /// ├── segment_00000000000000000100.tmp (unpublished segment)
    /// │   ├── ...
    static constexpr std::string_view kSnapshotDir = "snapshot";
    static constexpr std::string_view kJournalDir = "journal";
    static constexpr std::string_view kUserSnapshotDir = "user_data";
    static constexpr std::string_view kInventoryFileName = "inventory.bin";
    static constexpr std::string_view kStateFileName = "raft.bin";

    /// transactions per journal file. JournalHelper::create() takes the capacity from its caller
    /// instead of holding one of its own, so the value comes from here and stays the same for the
    /// whole segment -- it is written into the header of every journal file the segment creates
    static constexpr std::uint32_t kDefaultTxPerFile = 65536;

public:
    explicit TxSegment(
        yyasio::Scheduler* scheduler,
        std::uint32_t tx_per_file = kDefaultTxPerFile)
        : _scheduler(scheduler)
        , _tx_per_file(tx_per_file)
        , _reserve_until(std::chrono::steady_clock::now())
    {}

    /// \brief whether the segment is in use right now: a reader is walking it, or somebody has been
    ///        promised its files for a while yet
    /// The pin says somebody is inside the segment this very moment, the window says it was handed
    /// to a peer that has not come back for the bytes yet -- only get_segment_meta() and
    /// get_segment_data() extend it. A segment nobody was promised is therefore free to go at once,
    /// which is what lets unload() drop one right after it was read.
    bool in_usage() const
    {
        return _pin_cnt > 0 || std::chrono::steady_clock::now() < _reserve_until;
    }

    /// \brief keep this segment pinned until the returned object goes away
    /// The count is mutable, so a const reader -- list_files() is one -- pins through here rather
    /// than needing the segment to be non-const.
    tool::PinScoped<TxSegment> pin_scope() { return tool::PinScoped<TxSegment>(this); }
    void pin() { ++_pin_cnt; }
    void unpin() { assert(_pin_cnt > 0); --_pin_cnt; }

    /// \brief keep the segment reserved for <seconds> from now
    /// Measured from the call rather than from the window already held, so a second extension
    /// replaces the first instead of adding to it. The window starts out run out at construction, so
    /// this is also what opens it for the first time.
    void extend_reserve_time(std::uint32_t seconds)
    {
        _reserve_until = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    }

    /// \brief Append one transaction at the segment's next index, refusing a closed, unloaded or
    ///        out-of-order one
    /// A refusal leaves nothing behind -- the set keeps its next index where it was and the record it
    /// could not write is cut off -- so the same append can be retried.
    yyasio::Task<Result<void>> append(const message::Transaction& tx, const message::SigSet& signatures);

    /// \brief Append a whole batch of transactions, in the order given, and make it durable once
    /// The batch has to continue the segment's log from next_index() with no gap, and is written as
    /// several blocks but synced once -- that one sync instead of one per record is what makes it
    /// cheaper than the records it holds. A refusal leaves the log where it was, so the batch can be
    /// retried.
    yyasio::Task<Result<void>> batch_append(
        const std::vector<std::tuple<message::Transaction*, message::SigSet>>& txs);

    /// \brief Read the segment back from its directory: the snapshot, the inventory, the user data
    ///        the inventory names, and every journal file in index order
    yyasio::Task<Result<void>> load(int parent_fd, const std::string& dir_name);

    /// \brief Build <state> from this segment: the raft state its snapshot recorded, the user
    ///        machine's snapshot, and every transaction the journal holds after it, applied in order
    /// Only a loaded segment can be set up, since the journal is what says which transactions follow
    /// the snapshot, and <state> has to be empty and hold the user machine those operations apply to.
    /// The work happens in a local State handed over at the very end, so a refusal leaves <state>
    /// exactly as it was.
    yyasio::Task<Result<void>> setup(State* state);

    /// \brief give up the journal set and the directory descriptor
    /// Only for a segment nothing is looking at -- in_usage() has to be false -- since unloading one
    /// that is being read would hand a reader a closed descriptor.
    yyasio::Task<void> unload();

    size_t transaction_count() const;

    /// \brief fill <status> with what this segment reports about itself
    void dump_status(SegmentStatus::TxSegmentStatus* status) const;

    /// \brief whether load() has run and nothing has given the journal back since
    /// The descriptor and the journal set are installed and given up together, so the descriptor
    /// answers this -- not the file count, which stays zero for a journal never appended to.
    bool is_loaded() const
    {
        return _working_dir_fd >= 0;
    }

    /// \brief the journal files this segment was loaded with, only after a successful load() -- an
    ///        unloaded segment holds no set, so asking for one is a caller bug
    JournalSet& journal()
    {
        assert (is_loaded());
        return *_journal;
    }

    /// \brief the index the next append goes to
    /// A journal never appended to holds no index of its own, so this answers the snapshot's index
    /// plus one: a segment's log continues right after its snapshot.
    std::uint64_t next_index() const
    {
        assert (is_loaded());
        if (_journal->transaction_count() == 0)
            return _snapshot_index + 1;
        return _journal->last_index() + 1;
    }

    /// \brief the index of the snapshot this segment was loaded from
    std::uint64_t snapshot_index() const
    {
        assert (is_loaded());
        return _snapshot_index;
    }

    /// \brief every file a peer has to download to hold this segment, named relative to the segment
    ///        directory: <snapshot>/user_data/<...>, <journal>/journal_<index>, <snapshot>/inventory.bin
    ///        and <snapshot>/raft.bin
    /// These are what a fetch installs the segment from, so a name carries the whole walk down from
    /// the segment directory rather than only the entry inside it. The journal set leaves out the
    /// file it is still appending to, so a segment being written to lists only the files behind it.
    yyasio::Task<Result<std::vector<message::FileDesc>>> list_files();

    /// \brief read <length> bytes at <offset> of <file_name> into <buf>, answering a short read as a
    ///        refusal so that success leaves exactly <length> bytes in <buf>
    /// <file_name> is a name list_files() handed out and goes to openat(2) as it came, resolved
    /// against the segment's own directory. It comes off the wire, so it has to stay below that
    /// directory -- tool::is_safe_name() is what says so, and nothing is opened otherwise. The range
    /// is not compared against the file first: read_exact() reports how far it got, and a range past
    /// the end and a file that shrank under it are the same answer from there.
    yyasio::Task<Result<void>> get_data(
        const std::string& file_name, std::uint64_t offset, std::uint64_t length, char* buf);

    /// fallback only, for a segment destroyed without co_await unload() first. it cannot be the
    /// normal path: the blocking close here runs on the scheduler thread
    ~TxSegment()
    {
        if (_working_dir_fd >= 0)
        {
            ::close(_working_dir_fd);
            _working_dir_fd = -1;
        }
    }
private:
    friend struct SegmentHelper;

    yyasio::Scheduler* _scheduler;
    int _working_dir_fd = -1;
    const std::uint32_t _tx_per_file;
    std::vector<message::FileDesc> _user_snapshot_files;

    /// the journal half of the segment: the files below journal/ and the descriptor that names the
    /// directory, as one set. nullptr exactly while the segment is not loaded -- load() installs it
    /// and unload() drops it -- which is also how "has this segment been read" is answered
    std::unique_ptr<JournalSet> _journal;

    /// the index the snapshot this segment was loaded from recorded. The journal continues at the one
    /// after it, so it is what next_index() answers while the journal holds no record yet -- the set
    /// has no index of its own then. The max value stays for a segment that was never loaded.
    std::uint64_t _snapshot_index = std::numeric_limits<std::uint64_t>::max();

    /// how many readers have this segment pinned: list_files() and the manager's feed calls add one
    /// for as long as they run. It is the "somebody is inside this right now" half of in_usage(),
    /// and mutable because pinning a segment for the duration of a read is exactly what a const
    /// listing does
    mutable std::uint32_t _pin_cnt = 0;

    /// when the segment stops being reserved: the window starts out run out, and extend_reserve_time()
    /// opens it when the segment's files are handed to a peer that will come back for them
    std::chrono::steady_clock::time_point _reserve_until;
};

/// \brief Helpers to do on-disk works
struct SegmentHelper
{
public:
    SegmentHelper(
        yyasio::Scheduler* scheduler, int parent_dir_fd)
        : _scheduler(scheduler)
        , _parent_dir_fd(parent_dir_fd)
    {}

    yyasio::Task<Result<void>> create_segment(const State& state);

    yyasio::Task<Result<void>> remove_segment(std::uint64_t index, RecycleHandler* handler);

    yyasio::Task<Result<void>> remove_unpublished(RecycleHandler* handler);

    yyasio::Task<Result<std::set<std::uint64_t>>> list_segments();

public:
    // also used by segment fetcher to install transferred segment to target dir
    static std::string segment_dir_name(std::uint64_t index)
    {
        return dir_name_formatter().name(index);
    }

private:

    static constexpr std::string_view kUnpublishedDirSuffix = ".tmp";

    /// segment directory names: "segment_" followed by the index, zero-padded to a fixed width. The
    /// padding is what makes every name the same length, so "segment_5" left next to the segments is
    /// not read as the same directory as "segment_00000000000000000005"
    static const tool::FileNameFormatter& dir_name_formatter()
    {
        static const tool::FileNameFormatter formatter("segment_");
        return formatter;
    }

    static std::string segment_tmp_dirname(std::uint64_t index)
    {
        return segment_dir_name(index) + std::string(kUnpublishedDirSuffix);
    }

    /// \brief the index a published segment directory name carries: "segment_" followed by exactly
    ///        the padded index and nothing else -- "segment_5", "segment_5.tmp" and any other width
    ///        do not parse
    static bool parse_segment_dir_name(const std::string& name, std::uint64_t* index);

    /// \brief the same for a build directory that never reached its final name: "segment_<index>.tmp"
    static bool parse_unpublished_dir_name(const std::string& name, std::uint64_t* index);

    yyasio::Scheduler* _scheduler;
    const int _parent_dir_fd;
};

// manage all segments
class SegmentManager
{
public:
    explicit SegmentManager(
        yyasio::Scheduler* scheduler,
        State* state,
        RecycleBin* recycle_bin,
        const Config& config)
        : _scheduler(scheduler)
        , _state(state)
        , _tx_per_file(config.raft.transaction_per_journal_file)
        , _recycle_handler(recycle_bin->register_handler("Segment", config.raft.segment_recycle_preserve_count))
        , _segment_gap(config.raft.segment_gap)
        , _segment_preserve_count(config.raft.segment_preserve_count)
        , _preserve_seconds_to_feed_segment(config.raft.segment_feed_preserve_seconds)
    {}

    /// \brief append one transaction to the log -- a run of one through batch_add_transaction
    /// A refusal is returned rather than ending the process here: retrying it or stopping on it is
    /// the caller's call, exactly as for the batch form.
    yyasio::Task<Result<void>> add_transaction(const message::Transaction& tx, const message::SigSet& signatures);

    /// \brief append several transactions as one run, so the whole batch costs one fsync
    /// The newest segment takes them as a batch; the snapshot at the segment gap, the trim past the
    /// preserve count and the retry of an IO failure all happen here, the same way for one record as
    /// for many. A refusal leaves nothing behind, so the run can be handed over again.
    yyasio::Task<Result<void>> batch_add_transaction(const std::vector<std::tuple<message::Transaction*, message::SigSet>>& txs);

    /// \brief read back the transaction at <index>, with the signatures recorded beside it, or
    ///        report NotFound when no loaded segment stores it
    /// Segments are keyed by the index their snapshot was taken at and tile the log from there, so
    /// the one storing <index> is the last that starts at or below it. An index a snapshot covers,
    /// and one past what the journal holds (still unapplied, hence in the unapplied journal), are
    /// both outside what this manager can produce. The segment is pinned for the whole call so the
    /// trim cannot recycle it mid-read, and <tx>/<sigs> are written only on success.
    yyasio::Task<Result<void>> get(std::uint64_t index, message::Transaction* tx, message::SigSet* sigs);

    yyasio::Task<Result<void>> open(int parent_fd, const std::string& dir_name);
    yyasio::Task<Result<void>> close();

    /// \brief Load all segments into _segments map
    yyasio::Task<Result<void>> load_segments();

    yyasio::Task<Result<void>> force_unload_segments();

    bool empty() const { return _segments.empty(); }

    /// \brief append one entry per segment this manager holds to status->segments
    void dump_status(SegmentStatus* status) const;

    yyasio::Task<Result<void>> setup_latest_segment();

    /// \brief the lowest segment index the log from the newest segment continues at
    /// A segment counts in only while the one below it ends where its snapshot starts, so this walks
    /// down to the oldest segment still connected to the newest one
    std::uint64_t smallest_index() const
    {
        assert (!_segments.empty());

        auto upper = _segments.rbegin();
        std::uint64_t smallest = upper->first;
        auto lower = upper;
        ++lower;
        while (lower != _segments.rend()
                && lower->second->next_index() == upper->second->snapshot_index() + 1)
        {
            smallest = lower->first;
            upper = lower;
            ++lower;
        }
        return smallest;
    }

    /// \brief the index of the newest segment's snapshot, i.e. the last index a snapshot holds
    std::uint64_t largest_index() const { return _segments.rbegin()->first; }

    /// \brief the last index the newest segment's log holds: a record the journal carries, or the
    ///        snapshot's own index while the journal has not been appended to yet
    std::uint64_t largest_journal_index() const { return _segments.rbegin()->second->next_index() - 1;}

    /// \brief clear the way for a segment fetched at <index>, answering this manager's directory
    ///        descriptor and the name the new segment is to be installed under
    /// A directory already under that name is a build that never became usable -- load_segments()
    /// stops at the first segment it cannot read, so it stays behind while nothing accounts for it --
    /// and moves into the recycle bin by a single rename before the fetched tree takes the name. An
    /// index this manager already holds is a caller bug: moving its directory away would leave the
    /// loaded journal and snapshot descriptors pointing at an unlinked tree.
    yyasio::Task<Result<std::tuple<int, std::string>>> prepare_for_install(std::uint64_t index);

    int dirfd() const { assert (_dirfd >= 0); return _dirfd; }
    /// \brief fill <meta> with what a peer needs to fetch the segment at <index>: its index and the
    ///        list of the files below its directory
    /// The list is list_files(), so a journal file still being appended to is not in it, and the
    /// segment is pinned while the listing suspends on io. The reservation window is pushed out only
    /// once the listing has come back and <meta> is about to be filled: the pin covers this call, the
    /// window covers the caller's fetch after it, so a refusal never leaves a window nobody uses.
    yyasio::Task<bool> get_segment_meta(std::uint64_t index, message::SegmentMessage* meta);

    /// \brief read the range <desc> names out of the segment at desc.index into <data>, answering
    ///        true only when <data> holds exactly the range that was asked for
    /// The name comes off the wire, so it is resolved one component at a time below the segment
    /// directory and never used as a path of its own: a peer names a file inside a segment, not a
    /// place on this node. The segment is pinned while the read runs, so the trim cannot recycle its
    /// directory out from under the walk.
    yyasio::Task<bool> get_segment_data(const message::SegmentFileDataDesc& desc, std::string* data);

private:
    /// \brief write <txs> into <segment>, retrying an IO failure the way take_snapshot() retries a
    ///        create
    yyasio::Task<Result<void>> batch_append_transaction(
        TxSegment* segment, const std::vector<std::tuple<message::Transaction*, message::SigSet>>& txs);

    /// \brief snapshot the state as it stands and continue the log in the segment that snapshot starts
    yyasio::Task<void> take_snapshot(const State& state);

    /// \brief keep the newest snapshot_preserve_count segments in memory, and delete every segment
    ///        directory on disk that the manager no longer accounts for
    yyasio::Task<void> recycle_segments();

    yyasio::Scheduler* _scheduler;
    State* _state;
    int _dirfd = -1;
    const std::uint32_t _tx_per_file;
    RecycleHandler* _recycle_handler;
    const std::uint32_t _segment_gap;
    const std::uint32_t _segment_preserve_count;
    const std::uint32_t _preserve_seconds_to_feed_segment;
    std::map<std::uint64_t, std::unique_ptr<TxSegment>> _segments;
};

}
}
