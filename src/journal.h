#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <set>
#include <span>
#include <sstream>
#include <sys/types.h>
#include <tuple>
#include <vector>
#include "error_code.h"
#include "tool.h"
#include "message.h"
#include "yyasio.h"
#include "encryption.h"

/// The log file format and the interfaces over it.
/// A journal file records Raft transactions in the order they were applied. A transaction that has
/// collected signatures carries them in the same block, one that has not leaves the signature
/// section empty, so committed and not yet committed transactions share one file format and one
/// directory. JournalSet owns such a directory: it loads it back in index order and appends the
/// transactions that follow.
///
/// A file and a set are both append-only: a record that reached the disk is never rewritten, moved
/// or dropped, and no interface below deletes a published file or truncates a record away -- the log
/// is given up by deleting the whole directory from outside. The only bytes either one takes back
/// are bytes that were never a record: the torn tail a crash left in the newest file, and the bytes
/// of a write that failed, cut off at once so the same append can be tried again. A file that was
/// just created for a record that then could not be written is removed for the same reason.
namespace yyraft
{

namespace raft
{

/// Journal File On-Disk Layout:
///
/// +================================================+
/// |                   FileHeader                   |
/// |  magic           : 0x28292921                  |
/// |  version         : file format version         |
/// |  tx_capacity     : max transactions per file   |
/// +================================================+
/// |                   Block 0                      |
/// | +--------------------------------------------+ |
/// | |               BlockHeader                  | |
/// | |  magic       : 0x72616674 ("raft")         | |
/// | |  tx_id       : sha256 of transaction body  | |
/// | |  sig_crc     : crc32 of signatures         | |
/// | |  body_length : size of transaction body    | |
/// | |  sig_length  : size of signatures          | |
/// | +--------------------------------------------+ |
/// | |            Transaction Body                | |
/// | |         (body_length bytes)                | |
/// | +--------------------------------------------+ |
/// | |              Signatures                    | |
/// | |         (vector of signatures)             | |
/// | +--------------------------------------------+ |
/// +================================================+
/// |                   Block 1                      |
/// | +--------------------------------------------+ |
/// | |               BlockHeader                  | |
/// | +--------------------------------------------+ |
/// | |            Transaction Body                | |
/// | +--------------------------------------------+ |
/// | |              Signatures                    | |
/// | +--------------------------------------------+ |
/// +================================================+
/// |                     ...                        |
/// +================================================+
/// |                   Block N                      |
/// | +--------------------------------------------+ |
/// | |               BlockHeader                  | |
/// | +--------------------------------------------+ |
/// | |            Transaction Body                | |
/// | +--------------------------------------------+ |
/// | |              Signatures                    | |
/// | +--------------------------------------------+ |
/// +================================================+
///
/// Note: Uncommitted logs are stored with an empty signature block, committed logs with the
///       signatures they collected, so both share one block format.
///
/// Note: The only bytes load() may cut away are a tail that was never a complete record -- a write
///       a crash left half done -- and only in the newest file, because that is the only place a
///       record can be in flight.
struct FileHeader
{
    constexpr static uint32_t kMagic = 0x28292921;
    /// bumped whenever the layout below changes: a file carrying another version is not read at all
    constexpr static uint32_t kVersion = 2;
    uint32_t magic = kMagic;
    uint32_t version = kVersion;
    uint32_t tx_capacity = 65536;
};

struct BlockHeader
{
    constexpr static uint32_t kBlockHeaderMagic = 0x72616674;
    uint32_t magic = kBlockHeaderMagic;
    message::TransactionIdType tx_id {}; // sha256 of the transaction body
    uint32_t sig_crc = 0;                // crc32 of the packed signature section
    uint32_t body_length = 0;            // bytes of the transaction body that follow
    uint32_t sig_length = 0;             // bytes of the signature section that follow
};

/// One loaded record: the index it carries, where it begins, and the digest of its body as the
/// block header recorded it, so it is what the file vouches for rather than something read back.
///
/// The table is sorted by <index> -- append() only stores a greater one and load() refuses
/// anything else -- so "which record sits at index N" is a binary search. The indices need not be
/// consecutive: a file may hold gaps, which is what JournalFile::is_consecutive() answers for.
struct TxDesc
{
    std::uint64_t index = 0;
    std::uint64_t offset = 0;
    message::TransactionIdType tx_id {};

    bool operator<(const TxDesc& rhs) const
    {
        return index < rhs.index;
    }
};

/// the fixed number of bytes a serialized file header takes
inline size_t file_header_wire_length();

/// \brief what one journal file reports to the status endpoint
struct JournalFileStatus
{
    /// the FileHeader as the file stores it
    struct HeaderStatus
    {
        std::uint32_t magic = 0;
        std::uint32_t version = 0;
        std::uint32_t tx_capacity = 0;
    };

    /// the name the file is stored under, which is the index it was created for
    std::string file_name;

    /// the lowest index the file holds, kIndexNotExist (the max value) when it holds nothing yet
    std::uint64_t first_index = 0;

    /// the highest index the file holds, kIndexNotExist (the max value) when it holds nothing yet
    std::uint64_t last_index = 0;

    HeaderStatus header;
};

/// \brief what a journal directory reports to the status endpoint
struct JournalFileSetStatus
{
    /// whether load() has run: the window and the file list mean nothing otherwise
    bool loaded = false;

    /// the index window the set covers: kIndexNotExist (the max value) when it holds no record, and
    /// 0 while !loaded, where neither value means anything
    std::uint64_t first_index = 0;
    std::uint64_t last_index = 0;

    /// how many cursors are walking the set right now
    std::uint32_t pin_cnt = 0;

    /// one entry per loaded file, in index order
    std::vector<JournalFileStatus> files;
};

/// The on-disk work a journal file and a journal directory are built from.
struct JournalHelper
{
public:
    constexpr static std::size_t kTxBodyMaxLength = 1024 * 1024;
    constexpr static std::size_t kTxSigMaxLength = 1024 * 1024;

    explicit JournalHelper(yyasio::Scheduler* scheduler)
        : _scheduler(scheduler)
    {}

    /// create the file for <index>, holding only its header, and publish it atomically
    yyasio::Task<Result<void>> create(int parent_fd, std::uint64_t index, std::uint32_t tx_capacity);
    /// read and check the header a file starts with
    yyasio::Task<Result<void>> get_file_header(int fd, FileHeader* header);
    /// walk every block into the offset table; a torn last block is reported through <corrupted_tail>
    yyasio::Task<Result<void>> load_transactions(int fd, std::vector<TxDesc>* txs, off_t* next_offset, bool* corrupted_tail);
    /// append one block at <offset>, returning how many bytes it took. nothing is made durable here
    /// and nothing is cut back: the caller owns the run the block belongs to, so it is the one that
    /// syncs -- once per record, once per batch -- and the one that cuts the file back when a write
    /// failed, because only it knows where its run started
    yyasio::Task<Result<size_t>> add_transaction(int fd, off_t offset, const message::Transaction& tx, const message::SigSet& signatures);
    /// read the block at <offset> back, checked against what its header recorded
    yyasio::Task<Result<void>> get_transaction(int fd, off_t offset, message::Transaction* tx, message::SigSet* signatures);
    /// collect the indices of the journal files the directory holds
    yyasio::Task<Result<std::set<std::uint64_t>>> list_journals(int dirfd);

public:
    /// journal file names: "journal_" followed by the index, zero-padded to a fixed width
    static const tool::FileNameFormatter& file_name_formatter()
    {
        static const tool::FileNameFormatter formatter("journal_");
        return formatter;
    }

    /// the name the file created for <index> is stored under
    static std::string journal_file_name(std::uint64_t index)
    {
        return file_name_formatter().name(index);
    }

    /// a unique staging name, so a create in flight cannot be mistaken for a published file
    static std::string tmp_journal_file_name(std::uint64_t index)
    {
        auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        return journal_file_name(index) + "." + std::to_string(now_ms) + ".tmp";
    }

    /// whether <name> is a journal file name, and the index it carries when it is
    static bool is_journal_file_name(const std::string& name, std::uint64_t* index)
    {
        return file_name_formatter().is_valid_name(name, index);
    }
private:
    yyasio::Scheduler* _scheduler;
};

using TxWithSignatures = std::tuple<message::Transaction*, message::SigSet>;

class JournalFile
{
public:
    constexpr static std::uint64_t kIndexNotExist = std::numeric_limits<std::uint64_t>::max();

    explicit JournalFile(yyasio::Scheduler* scheduler)
        : _scheduler(scheduler)
    {}

    JournalFile(const JournalFile&) = delete;
    JournalFile& operator=(const JournalFile&) = delete;
    JournalFile(JournalFile&&) = delete;
    JournalFile& operator=(JournalFile&&) = delete;

    ~JournalFile()
    {
        // a fallback for a descriptor the async close never got to; normal paths close first
        if (_fd != -1)
            ::close(_fd);
    }

    /// open the file, check its header, and load its record table into memory; a torn tail is
    /// refused, or cut off and ignored when <allow_partial> is set
    yyasio::Task<Result<void>> load(int parent_fd, const std::string& filename, bool allow_partial = false);
    /// whether the file is open
    bool is_loaded() const { return _fd >= 0; }
    /// close the file and forget what was loaded from it
    yyasio::Task<void> unload();

    /// append one transaction with its signatures, then extend the record table. the index has to be
    /// above the file's last one: a file holds its records in increasing order, gaps included
    yyasio::Task<Result<void>> append(const message::Transaction& tx, const message::SigSet& signatures);

    /// \brief append a whole batch at the file's next offset, making all of it durable once
    /// The blocks go one after another and a single fdatasync ends the run, which is the saving: an
    /// fsync is the expensive half of an append, so N records cost one of them instead of N. The
    /// indices have to be above the file's last one and increasing, and the batch has to fit in the
    /// room the file has left. A refusal cuts the file back to where the batch started and leaves the
    /// record table as it was, so the same batch can be retried.
    yyasio::Task<Result<void>> append_batch(std::span<const TxWithSignatures> txs);
    /// read the record at position <pos> of the record table back from disk
    yyasio::Task<Result<void>> get_by_pos(std::uint32_t pos, message::Transaction* tx, message::SigSet* signatures);

    /// crc32 over the whole file, together with the byte count it covered
    yyasio::Task<Result<std::uint32_t>> checksum(size_t* bytes_read);

    /// how many records the file holds
    size_t transaction_count() const
    {
        assert(is_loaded());
        return _tx_indices.size();
    }

    /// whether the file holds no record
    bool empty() const
    {
        return transaction_count() == 0;
    }

    /// whether the records are dense, i.e. hold no gap
    bool is_consecutive() const
    {
        assert(is_loaded());
        return _tx_indices.empty() || _tx_indices.size() == _tx_indices.back().index - _tx_indices.front().index + 1;
    }

    /// fill <status> with what this file reports about itself
    void dump_status(JournalFileStatus* status) const;

    /// the lowest index the file holds, kIndexNotExist when it holds nothing
    std::uint64_t first_index() const
    {
        assert (is_loaded());
        return _tx_indices.empty() ? kIndexNotExist : _tx_indices.front().index;
    }

    /// the highest index the file holds, kIndexNotExist when it holds nothing
    std::uint64_t last_index() const
    {
        assert(is_loaded());
        return _tx_indices.empty() ? kIndexNotExist : _tx_indices.back().index;
    }

    /// whether the file holds as many records as its header allows
    bool is_full() const
    {
        assert(is_loaded());
        return _tx_indices.size() >= _header.tx_capacity;
    }

    /// how many more records the file takes before it is full
    size_t remaining_capacity() const
    {
        assert(is_loaded());
        const size_t capacity = _header.tx_capacity;
        return capacity > _tx_indices.size() ? capacity - _tx_indices.size() : 0;
    }

    /// position of the first record whose index is >= <index>, -1 when there is none
    int32_t lower_bound_pos(std::uint64_t index) const
    {
        assert(is_loaded());
        auto iter = std::lower_bound(_tx_indices.begin(), _tx_indices.end(), TxDesc{index, 0, {}});
        if (iter == _tx_indices.end())
            return -1;
        return std::distance(_tx_indices.begin(), iter);
    }

    /// position of the record carrying <index>, -1 when the file does not hold it
    int32_t get_pos(std::uint64_t index) const
    {
        assert(is_loaded());
        auto iter = std::lower_bound(_tx_indices.begin(), _tx_indices.end(), TxDesc{index, 0, {}});
        if (iter != _tx_indices.end() && iter->index == index)
        {
            return std::distance(_tx_indices.begin(), iter);
        }
        return -1;
    }

    /// the record descriptor at position <pos>
    TxDesc get_tx_desc_by_pos(uint32_t pos) const
    {
        return _tx_indices.at(pos);
    }

private:
    yyasio::Scheduler * _scheduler;

    int _fd = -1;
    FileHeader _header;
    std::vector<TxDesc> _tx_indices;
    std::uint64_t _next_offset = 0;
};

/// A directory of journal files, loaded and appended to as one log.
class JournalSet
{
public:
    explicit JournalSet(yyasio::Scheduler* scheduler, bool force_consecutive, std::uint32_t tx_per_file)
        : _scheduler(scheduler)
        , _force_consecutive(force_consecutive)
        , _tx_per_file(tx_per_file)
    {}

    JournalSet(const JournalSet&) = delete;
    JournalSet& operator=(const JournalSet&) = delete;
    JournalSet(JournalSet&&) = delete;
    JournalSet& operator=(JournalSet&&) = delete;

    ~JournalSet()
    {
        if (_journal_dir_fd >= 0)
        {
            ::close(_journal_dir_fd);
            _journal_dir_fd = -1;
        }
    }

    /// open the directory and load every journal file in it, in index order
    yyasio::Task<Result<void>> load(int parent_fd, const std::string& directory, std::uint64_t base_index);
    /// close the directory and every file in it
    yyasio::Task<Result<void>> unload();
    /// whether the directory is open
    bool is_loaded() const {  return _journal_dir_fd >= 0; }

    /// append one transaction to the newest file, creating one when that file is full
    yyasio::Task<Result<void>> append(const message::Transaction& tx, const message::SigSet& signatures);

    /// \brief append every transaction of <txs>, in order, as one all-or-nothing run into one file
    /// It goes into the newest file when that one still has room for the whole of it, and into a file
    /// of its own otherwise -- a batch is never split over two files, so the run costs one fdatasync
    /// however many records it holds. A batch larger than _tx_per_file, or one that does not continue
    /// the log, is refused rather than spread. Either refusal leaves the set exactly as it was -- what
    /// was written is cut away and a file created for the batch is dropped -- so it can be retried.
    yyasio::Task<Result<void>> append_batch(const std::vector<TxWithSignatures>& txs);
    /// describe the full files a receiver has to download
    yyasio::Task<Result<std::vector<message::FileDesc>>> list_files();
    /// how many records the loaded files hold altogether
    size_t transaction_count() const;
    /// fill <status> with the window the set covers and one entry per file
    void dump_status(JournalFileSetStatus* status) const;
    /// how many files are loaded
    size_t journal_file_count() const { return _files.size(); }

    /// the index the set was loaded over: the directory it lives in is named after it, and the
    /// first record it may hold follows it
    std::uint64_t base_index() const
    {
        assert(is_loaded());
        return _base_index;
    }

    /// the lowest index the set holds, kIndexNotExist when it holds no record
    std::uint64_t first_index() const
    {
        assert(is_loaded());
        return _files.empty() ? JournalFile::kIndexNotExist : _files.begin()->second->first_index();
    }

    /// the highest index the set holds, kIndexNotExist when it holds no record
    std::uint64_t last_index() const
    {
        assert(is_loaded());
        for (auto it = _files.rbegin(); it != _files.rend(); ++it)
        {
            if (!it->second->empty())
            {
                return it->second->last_index();
            }
        }
        return _base_index;
    }

    /// the digest the journal recorded for <index>, empty when it holds no such record
    std::optional<message::TransactionIdType> get_tx_id(std::uint64_t index);

    /// a pin for the duration of a scope, so the set cannot be unloaded under a reader
    tool::PinScoped<JournalSet> pin_scope() { return tool::PinScoped<JournalSet>(this); }
    bool is_pinned() const { return _pin_cnt > 0; }
    void pin() { ++_pin_cnt; }
    void unpin() { assert(_pin_cnt > 0); --_pin_cnt; }

    class TxIterator
    {
    public:
        TxIterator(const TxIterator&) = delete;
        TxIterator& operator=(const TxIterator&) = delete;
        TxIterator(TxIterator&& other) = delete;
        TxIterator& operator=(TxIterator&& other) = delete;

        bool operator==(const TxIterator& other) const
        {
            return _set == other._set && _file == other._file && _file_pos == other._file_pos;
        }

        bool operator!=(const TxIterator& other) const
        {
            return !(*this == other);
        }

        /// read the record the cursor points at, with its signatures
        yyasio::Task<Result<void>> get(message::Transaction* tx,
                               std::set<encryption::signature_t>* signatures);

        /// the digest of the record the cursor points at
        message::TransactionIdType get_tx_id();

        /// advance in place, or become end() when the set holds no further record
        void forward();

        constexpr static std::uint64_t EndIndex = std::numeric_limits<std::uint64_t>::max();

    private:
        friend class JournalSet;

        explicit TxIterator(JournalSet* set, int32_t pos, JournalFile* file)
            : _set(set)
            , _pin(set)
            , _file_pos(pos)
            , _file(file)
        {
        }

        JournalSet* _set = nullptr;
        tool::PinScoped<JournalSet> _pin;
        int32_t _file_pos = 0; // position within the file's record table
        JournalFile* _file = nullptr;
    };

    /// a cursor at the record carrying <index>, end() when the set does not hold it
    TxIterator find(std::uint64_t index);
    /// a cursor at the first record whose index is >= <index>, end() when there is none
    TxIterator lower_bound(std::uint64_t index);
    /// a cursor at the first record the set holds
    TxIterator begin() { return lower_bound(first_index()); }
    /// the cursor past the last record
    TxIterator end() { return TxIterator(this, -1, nullptr); }
    /// the file and position of the first record whose index is >= <index>
    JournalFile* lower_bound_pos(std::uint64_t index, int32_t* pos);

private:
    /// create the file that starts at <index> and make it the newest one of the set
    yyasio::Task<Result<void>> create_journal_file(std::uint64_t start_index);

    yyasio::Scheduler* _scheduler;

    /// whether the set insists on a continuous log: every file's records dense, and each file
    /// continuing the one before it. A segment's log is one such run; a caller that only needs an
    /// ordered append-only store can leave this off
    bool _force_consecutive;

    /// transactions per file: the capacity written into the header of every file the set creates
    const std::uint32_t _tx_per_file;


    int _journal_dir_fd = -1;
    // for consecutive journal set, first index should be _base_index + 1
    // for non-consecutive journal set, first index should be greater than _base_index
    std::uint64_t _base_index = 0;
    std::map<std::uint64_t, std::unique_ptr<JournalFile>> _files;

    /// how many cursors are reading this set right now: one is added when a cursor is handed out
    /// and dropped when that cursor dies, which is what keeps a reader from outliving the files
    std::uint32_t _pin_cnt = 0;
};

} // namespace raft

namespace message
{
inline void pack(std::ostream& os, const raft::FileHeader& value)
{
    pack(os, value.magic);
    pack(os, value.version);
    pack(os, value.tx_capacity);
}

[[nodiscard]] inline bool unpack(std::istream& is, raft::FileHeader* value)
{
    return unpack(is, &value->magic) &&
            unpack(is, &value->version) &&
            unpack(is, &value->tx_capacity);
}

inline void pack(std::ostream& os, const raft::BlockHeader& value)
{
    pack(os, value.magic);
    pack(os, value.tx_id);
    pack(os, value.sig_crc);
    pack(os, value.body_length);
    pack(os, value.sig_length);
}

[[nodiscard]] inline bool unpack(std::istream& is, raft::BlockHeader* value)
{
    return unpack(is, &value->magic) &&
            unpack(is, &value->tx_id) &&
            unpack(is, &value->sig_crc) &&
            unpack(is, &value->body_length) &&
            unpack(is, &value->sig_length);
}

} // namespace message

namespace raft
{

inline size_t file_header_wire_length()
{
    static const size_t size = [] {
        std::ostringstream os;
        message::pack(os, FileHeader {});
        return os.str().size();
    } ();
    return size;
}

/// the fixed number of bytes a serialized block header takes
inline size_t block_header_wire_length()
{
    static const size_t size = [] {
        std::ostringstream os;
        message::pack(os, BlockHeader {});
        return os.str().size();
    } ();
    return size;
}

} // namespace raft

} // namespace yyraft
