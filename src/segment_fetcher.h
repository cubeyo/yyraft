#pragma once

#include <chrono>
#include <limits>
#include <memory>
#include <utility>

#include "encryption.h"
#include "message.h"
#include "config.h"
#include "recycle.h"
#include "tool.h"
#include "yyasio.h"

// data structures used to record segment fetching progress

namespace yyraft
{

namespace message
{
struct SegmentFetcherMeta
{
    message::NodeId peer_id;
    message::SegmentMessage segment_meta;
};

inline void pack(std::ostream& os, const SegmentFetcherMeta& meta)
{
    pack(os, meta.peer_id);
    pack(os, meta.segment_meta);
}

[[nodiscard]] inline bool unpack(std::istream& is, SegmentFetcherMeta* meta)
{
    return unpack(is, &meta->peer_id) && unpack(is, &meta->segment_meta);
}

}

namespace raft
{

// tracks which chunks of one file have arrived; the file is walked in section-sized windows,
// each covered by a pair of bitmaps (received / in flight)
struct FileContentBitmap
{
public:
    FileContentBitmap(std::uint64_t file_size)
        : _file_size(file_size)
    {
        // number of sections the file spans, rounded up without the empty/full-boundary traps
        _section_total = file_size == 0 ? 0 : 1 + (file_size - 1) / kSectionLength;
    }

    // credit the chunk(s) fully covered by [start, end) in the current window; advance to the
    // next section once this one is complete. Ranges outside the window are ignored
    void on_received(std::uint64_t start, std::uint64_t end)
    {
        if (end > _file_size)
            end = _file_size;   // a request for the tail reaches past the file; what arrived
                                 // inside it is still complete data
        if (start >= end)
            return;
        if ((start & kChunkMask) != 0)
        {
            // get_next_to_acquire only ever hands out chunk aligned ranges (and the section
            // grid is a multiple of the chunk size, so alignment is the same in both frames),
            // meaning an unaligned start is a peer that did not honour the request. Dropping
            // it here is safe but invisible to the caller -- see the note on the signature.
            assert (false && "received range does not start on a chunk boundary");
            return;
        }

        const std::uint64_t base = _section_base();
        if (start < base || start - base >= kSectionLength)
            return;   // outside the window; nothing to record, see the comment above

        // credit every chunk whose whole span lies inside [start, end). Chunk span ends grow
        // with the chunk index, so the walk stops at the first chunk that is only partly
        // there: a range ending mid chunk must not make that chunk look received, or its
        // missing bytes would never be asked for again
        const std::uint64_t last = _section_chunk_total();
        for (std::uint64_t chunk = (start - base) >> kChunkBit;
             chunk < last && _chunk_end(base, chunk) <= end;
             ++chunk)
        {
            if (_bit(_chunk_received, chunk))
                continue;   // already counted; the window's tally must not be bumped twice
            _set_bit(_chunk_received, chunk);
            _clear_bit(_chunk_acquiring, chunk);
            ++_chunk_received_in_section;
        }

        // the section is done: hand the bitmaps over to the next one, which is what keeps the
        // memory fixed while the file itself has no size limit
        if (_chunk_received_in_section == last)
            _move_to_next_section();
    }

    /// \brief hand out the next not-yet-received, not-in-flight chunk of the current window and
    ///        mark it acquiring; false means nothing is free to hand out (not that the file is done)
    bool get_next_to_acquire(std::uint64_t* start, std::uint64_t* end)
    {
        const std::uint64_t last = _section_chunk_total();
        const std::uint64_t base = _section_base();
        // the scan resumes where it stopped: within one window the only way a chunk below the
        // cursor becomes handable again is a section boundary or a released acquiring bit, and
        // both rewind the cursor (_move_to_next_section() and on_acquire_failed())
        while (_chunk_cursor < last)
        {
            if (!_bit(_chunk_received, _chunk_cursor) && !_bit(_chunk_acquiring, _chunk_cursor))
            {
                const std::uint64_t chunk_start = base + (_chunk_cursor << kChunkBit);
                *start = chunk_start;
                *end = std::min(chunk_start + kChunkSize, _file_size);
                _set_bit(_chunk_acquiring, _chunk_cursor);
                ++_chunk_cursor;
                return true;
            }
            ++_chunk_cursor;
        }
        return false;
    }

    /// \brief release the acquiring mark of [start, end) so those chunks can be handed out again;
    ///        already-received chunks and windows the fetch has left are untouched
    void on_acquire_failed(std::uint64_t start, std::uint64_t end)
    {
        if (end > _file_size)
            end = _file_size;
        if (start >= end)
            return;
        if ((start & kChunkMask) != 0)
        {
            assert (false && "acquire failure range does not start on a chunk boundary");
            return;
        }

        const std::uint64_t base = _section_base();
        if (start < base || start - base >= kSectionLength)
            return;   // outside the window: those bits do not exist to be released

        const std::uint64_t last = _section_chunk_total();
        for (std::uint64_t chunk = (start - base) >> kChunkBit;
             chunk < last && _chunk_end(base, chunk) <= end;
             ++chunk)
        {
            if (_bit(_chunk_received, chunk) || !_bit(_chunk_acquiring, chunk))
                continue;
            _clear_bit(_chunk_acquiring, chunk);
            if (chunk < _chunk_cursor)
                _chunk_cursor = chunk;  // the scan walks forward only, so it has to be sent
                                         // back to the released chunk to offer it again
        }
    }

    /// \brief true once every chunk of the file has arrived (the window has walked past the last)
    bool is_complete() const
    {
        return _section_acquiring >= _section_total;
    }

    // the file size ranges are clamped to and the chunk grid they are aligned to
    std::uint64_t file_size() const
    {
        return _file_size;
    }

    static constexpr std::uint64_t chunk_size()
    {
        return kChunkSize;
    }

private:
    std::uint64_t _file_size;

    // a chunk is 64 KiB; each bitmap bit tracks one chunk
    static constexpr std::uint64_t kChunkBit = 16;
    static constexpr std::uint64_t kChunkMask = (1 << kChunkBit) - 1;
    static constexpr std::uint64_t kChunkSize = 1 << kChunkBit;

    // a bitmap is 32 KiB of bits, so one window covers 16 GiB
    static constexpr std::uint64_t kChunkMapSize = 32 * 1024;
    static constexpr std::uint64_t kSectionLength = kChunkMapSize * 8 * kChunkSize;
    // one bit per chunk: a bitmap covers exactly one section, so a section boundary is a chunk boundary
    static constexpr std::uint64_t kChunksPerSection = kChunkMapSize * 8;
    static_assert (kSectionLength == kChunksPerSection * kChunkSize,
        "one bitmap describes exactly one section");
    // zero-initialised on purpose: an uninitialised bitmap would report garbage chunks as received
    std::array<std::uint8_t, kChunkMapSize> _chunk_received {};
    std::array<std::uint8_t, kChunkMapSize> _chunk_acquiring {};

    // the window the bitmaps describe; moves forward only, reaching _section_total means done
    std::uint32_t _section_acquiring = 0;
    std::uint32_t _section_total = 0;

private:
    // file offset the current window starts at
    std::uint64_t _section_base() const
    {
        return static_cast<std::uint64_t>(_section_acquiring) * kSectionLength;
    }

    // chunks the current window covers (cut short by the file end; 0 once every section is received)
    std::uint64_t _section_chunk_total() const
    {
        if (_section_acquiring >= _section_total)
            return 0;
        const std::uint64_t left_in_file = _file_size - _section_base();
        return std::min(kChunksPerSection, 1 + (left_in_file - 1) / kChunkSize);
    }

    // exclusive end offset of <chunk> in the current window (the last chunk is short at the file end)
    std::uint64_t _chunk_end(std::uint64_t base, std::uint64_t chunk) const
    {
        return std::min(base + ((chunk + 1) << kChunkBit), _file_size);
    }

    void _move_to_next_section()
    {
        ++_section_acquiring;
        _chunk_received.fill(0);
        _chunk_acquiring.fill(0);
        _chunk_cursor = 0;
        _chunk_received_in_section = 0;
    }

    static bool _bit(const std::array<std::uint8_t, kChunkMapSize>& bits, std::uint64_t index)
    {
        return (bits[index >> 3] >> (index & 7)) & 1;
    }

    static void _set_bit(std::array<std::uint8_t, kChunkMapSize>& bits, std::uint64_t index)
    {
        bits[index >> 3] = static_cast<std::uint8_t>(
            bits[index >> 3] | (1u << (index & 7)));
    }

    static void _clear_bit(std::array<std::uint8_t, kChunkMapSize>& bits, std::uint64_t index)
    {
        bits[index >> 3] = static_cast<std::uint8_t>(
            bits[index >> 3] & ~(1u << (index & 7)));
    }

    // first chunk of the window get_next_to_acquire() has not walked past yet
    std::uint64_t _chunk_cursor = 0;
    // count of bits in _chunk_received, so "section done" is one comparison instead of a bit scan
    std::uint64_t _chunk_received_in_section = 0;
};

class SegmentFetcher
{
public:
    explicit SegmentFetcher(
        yyasio::Scheduler* scheduler,
        RecycleBin* recycle_bin,
        const Config& config)
        : _scheduler(scheduler)
        , _chunk_fetch_max_concurrency(config.raft.segment_fetch_max_concurrency)
        , _chunk_fetch_timeout(config.raft.segment_fetch_chunk_timeout)
        , _max_idle_time(config.raft.segment_fetch_max_idle_seconds)
        , _last_active_time(std::chrono::steady_clock::now())
        , _runner_event(scheduler)
        , _recycle_handler(recycle_bin->register_handler("SegmentFetch", config.raft.segment_fetch_recycle_preserve_count))
    {
    }

    enum Status {
        Idle,
        Inited,
        AcquiringSegmentMeta,
        AcquiredSegmentMeta,
        AcquiringFiles,
        AcquiredFiles,
        VerifyingFiles,
        VerifiedFiles,
        Failed
    } status = Idle;

    Status get_status() const
    {
        return status;
    }

    // load from given working dir,
    // if a previous run left meta file under it, take it over
    // otherwise create an empty directory to start a new fetch
    // working dir should exist before load is called
    yyasio::Task<Result<void>> load(int parent_fd, const std::string& working_dir);

    void set_target(const message::NodeId& peer_id, std::uint64_t index);
    message::NodeId peer_id() const { return _peer_id; }
    std::uint64_t index() const { return _index; }

    /// \brief record the segment message fetched from _peer_id and move to AcquiredSegment; the
    ///        directory and its meta are persisted later, by prepare_fetching. False on a wrong
    ///        state or an index mismatch, where a matching resend is still a no-op success.
    bool on_segment_message_received(const message::SegmentMessage& msg);

    /// \brief buffer one fetched chunk after validating it; the data is written and accounted for
    ///        by batch_dump_file_data, and a range not in flight is ignored. False only when the
    ///        message contradicts the fetch in progress.
    bool on_file_data_received(const message::SegmentFileDataMessage& msg);

    bool on_segment_error_message_received(const message::SegmentErrorMessage& msg);

    /// \brief counterpart of load(): move <working dir>/segment.tmp into the recycle bin, then close
    ///        the working directory descriptor and drop the state load() took over, leaving the
    ///        object as if load() had never run. False when the directory could not be stated or
    ///        moved, and the descriptor and the state are then left as they were.
    yyasio::Task<bool> unload();

    using MessageReadyCallback = std::function<void(const message::NodeId& peer, message::MessageBody&&)>;
    /// \brief advance the fetch state machine; true once the files are verified (ready to install),
    ///        false on failure
    yyasio::Task<bool> run(MessageReadyCallback msg_ready_cb);

    void acquire_filedata(MessageReadyCallback msg_ready_cb);

    /// \brief hand the finished segment over in one move: the whole transferred/ tree becomes
    ///        <target_dir>/<target_name>, keeping the layout the file list described
    ///        (snapshot/raft.bin, journal/journal_0000001, ...). False on an I/O error, or when
    ///        <target_dir>/<target_name> is already occupied.
    yyasio::Task<bool> install(int target_dir_fd, const std::string& target_name);

    void stop();
private:
    /// \brief open <name> under <parent_fd> as a directory (creating it if missing); returns the fd or negative errno
    yyasio::Task<int> open_or_make_dir(int parent_fd, const std::string& name);

    /// \brief fsync, size- and crc-check a finished file, then rename it from transferring/ into
    ///        transferred/ under its manifest name; false leaves it under transferring/
    yyasio::Task<bool> publish_file(const std::string& file_name);

    /// \brief create an empty file under transferring/ and publish it, for a file the list describes
    ///        as empty: it has no chunk for a peer to send, so waiting for one would never end
    yyasio::Task<bool> publish_empty_file(const std::string& file_name);

    /// \brief register the files still missing from transferred/ with a fresh bitmap and drop the
    ///        stale transferring/ bytes
    yyasio::Task<bool> prepare_fetching();

    /// \brief write one file's buffered ranges under transferring/ and account for them, publishing
    ///        the file into transferred/ when its last chunk lands; any failure releases the ranges
    ///        it did not write
    yyasio::Task<bool> batch_dump_file_data(
        const std::vector<message::SegmentFileDataDesc>& descs,
        const std::vector<std::string>& data,
        bool* retriable);

    /// \brief write all buffered file data to disk
    yyasio::Task<bool> drain_received_data();

    /// \brief check every file the message lists is present under transferred/ with a matching crc32
    yyasio::Task<bool> verify_files();

    /// \brief release ranges issued longer than the timeout so they are requested again
    void reap_timed_out_ranges();

    void update_last_active_time()
    {
        _last_active_time = std::chrono::steady_clock::now();
    }

    void trigger_runner() { _runner_event.set(); }

    yyasio::Scheduler* _scheduler = nullptr;
    int _working_dir_fd = -1;
    message::NodeId _peer_id {};
    std::uint64_t _index = std::numeric_limits<std::uint64_t>::max();

    const std::uint32_t _chunk_fetch_max_concurrency;
    const std::chrono::seconds _chunk_fetch_timeout;
    const std::chrono::seconds _max_idle_time;
    std::chrono::steady_clock::time_point _last_active_time;
    yyasio::TimeoutEvent _runner_event;
    bool _has_error = false;
    // true once a meta is in hand (load() or init() took one over); this is what run() tests to
    // decide whether the file list still has to be asked for
    bool _meta_loaded = false;
    RecycleHandler* _recycle_handler = nullptr;

    // dir tree
    // - <working_dir>
    //   - segment.tmp
    //     - meta: regular file containing SegmentFetcherMeta
    //     - transferred
    //       - file1: file with full user data received
    //     - transferring
    //       - user
    //          - file2: partial file data received
    constexpr static std::string_view kSegmentFetchingDir = "segment.tmp";
    constexpr static std::string_view kSegmentFetchingMetaFile = "meta";
    constexpr static std::string_view kSegmentTmpFileDir = "transferring";
    constexpr static std::string_view kSegmentTransferredDir = "transferred";
    // "SNRM", tells the fetching meta apart from the other header + crc files of this project
    constexpr static std::uint32_t kMetaFileMagic = 0x534e524d;

    // files being fetched (a bitmap of which chunks have arrived per file)
    std::map<std::string, FileContentBitmap> _file_records;
    // chunks that arrived and wait to be written, keyed by their range so one file's ranges are adjacent
    std::map<message::SegmentFileDataDesc, std::string, message::SegmentFileDataDescCmp> _received_data_buffer;
    // ranges handed out and not yet written or released (range -> issue timestamp)
    std::map<message::SegmentFileDataDesc, std::chrono::steady_clock::time_point, message::SegmentFileDataDescCmp> _ranges_in_flight;

    message::SegmentMessage _segment_meta {std::numeric_limits<std::uint64_t>::max(), {}};
};

}

}
