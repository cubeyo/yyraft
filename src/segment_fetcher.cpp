#include <algorithm>
#include <chrono>
#include <cerrno>
#include <fcntl.h>
#include <linux/fs.h>   // RENAME_NOREPLACE
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <unistd.h>

#include "encryption.h"
#include "io.h"
#include "log.h"
#include "message.h"
#include "segment_fetcher.h"
#include "tool.h"
#include "yyasio.h"

static auto sLogger = yyraft::log::get_logger("raft");

namespace yyraft
{
namespace raft
{

void SegmentFetcher::set_target(const message::NodeId& peer_id, std::uint64_t index)
{
    assert (_peer_id == message::NodeId() && status == Status::Idle);

    _peer_id = peer_id;
    _index = index;
    status = Status::Inited;
}

// Build a fetcher from the meta an interrupted fetch left under segment.tmp, bound to the peer and
// index that meta names: the meta file name is meta_<hexlify(peer_id)> and the index rides in the
// message itself, so both const members can be set at construction. Nothing to resume from is
// reported as nullptr and the directory is left alone, for a fresh fetch's init() to recycle.
yyasio::Task<Result<void>> SegmentFetcher::load(int parent_fd, const std::string& working_dir)
{
    assert (_working_dir_fd == -1);

    const std::vector<std::string> components{working_dir, std::string(kSegmentFetchingDir)};
    auto opened = co_await tool::open_path(_scheduler, parent_fd, components, true, O_DIRECTORY | O_RDONLY);

    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentFetchingWorkingDirOpenFailed")
            ("Dir", working_dir)
            ("Err", opened.err())
            ("Why", strerror(-opened.err()));
        co_return {ErrCode::IOError};
    }

    std::vector<int> opened1 = std::move(*opened);
    assert (opened1.size() == 2);
    int fetching_dir_fd = opened1.at(1);
    std::string meta_content;
    const auto meta_loaded = co_await tool::load_file_with_header_and_crc(
        _scheduler, fetching_dir_fd, std::string(kSegmentFetchingMetaFile), kMetaFileMagic, &meta_content);
    if (meta_loaded.code() == ErrCode::NotFound)
    {
        LOG_DEBUG(sLogger)
            ("Event", "SegmentFetchingMetaFileNotFound");
        bool is_dir;
        auto r1 = co_await io::exist(_scheduler, fetching_dir_fd, std::string(kSegmentTmpFileDir), &is_dir);
        if (!r1.ok() || *r1 /* target name exist */)
        {
            if (!r1.ok())
            {
                LOG_ERROR(sLogger)
                    ("Event", "SegmentFetchingTmpDirStatError");
            }
            else
            {
                LOG_ERROR(sLogger)
                    ("Event", "SegmentFetchingTmpDirExistWithNoMetaFile");
            }
            co_await tool::close_fds(_scheduler, opened1);
            co_return {ErrCode::IOError};
        }
        auto r2 = co_await io::exist(_scheduler, fetching_dir_fd, std::string(kSegmentTransferredDir), &is_dir);
        if (!r2.ok() || *r2 /* target name exist */)
        {
            if (!r2.ok())
            {
                LOG_ERROR(sLogger)
                    ("Event", "SegmentFetchingTransferredDirStatError");
            }
            else
            {
                LOG_ERROR(sLogger)
                    ("Event", "SegmentFetchingTransferredDirExistWithNoMetaFile");
            }
            co_await tool::close_fds(_scheduler, opened1);
            co_return {ErrCode::IOError};
        }

        // coming here means fetching directory is empty
        co_await io::close(_scheduler, fetching_dir_fd);
        _working_dir_fd = opened1.at(0);
        status = Status::Idle;
        co_return {};
    }

    else if (!meta_loaded.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentFetchingMetaLoadFailed")
            ("Dir", working_dir)
            ("Err", meta_loaded.err())
            ("Why", strerror(-meta_loaded.err()));
        co_await tool::close_fds(_scheduler, opened1);
        co_return {ErrCode::IOError};
    }

    std::istringstream is(meta_content);
    message::SegmentFetcherMeta meta;
    if (!message::unpack(is, &meta))
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentFetchingMetaUnpackFailed")
            ("Dir", working_dir);
        co_await tool::close_fds(_scheduler, opened1);
        co_return {ErrCode::DataCorrupt};
    }

    co_await yyasio::close(_scheduler, fetching_dir_fd);
    _peer_id = meta.peer_id;
    _index = meta.segment_meta.index;
    _segment_meta = std::move(meta.segment_meta);
    _working_dir_fd = opened1.at(0);
    status = Status::AcquiredSegmentMeta;

    co_return {};
}

bool SegmentFetcher::on_segment_message_received(const message::SegmentMessage& msg)
{
    // a resend of the message already in hand is not an error; anything else means the caller is
    // driving this recorder out of order
    if (status != AcquiringSegmentMeta)
    {
        if (status == AcquiredSegmentMeta && msg.index == _index)
            return true;

        LOG_ERROR(sLogger)
            ("Event", "SegmentMessageInUnexpectedState")
            ("Status", (int)status)
            ("Index", msg.index);
        return false;
    }

    if (msg.index != _index)
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentMessageIndexMismatch")
            ("ExpectedIndex", _index)
            ("ActualIndex", msg.index);
        return false;
    }

    if (msg.files.size() > 1024)
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentMessageTooManyFiles")
            ("Index", msg.index)
            ("FromPeer", tool::hexlify(_peer_id))
            ("FileCount", msg.files.size());
        return false;
    }

    // validate the message
    for (const auto& file : msg.files)
    {
        if (!tool::is_safe_name(file.file_name))
        {
            LOG_ERROR(sLogger)
                ("Event", "SegmentFetcherGotInvalidFileName")
                ("Index", msg.index)
                ("FromPeer", tool::hexlify(_peer_id))
                ("FileName", file.file_name);
            return false;
        }
    }

    update_last_active_time();

    _segment_meta = msg;
    _meta_loaded = true;
    status = AcquiredSegmentMeta;
    trigger_runner();
    return true;
}

// Persist the segment message as this directory's meta, register the files still missing from
// transferred/ with a fresh bitmap, and drop the stale partial bytes under transferring/.
yyasio::Task<bool> SegmentFetcher::prepare_fetching()
{
    _file_records.clear();

    const std::vector<std::string> components{
        std::string(kSegmentFetchingDir), std::string(kSegmentTransferredDir)};
    auto opened1 = co_await tool::open_path(_scheduler, _working_dir_fd, components, true, O_DIRECTORY | O_RDONLY);
    if (!opened1.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenSnapshotFetchingDirFailed")
            ("Dir", std::string(kSegmentFetchingDir) + "/" + std::string(kSegmentFetchingDir))
            ("Err", opened1.err())
            ("Why", strerror(-opened1.err()));
        co_return false;
    }

    tool::CleanupGuard guard(_scheduler);
    std::vector<int> opened_fds = std::move(*opened1);
    guard.add_fds_to_close(opened_fds);

    assert (opened_fds.size() == 2);
    int segment_fetching_dir_fd = opened_fds.at(0);
    int transferred_dir_fd = opened_fds.at(1);

    // Persist what this fetch is about before the file set is built: this file is what load() reads
    // back to resume, so transferred/ must never hold files whose description is not on disk yet. A
    // failure here leaves behind nothing but empty directories, which is what false reports.
    std::ostringstream meta_stream;
    message::SegmentFetcherMeta meta;
    meta.peer_id = _peer_id;
    meta.segment_meta = _segment_meta;
    message::pack(meta_stream, meta);
    if (!co_await tool::save_file_with_header_and_crc(_scheduler, segment_fetching_dir_fd,
            std::string(kSegmentFetchingMetaFile), kMetaFileMagic, meta_stream.str()))
    {
        LOG_ERROR(sLogger)
            ("Event", "SaveSegmentFetchingMetaFailed")
            ("Index", _index)
            ("FromPeer", tool::hexlify(_peer_id));
        co_await guard.cleanup();
        co_return false;
    }

    // a file already under transferred/ was published (and checked) by an earlier run, so it is
    // skipped; names come back relative to transferred/, matching the list's file_name
    int ec = 0;
    std::vector<std::string> already_there =
        co_await tool::get_file_list_by_fd_async(_scheduler, transferred_dir_fd, &ec);
    if (ec != 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "ListSnapshotTransferredDirFailed")
            ("Dir", std::string(kSegmentTransferredDir))
            ("Ec", ec);
        co_await guard.cleanup();
        co_return false;
    }

    std::set<std::string> directories_to_publish;
    std::sort(already_there.begin(), already_there.end());
    for (const auto& file : _segment_meta.files)
    {
        if (std::binary_search(already_there.begin(), already_there.end(), file.file_name))
            continue;
        if (file.is_directory)
            directories_to_publish.insert(file.file_name);
        else
            _file_records.try_emplace(file.file_name, file.file_size);
    }

    for (const auto& directory : directories_to_publish)
    {
        auto dir_made = co_await io::make_dir(_scheduler, transferred_dir_fd, directory);
        if (!dir_made.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "CreateSnapshotTransferredDirFailed")
                ("Dir", directory);
            co_await guard.cleanup();
            co_return false;
        }
    }

    // delete transferring directory and prepare a new one
    // the name is relative to the handler's work dir, <_working_dir>; only its last
    // component survives into the recycle bin, so these items are told apart by their stamp
    bool is_dir;
    auto res = co_await io::exist(_scheduler, segment_fetching_dir_fd, std::string(kSegmentTmpFileDir), &is_dir);
    if (!res.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "CheckSnapshotTmpDirExistanceFailed")
            ("Dir", std::string(kSegmentTmpFileDir));
        co_await guard.cleanup();
        co_return false;
    }
    if (*res)
    {
        guard.add_dir_to_remove_at(segment_fetching_dir_fd, std::string(kSegmentTmpFileDir));
    }


    // a file the list describes as empty has a bitmap that is complete before the fetch starts, so
    // no range is ever handed out for it and no data can arrive to finish it: it is published right
    // here, or the fetch would sit on it until the idle timeout ends the whole transfer. The names
    // are collected first because publishing awaits I/O, and the pass is done after transferring/
    // was wiped so the empty file starts from nothing
    std::vector<std::string> empty_files;
    for (const auto& [file_name, bitmap] : _file_records)
    {
        if (bitmap.is_complete())
            empty_files.push_back(file_name);
    }
    for (const auto& file_name : empty_files)
    {
        LOG_DEBUG(sLogger)
            ("Event", "PublishEmptySnapshotFile")
            ("File", file_name)
            ("Index", _index);

        if (!co_await publish_empty_file(file_name))
        {
            LOG_ERROR(sLogger)
                ("Event", "PublishEmptySnapshotFileFailed")
                ("File", file_name)
                ("Index", _index);
            co_await guard.cleanup();
            co_return false;
        }
        _file_records.erase(file_name);
    }

    co_await guard.cleanup();
    co_return true;
}

// Buffer one fetched chunk, refusing anything that is not a range this recorder handed out for a
// file it still expects; a refusal or failure releases the range so it is requested again.
bool SegmentFetcher::on_file_data_received(const message::SegmentFileDataMessage& msg)
{
    const message::SegmentFileDataDesc& desc = msg.desc;

    if (status != AcquiringFiles)
    {
        // a duplicate of a chunk for a file set that is already complete is not news, and not
        // something the caller can avoid: responses still in flight when the last file was
        // published land here
        if (status == AcquiredFiles && desc.index == _index)
            return true;
        LOG_ERROR(sLogger)
            ("Event", "SnapshotFileDataInUnexpectedState")
            ("Status", (int)status)
            ("Index", desc.index)
            ("File", desc.file_name);
        return false;
    }

    if (msg.success)
        update_last_active_time();

    // nothing is waiting on that range: it is a duplicate or a straggler whose bytes are already
    // accounted for, so it is dropped rather than buffered twice
    auto range_inflight_iter = _ranges_in_flight.find(desc);
    if (range_inflight_iter == _ranges_in_flight.end())
    {
        LOG_DEBUG(sLogger)
            ("Event", "SnapshotFileDataRangeNotInFlight")
            ("Index", desc.index)
            ("File", desc.file_name)
            ("Offset", desc.offset)
            ("Length", desc.length);
        return true;
    }

    auto record = _file_records.find(desc.file_name);
    if (desc.index != _index || record == _file_records.end())
    {
        // the second half of that test covers a finished file too: its bitmap is gone, so bytes
        // arriving now would be written against no list at all
        LOG_ERROR(sLogger)
            ("Event", "SnapshotFileDataNotExpected")
            ("Index", desc.index)
            ("ExpectedIndex", _index)
            ("File", desc.file_name);
        _ranges_in_flight.erase(range_inflight_iter);
        return false;
    }
    FileContentBitmap& bitmap = record->second;

    if (msg.success == 0)
    {
        bitmap.on_acquire_failed(desc.offset, desc.offset + desc.length);
        _ranges_in_flight.erase(range_inflight_iter);
        LOG_WARNING(sLogger)
            ("Event", "SnapshotFileDataRefusedByPeer")
            ("File", desc.file_name)
            ("Offset", desc.offset)
            ("Length", desc.length);
        return true;
    }

    // the name comes off the wire and is resolved by creating directories, so it may only ever
    // describe a place below transferring/
    std::string_view parts(desc.file_name);
    if (parts.empty())
    {
        LOG_ERROR(sLogger)("Event", "SnapshotFileNameUnsafe")("File", desc.file_name);
        bitmap.on_acquire_failed(desc.offset, desc.offset + desc.length);
        _ranges_in_flight.erase(range_inflight_iter);
        return false;
    }
    while (!parts.empty())
    {
        const std::size_t slash = parts.find('/');
        const std::string_view component =
            slash == std::string_view::npos ? parts : parts.substr(0, slash);
        if (component.empty() || component == "." || component == "..")
        {
            LOG_ERROR(sLogger)("Event", "SnapshotFileNameUnsafe")("File", desc.file_name);
            bitmap.on_acquire_failed(desc.offset, desc.offset + desc.length);
            _ranges_in_flight.erase(range_inflight_iter);
            return false;
        }
        if (slash == std::string_view::npos)
            break;
        parts = parts.substr(slash + 1);
    }

    // the length check comes first: with it done, desc.length is bounded by what the data
    // actually holds, so the offset arithmetic below cannot wrap
    if (desc.length != msg.data.size()
            || desc.length == 0
            || (desc.offset & (FileContentBitmap::chunk_size() - 1)) != 0
            || desc.offset >= bitmap.file_size()
            || desc.offset + desc.length > bitmap.file_size())
    {
        bitmap.on_acquire_failed(desc.offset, desc.offset + desc.length);
        _ranges_in_flight.erase(range_inflight_iter);
        LOG_ERROR(sLogger)
            ("Event", "SnapshotFileDataRangeInvalid")
            ("File", desc.file_name)
            ("Offset", desc.offset)
            ("Length", desc.length)
            ("DataSize", msg.data.size())
            ("FileSize", bitmap.file_size());
        return true;
    }

    // crc32 covers exactly msg.data, and bytes that do not match what was sent must not reach
    // the file: the range goes back so it is requested again rather than being written wrong
    const uint32_t computed_crc32 = encryption::crc32_final(
        encryption::crc32_update(encryption::crc32_init(), msg.data.data(), msg.data.size()));
    if (computed_crc32 != msg.crc32)
    {
        bitmap.on_acquire_failed(desc.offset, desc.offset + desc.length);
        _ranges_in_flight.erase(range_inflight_iter);
        LOG_ERROR(sLogger)
            ("Event", "SnapshotFileDataCRC32Mismatch")
            ("File", desc.file_name)
            ("Offset", desc.offset)
            ("Length", desc.length)
            ("Expected", msg.crc32)
            ("Actual", computed_crc32);
        return true;
    }

    // the range stays in flight until batch_dump_file_data has these bytes on disk: releasing it
    // now would ask for the same chunk again while a copy already waits in memory
    _received_data_buffer[desc] = msg.data;

    trigger_runner();

    return true;
}

// Write one file's buffered ranges under transferring/ and account for them there, publishing the
// file once its last chunk has landed; ranges that could not be written go back to the bitmap.
yyasio::Task<bool> SegmentFetcher::batch_dump_file_data(
    const std::vector<message::SegmentFileDataDesc>& descs,
    const std::vector<std::string>& data,
    bool* retriable)
{
    *retriable = true;
    if (descs.empty() || descs.size() != data.size())
    {
        LOG_ERROR(sLogger)
            ("Event", "SnapshotFileDataBatchInvalid")
            ("DescCount", descs.size())
            ("DataCount", data.size());
        co_return false;
    }

    // the batch describes one file: its name and index are what the opens below are based on
    const std::string& file_name = descs.front().file_name;
    auto record = _file_records.find(file_name);
    if (record == _file_records.end())
    {
        // the file was published before this batch was drained, so there is nothing left to
        // write to and the buffered bytes are just late duplicates
        for (const auto& desc : descs)
            _ranges_in_flight.erase(desc);
        co_return true;
    }
    FileContentBitmap& bitmap = record->second;

    LOG_DEBUG(sLogger)
        ("Event", "DumpSnapshotDataForFile")
        ("File", file_name)
        ("Index", _index)
        ("RangeCount", descs.size());

    // releases the ranges a failure leaves unwritten, from `first' onwards, so they are asked
    // for again instead of sitting in flight until the timeout
    const auto release_ranges_on_error = [&](std::size_t first) {
        for (std::size_t i = first; i < descs.size(); ++i)
        {
            bitmap.on_acquire_failed(descs[i].offset, descs[i].offset + descs[i].length);
            _ranges_in_flight.erase(descs[i]);
        }
    };

    // every range has to still fit the file the batch names, or the offsets written below would
    // not describe the bytes they carry
    for (std::size_t i = 0; i < descs.size(); ++i)
    {
        const message::SegmentFileDataDesc& desc = descs[i];
        if (desc.index != _index
                || desc.file_name != file_name
                || desc.length != data[i].size()
                || desc.length == 0
                || (desc.offset & (FileContentBitmap::chunk_size() - 1)) != 0
                || desc.offset >= bitmap.file_size()
                || desc.offset + desc.length > bitmap.file_size())
        {
            LOG_ERROR(sLogger)
                ("Event", "SnapshotFileDataBatchRangeInvalid")
                ("File", desc.file_name)
                ("ExpectedFile", file_name)
                ("Offset", desc.offset)
                ("Length", desc.length)
                ("DataSize", data[i].size())
                ("FileSize", bitmap.file_size());
            release_ranges_on_error(0);
            co_return false;
        }
    }

    // the fetching directory and transferring/ below it: open_path creates transferring/ when this
    // is the first chunk of a fresh fetch, and returns one descriptor per component -- both belong
    // to the caller, so they go into the guard before anything else can fail
    const std::vector<std::string> components{
        std::string(kSegmentFetchingDir), std::string(kSegmentTmpFileDir)};
    auto opened = co_await tool::open_path(_scheduler, _working_dir_fd, components, true, O_DIRECTORY | O_RDONLY);
    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "PrepareSnapshotTmpDirFailed")
            ("Dir", std::string(kSegmentTmpFileDir))
            ("Err", opened.err())
            ("Why", strerror(-opened.err()));
        release_ranges_on_error(0);
        co_return false;
    }

    tool::CleanupGuard cleanup_guard(_scheduler);
    std::vector<int> opened_fds = std::move(*opened);
    cleanup_guard.add_fds_to_close(opened_fds);

    assert (opened_fds.size() == 2);
    // whatever directories the name has between transferring/ and its last component are created
    // from here, so the published layout is what the file list describes
    int parent_fd = opened_fds.at(1);
    std::string_view parts(file_name);
    while (true)
    {
        const std::size_t slash = parts.find('/');
        if (slash == std::string_view::npos)
            break;
        const std::string component(parts.substr(0, slash));
        const int child_fd = co_await open_or_make_dir(parent_fd, component);
        if (child_fd < 0)
        {
            LOG_ERROR(sLogger)
                ("Event", "PrepareSnapshotFileDirFailed")
                ("Dir", std::string(kSegmentTmpFileDir))
                ("Component", component)
                ("Error", -child_fd)
                ("Why", strerror(-child_fd));
            release_ranges_on_error(0);
            co_await cleanup_guard.cleanup();
            co_return false;
        }
        cleanup_guard.add_fd_to_close(child_fd);
        parent_fd = child_fd;
        parts = parts.substr(slash + 1);
    }

    const std::string leaf(parts);
    // no O_TRUNC: the other chunks of this file are somebody else's business and may already be
    // here, and the offsets the list hands out never overlap
    const Result<int> file_opened = co_await io::open(
        _scheduler, parent_fd, leaf, O_WRONLY | O_CREAT, 0644);
    if (!file_opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenSnapshotFileForWriteFailed")
            ("File", file_name)
            ("Err", file_opened.err())
            ("Why", strerror(-file_opened.err()));
        release_ranges_on_error(0);
        co_await cleanup_guard.cleanup();
        co_return false;
    }
    const int file_fd = *file_opened;

    cleanup_guard.add_fd_to_close(file_fd);

    // the ranges are credited one at a time, as soon as each is on disk: a failure part way
    // through then releases only the bytes that are still missing
    for (std::size_t i = 0; i < descs.size(); ++i)
    {
        const message::SegmentFileDataDesc& desc = descs[i];
        // write_exact finishes the range or reports nothing: a partial chunk is never credited
        const Result<std::size_t> written = co_await io::write_exact(
            _scheduler, file_fd, data[i].data(), data[i].size(), desc.offset);
        if (!written.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "WriteSnapshotFileFailed")
                ("File", file_name)
                ("Offset", desc.offset)
                ("Expected", data[i].size())
                ("Err", written.err())
                ("Why", strerror(-written.err()));
            release_ranges_on_error(i);
            co_await cleanup_guard.cleanup();
            co_return false;
        }

        bitmap.on_received(desc.offset, desc.offset + desc.length);
        _ranges_in_flight.erase(desc);
    }

    co_await cleanup_guard.cleanup();

    if (!bitmap.is_complete())
        co_return true;

    // dropped before publishing so the name can never be handed out again while it is being
    // moved, and nothing above touches bitmap after this
    _file_records.erase(record);

    // making the bytes durable, judging them against the list and moving the name out of
    // transferring/ is all publish_file's business, and a file it cannot publish is a file this
    // fetch has no way to finish: every chunk is credited, so no further data can change anything
    if (!co_await publish_file(file_name))
    {
        *retriable = false;
        LOG_ERROR(sLogger)
            ("Event", "PublishSnapshotFileFailed")
            ("File", file_name)
            ("Index", _index);
        co_return false;
    }

    co_return true;
}

bool SegmentFetcher::on_segment_error_message_received(const message::SegmentErrorMessage& msg)
{
    LOG_ERROR(sLogger)
        ("Event", "SegmentErrorMessageReceived")
        ("Index", msg.index)
        ("Error", msg.type);

    if (msg.index != _index)
        return false;

    _has_error = true;
    return true;
}

// fsync, size- and crc-check a finished file in transferring/, then rename it into transferred/
// under its manifest name -- the only path that makes a file visible outside transferring/.
yyasio::Task<bool> SegmentFetcher::publish_file(const std::string& file_name)
{
    const message::FileDesc* promised = nullptr;
    for (const auto& file : _segment_meta.files)
    {
        if (file.file_name == file_name)
        {
            promised = &file;
            break;
        }
    }
    if (promised == nullptr)
    {
        LOG_ERROR(sLogger)
            ("Event", "SnapshotFileNotInList")
            ("File", file_name)
            ("Index", _index);
        co_return false;
    }

    // segment.tmp and the transferring/ the chunks were written under, walked from the working
    // directory in one call: open_path makes whichever of the two is missing and hands back one
    // descriptor per component, both of which belong to the guard from here on
    const std::vector<std::string> components{
        std::string(kSegmentFetchingDir), std::string(kSegmentTmpFileDir)};
    auto opened = co_await tool::open_path(_scheduler, _working_dir_fd, components, true, O_DIRECTORY | O_RDONLY);
    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenSnapshotTmpDirFailed")
            ("Dir", std::string(kSegmentTmpFileDir))
            ("Err", opened.err())
            ("Why", strerror(-opened.err()));
        co_return false;
    }

    tool::CleanupGuard fds(_scheduler);
    std::vector<int> opened_fds = std::move(*opened);
    fds.add_fds_to_close(opened_fds);

    assert (opened_fds.size() == 2);
    const int fetch_fd = opened_fds.at(0);
    const int transferring_fd = opened_fds.at(1);

    // a published file lands under transferred/, not directly in the fetching directory: this is
    // the root the destination chain walks from, created on the first publish of a fresh fetch
    const int transferred_fd = co_await open_or_make_dir(
        fetch_fd, std::string(kSegmentTransferredDir));
    if (transferred_fd < 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "CreateSnapshotTransferredDirFailed")
            ("Dir", std::string(kSegmentTransferredDir))
            ("Error", -transferred_fd)
            ("Why", strerror(-transferred_fd));
        co_await fds.cleanup();
        co_return false;
    }
    fds.add_fd_to_close(transferred_fd);

    // walk the directories of the name twice over: the source chain is only opened, the
    // destination chain is created as needed, and the leaf moves between the two deepest ones
    int src_parent_fd = transferring_fd;
    int dst_parent_fd = transferred_fd;
    std::string_view rest(file_name);
    while (true)
    {
        const std::size_t slash = rest.find('/');
        if (slash == std::string_view::npos)
            break;
        const std::string component(rest.substr(0, slash));

        const Result<int> src_opened = co_await io::open(
            _scheduler, src_parent_fd, component, O_RDONLY | O_DIRECTORY);
        if (!src_opened.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "OpenSnapshotFileDirFailed")
                ("File", file_name)
                ("Component", component)
                ("Err", src_opened.err())
                ("Why", strerror(-src_opened.err()));
            co_await fds.cleanup();
            co_return false;
        }
        const int src_fd = *src_opened;
        fds.add_fd_to_close(src_fd);

        const int dst_fd = co_await open_or_make_dir(dst_parent_fd, component);
        if (dst_fd < 0)
        {
            LOG_ERROR(sLogger)
                ("Event", "CreateSnapshotFileDirFailed")
                ("File", file_name)
                ("Component", component)
                ("Error", -dst_fd)
                ("Why", strerror(-dst_fd));
            co_await fds.cleanup();
            co_return false;
        }
        fds.add_fd_to_close(dst_fd);

        src_parent_fd = src_fd;
        dst_parent_fd = dst_fd;
        rest = rest.substr(slash + 1);
    }
    const std::string leaf(rest);

    const Result<int> file_opened = co_await io::open(_scheduler, src_parent_fd, leaf, O_RDONLY);
    if (!file_opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenSnapshotFileFailed")
            ("File", file_name)
            ("Err", file_opened.err())
            ("Why", strerror(-file_opened.err()));
        co_await fds.cleanup();
        co_return false;
    }
    const int file_fd = *file_opened;

    const Result<void> synced = co_await io::fdatasync(_scheduler, file_fd);
    if (!synced.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SyncSnapshotFileFailed")
            ("File", file_name)
            ("Err", synced.err())
            ("Why", strerror(-synced.err()));
        co_await io::close(_scheduler, file_fd);
        co_await fds.cleanup();
        co_return false;
    }

    std::uint32_t crc32 = 0;
    const ssize_t bytes_read = co_await tool::get_file_crc32(_scheduler, file_fd, &crc32);
    co_await io::close(_scheduler, file_fd);
    if (bytes_read < 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "ReadSnapshotFileFailed")
            ("File", file_name)
            ("Error", -bytes_read)
            ("Why", strerror(-bytes_read));
        co_await fds.cleanup();
        co_return false;
    }
    if (static_cast<std::uint64_t>(bytes_read) != promised->file_size)
    {
        LOG_ERROR(sLogger)
            ("Event", "SnapshotFileSizeMismatch")
            ("File", file_name)
            ("Expected", promised->file_size)
            ("Actual", bytes_read);
        co_await fds.cleanup();
        co_return false;
    }
    if (crc32 != promised->crc32)
    {
        LOG_ERROR(sLogger)
            ("Event", "SnapshotFileCRC32Mismatch")
            ("File", file_name)
            ("Expected", promised->crc32)
            ("Actual", crc32);
        co_await fds.cleanup();
        co_return false;
    }

    // NOREPLACE: nothing else ever writes these names, so an occupied destination means another
    // publisher got there first, and replacing that file with this one is the worse guess
    const Result<void> renamed = co_await io::rename(
        _scheduler, src_parent_fd, leaf, dst_parent_fd, leaf, RENAME_NOREPLACE);
    if (!renamed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "RenameSnapshotFileFailed")
            ("File", file_name)
            ("Err", renamed.err())
            ("Why", strerror(-renamed.err()));
        co_await fds.cleanup();
        co_return false;
    }

    // the directory entry has to survive a crash together with the content, or a restart would
    // read the name as missing and fetch it again next to the copy already published
    const Result<void> dir_synced = co_await io::fsync(_scheduler, dst_parent_fd);
    co_await fds.cleanup();
    if (!dir_synced.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SyncSnapshotFileDirFailed")
            ("File", file_name)
            ("Err", dir_synced.err())
            ("Why", strerror(-dir_synced.err()));
        co_return false;
    }
    co_return true;
}

// A file the list describes as empty carries no chunk: there is nothing a peer could send and no
// range to hand out, so the fetch would wait on it forever. The empty file is created under
// transferring/ and then published like any other, which keeps the rule that only publish_file()
// puts a name under transferred/ and lets the same size and crc32 check judge it.
yyasio::Task<bool> SegmentFetcher::publish_empty_file(const std::string& file_name)
{
    // segment.tmp and transferring/ below it, walked from the working directory in one call: the
    // chunk path normally creates transferring/, but an empty file never goes through it, so this
    // one has to be able to make it as well
    const std::vector<std::string> components{
        std::string(kSegmentFetchingDir), std::string(kSegmentTmpFileDir)};
    auto opened = co_await tool::open_path(_scheduler, _working_dir_fd, components, true, O_DIRECTORY | O_RDONLY);
    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "PrepareSnapshotTmpDirFailed")
            ("Dir", std::string(kSegmentTmpFileDir))
            ("Err", opened.err())
            ("Why", strerror(-opened.err()));
        co_return false;
    }

    tool::CleanupGuard fds(_scheduler);
    std::vector<int> opened_fds = std::move(*opened);
    fds.add_fds_to_close(opened_fds);

    assert (opened_fds.size() == 2);
    int parent_fd = opened_fds.at(1);

    std::string_view parts(file_name);
    while (true)
    {
        const std::size_t slash = parts.find('/');
        if (slash == std::string_view::npos)
            break;
        const std::string component(parts.substr(0, slash));
        const int child_fd = co_await open_or_make_dir(parent_fd, component);
        if (child_fd < 0)
        {
            LOG_ERROR(sLogger)
                ("Event", "PrepareSnapshotFileDirFailed")
                ("Dir", std::string(kSegmentTmpFileDir))
                ("Component", component)
                ("Error", -child_fd)
                ("Why", strerror(-child_fd));
            co_await fds.cleanup();
            co_return false;
        }
        fds.add_fd_to_close(child_fd);
        parent_fd = child_fd;
        parts = parts.substr(slash + 1);
    }

    // O_TRUNC: the promised content is exactly zero bytes, so a leftover of an earlier attempt is
    // simply the wrong thing to publish; unlike the chunk path nothing here belongs to a peer
    const std::string leaf(parts);
    const Result<int> file_opened = co_await io::open(
        _scheduler, parent_fd, leaf, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (!file_opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenSnapshotFileForWriteFailed")
            ("File", file_name)
            ("Err", file_opened.err())
            ("Why", strerror(-file_opened.err()));
        co_await fds.cleanup();
        co_return false;
    }
    co_await io::close(_scheduler, *file_opened);
    co_await fds.cleanup();

    co_return co_await publish_file(file_name);
}

yyasio::Task<bool> SegmentFetcher::drain_received_data()
{
    while (!_received_data_buffer.empty())
    {
        const std::string file_name = _received_data_buffer.begin()->first.file_name;
        std::vector<message::SegmentFileDataDesc> descs;
        std::vector<std::string> data;
        while (!_received_data_buffer.empty()
                && _received_data_buffer.begin()->first.file_name == file_name)
        {
            auto it = _received_data_buffer.begin();
            descs.push_back(it->first);
            data.push_back(std::move(it->second));
            _received_data_buffer.erase(it);
        }

        bool retriable = false;
        if (!co_await batch_dump_file_data(descs, data, &retriable))
        {
            LOG_ERROR(sLogger)
                ("Event", "BatchDumpSnapshotFileDataFailed")
                ("File", file_name)
                ("Index", _index);

            if (!retriable)
                co_return false;
        }
    }
    co_return true;
}

// open <name> under <parent_fd> as a directory, creating it first when it is not there
yyasio::Task<int> SegmentFetcher::open_or_make_dir(int parent_fd, const std::string& name)
{
    const Result<int> opened = co_await io::open(_scheduler, parent_fd, name, O_RDONLY | O_DIRECTORY);
    if (opened.ok() || opened.code() != ErrCode::NotFound)
        co_return opened.ok() ? *opened : opened.err();

    const Result<void> made = co_await io::make_dir(_scheduler, parent_fd, name, 0755);
    if (!made.ok() && made.code() != ErrCode::AlreadyExist)
        co_return made.err();

    const Result<int> reopened = co_await io::open(_scheduler, parent_fd, name, O_RDONLY | O_DIRECTORY);
    co_return reopened.ok() ? *reopened : reopened.err();
}

// Counterpart of load(): give the working directory back. segment.tmp goes into the recycle bin as
// a whole -- a name that merely shares its prefix (a published "segment.<index>") is left alone --
// then the descriptor load() opened is closed and the state it filled is dropped, so a later load()
// starts from an empty directory instead of resuming against data that is not its own.
yyasio::Task<bool> SegmentFetcher::unload()
{
    if (_working_dir_fd == -1)
        co_return true;   // nothing was loaded

    bool is_dir = false;
    const Result<bool> existing = co_await io::exist(
        _scheduler, _working_dir_fd, std::string(kSegmentFetchingDir), &is_dir);
    if (!existing.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "UnloadStatFetchingDirFailed")
            ("Dir", std::string(kSegmentFetchingDir))
            ("Err", existing.err())
            ("Why", strerror(-existing.err()));
        co_return false;
    }

    // false means the directory is still where it was: the descriptor and the state are left as
    // they were so the caller can try again, rather than holding a half-unloaded object
    if (*existing
            && !co_await _recycle_handler->delete_path(_working_dir_fd, std::string(kSegmentFetchingDir)))
    {
        LOG_ERROR(sLogger)
            ("Event", "RecycleSnapshotFetchingDirFailed")
            ("Dir", std::string(kSegmentFetchingDir))
            ("Index", _index);
        co_return false;
    }

    // close(2) releases the descriptor whether or not it reports an error, so the refusal is
    // recorded and the descriptor forgotten either way
    const Result<void> closed = co_await io::close(_scheduler, _working_dir_fd);
    if (!closed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "UnloadCloseWorkingDirFailed")
            ("Err", closed.err())
            ("Why", strerror(-closed.err()));
    }
    _working_dir_fd = -1;

    // what load() took over, and what a fetch built on top of it: with no directory behind it none
    // of it describes anything, and a reload has to start from empty containers
    _peer_id = message::NodeId {};
    _index = std::numeric_limits<std::uint64_t>::max();
    _segment_meta = message::SegmentMessage {std::numeric_limits<std::uint64_t>::max(), {}};
    _meta_loaded = false;
    _has_error = false;
    _file_records.clear();
    _received_data_buffer.clear();
    _ranges_in_flight.clear();
    status = Status::Idle;

    co_return true;
}

// Release ranges issued longer than the timeout back to their bitmap so they are re-requested, and
// free their slot in the concurrency window. Also the recovery path for on_file_data_received()'s
// I/O-error early returns, which release nothing.
void SegmentFetcher::reap_timed_out_ranges()
{
    const auto now = std::chrono::steady_clock::now();
    for (auto it = _ranges_in_flight.begin(); it != _ranges_in_flight.end(); )
    {
        if (now - it->second < _chunk_fetch_timeout)
        {
            ++it;
            continue;
        }

        const std::string& file_name = it->first.file_name;
        const std::uint64_t offset = it->first.offset;
        auto record = _file_records.find(file_name);
        if (record != _file_records.end())
            record->second.on_acquire_failed(offset, offset + it->first.length);

        LOG_WARNING(sLogger)
            ("Event", "SnapshotRangeAcquireTimeout")
            ("File", file_name)
            ("Offset", offset)
            ("Length", it->first.length)
            ("Index", _index);
        it = _ranges_in_flight.erase(it);
    }
}

void SegmentFetcher::acquire_filedata(MessageReadyCallback msg_ready_cb)
{
    assert (get_status() == AcquiringFiles);
    if (_ranges_in_flight.size() >= _chunk_fetch_max_concurrency)
        return;

    const auto now = std::chrono::steady_clock::now();
    message::AcquireSegmentFileMessage file_msg;
    while (_ranges_in_flight.size() < _chunk_fetch_max_concurrency)
    {
        std::uint64_t start = 0;
        std::uint64_t end = 0;
        std::string picked;
        for (auto& [name, bitmap] : _file_records)
        {
            if (bitmap.get_next_to_acquire(&start, &end))
            {
                picked = name;
                break;
            }
        }
        if (picked.empty())
            break;

        message::SegmentFileDataDesc desc;
        desc.index = _index;
        desc.file_name = picked;
        desc.offset = start;
        desc.length = end - start;
        // the map key and the message have to be copies of the same range, and the move into
        // the message would empty the name the key is built from
        _ranges_in_flight.emplace(desc, now);
        file_msg.desc.push_back(std::move(desc));
    }

    if (file_msg.desc.empty())
        return;

    msg_ready_cb(_peer_id, std::move(file_msg));
}

yyasio::Task<bool> SegmentFetcher::verify_files()
{
    // the fetching directory and, below it, the transferred/ every published file lives in: both
    // have to be there already, so a missing one is reported by the open rather than created back
    // into existence here
    const Result<int> fetch_opened = co_await io::open(
        _scheduler, _working_dir_fd, std::string(kSegmentFetchingDir), O_RDONLY | O_DIRECTORY);
    if (!fetch_opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "VerifyFilesOpenFetchingDirFailed")
            ("Dir", std::string(kSegmentFetchingDir))
            ("Err", fetch_opened.err())
            ("Why", strerror(-fetch_opened.err()));
        co_return false;
    }
    const int fetch_fd = *fetch_opened;
    tool::CleanupGuard fds(_scheduler);
    fds.add_fd_to_close(fetch_fd);

    // every published file lives below transferred/, so one open of it roots the whole walk
    const Result<int> transferred_opened = co_await io::open(
        _scheduler, fetch_fd, std::string(kSegmentTransferredDir), O_RDONLY | O_DIRECTORY);
    if (!transferred_opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "VerifyFilesOpenTransferredDirFailed")
            ("Dir", std::string(kSegmentTransferredDir))
            ("Err", transferred_opened.err())
            ("Why", strerror(-transferred_opened.err()));
        co_await fds.cleanup();
        co_return false;
    }
    const int transferred_fd = *transferred_opened;
    fds.add_fd_to_close(transferred_fd);

    for (const auto& file : _segment_meta.files)
    {
        if (file.is_directory)
        {
            auto stated = co_await io::stat(_scheduler, transferred_fd, file.file_name);
            if (!stated.ok())
            {
                LOG_ERROR(sLogger)
                    ("Event", "VerifyFilesDirMissing")
                    ("File", file.file_name)
                    ("Index", _index)
                    ("Err", stated.err())
                    ("Why", strerror(-stated.err()));
                co_await fds.cleanup();
                co_return false;
            }
            if (!S_ISDIR(stated->stx_mode))
            {
                LOG_ERROR(sLogger)
                    ("Event", "VerifyFilesDirExpected")
                    ("File", file.file_name)
                    ("Index", _index)
                    ("Err", stated.err())
                    ("Why", strerror(-stated.err()));
                co_await fds.cleanup();
                co_return false;
            }
            continue;
        }
        // the name is a '/'-separated path relative to transferred/, which openat resolves in one
        // step; a negative result means the file was never published
        const Result<int> file_opened = co_await io::open(
            _scheduler, transferred_fd, file.file_name, O_RDONLY);
        if (!file_opened.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "VerifyFilesFileMissing")
                ("File", file.file_name)
                ("Index", _index)
                ("Err", file_opened.err())
                ("Why", strerror(-file_opened.err()));
            co_await fds.cleanup();
            co_return false;
        }

        std::uint32_t crc32 = 0;
        const ssize_t bytes_read = co_await tool::get_file_crc32(_scheduler, *file_opened, &crc32);
        co_await io::close(_scheduler, *file_opened);
        if (bytes_read < 0 || static_cast<std::uint64_t>(bytes_read) != file.file_size)
        {
            LOG_ERROR(sLogger)
                ("Event", "VerifyFilesReadFailed")
                ("File", file.file_name)
                ("ExpectFileSize", file.file_size)
                ("VerifiedResult", bytes_read);
            co_await fds.cleanup();
            co_return false;
        }
        if (crc32 != file.crc32)
        {
            LOG_ERROR(sLogger)
                ("Event", "VerifyFilesCRC32Mismatch")
                ("File", file.file_name)
                ("Index", _index)
                ("Expected", file.crc32)
                ("Actual", crc32);
            co_await fds.cleanup();
            co_return false;
        }
    }

    co_await fds.cleanup();
    co_return true;
}

// Hand the finished segment over in one move: the whole transferred/ tree becomes
// <target_dir>/<target_name>, so the caller sees either nothing or the complete segment, and the
// layout inside it is the file list's (snapshot/raft.bin, journal/journal_0000001, ...).
yyasio::Task<bool> SegmentFetcher::install(int target_dir_fd, const std::string& target_name)
{
    // the move lands as a single directory entry under the target, so a separator (or a
    // relative step) would place the tree somewhere other than the one asked for
    if (target_name.empty()
            || target_name == "."
            || target_name == ".."
            || target_name.find('/') != std::string::npos)
    {
        LOG_ERROR(sLogger)
            ("Event", "InstallSegmentTargetNameUnsafe")
            ("Name", target_name)
            ("Index", _index);
        co_return false;
    }

    tool::CleanupGuard fds(_scheduler);

    // segment.tmp is opened from the working directory descriptor: the tree this instance works in
    // is the one load() resolved, not whatever a path re-parsed against the process cwd names
    const Result<int> fetch_opened = co_await io::open(
        _scheduler, _working_dir_fd, std::string(kSegmentFetchingDir), O_RDONLY | O_DIRECTORY);
    if (!fetch_opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentFetchingDirOpenFailed")
            ("Dir", std::string(kSegmentFetchingDir))
            ("Err", fetch_opened.err())
            ("Why", strerror(-fetch_opened.err()));
        co_return false;
    }
    const int fetch_fd = *fetch_opened;
    fds.add_fd_to_close(fetch_fd);

    // NOREPLACE: an occupied name is a segment that is already installed, and picking one of two
    // trees to keep would be the worse guess
    const Result<void> renamed = co_await io::rename(
        _scheduler, fetch_fd, std::string(kSegmentTransferredDir),
        target_dir_fd, target_name, RENAME_NOREPLACE);
    if (!renamed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "RenameSegmentTransferredDirFailed")
            ("Dir", std::string(kSegmentFetchingDir))
            ("TargetFd", target_dir_fd)
            ("Target", target_name)
            ("Err", renamed.err())
            ("Why", strerror(-renamed.err()));
        co_await fds.cleanup();
        co_return false;
    }

    // the directory entry has to survive a crash together with the content, or a restart would
    // see the old tree in place of the one that was installed
    const Result<void> synced = co_await io::fsync(_scheduler, target_dir_fd);
    co_await fds.cleanup();
    if (!synced.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SyncInstallSegmentTargetDirFailed")
            ("DirFd", target_dir_fd)
            ("Err", synced.err())
            ("Why", strerror(-synced.err()));
        co_return false;
    }

    LOG_DEBUG(sLogger)
        ("Event", "SegmentInstalled")
        ("TargetDirFd", target_dir_fd)
        ("Target", target_name)
        ("Index", _index);
    co_return true;
}

yyasio::Task<bool> SegmentFetcher::run(MessageReadyCallback msg_ready_cb)
{
    assert (_peer_id != message::NodeId{});

    while (!_has_error)
    {
        const auto now = std::chrono::steady_clock::now();
        if (now - _last_active_time > _max_idle_time)
        {
            LOG_ERROR(sLogger)
                ("Event", "SnapshotFetcherIdleTimeout")
                ("Index", _index)
                ("Peer", tool::hexlify(_peer_id));
            co_return false;
        }

        if (get_status() == Status::Inited)
        {
            status = AcquiringSegmentMeta;
            // ask the peer for its file list, if the peer answers with a SegmentMessage,
            // status will be moved from AcquiringSegmentMeta to AcquiredSegmentMeta
            msg_ready_cb(_peer_id, message::AcquireSegmentMessage{_index});
        }
        else if (get_status() == AcquiredSegmentMeta)
        {
            bool suc = co_await prepare_fetching();
            if (!suc)
            {
                LOG_ERROR(sLogger)
                    ("Event", "PrepareFetchingFailed")
                    ("Index", _index);
                co_return false;
            }
            status = AcquiringFiles;
        }

        else if (get_status() == AcquiringFiles)
        {
            reap_timed_out_ranges();

            if (_file_records.empty())
            {
                status = AcquiredFiles;
                continue;
            }

            if (!co_await drain_received_data())
            {
                LOG_ERROR(sLogger)
                    ("Event", "DrainReceivedDataFailed")
                    ("Index", _index);
                co_return false;
            }

            acquire_filedata(msg_ready_cb);
        }

        else if (get_status() == AcquiredFiles)
        {
            status = VerifyingFiles;
            bool suc = co_await verify_files();
            if (!suc)
            {
                LOG_ERROR(sLogger)
                    ("Event", "VerifyFilesFailed")
                    ("Index", _index);
                co_return false;
            }
            status = VerifiedFiles;
            co_return true;
        }

        co_await _runner_event.wait_until(std::chrono::seconds(1));
    }
    co_return !_has_error;
}

void SegmentFetcher::stop()
{
    LOG_INFO(sLogger)
        ("Event", "SegmentFetcherStop")
        ("Index", _index);
    _has_error = true;
}

} // namespace raft
} // namespace yyraft
