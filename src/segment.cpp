#include <algorithm>
#include <chrono>
#include <fcntl.h>
#include <iterator>
#include <limits>
#include <sstream>
#include <unistd.h>
#include "log.h"
#include "message.h"
#include "io.h"
#include "recycle.h"
#include "tool.h"
#include "yyasio.h"
#include "segment.h"

static auto sLogger = yyraft::log::get_logger("raft");

namespace yyraft
{
namespace raft
{

namespace
{

// a segment's snapshot directory keeps the on-disk format of the snapshot it replaces -- header +
// crc32 over the packed payload, and the same magic values -- so a segment written here stays
// readable by the tooling that understands that format while the two layouts coexist
constexpr std::uint32_t kStateFileMagic = 0x52414654;
constexpr std::uint32_t kInventoryFileMagic = 0x494e5659;
constexpr mode_t kSegmentDirMode = 0755;

// Describe one entry of the user data directory: size plus crc32 of its content, with the name kept
// relative to <dirfd> because that is what inventory.bin is resolved against when the snapshot is
// loaded back. A non regular entry carries no content, so it is recorded as empty rather than
// opened.
yyasio::Task<bool> build_file_desc(
    yyasio::Scheduler* scheduler, const int dirfd, const std::string& file,
    message::FileDesc* desc)
{
    const Result<struct statx> statted = co_await io::stat(scheduler, dirfd, file);
    if (!statted.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "StatxFileFailed")
            ("File", file)
            ("Err", statted.err())
            ("Error", strerror(-statted.err()));
        co_return false;
    }
    const struct statx& stx = *statted;

    if (S_ISDIR(stx.stx_mode))
    {
        desc->file_name = file;
        desc->file_size = 0;
        desc->crc32 = 0;
        desc->is_directory = true;
        co_return true;
    }

    if (!S_ISREG(stx.stx_mode))
    {
        desc->file_name = file;
        desc->file_size = 0;
        desc->crc32 = 0;
        co_return true;
    }

    const Result<int> opened = co_await io::open(scheduler, dirfd, file, O_RDONLY);
    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenUserDataFileFailed")
            ("File", file)
            ("Err", opened.err())
            ("Error", strerror(-opened.err()));
        co_return false;
    }
    const int fd = *opened;

    std::uint32_t crc32 = 0;
    const ssize_t bytes_read = co_await tool::get_file_crc32(scheduler, fd, &crc32);
    if (bytes_read < 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "GetFileCRC32Failed")
            ("File", file)
            ("Error", -bytes_read)
            ("Error", strerror(-bytes_read));
        co_await io::close(scheduler, fd);
        co_return false;
    }

    if (bytes_read != static_cast<ssize_t>(stx.stx_size))
    {
        // the file changed size while it was being checksummed; the inventory would describe a
        // state that never existed, so the whole snapshot is refused rather than recorded
        LOG_ERROR(sLogger)
            ("Event", "FileLengthMismatch")
            ("File", file)
            ("Expected", stx.stx_size)
            ("Actual", bytes_read);
        co_await io::close(scheduler, fd);
        co_return false;
    }

    co_await io::close(scheduler, fd);
    desc->file_name = file;
    desc->file_size = stx.stx_size;
    desc->crc32 = crc32;
    co_return true;
}

// Walk the user data directory of a segment under construction and record every file's size and
// crc32 into descs -- exactly what inventory.bin has to describe. The listing is taken by path
// while each descriptor is resolved through a freshly opened fd of the same directory, so the
// recorded names are relative to that directory. Only snap_dir_fd is the caller's.
yyasio::Task<bool> build_inventory(
    yyasio::Scheduler* scheduler, const int snap_dir_fd, const std::string& user_dir_path,
    std::vector<message::FileDesc>* descs)
{
    const auto user_dir_opened = co_await io::open(
        scheduler, snap_dir_fd, user_dir_path, O_DIRECTORY | O_RDONLY);
    if (!user_dir_opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenUserDataDirFailed")
            ("Dir", user_dir_path)
            ("Err", user_dir_opened.err())
            ("Error", strerror(-user_dir_opened.err()));
        co_return false;
    }
    const int user_dir_fd = *user_dir_opened;

    int ec = 0;
    const std::vector<std::string> file_list =
        co_await tool::get_file_list_by_fd_async(scheduler, user_dir_fd, &ec, -1, false);
    if (ec != 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "ListUserDataDirFailed")
            ("Dir", user_dir_path)
            ("Ec", ec);
        co_return false;
    }

    bool ok = true;
    for (const auto& file : file_list)
    {
        // value-initialized: build_file_desc leaves is_directory alone for a regular file, and a
        // leftover byte would have the receiver try to make a directory of that file's name
        message::FileDesc desc { };
        if (!co_await build_file_desc(scheduler, user_dir_fd, file, &desc))
        {
            LOG_ERROR(sLogger)
                ("Event", "BuildFileDescFailed")
                ("Dir", user_dir_path)
                ("File", file);
            ok = false;
            break;
        }
        descs->emplace_back(std::move(desc));
    }

    co_await io::close(scheduler, user_dir_fd);
    co_return ok;
}

// Write the raft state of the segment to <snap_dir_fd>/raft.bin, header + crc32 over the packed
// state
yyasio::Task<bool> save_state_file(
    yyasio::Scheduler* scheduler, const int snap_dir_fd, const State& state)
{
    const std::string state_str = state.pack();
    if (!co_await tool::save_file_with_header_and_crc(
            scheduler, snap_dir_fd, TxSegment::kStateFileName.data(), kStateFileMagic, state_str))
    {
        LOG_ERROR(sLogger)
            ("Event", "SaveStateFailed")
            ("File", TxSegment::kStateFileName);
        co_return false;
    }
    co_return true;
}

// Write the user data inventory to <snap_dir_fd>/inventory.bin, header + crc32 over the packed
// descriptors
yyasio::Task<bool> save_inventory_file(
    yyasio::Scheduler* scheduler, const int snap_dir_fd,
    const std::vector<message::FileDesc>& descs)
{
    std::ostringstream oss;
    message::pack(oss, descs);
    if (!co_await tool::save_file_with_header_and_crc(
            scheduler, snap_dir_fd, TxSegment::kInventoryFileName.data(), kInventoryFileMagic,
            oss.str()))
    {
        LOG_ERROR(sLogger)
            ("Event", "SaveInventoryFailed")
            ("File", TxSegment::kInventoryFileName);
        co_return false;
    }
    co_return true;
}

// Read the inventory back: the descriptors describing the user data the segment's snapshot was
// taken from. The helper checks magic and crc32 before a byte of the payload is trusted, so what
// reaches unpack() is either the whole inventory or nothing.
yyasio::Task<bool> load_inventory_from_file(
    yyasio::Scheduler* scheduler, const int snap_dir_fd,
    std::vector<message::FileDesc>* descs)
{
    std::string inventory_data;
    auto loaded = co_await tool::load_file_with_header_and_crc(
            scheduler, snap_dir_fd, TxSegment::kInventoryFileName.data(), kInventoryFileMagic,
            &inventory_data);
    if (!loaded.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "LoadInventoryFailed")
            ("File", TxSegment::kInventoryFileName);
        co_return false;
    }

    std::stringstream is(inventory_data);
    if (!message::unpack(is, descs))
    {
        LOG_ERROR(sLogger)
            ("Event", "UnpackInventoryFailed")
            ("File", TxSegment::kInventoryFileName);
        co_return false;
    }
    co_return true;
}

// Read the raft state the segment's snapshot was taken from. As with the inventory, magic and crc32
// are checked before a byte reaches unpack(), so a state that comes back is the whole one that was
// written. State is only ever read on this path: applying transactions needs the user state machine,
// which the segment does not own, so what the caller gets out of this is the index the snapshot
// recorded.
yyasio::Task<bool> load_state_file(
    yyasio::Scheduler* scheduler, const int snap_dir_fd, State* state)
{
    std::string state_data;
    auto loaded = co_await tool::load_file_with_header_and_crc(
            scheduler, snap_dir_fd, TxSegment::kStateFileName.data(), kStateFileMagic, &state_data);
    if (!loaded.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "LoadStateFailed")
            ("File", TxSegment::kStateFileName);
        co_return false;
    }

    if (!state->unpack(state_data))
    {
        LOG_ERROR(sLogger)
            ("Event", "StateUnpackFailed")
            ("File", TxSegment::kStateFileName);
        co_return false;
    }
    co_return true;
}

// Hold the user data directory up against the inventory: every file the inventory describes has to
// still be there, with the size and crc32 it recorded. A file that changed since the snapshot was
// taken means the directory no longer describes a state that ever existed, so the segment is refused
// rather than handed to an application that would then run on data nobody committed.
//
// An entry the inventory recorded as empty is not opened: at snapshot time it was not a regular file
// (build_file_desc records those without content), so there is nothing to checksum, and its size
// having stayed zero with it is the whole check. <user_dir_fd> belongs to the caller.
yyasio::Task<bool> verify_user_files(
    yyasio::Scheduler* scheduler, const int user_dir_fd,
    const std::vector<message::FileDesc>& descs)
{
    for (const auto& desc : descs)
    {
        const Result<struct statx> statted =
            co_await io::stat(scheduler, user_dir_fd, desc.file_name);
        if (!statted.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "StatxUserFileFailed")
                ("File", desc.file_name)
                ("Err", statted.err())
                ("Error", strerror(-statted.err()));
            co_return false;
        }
        const struct statx& stx = *statted;

        if (!S_ISREG(stx.stx_mode))
        {
            if (desc.file_size != 0 || desc.crc32 != 0)
            {
                LOG_ERROR(sLogger)
                    ("Event", "UserFileTypeMismatch")
                    ("File", desc.file_name)
                    ("ExpectedSize", desc.file_size)
                    ("Mode", stx.stx_mode);
                co_return false;
            }
            continue;
        }

        if (stx.stx_size != desc.file_size)
        {
            LOG_ERROR(sLogger)
                ("Event", "UserFileLengthMismatch")
                ("File", desc.file_name)
                ("Expected", desc.file_size)
                ("Actual", stx.stx_size);
            co_return false;
        }

        const Result<int> opened = co_await io::open(
            scheduler, user_dir_fd, desc.file_name, O_RDONLY);
        if (!opened.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "OpenUserFileFailed")
                ("File", desc.file_name)
                ("Err", opened.err())
                ("Error", strerror(-opened.err()));
            co_return false;
        }
        const int fd = *opened;

        std::uint32_t crc32 = 0;
        const ssize_t bytes_read = co_await tool::get_file_crc32(scheduler, fd, &crc32);
        co_await io::close(scheduler, fd);

        if (bytes_read < 0)
        {
            LOG_ERROR(sLogger)
                ("Event", "GetUserFileCRC32Failed")
                ("File", desc.file_name)
                ("Errno", -bytes_read)
                ("Error", strerror(-bytes_read));
            co_return false;
        }

        // the size was already compared against statx, but the file could have been rewritten while
        // it was being read: the checksum would then describe bytes the inventory never saw
        if (bytes_read != static_cast<ssize_t>(desc.file_size))
        {
            LOG_ERROR(sLogger)
                ("Event", "UserFileLengthMismatch")
                ("File", desc.file_name)
                ("Expected", desc.file_size)
                ("Actual", bytes_read);
            co_return false;
        }

        if (crc32 != desc.crc32)
        {
            LOG_ERROR(sLogger)
                ("Event", "UserFileCRC32Mismatch")
                ("File", desc.file_name)
                ("Expected", desc.crc32)
                ("Actual", crc32);
            co_return false;
        }
    }
    co_return true;
}

// Publish a fully written segment: rename the build directory to its final name and fsync the
// parent so the new name survives a crash. Nothing else in the segment may be written afterwards
// -- the rename is the point at which the directory becomes a recovery unit.
yyasio::Task<bool> publish_segment_dir(
    yyasio::Scheduler* scheduler, const int parent_dir_fd,
    const std::string& tmp_dir_name, const std::string& final_dir_name)
{
    const Result<void> renamed = co_await io::rename(
        scheduler, parent_dir_fd, tmp_dir_name, parent_dir_fd, final_dir_name);
    if (!renamed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "RenameSegmentDirFailed")
            ("Dir", tmp_dir_name)
            ("Err", renamed.err())
            ("Error", strerror(-renamed.err()));
        co_return false;
    }

    const Result<void> dir_synced = co_await io::fsync(scheduler, parent_dir_fd);
    if (!dir_synced.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SyncParentDirFailed")
            ("Dir", final_dir_name)
            ("Err", dir_synced.err())
            ("Error", strerror(-dir_synced.err()));
        co_return false;
    }
    co_return true;
}

// what to put next to a verdict whose errno is 0: the steps that answer with a plain verdict rather
// than an io result have already logged their own reason, and there is nothing to strerror() there
const char* refusal_reason(const int err)
{
    return err != 0 ? strerror(-err) : "reason in the event the failing step logged";
}

} // namespace

// Assemble a segment for the state the caller hands over: snapshot of the raft state, snapshot of
// the user state machine, and an empty journal directory for the transactions that follow it. The
// work is done under a tmp name and published by a single rename, so a crash leaves either no
// segment or a complete one.
//
// What is left behind is the directory and nothing else: reading it back into a TxSegment is
// TxSegment::load()'s job, and creating that object is the caller's. What this needs is the parent
// descriptor every step goes through, and the name of that same directory -- the user state machine
// takes a path to write its snapshot into, and a descriptor cannot be handed to it, so the caller
// passes the directory twice. The two have to name one directory: every directory below it is built
// relative to the descriptor, and only the user snapshot is spelled out as a path.
yyasio::Task<Result<void>> SegmentHelper::create_segment(const State& state)
{
    UserNode* user_node = state.user_node();
    if (!user_node)
    {
        LOG_ERROR(sLogger)
            ("Event", "UserNodeNotSet")
            ("SegmentIndex", state.index());
        co_return Result<void>(ErrCode::Invalid);
    }

    tool::CleanupGuard guard(_scheduler);

    const std::uint64_t index = state.index();
    const std::string final_dir_name = segment_dir_name(index);
    const std::string tmp_dir_name = segment_tmp_dirname(index);

    // exclusive on purpose: an existing segment_<index>.tmp is either a leftover or a directory
    // already in use, and appending into it would mix two generations of data. registering the
    // directory right after its creation is what keeps a failure at any later step from leaving it
    // on disk; a successful run renames it away, so the removal at the tail resolves to nothing
    const Result<void> tmp_made =
        co_await io::make_dir(_scheduler, _parent_dir_fd, tmp_dir_name, kSegmentDirMode);
    if (!tmp_made.ok() && tmp_made.code() == ErrCode::AlreadyExist)
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentDirAlreadyExists")
            ("Dir", tmp_dir_name)
            ("SegmentIndex", index);
        co_await guard.cleanup();
        co_return Result<void>(tmp_made.code(), tmp_made.err());
    }
    if (!tmp_made.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "CreateSegmentDirFailed")
            ("Dir", tmp_dir_name)
            ("Err", tmp_made.err())
            ("Error", strerror(-tmp_made.err()));
        co_await guard.cleanup();
        co_return Result<void>(tmp_made.code(), tmp_made.err());
    }
    guard.add_dir_to_remove_at(_parent_dir_fd, tmp_dir_name);

    const Result<int> tmp_opened = co_await io::open(
        _scheduler, _parent_dir_fd, tmp_dir_name, O_DIRECTORY | O_RDONLY);
    if (!tmp_opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenSegmentDirFailed")
            ("Dir", tmp_dir_name)
            ("Err", tmp_opened.err())
            ("Error", strerror(-tmp_opened.err()));
        co_await guard.cleanup();
        co_return Result<void>(tmp_opened.code(), tmp_opened.err());
    }
    const int tmp_dir_fd = *tmp_opened;
    guard.add_fd_to_close(tmp_dir_fd);

    // the two halves of a segment: the snapshot the journal builds on, and an empty journal
    // directory for the transactions that follow it
    const Result<void> snapshot_made = co_await io::make_dir(
        _scheduler, tmp_dir_fd, std::string(TxSegment::kSnapshotDir), kSegmentDirMode);
    if (!snapshot_made.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "CreateSegmentSnapshotDirFailed")
            ("Dir", tmp_dir_name)
            ("Err", snapshot_made.err())
            ("Error", strerror(-snapshot_made.err()));
        co_await guard.cleanup();
        co_return Result<void>(snapshot_made.code(), snapshot_made.err());
    }

    const Result<void> journal_made = co_await io::make_dir(
        _scheduler, tmp_dir_fd, std::string(TxSegment::kJournalDir), kSegmentDirMode);
    if (!journal_made.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "CreateSegmentJournalDirFailed")
            ("Dir", tmp_dir_name)
            ("Err", journal_made.err())
            ("Error", strerror(-journal_made.err()));
        co_await guard.cleanup();
        co_return Result<void>(journal_made.code(), journal_made.err());
    }

    const Result<int> snap_opened = co_await io::open(
        _scheduler, tmp_dir_fd, std::string(TxSegment::kSnapshotDir), O_DIRECTORY | O_RDONLY);
    if (!snap_opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenSegmentSnapshotDirFailed")
            ("Dir", tmp_dir_name)
            ("Err", snap_opened.err())
            ("Error", strerror(-snap_opened.err()));
        co_await guard.cleanup();
        co_return Result<void>(snap_opened.code(), snap_opened.err());
    }
    const int snap_dir_fd = *snap_opened;
    guard.add_fd_to_close(snap_dir_fd);

    const Result<void> user_dir_made = co_await io::make_dir(
        _scheduler, snap_dir_fd, std::string(TxSegment::kUserSnapshotDir), kSegmentDirMode);
    if (!user_dir_made.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "CreateUserDataDirFailed")
            ("Dir", tmp_dir_name)
            ("Err", user_dir_made.err())
            ("Error", strerror(-user_dir_made.err()));
        co_await guard.cleanup();
        co_return Result<void>(user_dir_made.code(), user_dir_made.err());
    }

    const std::string user_snapshot_dir = std::string(TxSegment::kUserSnapshotDir);
    auto [thread_ret, user_suc] = co_await yyasio::run_in_thread<bool>(
        _scheduler, [user_node, &snap_dir_fd, &user_snapshot_dir]() {
            std::string snapshot_dir_path;
            if (!tool::fd_to_path(snap_dir_fd, &snapshot_dir_path))
            {
                return false;
            }
            std::string user_dir = snapshot_dir_path + "/" + user_snapshot_dir;
            return user_node->take_snapshot(user_dir);
        });

    if (thread_ret != yyasio::YYASIO_OK || !user_suc)
    {
        // user_suc only carries an answer when the worker ran: a refused hand-off leaves it
        // default constructed, which is the same false a failing take_snapshot returns
        LOG_ERROR(sLogger)
            ("Event", "TakeUserSnapshotFailed")
            ("Dir", user_snapshot_dir)
            ("ThreadError", tool::yyasio_error_name(thread_ret))
            ("Suc", user_suc);
        co_await guard.cleanup();
        co_return Result<void>(ErrCode::IOError);
    }

    if (!co_await save_state_file(_scheduler, snap_dir_fd, state))
    {
        co_await guard.cleanup();
        co_return Result<void>(ErrCode::IOError);
    }

    // descs are the inventory the segment's load() reads back and verifies the user data against
    std::vector<message::FileDesc> descs;
    if (!co_await build_inventory(_scheduler, snap_dir_fd, user_snapshot_dir, &descs))
    {
        co_await guard.cleanup();
        co_return Result<void>(ErrCode::IOError);
    }
    if (!co_await save_inventory_file(_scheduler, snap_dir_fd, descs))
    {
        co_await guard.cleanup();
        co_return Result<void>(ErrCode::IOError);
    }

    if (!co_await publish_segment_dir(_scheduler, _parent_dir_fd, tmp_dir_name, final_dir_name))
    {
        co_await guard.cleanup();
        co_return Result<void>(ErrCode::IOError);
    }

    // every descriptor this function opened goes back here, and the build directory name it
    // registered is dropped with them: renamed away on this path, so the removal is a no-op
    co_await guard.cleanup();

    LOG_DEBUG(sLogger)
        ("Event", "CreateSegmentCompleted")
        ("Index", index)
        ("Dir", final_dir_name)
        ("UserFileCount", descs.size());

    co_return {};
}

// Read the segment back from its directory, in the order the pieces were written: the raft state,
// the inventory of user data, the user data the inventory describes, and then every journal file in
// index order. The work happens in locals and is committed at the very end, so a load that fails
// leaves the object exactly as it was -- empty, and ready for another attempt.
//
// Nothing here writes: a segment with an empty journal directory loads as the snapshot alone, and the
// next index is then the transaction after the one the snapshot recorded. Creating a file for that
// index is append's job, not this one's.
//
// The set checks the directory as a whole -- every file's header, the records inside a file being
// dense, no non-newest file left empty, and no hole or overlap between two files -- and this
// function adds the one check the set cannot make: that the log starts right after the snapshot,
// which is the seam between the two halves of a segment. A hole there would answer "no such
// transaction" for an index that was committed, which is a data integrity failure rather than
// something to paper over.
//
// A segment already loaded is refused rather than read again: redoing the work would mean closing
// the descriptors that are open and starting over, which is what unload() followed by load()
// expresses. The descriptor being set answers that -- not the file count, which stays zero for a
// journal that has not started.
yyasio::Task<Result<void>> TxSegment::load(int parent_dir, const std::string& dir_name)
{
    if (is_loaded())
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentAlreadyLoaded");
        co_return Result<void>(ErrCode::Invalid);
    }

    const auto workdir_opened = co_await io::open(_scheduler, parent_dir, dir_name, O_DIRECTORY | O_RDONLY);
    if (!workdir_opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenSegmentDirFailed")
            ("ParentDirFd", parent_dir)
            ("Dir", dir_name)
            ("Err", workdir_opened.err())
            ("Error", strerror(-workdir_opened.err()));
        co_return Result<void>(workdir_opened.code(), workdir_opened.err());
    }

    tool::CleanupGuard guard(_scheduler);
    const int working_dir_fd = *workdir_opened;

    const Result<int> snap_opened = co_await io::open(
        _scheduler, working_dir_fd, std::string(kSnapshotDir), O_DIRECTORY | O_RDONLY);
    if (!snap_opened.ok())
    {
        // the descriptor is open and the directory behind it is not there: this is a directory that
        // does not hold a segment, which is a verdict about the contents, not about the IO
        LOG_ERROR(sLogger)
            ("Event", "OpenSegmentSnapshotDirFailed")
            ("Fd", working_dir_fd)
            ("Err", snap_opened.err())
            ("Error", strerror(-snap_opened.err()));
        co_return Result<void>(
            (snap_opened.code() == ErrCode::NotFound) ? ErrCode::DataCorrupt : ErrCode::IOError,
            snap_opened.err());
    }
    const int snap_dir_fd = *snap_opened;
    guard.add_fd_to_close(snap_dir_fd);

    // the state the snapshot recorded. it is read here for two things only: the index it carries,
    // which is where the journal has to pick up, and the proof that raft.bin still is the file that
    // was written. State itself stays with the raft node -- applying transactions needs the user
    // state machine, and the segment is storage, not an applier
    State loaded_state(nullptr);
    if (!co_await load_state_file(_scheduler, snap_dir_fd, &loaded_state))
    {
        LOG_ERROR(sLogger)
            ("Event", "LoadSegmentStateFailed")
            ("Fd", working_dir_fd)
            ("Dir", kSnapshotDir);
        co_await guard.cleanup();
        co_return Result<void>(ErrCode::DataCorrupt);
    }

    // the snapshot half: without a readable inventory the segment describes no user data
    std::vector<message::FileDesc> descs;
    if (!co_await load_inventory_from_file(_scheduler, snap_dir_fd, &descs))
    {
        // the helper already named the check that refused the file; all that is left to say is which
        // segment it was
        LOG_ERROR(sLogger)
            ("Event", "LoadSegmentInventoryFailed")
            ("Fd", working_dir_fd)
            ("Dir", kSnapshotDir);
        co_await guard.cleanup();
        co_return Result<void>(ErrCode::DataCorrupt);
    }

    // and the user data that inventory describes, file by file: the inventory is only worth reading
    // if what it names is still on disk exactly as it was recorded
    const Result<int> user_dir_opened = co_await io::open(
        _scheduler, snap_dir_fd, std::string(kUserSnapshotDir), O_DIRECTORY | O_RDONLY);
    if (!user_dir_opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenSegmentUserDataDirFailed")
            ("Fd", working_dir_fd)
            ("Err", user_dir_opened.err())
            ("Error", strerror(-user_dir_opened.err()));
        co_await guard.cleanup();
        co_return Result<void>(
            (user_dir_opened.code() == ErrCode::NotFound) ? ErrCode::DataCorrupt : ErrCode::IOError,
            user_dir_opened.err());
    }
    const int user_dir_fd = *user_dir_opened;
    guard.add_fd_to_close(user_dir_fd);

    if (!co_await verify_user_files(_scheduler, user_dir_fd, descs))
    {
        LOG_ERROR(sLogger)
            ("Event", "VerifySegmentUserFilesFailed")
            ("Fd", working_dir_fd)
            ("UserFileCount", descs.size());
        co_await guard.cleanup();
        co_return Result<void>(ErrCode::DataCorrupt);
    }

    // the set opens journal/ below this directory and owns that descriptor from now on: the guard
    // here still holds the segment's own descriptor, which moves into the object at the very end
    const std::uint64_t snapshot_index = loaded_state.index();
    if (snapshot_index == std::numeric_limits<std::uint64_t>::max())
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentStateWithoutIndex")
            ("Fd", working_dir_fd);
        co_await guard.cleanup();
        co_return Result<void>(ErrCode::DataCorrupt);
    }

    // the set reads the directory back and checks it as a whole: headers, the records of each file,
    // and the ranges the files cover. where the log has to start is this function's own check below
    std::unique_ptr<JournalSet> journal = std::make_unique<JournalSet>(
        _scheduler, true, _tx_per_file);

    const Result<void> journal_loaded = co_await journal->load(
        working_dir_fd, std::string(kJournalDir), snapshot_index);
    if (!journal_loaded.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "LoadJournalFileSetFailed")
            ("Fd", working_dir_fd)
            ("SnapshotIndex", snapshot_index)
            ("Err", journal_loaded.err())
            ("Error", refusal_reason(journal_loaded.err()));
        co_await guard.cleanup();
        co_return journal_loaded;
    }

    if (journal->transaction_count() > 0 && journal->first_index() != snapshot_index + 1)
    {
        LOG_ERROR(sLogger)
            ("Event", "JournalNotAfterSnapshot")
            ("Fd", working_dir_fd)
            ("SnapshotIndex", snapshot_index)
            ("ExpectedFirstIndex", snapshot_index + 1)
            ("FirstJournalIndex", journal->first_index());
        co_await journal->unload();
        co_await guard.cleanup();
        co_return {ErrCode::DataCorrupt};
    }

    // nothing above this line touched the object: it is either fully loaded or exactly as it was
    _snapshot_index = snapshot_index;
    _journal = std::move(journal);
    _user_snapshot_files = std::move(descs);
    _working_dir_fd = working_dir_fd;
    co_await guard.cleanup();

    LOG_DEBUG(sLogger)
        ("Event", "LoadSegmentCompleted")
        ("SnapshotIndex", _snapshot_index)
        ("UserFileCount", _user_snapshot_files.size())
        ("JournalFileCount", _journal->journal_file_count())
        ("JournalFirstIndex", _journal->first_index())
        ("JournalLastIndex", _journal->last_index())
        ("JournalTxCount", _journal->transaction_count());
    co_return {};
}

// Build the caller's state from this segment: the raft state its snapshot recorded, the user state
// machine's snapshot, and then every transaction the journal holds after that one, applied in
// order. The three are one recovery unit -- the snapshot is what the journal continues from -- so
// the order is fixed: nothing may be applied to a user machine that has not read its snapshot yet.
//
// The segment is storage, not an applier. The State it fills is the caller's, so the work happens in
// a local State that is handed over at the very end, and a failure anywhere leaves the caller's
// state exactly as it was -- empty, and ready for another attempt.
//
// Replaying needs no check of its own here: load() already settled that the set's first transaction
// is the one right after the snapshot index, so find() at that index either hits that record or
// answers end() for a journal that has not been appended to yet.
yyasio::Task<Result<void>> TxSegment::setup(State* state)
{
    if (!is_loaded())
    {
        LOG_ERROR(sLogger)
            ("Event", "SetupUnloadedSegment")
            ("Fd", _working_dir_fd);
        co_return Result<void>(ErrCode::Invalid);
    }

    if (!state || !state->user_node())
    {
        LOG_ERROR(sLogger)
            ("Event", "StateValueInvalid");
        co_return Result<void>(ErrCode::Invalid);
    }

    // the state is built from disk, so a state that already carries something is a caller bug:
    // merging the two would need a rule for which index wins, and there is none here
    LOG_FATAL_IF(state->is_initialized(), sLogger)
        ("Event", "SetupOnInitializedState")
        ("Fd", _working_dir_fd)
        ("StateIndex", state->index());

    // every user operation replayed below lands on the user machine, so the state has to have one
    // -- State::apply dereferences it without asking
    UserNode* user_node = state->user_node();

    const int working_dir_fd = _working_dir_fd;
    tool::CleanupGuard guard(_scheduler);
    const Result<int> snap_opened = co_await io::open(
        _scheduler, working_dir_fd, std::string(kSnapshotDir), O_DIRECTORY | O_RDONLY);
    if (!snap_opened.ok())
    {
        // the descriptor is fine and the directory behind it is not there: that is a verdict about
        // the contents, the same way load() reads it
        LOG_ERROR(sLogger)
            ("Event", "OpenSegmentSnapshotDirFailed")
            ("Fd", working_dir_fd)
            ("Err", snap_opened.err())
            ("Error", strerror(-snap_opened.err()));
        co_return Result<void>(
            (snap_opened.code() == ErrCode::NotFound) ? ErrCode::DataCorrupt : ErrCode::IOError,
            snap_opened.err());
    }
    const int snap_dir_fd = *snap_opened;
    guard.add_fd_to_close(snap_dir_fd);

    // the same raft.bin load() checked, read once more for its content rather than its index: what
    // comes back is what the transactions below are applied on top of
    State loaded_state(user_node);
    if (!co_await load_state_file(_scheduler, snap_dir_fd, &loaded_state))
    {
        LOG_ERROR(sLogger)
            ("Event", "SetupSegmentStateFailed")
            ("Fd", working_dir_fd)
            ("Dir", kSnapshotDir);
        co_await guard.cleanup();
        co_return Result<void>(ErrCode::DataCorrupt);
    }
    const std::uint64_t snapshot_index = loaded_state.index();

    // the snapshot directory stays open for the user_data lookup below, so the guard is only run on
    // the way out -- every exit below is one, and they all close what the guard holds
    const Result<int> user_opened = co_await io::open(
        _scheduler, snap_dir_fd, std::string(kUserSnapshotDir), O_DIRECTORY | O_RDONLY);
    if (!user_opened.ok())
    {
        // the descriptor is fine and the directory behind it is not there: that is a verdict about
        // the contents, the same way load() reads it
        LOG_ERROR(sLogger)
            ("Event", "OpenSegmentSnapshotDirFailed")
            ("Fd", snap_dir_fd)
            ("Dir", std::string(kUserSnapshotDir))
            ("Err", user_opened.err())
            ("Error", strerror(-user_opened.err()));
        co_await guard.cleanup();
        co_return Result<void>(
            (user_opened.code() == ErrCode::NotFound) ? ErrCode::DataCorrupt : ErrCode::IOError,
            user_opened.err());
    }
    const int user_dir_fd = *user_opened;
    guard.add_fd_to_close(user_dir_fd);
    // the user machine reads its own snapshot, so it runs on a worker thread instead of inside the
    // scheduler -- the same way create_segment hands take_snapshot to it. the path is the caller's
    // because this object holds descriptors, not names
    auto [thread_ret, user_suc] = co_await yyasio::run_in_thread<bool>(
        _scheduler, [user_node, &user_dir_fd]() {
            std::string user_snapshot_dir;
            if (!tool::fd_to_path(user_dir_fd, &user_snapshot_dir))
            {
                return false;
            }
            return user_node->load_snapshot(user_snapshot_dir);
        });
    if (thread_ret != yyasio::YYASIO_OK || !user_suc)
    {
        LOG_ERROR(sLogger)
            ("Event", "LoadUserSnapshotFailed")
            ("Dir", std::string(kUserSnapshotDir))
            ("ThreadError", tool::yyasio_error_name(thread_ret))
            ("Suc", user_suc);
        co_await guard.cleanup();
        co_return Result<void>(
            thread_ret != yyasio::YYASIO_OK ? ErrCode::IOError : ErrCode::UserError);
    }

    // replay: the cursor walks the set from the index after the snapshot to its last record. each
    // record is read back and applied before the cursor moves on, so the state passes through every
    // index the journal records -- which is what a transaction's own apply() asserts
    std::uint64_t applied_count = 0;
    {
        auto iter = _journal->find(snapshot_index + 1);
        while (iter != _journal->end())
        {
            message::Transaction tx;
            std::set<encryption::signature_t> signatures;
            // a record the journal cannot read, or one that contradicts the digest its block header
            // recorded, is refused: walking past it would apply a log the disk does not vouch for,
            // and there is no index to resume from that would be any better
            auto got = co_await iter.get(&tx, &signatures);
            if (!got.ok())
            {
                LOG_ERROR(sLogger)
                    ("Event", "GetTransactionFailed")
                    ("TxIndex", loaded_state.index() + 1)
                    ("SegmentIndex", _snapshot_index)
                    ("Err", got.err())
                    ("Error", refusal_reason(got.err()));
                co_await guard.cleanup();
                co_return got;
            }

            co_await loaded_state.apply(tx, _scheduler);
            ++applied_count;
            iter.forward();
        }
    }

    // nothing above touched the caller's state: it is either the whole segment or exactly as it was
    *state = std::move(loaded_state);

    LOG_DEBUG(sLogger)
        ("Event", "SetupSegmentCompleted")
        ("Fd", working_dir_fd)
        ("SnapshotIndex", snapshot_index)
        ("AppliedCount", applied_count)
        ("StateIndex", state->index());
    co_await guard.cleanup();
    co_return {};
}

// Append one transaction to the segment: the journal set takes it, and the segment adds nothing of
// its own -- which file the record lands in and whether the current one has to be rolled over is
// what the set decides from its own next index.
//
// The transaction index has to be that next index. JournalFile::append only refuses a record that
// is not above its last one, and the set refuses a gap only once it holds a file: an empty journal
// directory takes whatever index comes first, so the snapshot underneath is what fixes the index,
// and it is checked here before the record goes any further.
yyasio::Task<Result<void>> TxSegment::append(
    const message::Transaction& tx, const message::SigSet& signatures)
{
    if (_working_dir_fd < 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "AppendToClosedSegment")
            ("TxIndex", tx.index);
        co_return Result<void>(ErrCode::Invalid);
    }

    // before load() the segment holds no journal set: appending then would be a guess about where
    // the segment's log stops
    if (!_journal)
    {
        LOG_ERROR(sLogger)
            ("Event", "AppendToUnloadedSegment")
            ("TxIndex", tx.index);
        co_return Result<void>(ErrCode::Invalid);
    }

    // the log of this segment continues where the snapshot left it, so an index other than the next
    // one is not this segment's to record. the set cannot answer that while it holds no file -- a
    // journal directory of its own starts wherever its first append puts it -- but a segment has the
    // snapshot underneath, and that is what fixes the index: letting the record through would leave
    // a log that does not start where the snapshot ends
    if (tx.index != next_index())
    {
        LOG_ERROR(sLogger)
            ("Event", "AppendTransactionNotNextIndex")
            ("TxIndex", tx.index)
            ("NextIndex", next_index());
        co_return Result<void>(ErrCode::Invalid);
    }

    const Result<void> appended = co_await _journal->append(tx, signatures);
    if (!appended.ok())
    {
        // the set keeps its next index where it was on every failure it reports, so the same append
        // can be retried, and the index it would have taken is what makes the log line readable
        LOG_ERROR(sLogger)
            ("Event", "AppendTransactionFailed")
            ("TxIndex", tx.index)
            ("LastIndex", _journal->last_index())
            ("Err", appended.err())
            ("Error", refusal_reason(appended.err()));
        co_return appended;
    }

    co_return {};
}

// Append several transactions as one run. The segment adds nothing of its own here either -- the
// journal set decides which file the records land in and when to roll -- but the run has to start at
// next_index() and go on from there without a gap, because the log of a segment continues exactly
// where its snapshot left it. The set enforces that only from its second record on (a journal
// directory of its own starts wherever its first append puts it), so the snapshot underneath is what
// fixes the first index, and it is checked here before anything goes any further.
yyasio::Task<Result<void>> TxSegment::batch_append(
    const std::vector<std::tuple<message::Transaction*, message::SigSet>>& txs)
{
    if (txs.empty())
        co_return Result<void>();

    if (_working_dir_fd < 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "AppendBatchToClosedSegment")
            ("TxCount", txs.size());
        co_return Result<void>(ErrCode::Invalid);
    }

    // before load() the segment holds no journal set, so it has nowhere to write to
    if (!_journal)
    {
        LOG_ERROR(sLogger)
            ("Event", "AppendBatchToUnloadedSegment")
            ("TxCount", txs.size());
        co_return Result<void>(ErrCode::Invalid);
    }

    // next_index() is read once: nothing between here and the append below yields, so the segment
    // cannot grow a record in between and move the index the batch has to start at
    const std::uint64_t segment_next_index = next_index();
    std::uint64_t expected = segment_next_index;
    for (const auto& entry : txs)
    {
        const message::Transaction* tx = std::get<0>(entry);
        if (tx == nullptr || tx->index != expected)
        {
            LOG_ERROR(sLogger)
                ("Event", "AppendBatchTransactionNotNextIndex")
                ("TxIndex", tx == nullptr ? 0 : tx->index)
                ("ExpectedIndex", expected)
                ("NextIndex", segment_next_index)
                ("TxCount", txs.size());
            co_return Result<void>(ErrCode::Invalid);
        }
        ++expected;
    }

    const Result<void> appended = co_await _journal->append_batch(txs);
    if (!appended.ok())
    {
        // the set keeps its next index where it was on every failure it reports -- it cuts what it
        // wrote away again -- so the same batch can be retried
        LOG_ERROR(sLogger)
            ("Event", "AppendBatchTransactionFailed")
            ("FirstTxIndex", segment_next_index)
            ("TxCount", txs.size())
            ("LastIndex", _journal->last_index())
            ("Err", appended.err())
            ("Error", refusal_reason(appended.err()));
        co_return appended;
    }

    co_return {};
}

// Give up the journal set: the files, the directory descriptor inside it, and the record of which
// index comes next. The set is taken out of the object before anything is awaited, so an unload that
// is interrupted already reports "nothing loaded" and an append racing with it finds no set to write
// through.
yyasio::Task<void> TxSegment::unload()
{
    // a segment that is being read cannot give its descriptors back: whoever holds the pin would be
    // left reading through a closed one, and there is no verdict that undoes that
    LOG_FATAL_IF(in_usage(), sLogger)
        ("Event", "UnloadSegmentInUsage")
        ("Index", _snapshot_index)
        ("PinCount", _pin_cnt)
        ("ReserveLeftMs", std::chrono::duration_cast<std::chrono::milliseconds>(
            _reserve_until - std::chrono::steady_clock::now()).count());

    auto journal = std::move(_journal);
    _user_snapshot_files.clear();
    int fd = -1;
    std::swap(fd, _working_dir_fd);

    if (journal)
    {
        co_await journal->unload();
    }

    if (fd >= 0)
        co_await io::close(_scheduler, fd);

    LOG_INFO(sLogger)
        ("Event", "UnloadSegmentCompleted")
        ("Index", _snapshot_index);
}

// How many transactions the segment's journal files hold: what the set reports. The snapshot's state
// is not a transaction and is not counted, so a segment whose journal has not started yet counts zero
// -- as does a segment that is not loaded, which holds no set at all. is_loaded() tells those two
// apart; this one answers only the size question.
size_t TxSegment::transaction_count() const
{
    return _journal ? _journal->transaction_count() : 0;
}

// Every file a peer has to download to hold this segment, named the way a fetch puts them back: the
// path below the segment directory, not the entry inside the directory the file happens to sit in. So
// the journal files, the two files the snapshot itself is made of, and the user data all come back
// with their <snapshot|journal>/ prefix in front. The journal files and the user data are read from
// what load() already holds -- the set with its open descriptors, and the inventory it verified the
// user directory against -- while raft.bin and inventory.bin are described from disk here, because the
// bytes a receiver compares against are the ones that are there now. The journal set leaves out the
// file it is still appending to, which is why a segment being written to lists only the files behind
// it.
yyasio::Task<Result<std::vector<message::FileDesc>>> TxSegment::list_files()
{
    // first thing in the frame, so the segment is accounted for as being read for as long as this
    // runs: the listing suspends on io, and the manager must not unload a segment under it
    auto pin = pin_scope();

    if (!is_loaded() || !_journal)
    {
        LOG_ERROR(sLogger)
            ("Event", "ListFilesUnloadedSegment");
        co_return {ErrCode::Invalid};
    }

    const std::string snapshot_prefix = std::string(kSnapshotDir) + "/";
    const std::string user_prefix = snapshot_prefix + std::string(kUserSnapshotDir) + "/";
    const std::string journal_prefix = std::string(kJournalDir) + "/";

    std::vector<message::FileDesc> descs;
    descs.reserve(_journal->journal_file_count() + _user_snapshot_files.size() + 5);

    // the directories themselves come first, because a file name alone does not put a directory back
    // on the receiver's side: a segment whose journal has not filled a file yet and whose user
    // snapshot holds nothing lists no file below either of them, and load() opens both all the same
    for (const std::string& dir : {std::string(kSnapshotDir),
            snapshot_prefix + std::string(kUserSnapshotDir), std::string(kJournalDir)})
    {
        message::FileDesc desc { };
        desc.file_name = dir;
        desc.is_directory = true;
        descs.emplace_back(std::move(desc));
    }

    // the journal half, in index order
    const Result<std::vector<message::FileDesc>> journal_files = co_await _journal->list_files();
    if (!journal_files.ok())
    {
        // the set already logged which file refused and why; all that is left to say is whose list
        // this was
        LOG_ERROR(sLogger)
            ("Event", "ListSegmentJournalFilesFailed")
            ("Fd", _working_dir_fd)
            ("Err", journal_files.err())
            ("Error", refusal_reason(journal_files.err()));
        co_return {journal_files.code(), journal_files.err()};
    }

    for (const message::FileDesc& file : *journal_files)
    {
        message::FileDesc desc = file;
        desc.file_name = journal_prefix + file.file_name;
        descs.emplace_back(std::move(desc));
    }

    // then the snapshot's own two files, which no inventory entry covers
    const Result<int> snap_opened = co_await io::open(
        _scheduler, _working_dir_fd, std::string(kSnapshotDir), O_DIRECTORY | O_RDONLY);
    if (!snap_opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "ListFilesOpenSnapshotDirFailed")
            ("Fd", _working_dir_fd)
            ("Dir", std::string(kSnapshotDir))
            ("Err", snap_opened.err())
            ("Error", strerror(-snap_opened.err()));
        co_return {snap_opened.code(), snap_opened.err()};
    }

    tool::CleanupGuard guard(_scheduler);
    guard.add_fd_to_close(*snap_opened);

    for (const std::string_view name : {kInventoryFileName, kStateFileName})
    {
        // value-initialized for the same reason as the user data above: the bytes a file list is
        // built from decide what a fetch makes of the name
        message::FileDesc desc { };
        if (!co_await build_file_desc(_scheduler, *snap_opened, std::string(name), &desc))
        {
            LOG_ERROR(sLogger)
                ("Event", "ListFilesBuildDescFailed")
                ("Fd", _working_dir_fd)
                ("File", std::string(name));
            co_await guard.cleanup();
            co_return {ErrCode::IOError};
        }
        desc.file_name = snapshot_prefix + std::string(name);
        descs.emplace_back(std::move(desc));
    }

    co_await guard.cleanup();

    // and last the user data the inventory describes: its names are relative to user_data/, so the
    // walk down from the segment directory is what a fetch needs in front of them
    for (const message::FileDesc& file : _user_snapshot_files)
    {
        message::FileDesc desc = file;
        desc.file_name = user_prefix + file.file_name;
        descs.emplace_back(std::move(desc));
    }

    LOG_INFO(sLogger)
        ("Event", "ListSegmentFilesCompleted")
        ("Fd", _working_dir_fd)
        ("JournalFileCount", journal_files->size())
        ("UserFileCount", _user_snapshot_files.size())
        ("FileCount", descs.size());
    co_return descs;
}

// One range of one of this segment's files. The name is the one list_files() hands out -- the walk
// down from the segment directory -- and is handed to openat(2) as it came, resolved against the
// segment's own directory: openat(2) walks the '/'s of a name itself, so there is no walk to do here,
// and is_safe_name() is what has already said the name stays below that directory. The range is not
// checked against the file first: read_exact() reports how far it got, and a count short of what was
// asked for is a refusal -- a range past the end of the file and a file that shrank under it look the
// same from here, and neither is a range worth handing back part of.
yyasio::Task<Result<void>> TxSegment::get_data(
    const std::string& file_name, const std::uint64_t offset, const std::uint64_t length, char* buf)
{
    if (!is_loaded())
    {
        LOG_ERROR(sLogger)
            ("Event", "GetDataUnloadedSegment")
            ("File", file_name)
            ("Offset", offset)
            ("Length", length);
        co_return {ErrCode::Invalid};
    }

    // an empty range names no bytes, and a count the answer type cannot carry is not one this reads
    if (buf == nullptr
        || length == 0
        || length > static_cast<std::uint64_t>(std::numeric_limits<int>::max()))
    {
        LOG_ERROR(sLogger)
            ("Event", "GetDataInvalidArgument")
            ("File", file_name)
            ("Offset", offset)
            ("Length", length)
            ("NullBuffer", buf == nullptr);
        co_return {ErrCode::Invalid};
    }

    // the name comes off the wire, and it is only allowed to pick a place inside this segment
    if (!tool::is_safe_name(file_name))
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentFileNameUnsafe")
            ("File", file_name);
        co_return {ErrCode::Invalid};
    }

    const Result<int> opened = co_await io::open(_scheduler, _working_dir_fd, file_name, O_RDONLY);
    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenSegmentFileFailed")
            ("Fd", _working_dir_fd)
            ("File", file_name)
            ("Err", opened.err())
            ("Error", strerror(-opened.err()));
        co_return {opened.code(), opened.err()};
    }
    const int fd = *opened;

    const Result<std::size_t> read = co_await io::read_exact(
        _scheduler, fd, buf, static_cast<std::size_t>(length), static_cast<std::size_t>(offset));

    co_await io::close(_scheduler, fd);

    if (!read.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "ReadSegmentFileFailed")
            ("Fd", _working_dir_fd)
            ("File", file_name)
            ("Offset", offset)
            ("Length", length)
            ("Err", read.err())
            ("Error", strerror(-read.err()));
        co_return {read.code(), read.err()};
    }
    if (*read != length)
    {
        // the range runs past the end of the file, or the file shrank under it: what is in <buf> is
        // not the range that was promised, so it is a refusal rather than a short answer
        LOG_ERROR(sLogger)
            ("Event", "SegmentFileShortRead")
            ("Fd", _working_dir_fd)
            ("File", file_name)
            ("Offset", offset)
            ("Length", length)
            ("Read", *read);
        co_return {ErrCode::Invalid};
    }

    LOG_DEBUG(sLogger)
        ("Event", "GetSegmentFileDataCompleted")
        ("Fd", _working_dir_fd)
        ("File", file_name)
        ("Offset", offset)
        ("Length", length);
    co_return {};
}

// A directory name is the whole answer to which segment it is until something below it is opened,
// the same way a journal file's name is: "segment_" then the index in decimal, padded to the width
// the formatter fixes, and nothing else. The width is part of the name -- a directory padded any
// other way did not come from here -- which also refuses the build name a crashed create leaves
// behind, "segment_<index>.tmp": remove_unpublished() collects those instead, and the two names
// having to stay distinct is what keeps a build directory out of this list.
bool SegmentHelper::parse_segment_dir_name(const std::string& name, std::uint64_t* index)
{
    return dir_name_formatter().is_valid_name(name, index);
}

bool SegmentHelper::parse_unpublished_dir_name(const std::string& name, std::uint64_t* index)
{
    if (name.size() <= kUnpublishedDirSuffix.size()
        || name.compare(
               name.size() - kUnpublishedDirSuffix.size(), kUnpublishedDirSuffix.size(),
               kUnpublishedDirSuffix) != 0)
    {
        return false;
    }

    return parse_segment_dir_name(name.substr(0, name.size() - kUnpublishedDirSuffix.size()), index);
}

// Remove one published segment with everything below it. The existence check comes first because a
// recursive delete cannot tell "was never there" from "failed to delete", and the directory type is
// checked before it: a plain file wearing a segment's name is something this code never wrote, so
// deleting it would destroy a file that is not ours to touch.
//
// What a segment is worth deleting is not decided here. This removes the directory the caller names,
// whole, whether it loads or not -- judging its content is load()'s job, and a segment that cannot
// be loaded is exactly the one a caller wants gone.
yyasio::Task<Result<void>> SegmentHelper::remove_segment(
    std::uint64_t index, RecycleHandler* handler)
{
    assert (handler);

    const std::string dir_name = segment_dir_name(index);

    const Result<struct statx> statted = co_await io::stat(_scheduler, _parent_dir_fd, dir_name);
    if (!statted.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "StatxSegmentDirFailed")
            ("ParentDirFd", _parent_dir_fd)
            ("SegmentIndex", index)
            ("Err", statted.err())
            ("Error", strerror(-statted.err()));
        co_return {statted.code(), statted.err()};
    }
    const struct statx& stx = *statted;

    if (!S_ISDIR(stx.stx_mode))
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentDirNotADirectory")
            ("ParentDirFd", _parent_dir_fd)
            ("SegmentIndex", index)
            ("Mode", stx.stx_mode);
        co_return {ErrCode::DataCorrupt};
    }

    // the handler takes the whole directory in one rename, so the segment leaves the parent in one
    // step and stays recoverable for as long as the bin keeps it. The name is handed over relative to
    // the parent, which is the work_dir the caller registered the handler with
    if (!co_await handler->delete_path(_parent_dir_fd, dir_name))
    {
        // the handler reported the path is STILL in the parent: nothing was moved, and the segment
        // is exactly as it was. what to do next is the caller's decision, so this only reports it
        LOG_ERROR(sLogger)
            ("Event", "RecycleSegmentDirFailed")
            ("ParentDirFd", _parent_dir_fd)
            ("SegmentIndex", index)
            ("Module", handler->module_name());
        co_return Result<void>(ErrCode::IOError);
    }

    // the name is gone from the parent, and that has to survive a crash: publishing a segment syncs
    // the parent it appears in, so removing one syncs the parent it disappears from. the recycled
    // copy under the bin is the bin's own business
    const Result<void> synced = co_await io::fsync(_scheduler, _parent_dir_fd);
    if (!synced.ok())
    {
        // the segment is out of the parent and in the bin: this is the sync failing, not the removal
        LOG_ERROR(sLogger)
            ("Event", "SyncParentDirFailed")
            ("ParentDirFd", _parent_dir_fd)
            ("SegmentIndex", index)
            ("Err", synced.err())
            ("Error", strerror(-synced.err()));
        co_return Result<void>(synced.code(), synced.err());
    }

    LOG_DEBUG(sLogger)
        ("Event", "RemoveSegmentCompleted")
        ("Dir", dir_name)
        ("SegmentIndex", index);
    co_return {};
}

// Collect every build directory left under the parent: "segment_<index>.tmp" that never reached its
// final name. Publishing is a rename, so a create that died before it leaves one of these behind, and
// it is never resumed -- the next create for that index refuses the name, and the data in it was
// never committed anyway. Anything whose name is not a build directory is left alone: a published
// segment is the newest one's business, and a name this code did not write is not its to delete.
//
// One directory failing does not stop the others. They are independent, and a leftover build
// directory only grows, so the rest are still collected; the failure just has to come back, because
// the caller has to know the parent is not clean yet.
yyasio::Task<Result<void>> SegmentHelper::remove_unpublished(RecycleHandler* handler)
{
    // same rule as remove_segment(): no handler, no delete. this one refuses before it lists anything
    if (!handler)
    {
        LOG_ERROR(sLogger)
            ("Event", "RemoveUnpublishedWithoutRecycleHandler")
            ("ParentDirFd", _parent_dir_fd);
        co_return Result<void>(ErrCode::Invalid);
    }

    // depth 0 with directory_only: a build directory is a direct child, and the handler moves it whole
    int ec = 0;
    const std::vector<std::string> dir_list =
        co_await tool::get_file_list_by_fd_async(_scheduler, _parent_dir_fd, &ec, 0, true);
    if (ec != 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "ListSegmentsDirFailed")
            ("ParentDirFd", _parent_dir_fd)
            ("Ec", ec)
            ("Error", strerror(ec));
        // the listing reports a positive errno, the verdict beside it is a negative one
        co_return Result<void>(ErrCode::IOError, -ec);
    }

    std::size_t remove_success = 0;
    std::size_t remove_fail = 0;
    for (const auto& dir_name : dir_list)
    {
        std::uint64_t index = 0;
        if (!parse_unpublished_dir_name(dir_name, &index))
        {
            // a published segment, or a name this code did not write: neither is this call's
            continue;
        }

        if (!co_await handler->delete_path(_parent_dir_fd, dir_name))
        {
            // still in the parent: this one did not move, and the rest are still tried -- they are
            // independent, and a leftover build directory only grows
            LOG_ERROR(sLogger)
                ("Event", "RecycleUnpublishedDirFailed")
                ("Dir", dir_name)
                ("SegmentIndex", index)
                ("Module", handler->module_name());
            remove_fail++;
            continue;
        }

        remove_success++;
        LOG_DEBUG(sLogger)
            ("Event", "RemoveUnpublishedDirCompleted")
            ("Dir", dir_name)
            ("SegmentIndex", index);
    }

    // one sync for the whole sweep, and only when the parent actually changed: what has to survive a
    // crash is that these names are gone, not the order they went in
    if (remove_success > 0)
    {
        const Result<void> synced = co_await io::fsync(_scheduler, _parent_dir_fd);
        if (!synced.ok())
        {
            // every directory that moved is already in the bin: this is the sync failing, not the removal
            LOG_ERROR(sLogger)
                ("Event", "SyncParentDirFailed")
                ("ParentDirFd", _parent_dir_fd)
                ("Err", synced.err())
                ("Error", strerror(-synced.err()));
            co_return Result<void>(synced.code(), synced.err());
        }
    }

    LOG_DEBUG(sLogger)
        ("Event", "RemoveUnpublishedCompleted")
        ("ParentDirFd", _parent_dir_fd)
        ("Removed", remove_success)
        ("RemoveFail", remove_fail);

    if (remove_fail > 0)
    {
        co_return Result<void>(ErrCode::IOError);
    }
    co_return {};
}

// The segments a parent directory holds, by index. Only names count here: a "segment_<index>" that
// turns out not to hold a loadable segment is still listed -- deciding that is load()'s job, and this
// call has to stay cheap enough for a caller to ask on every start. Build directories are not
// segments yet and are not listed; remove_unpublished() is what collects those.
//
// The parent is opened only for its verdict: a listing that comes back empty cannot say whether the
// parent is empty or gone, and those are different answers for a caller looking for segments.
yyasio::Task<Result<std::set<std::uint64_t>>> SegmentHelper::list_segments()
{
    using Listed = Result<std::set<std::uint64_t>>;

    int ec = 0;
    const std::vector<std::string> dir_list =
        co_await tool::get_file_list_by_fd_async(_scheduler, _parent_dir_fd, &ec, 0, true);
    if (ec != 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "ListSegmentsDirFailed")
            ("ParentDirFd", _parent_dir_fd)
            ("Ec", ec)
            ("Error", strerror(ec));
        // the listing reports a positive errno, the verdict beside it is a negative one
        co_return Listed(ErrCode::IOError, -ec);
    }

    // collected in a local set and handed over at the end: a call that fails must not leave the
    // caller with half an answer
    std::set<std::uint64_t> found;
    for (const auto& dir_name : dir_list)
    {
        std::uint64_t index = 0;
        if (!parse_segment_dir_name(dir_name, &index))
        {
            // a build directory that was never renamed, or something else the caller keeps next to
            // the segments: not a segment, and not an error
            LOG_DEBUG(sLogger)
                ("Event", "SkipNonSegmentDir")
                ("ParentDirFd", _parent_dir_fd)
                ("Entry", dir_name);
            continue;
        }
        found.emplace(index);
    }

    LOG_DEBUG(sLogger)
        ("Event", "ListSegmentsCompleted")
        ("ParentDirFd", _parent_dir_fd)
        ("Count", found.size())
        ("First", found.empty() ? 0 : *found.begin())
        ("Last", found.empty() ? 0 : *found.rbegin());

    co_return Listed(std::move(found));
}

yyasio::Task<Result<void>> SegmentManager::open(int parent_fd, const std::string& dir_name)
{
    if (_dirfd >= 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentsAlreadyOpen")
            ("DataDir", dir_name)
            ("SegmentCount", _segments.size());
        co_return Result<void>(ErrCode::Invalid);
    }

    const auto opened = co_await io::open(_scheduler, parent_fd, dir_name, O_DIRECTORY | O_RDONLY);
    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenParentDirFailed")
            ("Dir", dir_name)
            ("Err", opened.err())
            ("Error", strerror(-opened.err()));
        co_return Result<void>(ErrCode::IOError, opened.err());
    }
    _dirfd = *opened;
    co_return {};
}

yyasio::Task<Result<void>> SegmentManager::close()
{
    if (_dirfd < 0)
        co_return Result<void>(ErrCode::Invalid);

    auto closed = co_await io::close(_scheduler, _dirfd);
    if (!closed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "CloseParentDirFailed")
            ("DirFd", _dirfd)
            ("Err", closed.err())
            ("Error", strerror(-closed.err()));
    }
    _dirfd = -1;
    co_return closed;
}

yyasio::Task<Result<void>> SegmentManager::load_segments()
{
    assert (_dirfd >= 0);

    SegmentHelper helper(_scheduler, _dirfd);

    std::set<std::uint64_t> on_disk;
    const Result<std::set<std::uint64_t>> listed = co_await helper.list_segments();
    if (!listed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "ListSegmentsFailedOnLoad")
            ("DataDir", _dirfd)
            ("Err", listed.err())
            ("Error", refusal_reason(listed.err()));
        co_return {ErrCode::IOError, listed.err()};
    }
    on_disk = *listed;

    // the newest segment is the one that decides where the log continues, so it is read first; the
    // listing is ordered, so walking it backwards is what starts at the largest index
    for (auto iter = on_disk.rbegin(); iter != on_disk.rend(); ++iter)
    {
        const std::uint64_t index = *iter;
        if (_segments.contains(index))
            continue;

        auto new_seg = std::make_unique<TxSegment>(_scheduler, _tx_per_file);
        auto loaded = co_await new_seg->load(_dirfd, SegmentHelper::segment_dir_name(index));
        if (!loaded.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "OpenSegmentFailedOnLoad")
                ("DataDir", _dirfd)
                ("SegmentIndex", index)
                ("Err", loaded.err())
                ("Error", refusal_reason(loaded.err()));
            break;
        }

        auto next_seg_iter = _segments.upper_bound(index);
        if (next_seg_iter != _segments.end())
        {
            const auto& next_seg = next_seg_iter->second;
            if (new_seg->next_index() != next_seg->snapshot_index() + 1)
            {
                LOG_ERROR(sLogger)
                    ("Event", "SegmentsNotConnected")
                    ("DataDir", _dirfd)
                    ("SegmentIndex", index)
                    ("NextIndex", new_seg->next_index())
                    ("HigherSegmentIndex", next_seg->snapshot_index() + 1);
                co_await new_seg->unload();
                break;
            }
        }

        _segments.emplace(index, std::move(new_seg));

        LOG_INFO(sLogger)
            ("Event", "LoadSegmentCompleted")
            ("DataDir", _dirfd)
            ("SegmentIndex", index);
    }

    co_return {};
}

yyasio::Task<Result<void>> SegmentManager::force_unload_segments()
{
    // the caller has to ensure nothing is still using the segments: the reservation is dropped
    // here, but an open cursor -- a pin on a segment or on its journal set -- stops the process
    // inside unload()

    while (!_segments.empty())
    {
        std::unique_ptr<TxSegment> seg;
        seg.swap(_segments.rbegin()->second);
        _segments.erase(_segments.rbegin()->first);
        seg->extend_reserve_time(0); // release the reservation
        co_await seg->unload();
    }
    co_return {};
}

yyasio::Task<Result<std::tuple<int, std::string>>> SegmentManager::prepare_for_install(
    std::uint64_t index)
{
    using Prepared = Result<std::tuple<int, std::string>>;
    assert (_dirfd >= 0);
    assert (_recycle_handler);

    // a segment this manager already holds is not a leftover: its directory is what the loaded
    // journal and snapshot descriptors are open on, so taking the name away would leave them
    // pointing at an unlinked tree while the new one takes their place. the caller asked to
    // install something it already has
    if (_segments.contains(index))
    {
        LOG_ERROR(sLogger)
            ("Event", "PrepareInstallOnLoadedSegment")
            ("SegmentIndex", index);
        co_return Prepared(ErrCode::Invalid);
    }

    // whatever sits under the final name was left there by a build that never became usable --
    // load_segments() stops at the first segment it cannot read, so nothing accounts for it. the
    // handler takes the whole directory in one rename, so it leaves the parent in a single step
    // and stays recoverable for as long as the bin keeps it; NotFound is the ordinary case of a
    // name that was never taken
    SegmentHelper helper(_scheduler, _dirfd);
    const Result<void> removed = co_await helper.remove_segment(index, _recycle_handler);
    if (!removed.ok() && removed.code() != ErrCode::NotFound)
    {
        LOG_ERROR(sLogger)
            ("Event", "PrepareInstallRemoveConflictFailed")
            ("SegmentIndex", index)
            ("Err", removed.err())
            ("Error", strerror(-removed.err()));
        co_return Prepared(removed.code(), removed.err());
    }

    LOG_DEBUG(sLogger)
        ("Event", "PrepareInstallCompleted")
        ("SegmentIndex", index)
        ("RemovedConflict", removed.ok());

    co_return Prepared(std::make_tuple(_dirfd, SegmentHelper::segment_dir_name(index)));
}

yyasio::Task<Result<void>> SegmentManager::setup_latest_segment()
{
    assert (!_segments.empty());

    auto setup_res = co_await _segments.rbegin()->second->setup(_state);
    if (!setup_res.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SetupLatestSegmentFailed")
            ("SegmentIndex", _segments.rbegin()->first)
            ("Err", setup_res.err())
            ("Error", refusal_reason(setup_res.err()));
        co_return setup_res;
    }
    LOG_DEBUG(sLogger)
        ("Event", "SetupLatestSegmentCompleted")
        ("SegmentIndex", _segments.rbegin()->first);
    co_return {};
}

void TxSegment::dump_status(SegmentStatus::TxSegmentStatus* status) const
{
    status->index = _snapshot_index;
    status->pin_cnt = _pin_cnt;
    status->reserve_until = static_cast<std::uint64_t>(_reserve_until.time_since_epoch().count());
    status->snapshot_files = _user_snapshot_files;

    // the set is installed by load() and dropped by unload(), so its presence is what says the
    // journal half of this report has anything to answer
    if (_journal)
        _journal->dump_status(&status->journal);
}

void SegmentManager::dump_status(SegmentStatus* status) const
{
    status->segments.clear();
    status->segment_gap = _segment_gap;
    status->preserve_count = _segment_preserve_count;
    status->preserve_seconds = _preserve_seconds_to_feed_segment;

    // the map is ordered by the index each segment's snapshot was taken at, which is the order the
    // log continues in, so one entry is appended per segment in that order
    for (const auto& entry : _segments)
    {
        SegmentStatus::TxSegmentStatus one;
        entry.second->dump_status(&one);
        status->segments.push_back(std::move(one));
    }
}

// The file list a peer needs to fetch the segment at <index>: the names, sizes and checksums of
// everything below that segment directory, as its own list_files() describes them. false means there
// was nothing to describe -- the index is not one this manager holds, the list could not be built, or
// <meta> was null. The answer is a snapshot of the segment as it is now, so a listing that had to
// leave out a journal file still being appended to is one this reports as incomplete only in the sense
// that the file was not settled yet; the caller re-asks once it is. The segment is pinned for the whole
// call, and the reservation window is only pushed out once the listing has come back, right before the
// answer is handed over: the pin is what covers the call, the window is what covers the fetch after it.
yyasio::Task<bool> SegmentManager::get_segment_meta(std::uint64_t index, message::SegmentMessage* meta)
{
    if (meta == nullptr)
    {
        LOG_ERROR(sLogger)
            ("Event", "GetSegmentMetaNullOutput")
            ("SegmentIndex", index);
        co_return false;
    }

    const auto iter = _segments.find(index);
    if (iter == _segments.end())
    {
        LOG_DEBUG(sLogger)
            ("Event", "GetSegmentMetaNotInMemory")
            ("SegmentIndex", index)
            ("SegmentCount", _segments.size());
        co_return false;
    }

    // a caller asking for the list is the one who will fetch the files, and the listing below suspends
    // on io: pinned first, so neither the segment nor the descriptors it is describing can be taken
    // away in the middle of the walk
    TxSegment* segment = iter->second.get();
    auto pin = segment->pin_scope();

    const Result<std::vector<message::FileDesc>> listed = co_await segment->list_files();
    if (!listed.ok())
    {
        // the segment already logged which file refused and why
        LOG_ERROR(sLogger)
            ("Event", "GetSegmentMetaListFailed")
            ("SegmentIndex", index)
            ("Err", listed.err())
            ("Error", refusal_reason(listed.err()));
        co_return false;
    }

    // the pin above ends with this call, and what the caller does next is fetch the files: the window
    // is what keeps the segment there for that, so it opens only now that there is something to fetch
    segment->extend_reserve_time(_preserve_seconds_to_feed_segment);

    meta->index = index;
    meta->files = *listed;

    LOG_INFO(sLogger)
        ("Event", "GetSegmentMetaCompleted")
        ("SegmentIndex", index)
        ("FileCount", meta->files.size());
    co_return true;
}

// One range of one file of one segment, as a peer asked for it. The manager's part here is the
// segment: the range is looked up in the one this node holds at desc.index, and the bytes come from
// TxSegment::get_data -- the segment is the one that owns the directory the name has to be resolved
// against, so it is the one that resolves it. false means there is nothing to hand over: no segment
// at desc.index, a request the segment refused (it logs which name or range, and why), or a null
// <data>. <data> is written only on a true, so a caller that keeps its buffer across a refusal keeps
// whatever it had.
yyasio::Task<bool> SegmentManager::get_segment_data(
    const message::SegmentFileDataDesc& desc, std::string* data)
{
    constexpr std::size_t max_feed_size = 256 * 1024;

    if (data == nullptr)
    {
        LOG_ERROR(sLogger)
            ("Event", "GetSegmentDataNullOutput")
            ("SegmentIndex", desc.index)
            ("File", desc.file_name);
        co_return false;
    }

    if (desc.length > max_feed_size)
    {
        LOG_ERROR(sLogger)
            ("Event", "GetSegmentDataLengthTooLarge")
            ("SegmentIndex", desc.index)
            ("File", desc.file_name)
            ("Length", desc.length);
        co_return false;
    }

    const auto iter = _segments.find(desc.index);
    if (iter == _segments.end())
    {
        LOG_DEBUG(sLogger)
            ("Event", "GetSegmentDataNotInMemory")
            ("SegmentIndex", desc.index)
            ("File", desc.file_name)
            ("SegmentCount", _segments.size());
        co_return false;
    }

    TxSegment* segment = iter->second.get();

    // the read below suspends on io: pinned for the whole of it, so the trim cannot recycle this
    // segment -- and take its directory away -- while the bytes are being read
    auto pin = segment->pin_scope();

    std::string bytes(static_cast<std::size_t>(desc.length), '\0');

    auto read = co_await segment->get_data(
        desc.file_name, desc.offset, desc.length, bytes.data());
    if (!read.ok())
    {
        // the segment already logged which name or range it refused, and why
        LOG_ERROR(sLogger)
            ("Event", "GetSegmentDataFailed")
            ("SegmentIndex", desc.index)
            ("File", desc.file_name)
            ("Offset", desc.offset)
            ("Length", desc.length)
            ("Err", read.err())
            ("Error", refusal_reason(read.err()));
        co_return false;
    }

    *data = std::move(bytes);

    segment->extend_reserve_time(_preserve_seconds_to_feed_segment);

    LOG_DEBUG(sLogger)
        ("Event", "GetSegmentDataCompleted")
        ("SegmentIndex", desc.index)
        ("File", desc.file_name)
        ("Offset", desc.offset)
        ("Length", desc.length);
    co_return true;
}

// One applied transaction, read back the way a peer that wants it asks for it: the segment that covers
// <index> is the one that stores it, and its journal is what answers -- the same record load() built
// the state from, with the signatures that were written beside it. NotFound is the ordinary answer
// for an index this node cannot produce: below what the journals hold it belongs to a snapshot, above
// them it was never applied.
yyasio::Task<Result<void>> SegmentManager::get(
    std::uint64_t index, message::Transaction* tx, message::SigSet* sigs)
{
    assert (tx && sigs);

    // segments are keyed by the index their snapshot was taken at, so the one that can store <index>
    // is the last that starts at or below it -- and a manager whose oldest segment starts above
    // <index> holds nothing of that range at all
    auto iter = _segments.upper_bound(index);
    if (iter == _segments.begin())
    {
        LOG_DEBUG(sLogger)
            ("Event", "GetTransactionNoSegment")
            ("TxIndex", index)
            ("SegmentCount", _segments.size());
        co_return Result<void>(ErrCode::NotFound);
    }
    --iter;

    TxSegment* segment = iter->second.get();
    auto& journal = segment->journal();

    // the read below suspends on io, and the trim recycles whole segments: pinned for the length of
    // it, so the segment the record is being read from cannot go away under the cursor
    auto pin = segment->pin_scope();

    // what the segment's snapshot covers, and what nobody has appended yet, is not in its journal
    JournalSet::TxIterator cursor = journal.find(index);
    if (cursor == journal.end())
    {
        LOG_DEBUG(sLogger)
            ("Event", "GetTransactionNotHeld")
            ("TxIndex", index)
            ("SegmentIndex", iter->first)
            ("SnapshotIndex", segment->snapshot_index())
            ("NextIndex", segment->next_index());
        co_return Result<void>(ErrCode::NotFound);
    }

    // read into locals and hand them over at the end: a refusal has to leave the caller's buffers
    // as they were, so the record moves into them only once it has come back whole and intact
    message::Transaction found;
    message::SigSet found_signatures;
    auto got = co_await cursor.get(&found, &found_signatures);
    if (!got.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "GetTransactionFailed")
            ("TxIndex", index)
            ("SegmentIndex", iter->first)
            ("Err", got.err())
            ("Error", refusal_reason(got.err()));
        co_return got;
    }

    *tx = std::move(found);
    *sigs = std::move(found_signatures);

    LOG_DEBUG(sLogger)
        ("Event", "GetTransactionCompleted")
        ("TxIndex", index)
        ("SegmentIndex", iter->first)
        ("OperationCount", tx->operations.size())
        ("SignatureCount", sigs->size());
    co_return {};
}

// One transaction into the log is a run of one through batch_add_transaction, which is where the
// whole sequence lives -- the snapshot at the gap, the pin, the retry, the trim past the preserve
// count. It answers the same way for the same reason: a run that is refused never reaches the log,
// so the verdict goes back to the caller rather than ending the process here.
yyasio::Task<Result<void>> SegmentManager::add_transaction(
    const message::Transaction& tx, const message::SigSet& signatures)
{
    // the run is handed over by pointer while this record belongs to the caller: nothing on the way
    // down writes through it, so the cast only satisfies the batch's own signature
    const std::vector<std::tuple<message::Transaction*, message::SigSet>> batch {
        std::make_tuple(const_cast<message::Transaction*>(&tx), signatures) };
    const Result<void> appended = co_await batch_add_transaction(batch);
    co_return appended;
}

// The one place transactions reach the segment log: everything Node::segment_process did around the
// append -- take a snapshot once the newest segment has grown to the snapshot gap, recycle the oldest
// segment past the preserve count -- lives here now, which is why the newest segment is looked up by
// its position rather than kept in a member of its own. The records go in as one run, so a whole
// batch costs one fsync instead of one per record; the single append is this call with one record.
//
// A run that is refused never reaches the log -- the journal cuts back what it wrote and keeps its
// next index where it was -- so the verdict goes back to the caller rather than ending the process
// here: retrying it or stopping on it is the caller's call, for one record as for a batch.
yyasio::Task<Result<void>> SegmentManager::batch_add_transaction(
    const std::vector<std::tuple<message::Transaction*, message::SigSet>>& txs)
{
    if (txs.empty())
        co_return {};

    // checked before anything is written, so a batch with a hole in it does not cost a snapshot and
    // a half-appended run
    for (const auto& entry : txs)
    {
        if (std::get<0>(entry) == nullptr)
        {
            LOG_ERROR(sLogger)
                ("Event", "BatchAddNullTransaction")
                ("TxCount", txs.size());
            co_return Result<void>(ErrCode::Invalid);
        }
    }

    LOG_FATAL_IF(_segments.empty(), sLogger)
        ("Event", "BatchAddTransactionWithoutSegment")
        ("TxCount", txs.size());

    const std::uint64_t first_tx_index = std::get<0>(txs.front())->index;
    const std::uint64_t last_tx_index = std::get<0>(txs.back())->index;

    // a full segment is closed by a snapshot, exactly as add_transaction does it: the state is
    // snapshotted as it was before the batch, and the records go into the segment that snapshot
    // starts
    bool new_snapshot_taken = false;
    if (_segments.rbegin()->second->transaction_count() >= _segment_gap)
    {
        new_snapshot_taken = true;
        co_await take_snapshot(*_state);
    }

    const std::uint64_t segment_index = _segments.rbegin()->first;
    TxSegment* segment = _segments.rbegin()->second.get();

    // pinned for as long as this frame leans on the segment, the same way the single append holds it:
    // a trim that runs while this one is parked must not recycle the segment being written to
    Result<void> appended;
    {
        auto pin = segment->pin_scope();

        appended = co_await batch_append_transaction(segment, txs);

        // consensus has committed these transactions already, so a batch that could not be written
        // leaves the log missing records the peers have been told about -- but nothing of the batch
        // reached it either: the journal cuts back what it wrote and keeps its next index where it
        // was. a refusal is therefore the caller's to retry or to stop on, and the run can be handed
        // over again as it stands
        if (!appended.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "BatchAddTransactionFailed")
                ("SegmentIndex", segment_index)
                ("FirstTxIndex", first_tx_index)
                ("LastTxIndex", last_tx_index)
                ("TxCount", txs.size())
                ("NextIndex", segment->next_index())
                ("Err", appended.err())
                ("Error", refusal_reason(appended.err()));
        }
        else
        {
            LOG_DEBUG(sLogger)
                ("Event", "BatchAddTransactionCompleted")
                ("SegmentIndex", segment_index)
                ("FirstTxIndex", first_tx_index)
                ("LastTxIndex", last_tx_index)
                ("TxCount", txs.size())
                ("TxCountInSegment", segment->transaction_count());
        }
    }

    // the trim happens on a refusal too: the snapshot above has started a new segment already, and
    // the window this call opened is closed here whatever the batch itself did. leaving it to the
    // next snapshot would keep a segment that is past the preserve count for a whole gap longer
    if (new_snapshot_taken)
        co_await recycle_segments();

    co_return appended;
}

// One batch into one segment, with the retry policy take_snapshot() uses for a create: an IO failure
// is retried twice more, a second apart. What makes the retry sound is that a refused append leaves
// nothing behind -- the journal cuts back the records it could not write, a file it created for them
// is discarded, and next_index stays where it was -- so the second attempt writes the very same run.
// Nothing but an IO failure is retried: the other verdicts are about the call itself, and repeating
// it would produce the same answer.
yyasio::Task<Result<void>> SegmentManager::batch_append_transaction(
    TxSegment* segment, const std::vector<std::tuple<message::Transaction*, message::SigSet>>& txs)
{
    Result<void> ret(ErrCode::IOError);
    int retry = 3;
    while (retry--)
    {
        ret = co_await segment->batch_append(txs);
        if (ret.ok())
            break;

        if (retry && ret.code() == ErrCode::IOError)
        {
            LOG_ERROR(sLogger)
                ("Event", "IOErrorWhenAppendingTransactionBatch")
                ("FirstTxIndex", std::get<0>(txs.front())->index)
                ("TxCount", txs.size())
                ("NextIndex", segment->next_index())
                ("Err", ret.err())
                ("Error", refusal_reason(ret.err()))
                ("RetriesLeft", retry);
            co_await yyasio::sleep(_scheduler, std::chrono::seconds(1));
            continue;
        }
        break;
    }

    co_return ret;
}

// Snapshot the state as it stands and continue the log in the segment that snapshot starts. This is
// what Node::take_snapshot() did before the segment work moved in here.
//
// A create that fails for an IO reason is retried, as it was there: a full disk or a directory
// removed underneath is expected to pass, and the alternative is losing the transactions that
// follow. Every other verdict ends the process -- with no new segment there is nowhere to write
// them, and the ones already committed would be gone.
yyasio::Task<void> SegmentManager::take_snapshot(const State& state)
{
    const std::uint64_t snapshot_index = state.index();

    int retry = 3;
    while (retry--)
    {
        auto created = co_await SegmentHelper(
            _scheduler, _dirfd).create_segment(state);
        if (created.ok())
        {
            break;
        }

        // an io step hands back the errno it got; the steps that answer with a plain bool logged
        // their own reason instead, and have no errno to offer here
        if (retry && created.code() == ErrCode::IOError)
        {
            LOG_ERROR(sLogger)
                ("Event", "IOErrorWhenCreatingSegment")
                ("SnapshotIndex", snapshot_index)
                ("Err", created.err())
                ("Error", refusal_reason(created.err()))
                ("RetriesLeft", retry);
            co_await yyasio::sleep(_scheduler, std::chrono::seconds(1));
            continue;
        }

        LOG_FATAL(sLogger)
            ("Event", "CreateSegmentError")
            ("SnapshotIndex", snapshot_index)
            ("Err", created.err())
            ("Error", refusal_reason(created.err()));
    }

    auto loaded = co_await load_segments();
    LOG_FATAL_IF_NOT(loaded.ok(), sLogger)
        ("Event", "LoadSegmentsFailed")
        ("DataDir", _dirfd)
        ("Err", loaded.err())
        ("Error", refusal_reason(loaded.err()));

    LOG_FATAL_IF_NOT(_segments.rbegin()->first == snapshot_index, sLogger)
        ("Event", "NewSegmentNotLoaded")
        ("SnapshotIndex", snapshot_index)
        ("LastSegmentIndex", _segments.rbegin()->first);

    LOG_DEBUG(sLogger)
        ("Event", "NewSegmentCreated")
        ("SnapshotIndex", snapshot_index);
}

// Keep the window this manager accounts for, and drop everything else. Two steps, the listing being
// what the second one is measured against: _segments is trimmed from the oldest end down to the
// preserve count -- the map is ordered by index, so dropping from the front is what keeps the
// largest ones -- and then every directory the listing reports that is no longer in the map goes to
// the recycle bin. That is the ones just dropped plus whatever an earlier run left behind and no
// one loaded.
//
// The listing decides rather than the map: a directory the manager does not account for is one no
// journal file is open on, no descriptor is held for and no append can reach, so it is a leftover
// whoever wrote it.
//
yyasio::Task<void> SegmentManager::recycle_segments()
{
    SegmentHelper helper(_scheduler, _dirfd);

    // without the listing there is nothing to measure the map against, and the map on its own must
    // not send anything to the bin -- a failed list leaves its set empty, which would read as "no
    // segment is accounted for on disk" and take the whole window with it. the trim then waits for
    // the next call
    std::set<std::uint64_t> on_disk;
    const Result<std::set<std::uint64_t>> listed = co_await helper.list_segments();
    if (!listed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "ListSegmentsFailedForRecycle")
            ("DataDir", _dirfd)
            ("Err", listed.err())
            ("Error", refusal_reason(listed.err()));
        co_return;
    }
    on_disk = *listed;

    // at least one: add_transaction has just written into the newest one, and the window must never
    // be trimmed down to nothing
    const std::size_t keep = std::max<std::uint32_t>(_segment_preserve_count, 1);

    // a segment that leaves the window is taken out of the map before anything is awaited: unload
    // and close suspend, and no other coroutine may reach a segment that is being torn down. the
    // unique_ptr comes along into this frame so the segment lives exactly as long as the teardown
    // takes -- its journal files only mean something to a loaded segment, and the descriptor has to
    // go back before the directory does -- and once it is gone it is not accounted for any more,
    // which is what sends it to the bin below.
    //
    // a segment somebody is reading is where the trim stops. Its cursor points into the journal set
    // the segment owns, so the segment cannot be unloaded under it -- and neither can anything newer,
    // because taking a newer one out would leave a window with a hole in it. So such a segment and
    // everything above it are ignored this round: they stay in the map, which is also what keeps
    // their directories out of the bin below, and the next call tries again.
    while (_segments.size() > keep)
    {
        auto iter = _segments.begin();
        const std::uint64_t index = iter->first;

        if (iter->second->in_usage() || iter->second->journal().is_pinned())
        {
            LOG_DEBUG(sLogger)
                ("Event", "RecycleStoppedAtSegmentInUsage")
                ("Dirfd", _dirfd)
                ("SegmentIndex", index)
                ("SegmentCount", _segments.size())
                ("KeepCount", keep);
            break;
        }

        std::unique_ptr<TxSegment> segment = std::move(iter->second);

        _segments.erase(iter);

        co_await segment->unload();

        LOG_DEBUG(sLogger)
            ("Event", "SegmentDroppedFromMemory")
            ("DataDir", _dirfd)
            ("SegmentIndex", index)
            ("SegmentCount", _segments.size());
    }

    for (const std::uint64_t index : on_disk)
    {
        if (_segments.contains(index))
            continue;

        const Result<void> removed = co_await helper.remove_segment(index, _recycle_handler);
        if (!removed.ok())
        {
            // still on disk: the next call lists it again and tries once more, so this is a leftover
            // that stayed rather than a hole in the log
            LOG_ERROR(sLogger)
                ("Event", "RemoveUnmanagedSegmentFailed")
                ("DataDir", _dirfd)
                ("SegmentIndex", index)
                ("Err", removed.err())
                ("Error", refusal_reason(removed.err()));
        }
        LOG_DEBUG(sLogger)
            ("Event", "RemoveUnmanagedSegmentCompleted")
            ("DataDir", _dirfd)
            ("SegmentIndex", index);
    }
}

}
}
