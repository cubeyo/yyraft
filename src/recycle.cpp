#include "recycle.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#ifndef RENAME_NOREPLACE
#include <linux/fs.h>   // RENAME_NOREPLACE; journal.cpp already depends on it being reachable
#endif

#include "io.h"
#include "log.h"
#include "tool.h"

namespace yyraft
{

static auto sLogger = yyraft::log::get_logger("recycle");

namespace
{

constexpr std::size_t kStampDigits = 10;    // UTC seconds, ten digits for the life of the format

// UTC seconds since the epoch, as the string that goes into a recycled name
std::string recycle_stamp_now()
{
    const auto secs = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return std::to_string(secs);
}

bool ends_with(const std::string& name, const std::string& suffix)
{
    return name.size() >= suffix.size() && name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// The <stamp> inside a recycled name: the first dot separated field that is exactly ten
// digits, empty when the name carries none. A base name may itself contain dots
// ("ledger.state"), and the sequence suffix comes after the stamp
// ("ledger.state.<stamp>.2.tar.gz"), so scanning fields for the digit run is the only way to
// find it without knowing the original name.
std::string recycle_stamp_of(const std::string& name)
{
    std::size_t field_begin = 0;
    while (field_begin <= name.size())
    {
        const std::size_t field_end = name.find('.', field_begin);
        const std::size_t len = (field_end == std::string::npos ? name.size() : field_end) - field_begin;
        if (len == kStampDigits)
        {
            bool all_digits = true;
            for (std::size_t i = field_begin; i < field_begin + len; ++i)
            {
                if (name[i] < '0' || name[i] > '9')
                {
                    all_digits = false;
                    break;
                }
            }
            if (all_digits)
                return name.substr(field_begin, len);
        }
        if (field_end == std::string::npos)
            break;
        field_begin = field_end + 1;
    }
    return std::string();
}

// The <seq> of a recycled name, -1 when there is none. Only digits directly after the stamp
// count, so the ".tar" of ".tar.gz" is never mistaken for a sequence number.
int recycle_seq_of(const std::string& name, const std::string& stamp)
{
    if (stamp.empty())
        return -1;
    const std::size_t stamp_end = name.find(stamp) + stamp.size();
    if (stamp_end + 1 >= name.size() || name[stamp_end] != '.')
        return -1;
    std::size_t len = 0;
    while (stamp_end + 1 + len < name.size() && name[stamp_end + 1 + len] >= '0' && name[stamp_end + 1 + len] <= '9')
        ++len;
    if (len == 0 || len > 4)
        return -1;
    return std::stoi(name.substr(stamp_end + 1, len));
}

// Oldest first, so the delete pass drops from the front. Names without a stamp sort as the
// oldest: they are either hand made or damaged, and either way they are not something this
// module can place on a timeline. The final comparison by name makes the order total, so two
// rounds always agree on who goes first.
bool older_first(const std::string& lhs, const std::string& rhs)
{
    const std::string lhs_stamp = recycle_stamp_of(lhs);
    const std::string rhs_stamp = recycle_stamp_of(rhs);
    if (lhs_stamp != rhs_stamp)
        return lhs_stamp < rhs_stamp;
    const int lhs_seq = recycle_seq_of(lhs, lhs_stamp);
    const int rhs_seq = recycle_seq_of(rhs, rhs_stamp);
    if (lhs_seq != rhs_seq)
        return lhs_seq < rhs_seq;
    return lhs < rhs;
}

// Single quoting for the command line handed to std::system(): recycled names come from paths
// a module chose, so they may contain spaces, and a name carrying a "'" must not be able to
// break out of the quoting and run a command.
std::string shell_quote(const std::string& arg)
{
    std::string quoted = "'";
    for (const char c : arg)
    {
        if (c == '\'')
            quoted += "'\\''";
        else
            quoted += c;
    }
    quoted += "'";
    return quoted;
}

// run one command through the shell on a worker thread, and report whether it exited 0.
// start_error is the thread hand-off, a yyasio::ErrorCode: anything but YYASIO_OK means the work
// never ran (e.g. the scheduler is stopping), and it is not an errno. status is what std::system
// returned, which is a wait status rather than an exit code, hence the WIFEXITED/WEXITSTATUS pair.
yyasio::Task<bool> run_command(yyasio::Scheduler* scheduler, const std::string& command)
{
    auto [start_error, status] = co_await yyasio::run_in_thread<int>(
        scheduler, [&command]() -> int { return std::system(command.c_str()); });
    if (start_error != yyasio::YYASIO_OK)
    {
        LOG_ERROR(sLogger)
            ("Event", "CompressDidNotRun")
            ("Command", command)
            ("ThreadError", tool::yyasio_error_name(start_error));
        co_return false;
    }
    co_return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// remove one file or tree on a worker thread, through the error_code overload: the throwing
// one would raise an exception inside a std::function running on a thread, and nothing catches
// it there.
yyasio::Task<bool> remove_path(yyasio::Scheduler* scheduler, const std::string& path)
{
    auto [start_error, error_code] = co_await yyasio::run_in_thread<int>(
        scheduler, [&path]() -> int {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
            return ec.value();
        });
    if (start_error != yyasio::YYASIO_OK)
    {
        LOG_ERROR(sLogger)
            ("Event", "RemoveDidNotRun")
            ("Path", path)
            ("ThreadError", tool::yyasio_error_name(start_error));
        co_return false;
    }
    co_return error_code == 0;
}

enum PathKind { PathGone = 0, PathFile = 1, PathDirectory = 2 };

struct CompressProbe
{
    PathKind kind = PathGone;
    bool gz_exists = false;         // <source>.gz      the archive of a regular file
    bool tar_gz_exists = false;     // <source>.tar.gz  the archive of a directory
};

// the pending queue carries names only, so the worker decides on arrival whether the item is a
// file (gzip in place) or a directory (tar it up), and whether its archive is already there.
// Which archive that is depends on the kind, so both candidate names are probed in the same
// thread hop: a stat is a syscall and all of this runs on the ring thread. PathGone is the
// ordinary result for an entry a previous batch already finished with, and costs one debug line.
yyasio::Task<CompressProbe> probe_item(yyasio::Scheduler* scheduler, const std::string& source)
{
    const std::string gz = source + ".gz";
    const std::string tar_gz = source + ".tar.gz";
    auto [start_error, packed] = co_await yyasio::run_in_thread<int>(
        scheduler, [&source, &gz, &tar_gz]() -> int {
            std::error_code ec;
            int kind = PathGone;
            if (std::filesystem::is_directory(source, ec))
                kind = PathDirectory;
            else if (std::filesystem::is_regular_file(source, ec))
                kind = PathFile;
            // three answers in one int: kind, and whether each candidate archive is in place
            return kind * 4
                + (std::filesystem::exists(gz, ec) ? 2 : 0)
                + (std::filesystem::exists(tar_gz, ec) ? 1 : 0);
        });
    CompressProbe probe;
    if (start_error != yyasio::YYASIO_OK)
    {
        LOG_ERROR(sLogger)
            ("Event", "ProbeDidNotRun")
            ("Path", source)
            ("ThreadError", tool::yyasio_error_name(start_error));
        co_return probe;            // kind PathGone: the item is left alone, scan_loop requeues it
    }
    probe.kind = static_cast<PathKind>(packed / 4);
    probe.gz_exists = ((packed / 2) % 2) != 0;
    probe.tar_gz_exists = (packed % 2) != 0;
    co_return probe;
}

// create_directories, because the recycle root may not exist on a fresh data directory and
// mkdirat can only make one level. Runs off the ring thread; it is on the delete path but only
// ever reached while the tree is still missing.
yyasio::Task<bool> create_dirs(yyasio::Scheduler* scheduler, const std::string& dir)
{
    auto [start_error, error_code] = co_await yyasio::run_in_thread<int>(
        scheduler, [&dir]() -> int {
            std::error_code ec;
            std::filesystem::create_directories(dir, ec);
            return ec.value();
        });
    if (start_error != yyasio::YYASIO_OK || error_code != 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "CreateRecycleDirFailed")
            ("Dir", dir)
            ("ThreadError", tool::yyasio_error_name(start_error))
            ("Ec", error_code);
        co_return false;
    }
    co_return true;
}

// open a directory for the fd-only operations below. Fds are opened per call and closed again
// before it returns rather than cached in the handler: a cached dirfd would have to be opened
// before the first delete, kept across unload, and closed on exactly one path, which is the
// shape that has leaked or double closed a fd in every other module here.
yyasio::Task<int> open_dir(yyasio::Scheduler* scheduler, const std::string& dir)
{
    const Result<int> opened = co_await io::open(scheduler, AT_FDCWD, dir, O_RDONLY | O_DIRECTORY);
    co_return opened.ok() ? *opened : opened.err();
}

// ----------------------------------------------------------------------- one module dir --

// gzip replaces a regular file itself, so a directory is the only case where the original has
// to be removed afterwards. A target that already exists means an earlier round produced it
// and then failed to remove the original: skip straight to the removal, so the round converges
// instead of piling up another copy under a sequence suffix.
yyasio::Task<bool> compress_item(yyasio::Scheduler* scheduler,
                                 const std::string& dir,
                                 const std::string& name)
{
    const std::string source = dir + "/" + name;
    const CompressProbe probe = co_await probe_item(scheduler, source);
    if (probe.kind == PathGone)
    {
        LOG_DEBUG(sLogger)
            ("Event", "RecycleItemAlreadyGone")
            ("Path", source);
        co_return true;
    }
    const bool is_directory = probe.kind == PathDirectory;
    const std::string archive = source + (is_directory ? ".tar.gz" : ".gz");

    if (probe.gz_exists && !is_directory)
    {
        // the archive is already there; only the original is left over
        const bool removed = co_await remove_path(scheduler, source);
        if (!removed)
        {
            LOG_ERROR(sLogger)
                ("Event", "RecycleOriginalRemovalFailed")
                ("Path", source)
                ("Compressed", archive);
        }
        co_return removed;
    }
    if (probe.tar_gz_exists && is_directory)
    {
        // same for a directory, where re-running tar over an archive that is already complete
        // would cost a full recompression of possibly gigabytes for nothing
        const bool removed = co_await remove_path(scheduler, source);
        if (!removed)
        {
            LOG_ERROR(sLogger)
                ("Event", "RecycleOriginalRemovalFailed")
                ("Path", source)
                ("Compressed", archive);
        }
        co_return removed;
    }

    const std::string command = is_directory
        ? "tar -czf " + shell_quote(archive) + " -C " + shell_quote(dir) + " " + shell_quote(name)
        : "gzip -f " + shell_quote(source);
    if (!co_await run_command(scheduler, command))
    {
        LOG_ERROR(sLogger)
            ("Event", "RecycleCompressFailed")
            ("Path", source)
            ("IsDirectory", is_directory)
            ("Command", command);
        co_return false;
    }

    if (!is_directory)
        co_return true;       // gzip already dropped the source

    // the archive exists now, so a leftover directory is only wasted space; the pending entry
    // is gone with the batch, but scan_loop will find the directory again and requeue it, which
    // is what retries this removal without any extra state
    const bool removed = co_await remove_path(scheduler, source);
    if (!removed)
    {
        LOG_ERROR(sLogger)
            ("Event", "RecycleOriginalRemovalFailed")
            ("Path", source)
            ("Compressed", archive);
    }
    co_return removed;
}

// everything under dir that this module still owes a compression to: regular files whose name
// does not end in ".gz", plus the directories. Depth 0 both ways, because the listing is
// exactly the entries delete_path put here, and a deeper walk would report a directory and its
// own children as two items to compress.
yyasio::Task<std::vector<std::string>> list_uncompressed(yyasio::Scheduler* scheduler, const std::string& dir)
{
    std::vector<std::string> pending;
    int ec = 0;

    // A queue entry is exactly one flat path component: that is what the archive naming, the
    // sequence suffix and the depth 0 listing all assume. An empty or nested name means the
    // listing did not answer as documented, and handing it to tar would write an archive named
    // ".tar.gz" for an item that does not exist -- so it is reported and skipped instead.
    const auto usable = [&dir](const std::string& name)
    {
        if (!name.empty() && name.find('/') == std::string::npos && name != ".")
            return true;
        LOG_ERROR(sLogger)
            ("Event", "RecycleListingSkipped")
            ("Dir", dir)
            ("Entry", name);
        return false;
    };

    for (const std::string& name : co_await tool::get_file_list_async(scheduler, dir, &ec, 0, false))
    {
        if (!ends_with(name, ".gz") && usable(name))
            pending.push_back(name);
    }
    for (const std::string& name : co_await tool::get_file_list_async(scheduler, dir, &ec, 0, true))
    {
        if (usable(name))
            pending.push_back(name);
    }
    co_return pending;
}

// compressed items are regular files by construction, so unlinkat needs no AT_REMOVEDIR
yyasio::Task<bool> remove_compressed(yyasio::Scheduler* scheduler, const std::string& dir, const std::string& name)
{
    const int dir_fd = co_await open_dir(scheduler, dir);
    if (dir_fd < 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenModuleRecycleDirFailed")
            ("Dir", dir)
            ("Ec", -dir_fd);
        co_return false;
    }

    const Result<void> removed = co_await io::unlink(scheduler, dir_fd, name);
    co_await io::close(scheduler, dir_fd);
    co_return removed.ok();
}

// keep the newest preserve_cnt compressed items, drop the rest. Items still waiting for
// compression are never touched here: a module that cannot compress (no tar, no disk) keeps its
// backlog and shows it in the log every round, which is honest, whereas dropping an uncompressed
// item would destroy the only copy while "retention" is supposed to be the safety net.
yyasio::Task<void> delete_module(yyasio::Scheduler* scheduler, const std::string& dir, int preserve_cnt)
{
    int ec = 0;
    std::vector<std::string> entries = co_await tool::get_file_list_async(scheduler, dir, &ec, 0, false);

    std::vector<std::string> compressed;
    for (const std::string& name : entries)
    {
        if (ends_with(name, ".gz"))
            compressed.push_back(name);
    }
    if (static_cast<int>(compressed.size()) <= preserve_cnt)
        co_return;

    std::stable_sort(compressed.begin(), compressed.end(), older_first);

    const std::size_t drop = compressed.size() - static_cast<std::size_t>(preserve_cnt);
    for (std::size_t i = 0; i < drop; ++i)
    {
        if (!co_await remove_compressed(scheduler, dir, compressed[i]))
        {
            LOG_ERROR(sLogger)
                ("Event", "RecycleRetentionDeleteFailed")
                ("Dir", dir)
                ("Path", compressed[i]);
        }
    }
    LOG_DEBUG(sLogger)
        ("Event", "RecycleRetentionDone")
        ("Dir", dir)
        ("Dropped", drop)
        ("Preserved", static_cast<std::size_t>(preserve_cnt));
    co_return;
}

} // anonymous namespace

// ------------------------------------------------------------------------ RecycleHandler --

RecycleHandler::~RecycleHandler()
{
    // stop() closes it through io_uring and leaves it at -1, so the normal shutdown path never
    // gets here. Reaching it means the bin was destroyed without stop(): a plain ::close of a
    // read-only directory fd is the least bad fallback, since a destructor cannot await and there
    // is no dirty data whose flush could block us.
    if (_module_dir_fd >= 0)
        ::close(_module_dir_fd);
}

yyasio::Task<bool> RecycleHandler::ensure_open(yyasio::Scheduler* scheduler, const std::string& recycle_dir)
{
    const std::string module_path = recycle_dir + "/" + _module;

    if (_module_dir_fd < 0)
    {
        int fd = co_await open_dir(scheduler, module_path);
        if (fd < 0)
        {
            // the first delete of this module's lifetime: the directory is not there yet, and
            // only this branch pays for a create_directories on a worker thread
            if (!co_await create_dirs(scheduler, module_path))
                co_return false;
            fd = co_await open_dir(scheduler, module_path);
        }
        if (fd < 0)
        {
            LOG_ERROR(sLogger)
                ("Event", "OpenModuleRecycleDirFailed")
                ("Dir", module_path)
                ("Ec", -fd);
            co_return false;
        }
        _module_dir_fd = fd;
    }

    co_return true;
}

yyasio::Task<void> RecycleHandler::close_fds(yyasio::Scheduler* scheduler)
{
    // cleared after the await, so a failing close cannot leave a closed fd cached
    if (_module_dir_fd >= 0)
    {
        co_await io::close(scheduler, _module_dir_fd);
        _module_dir_fd = -1;
    }
    co_return;
}

yyasio::Task<bool> RecycleHandler::delete_path(
    int parent_dir_fd, const std::string& name)
{
    co_return co_await _recycle_bin->move_in(*this, parent_dir_fd, name);
}

// ----------------------------------------------------------------------------- RecycleBin --

RecycleBin::RecycleBin(yyasio::Scheduler* scheduler,
                       const std::string& recycle_dir,
                       std::chrono::seconds::rep interval_seconds)
    : _scheduler(scheduler)
    , _dir(recycle_dir)
    , _interval(std::chrono::seconds(interval_seconds))
    , _compress_event(scheduler)
    , _scan_timer(scheduler)
    , _delete_timer(scheduler)
{}

RecycleHandler* RecycleBin::register_handler(const std::string& module, int preserve_cnt)
{
    auto iter = _handlers.find(module);
    if (iter != _handlers.end())
    {
        return iter->second.get();
    }

    int keep = preserve_cnt;
    if (keep < 1)
    {
        LOG_WARNING(sLogger)
            ("Event", "RecyclePreserveCountTooSmall")
            ("Module", module)
            ("PreserveCnt", keep);
        keep = 1;
    }

    // new, not make_unique: the constructor is private and only this class may reach it, so
    // the allocation has to happen inside a friend rather than inside std::make_unique
    std::unique_ptr<RecycleHandler> handler(new RecycleHandler(module, keep, this));
    RecycleHandler* raw = handler.get();
    _handlers.emplace(module, std::move(handler));
    LOG_INFO(sLogger)
        ("Event", "RecycleHandlerRegistered")
        ("Module", module)
        ("RecycleDir", module_dir(module))
        ("PreserveCnt", raw->preserve_cnt());
    return raw;
}

bool RecycleBin::enqueue(const std::string& module, const std::string& name, bool wake_worker)
{
    const bool inserted = _pending_compress[module].insert(name).second;
    // signalling an entry the worker is already holding in its current batch would be a
    // spurious round, and this is the only place that knows whether the name is new
    if (inserted && wake_worker)
        notify_compress_worker();
    return inserted;
}

yyasio::Task<void> RecycleBin::compress_worker()
{
    while (true)
    {
        // A negative result means the scheduler refused to arm the timeout, which in practice
        // means it is stopping and nobody will ever wake us. wait_until resumes immediately in
        // that case instead of throwing, which matters: an exception leaving a coroutine frame
        // lands in Task::promise_type::unhandled_exception(), and that is std::terminate.
        //
        // The timeout is not only an idle guard: it is what re-checks the queue if a signal got
        // lost, so a missed wake costs at most one interval rather than a stuck backlog.
        const int ret = co_await _compress_event.wait_until(_interval);
        if (ret < 0 || _stopping)
        {
            LOG_INFO(sLogger)
                ("Event", "RecycleCompressWorkerStopped")
                ("RecycleDir", _dir)
                ("Ret", ret)
                ("Stopping", _stopping);
            co_return;
        }

        // take the whole queue out before touching the disk, so anything enqueued while an
        // await is in flight lands in the next batch instead of being compressed twice
        std::map<std::string, std::set<std::string>> batch;
        batch.swap(_pending_compress);
        if (batch.empty())
            continue;

        co_await compress_round(std::move(batch));
    }
}

yyasio::Task<void> RecycleBin::compress_round(std::map<std::string, std::set<std::string>> batch)
{
    for (const auto& [module, names] : batch)
    {
        const std::string dir = module_dir(module);
        for (const std::string& name : names)
        {
            // shutdown is bounded by one item rather than one whole batch: whatever is left in
            // the swapped-out batch is simply requeued by scan_loop later, since the on-disk
            // item is still there uncompressed
            if (_stopping)
                co_return;
            co_await compress_item(_scheduler, dir, name);
        }
    }
    co_return;
}

yyasio::Task<void> RecycleBin::scan_loop()
{
    while (!_stopping)
    {
        // scan first, then wait: the queue is in memory, so whatever an earlier process left
        // uncompressed is only reachable through this pass
        bool queued_any = false;
        for (const auto& [module, handler] : _handlers)
        {
            for (const std::string& name : co_await list_uncompressed(_scheduler, module_dir(module)))
            {
                // no wake per item: one signal for the whole round is enough, and it keeps the
                // worker from starting a batch while this scan is still filling the queue
                if (enqueue(module, name, false))
                    queued_any = true;
            }
        }
        if (queued_any)
            notify_compress_worker();

        const int ret = co_await _scan_timer.wait_until(_interval);
        if (ret < 0 || _stopping)
        {
            LOG_INFO(sLogger)
                ("Event", "RecycleScanLoopStopped")
                ("RecycleDir", _dir)
                ("Ret", ret)
                ("Stopping", _stopping);
            co_return;
        }
    }
}

yyasio::Task<void> RecycleBin::delete_loop()
{
    while (!_stopping)
    {
        // waits before the first round on purpose: right after a start the compress pipeline
        // has not settled yet, and deleting the oldest archives is the one thing here that
        // cannot be undone
        const int ret = co_await _delete_timer.wait_until(_interval);
        if (ret < 0 || _stopping)
        {
            LOG_INFO(sLogger)
                ("Event", "RecycleDeleteLoopStopped")
                ("RecycleDir", _dir)
                ("Ret", ret)
                ("Stopping", _stopping);
            co_return;
        }

        for (const auto& [module, handler] : _handlers)
        {
            if (_stopping)
                co_return;
            co_await delete_module(_scheduler, module_dir(module), handler->preserve_cnt());
        }
    }
}

yyasio::Task<void> RecycleBin::stop()
{
    if (!_started)
        co_return;

    _stopping = true;

    // every loop is parked on its own event, so each one gets signalled: set() while a loop is
    // mid-round only latches, which makes its next wait return at once and the _stopping check
    // send it out. Polling for is_finished() rather than joining is what detach() forces: the
    // frames own themselves and only the done flag came back here.
    notify_compress_worker();
    _scan_timer.set();
    _delete_timer.set();

    while (!_compress_task.is_finished() || !_scan_task.is_finished() || !_delete_task.is_finished())
    {
        co_await yyasio::sleep(_scheduler, std::chrono::milliseconds(100));
    }

    // the loops are gone, so nothing can be mid-rename on a cached fd any more; closing them
    // here (rather than in ~RecycleHandler) keeps every fd release on the io_uring path
    for (const auto& [module, handler] : _handlers)
    {
        co_await handler->close_fds(_scheduler);
    }

    LOG_INFO(sLogger)
        ("Event", "RecycleBinStopped")
        ("RecycleDir", _dir);
    co_return;
}

yyasio::Task<bool> RecycleBin::move_in(
    RecycleHandler& handler, int parent_dir_fd, const std::string& path)
{
    const std::string module = handler.module_name();

    // what the recycled copy is named after is the last component of what the caller handed in:
    // a bare name is the ordinary case, a path relative to <parent_dir_fd> still works, and a
    // path ending in '/' is left to fail this way rather than being silently reinterpreted
    std::string name = path;
    const std::size_t slash = name.find_last_of('/');
    if (slash != std::string::npos)
        name = name.substr(slash + 1);
    if (name.empty())
    {
        LOG_ERROR(sLogger)
            ("Event", "RecycleDeletePathEmpty")
            ("Module", module)
            ("Path", path);
        co_return false;
    }

    // the module directory fd stays open on the handler between calls, which is what makes a
    // delete cost exactly one renameat; the work directory is the caller's and arrives with every
    // call, so nothing on that side is opened, cached or closed here
    if (!co_await handler.ensure_open(_scheduler, _dir))
        co_return false;

    const int module_dir_fd = handler.module_dir_fd();

    // NOREPLACE makes "is this name free" and "take it" one operation, so two deletes in the
    // same second cannot both claim the target; the sequence suffix is the retry, and the loop
    // stops at the first name that is free, is refused for another reason, or runs out tries
    const std::string stamp = recycle_stamp_now();
    std::string target = name + "." + stamp;
    bool moved = false;
    int move_error = 0;
    for (int seq = 1; seq <= kMaxSequence; ++seq)
    {
        const Result<void> renamed = co_await io::rename(
            _scheduler, parent_dir_fd, path, module_dir_fd, target, RENAME_NOREPLACE);
        if (renamed.ok())
        {
            moved = true;
            break;
        }
        move_error = renamed.err();
        // a name already taken is the only failure the sequence suffix can answer for
        if (renamed.code() != ErrCode::AlreadyExist)
            break;
        target = name + "." + stamp + "." + std::to_string(seq);
    }

    if (!moved)
    {
        LOG_ERROR(sLogger)
            ("Event", "RecycleMoveInFailed")
            ("Module", module)
            ("Path", path)
            ("Target", target)
            ("Ec", -move_error);
        co_return false;
    }

    LOG_INFO(sLogger)
        ("Event", "RecycleMovedIn")
        ("Module", module)
        ("Path", path)
        ("Target", target);

    // The item is where this module owns it now, and the queue is the whole cost of telling
    // the worker about it: no listing, no stat, no other directory touched. enqueue() wakes the
    // worker only when the name is genuinely new; if a round is in progress the signal latches
    // (TimeoutEvent::set with nobody waiting) and the batch after this one starts at once.
    enqueue(module, target, true);
    co_return true;
}
} // namespace yyraft
