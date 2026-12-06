#pragma once

#include <chrono>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>

#include "yyasio.h"

// This module is responsible for recycle all on-disk files.
//
// What it does: nothing on disk is ever removed by a module directly. A module hands the
// path to its handler, the handler moves it into <recycle_dir>/<module>/, and this module
// compresses it in the background and keeps only the newest few compressed items. An
// accidental delete is therefore recoverable for as long as preserve_cnt reaches, and a
// crash in the middle leaves at worst an uncompressed item that the next round picks up.
//
// On-disk grammar, one directory per registered module:
//
//   <recycle_dir>/<module>/<name>.<stamp>              moved here, not compressed yet
//   <recycle_dir>/<module>/<name>.<stamp>.<seq>        ... same, when <stamp> was taken
//   <recycle_dir>/<module>/<name>.<stamp>.gz           compressed regular file
//   <recycle_dir>/<module>/<name>.<stamp>.tar.gz       compressed directory
//
// <name> is the LAST component of the name given to delete_path(): items land flat under
// the module directory, so two names that collide are told apart by <seq>. <stamp> is the UTC
// second of the delete, ten digits, which is what makes a plain string comparison of <stamp>
// equal to a chronological one.
//
// Three coroutines, started by run():
//
//   compress_worker  waits on _compress_event, swaps the whole pending queue out and
//                    compresses the batch. delete_path pushes one entry into that queue and
//                    signals the event, so a delete costs one enqueue and nothing re-scans
//                    any directory.
//   scan_loop        every interval, lists each module directory and enqueues whatever is
//                    still uncompressed. This is the backstop: the queue lives in memory, so
//                    items a previous process left behind reach compression through here, and
//                    so does any item whose enqueue raced with a worker batch swap.
//   delete_loop      every interval, lists the compressed items of each module and drops the
//                    oldest ones past that module's preserve_cnt.
//
// So the queue is only a hint about where to look first, and scan_loop is what guarantees
// convergence; losing the queue (a restart, or an exception in the worker) delays compression
// by one interval at worst.
//
// Everything here assumes -- and does not re-check -- that a module never asks its handler
// to delete something whose name already ends in ".gz". Every ".gz" under a module directory
// is therefore this module's own output, which is what lets the compress side treat anything
// else as still to be compressed and the delete side consider only those.
//
// Threading: every filesystem syscall goes through yyasio, so it runs on the ring thread;
// only the subprocess (tar/gzip), the directory listing (std::filesystem) and the one stat
// needed to tell a file from a directory are handed to run_in_thread().
//
// One caveat that comes with the cached module directory fd: an open fd keeps working after the
// directory it points at has been unlinked, so renaming into it would succeed into an invisible
// inode and the item would be lost with no error. Nothing in this module deletes a module
// directory, and deleting one under a running node is an operator error, so the cost of detecting
// that (a stat per delete, on the ring thread) is not worth paying.
namespace yyraft
{

class RecycleBin;

class RecycleHandler
{
public:
    /// \brief holds the module directory fd, so it must not be copied or moved: a second owner
    ///        would either close the same fd twice or leave it open forever
    RecycleHandler(const RecycleHandler&) = delete;
    RecycleHandler& operator=(const RecycleHandler&) = delete;
    RecycleHandler(RecycleHandler&&) = delete;
    RecycleHandler& operator=(RecycleHandler&&) = delete;

    /// \brief fallback for the cached fd; RecycleBin::stop() closes it through io_uring on the normal
    ///        shutdown path, which leaves it at -1 and makes this a no-op
    /// A destructor cannot await, so what is left is a plain ::close(). For a read-only directory fd
    /// that is the right trade-off -- no dirty data to flush, so unlike a written file it will not
    /// block on a network round trip. Reaching this line means the bin died without stop(), which is a
    /// shutdown-order bug in the caller.
    ~RecycleHandler();

    /// \brief move <name>, an entry of <parent_dir_fd>, into <recycle_dir>/<module>/, named after the
    ///        entry plus the UTC second of the delete, and queue it for compression
    /// <parent_dir_fd> is the work_dir this handler was registered with and belongs to the caller: it
    /// is not held between calls, so there is no descriptor of somebody else's directory to close and
    /// no assumption about how long it stays open. Only the module directory is cached, enough for a
    /// delete to cost exactly one renameat -- and that rename finishes before this returns, which is
    /// the point: the caller is never left holding a name a background round might still touch.
    /// Compression and the retention policy happen later, off the critical path. false means the entry
    /// is STILL in <parent_dir_fd>, and the caller decides what to do about it.
    yyasio::Task<bool> delete_path(int parent_dir_fd, const std::string& name);

    const std::string& module_name() const { return _module; }
    int preserve_cnt() const { return _preserve_cnt; }

private:
    friend class RecycleBin;

    RecycleHandler(const std::string& module, int preserve_cnt, RecycleBin* recycle_bin)
        : _module(module)
        , _preserve_cnt(preserve_cnt)
        , _recycle_bin(recycle_bin)
    {}

    /// \brief open the module directory this handler recycles through, once, creating it if missing
    /// Opened lazily rather than in register_handler(): the latter is synchronous and cannot await an
    /// io_uring openat, and a module that registers but never deletes should not hold an fd either.
    /// Only a successful open is cached, so a missing directory is retried on the next delete instead
    /// of poisoning the handler.
    yyasio::Task<bool> ensure_open(yyasio::Scheduler* scheduler, const std::string& recycle_dir);

    /// \brief close the cached module directory fd through io_uring, leaving it at -1
    yyasio::Task<void> close_fds(yyasio::Scheduler* scheduler);

    int module_dir_fd() const { return _module_dir_fd; }

    const std::string _module;
    const int _preserve_cnt;
    RecycleBin* _recycle_bin;
    int _module_dir_fd = -1;
};

class RecycleBin
{
public:
    // how long scan_loop and delete_loop sleep between rounds, and how long the compress
    // worker may idle before checking the queue again even if nobody signalled it
    static constexpr std::chrono::seconds::rep kDefaultIntervalSeconds = 60;
    // how many sequence suffixes one name may burn before the delete is given up on
    static constexpr int kMaxSequence = 100;

    explicit RecycleBin(yyasio::Scheduler* scheduler,
                        const std::string& recycle_dir,
                        std::chrono::seconds::rep interval_seconds = kDefaultIntervalSeconds);

    // a recycle bin owns ring bound events and the identity of its handlers: copying or
    // moving it would either duplicate a waiter or leave a handler pointing into another bin,
    // and nothing needs either
    RecycleBin(const RecycleBin&) = delete;
    RecycleBin& operator=(const RecycleBin&) = delete;
    RecycleBin(RecycleBin&&) = delete;
    RecycleBin& operator=(RecycleBin&&) = delete;

    /// \brief the handler this module should delete through, created on first use
    /// <work_dir> names the directory delete_path's entries live in -- checked against a handler that
    /// is already registered, not opened here -- and <preserve_cnt> is how many compressed items the
    /// module keeps, clamped up from below one because zero would mean "delete everything I recycle".
    /// Registering the same module twice returns the handler already installed rather than quietly
    /// reinstalling it. Handlers live in a node based container of unique_ptr, so the returned pointer
    /// stays valid for the life of the bin.
    RecycleHandler* register_handler(const std::string& module, int preserve_cnt);

    /// \brief start the three background coroutines and return immediately.
    ///        The handles stay in members (detach() only releases the frame, the completion
    ///        flag stays here) so that stop() can wait for the loops to actually leave.
    void run()
    {
        _compress_task = compress_worker();
        _scan_task = scan_loop();
        _delete_task = delete_loop();
        _compress_task.detach();
        _scan_task.detach();
        _delete_task.detach();
        _started = true;
    }

    /// \brief leave the background rounds and close what the handlers hold open; call this on the
    ///        shutdown chain, BEFORE the bin is destroyed
    /// The loops park on TimeoutEvents living in this object, and a woken awaiter writes back into its
    /// event, so a bin destroyed while they are parked gets a write into a freed TimeoutEvent -- the
    /// use-after-free this method exists to prevent, not a politeness. It also closes each handler's
    /// module directory fd through io_uring, so ~RecycleHandler finds nothing left to close. Returns
    /// once every loop has finished: a round in progress completes rather than being interrupted.
    yyasio::Task<void> stop();

private:
    friend class RecycleHandler;

    yyasio::Task<void> compress_worker();
    yyasio::Task<void> scan_loop();
    yyasio::Task<void> delete_loop();

    // takes a non-const handler because the module directory fd is opened lazily and cached on it
    yyasio::Task<bool> move_in(
        RecycleHandler& handler, int parent_dir_fd, const std::string& path);
    yyasio::Task<void> compress_round(std::map<std::string, std::set<std::string>> batch);

    // queue is written only from the ring thread and only between the worker's swaps, so it
    // needs no lock; the swap is what keeps a compress (which awaits) from overlapping with
    // an insert. returns whether the name was newly queued, which is what tells a caller
    // whether a wake would be a spurious round
    bool enqueue(const std::string& module, const std::string& name, bool wake_worker);

    // TimeoutEvent takes one waiter, and the worker is the only one. Calling this while the
    // worker is busy latches the signal (see TimeoutEvent::set), so the next round starts once
    // the loop has finished the current batch instead of waiting out the interval. set() does not
    // run the worker on this stack: the resume comes from the scheduler's wakeup queue.
    void notify_compress_worker()
    {
        _compress_event.set();
    }

    std::string module_dir(const std::string& module) const
    {
        return _dir + "/" + module;
    }

    yyasio::Scheduler* _scheduler;
    const std::string _dir;
    const std::chrono::seconds _interval;
    std::map<std::string, std::set<std::string>> _pending_compress;
    // set by stop() and checked by every loop right after it wakes: an io await cannot be
    // cancelled here, so the loops leave at their next suspension point rather than midway
    bool _stopping = false;
    bool _started = false;
    // kept only to observe is_finished() after detach(); the frames own themselves
    yyasio::Task<void> _compress_task;
    yyasio::Task<void> _scan_task;
    yyasio::Task<void> _delete_task;
    yyasio::TimeoutEvent _compress_event;
    yyasio::TimeoutEvent _scan_timer;
    yyasio::TimeoutEvent _delete_timer;
    std::unordered_map<std::string, std::unique_ptr<RecycleHandler>> _handlers;
};


} // namespace yyraft
