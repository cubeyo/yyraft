#pragma once

#include <cstring>
#include <cstdint>
#include <dirent.h>
#include <filesystem>
#include <iomanip>
#include <limits>
#include <map>
#include <tuple>
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <iostream>
#include <climits>
#include <sstream>
#include <random>
#include <string>
#include <string_view>

#include "io.h"
#include "message.h"
#include "yyasio.h"

namespace yyraft
{

namespace tool
{

template<typename T>
const T& random_choice(const std::vector<T>& vec) {
    if (vec.empty())
    {
        throw std::out_of_range("empty vector");
    }

    static std::mt19937 rng{std::random_device{}()};
    std::uniform_int_distribution<size_t> dist(0, vec.size() - 1);
    return vec.at(dist(rng));
}

/// \brief the digest that identifies <tx>: sha256 over its packed form
/// Every received transaction goes through here (the receive path checks the id it was
/// advertised with against the bytes that arrived), so this used to be the largest single
/// allocation source in the process: a fresh std::ostringstream per call, which owns the
/// buffer it grows and then copies out. A transaction is bounded by MAX_TRANSACTION_SIZE,
/// so it packs onto the stack and the digest is taken over a view of that.
inline message::TransactionIdType get_tx_id(const message::Transaction& tx)
{
    char packed[message::MAX_TRANSACTION_SIZE];
    message::BufferWriter sink(packed, sizeof(packed));
    std::ostream out(&sink);
    message::pack(out, tx);

    if (out.good())
        return encryption::sha256(std::string_view(packed, sink.size()));

    // only a transaction past the size bound can get here, which the builder refuses to
    // create and the unpacker refuses to read. the slow path stays as the answer rather
    // than hashing a truncated prefix, so a tx that somehow exceeds the bound still gets
    // the digest of what it really is
    std::ostringstream oss;
    message::pack(oss, tx);
    return encryption::sha256(oss.str());
}

/// \brief name a yyasio::ErrorCode, the code run_in_thread reports for the hand-off itself
///        it is not an errno, so strerror() would print something unrelated to what happened
inline const char* yyasio_error_name(yyasio::ErrorCode code)
{
    switch (code)
    {
    case yyasio::YYASIO_OK:
        return "ok";
    case yyasio::YYASIO_INIT_ERROR:
        return "scheduler init error";
    case yyasio::YYASIO_SUBMIT_ERROR:
        return "submit error";
    case yyasio::YYASIO_SCHEDULER_STOPPED:
        return "scheduler stopped";
    case yyasio::YYASIO_CHILD_EXCEPT:
        return "worker threw";
    }
    return "unknown scheduler error";
}

template  <size_t N>
inline static std::string hexlify(const std::array<uint8_t, N>& bytes)
{
    std::ostringstream os;
    os << std::hex << std::setfill('0');
    for (unsigned char c : bytes)
    {
        os << std::setw(2) << static_cast<int>(c);
    }
    return os.str();
}

// This is a ring block buffer backed by a fd
// the fd can either be a socket or a regular file, and which one it is gets decided
// by fstat in the constructor (anything else is rejected). For a regular file the
// reader advances <_back_offset> itself, because io_uring always takes an explicit
// offset and never touches the file position.
// Users read from <head>. When the buffered data does not cover the request, it
// calls io::read_some to append more to <tail>, one segment at a time: at most
// <SegLength> bytes, cut down to what is left before the end of the ring, and it
// stops early once the bytes fetched cover what the caller waits for, so a short
// request is never held up behind an unfinished segment.
// The back_fd SHOULD be non-blocking (O_NONBLOCK / SOCK_NONBLOCK): on such an fd an
// io_uring read is parked on the fd's poll wait queue, which costs no thread and can
// still be woken by cancel_fd. A blocking fd is instead punted to an io-wq kernel
// worker, and cancellation cannot pull a request back from there, so tearing a
// connection down would hang waiting for the peer to speak or close.
template<uint64_t SegLength, uint64_t SegCount>
struct RingStreamBuffer
{
    static_assert(SegLength <= UINT_MAX / SegCount, "RingStreamBuffer size overflow");
    static_assert(SegCount >= 2, "RingStreamBuffer size too small");

public:
    explicit RingStreamBuffer(
        yyasio::Scheduler* scheduler, int back_fd, uint64_t back_offset = 0)
        : _scheduler(scheduler)
        , _back_fd(back_fd)
        , _back_offset(back_offset)
        , _mutex(scheduler)
    {
        struct stat stat_buf;
        int ret = ::fstat(_back_fd, &stat_buf);
        if (ret == -1)
        {
            std::cerr << "fstat failed: " << strerror(errno) << std::endl;
            std::terminate();
        }
        if (S_ISREG(stat_buf.st_mode))
        {
            _is_regular_file = true;
        }
        else if(S_ISSOCK(stat_buf.st_mode))
        {
            _is_regular_file = false;
            if (back_offset != 0)
            {
                std::cerr << "RingBlkBuffer: back_offset must be 0 for socket" << std::endl;
                std::terminate();
            }
        }
        else
        {
            std::cerr << "RingBlkBuffer: unsupported back_fd type: " << stat_buf.st_mode << std::endl;
            std::terminate();
        }
    }

    RingStreamBuffer(const RingStreamBuffer& other) = delete;
    RingStreamBuffer& operator=(const RingStreamBuffer& other) = delete;
    RingStreamBuffer(RingStreamBuffer&& other) = delete;
    RingStreamBuffer& operator=(RingStreamBuffer&& other) = delete;

    /// \brief read at most <length> bytes from the buffer into <buf>, returning how many came back,
    ///        which is <length> unless the source ended first
    /// Concurrent calls are serialized by _mutex, but everything still has to stay on the ring thread:
    /// yyasio::Mutex hands a released lock to the next waiter through the scheduler's wakeup queue,
    /// so unlock() returns before that waiter runs and the waiter resumes on the loop thread at the end
    /// of the current batch. <error>, when given, says why a short read stopped: 0 at the end of the
    /// file or after a remote shutdown, negative for an unrecoverable error, meaningless when
    /// <length> bytes came back.
    yyasio::Task<size_t> read(char* buf, size_t length, int* error)
    {
        auto _ = co_await _mutex.lock_guard();
        char* origin_buf = buf;
        if (error)
            *error = 0;

        size_t bytes_copied = read_buf(buf, length);
        assert(bytes_copied <= length);
        length -= bytes_copied;
        buf += bytes_copied;
        if (length == 0)
            co_return buf - origin_buf;

        while (true)
        {
            auto [last_ret, bytes_fetched] = co_await fetch_chunk(length);

            if (bytes_fetched > 0)
            {
                bytes_copied = read_buf(buf, length);
                assert (bytes_copied <= length);
                length -= bytes_copied;
                buf += bytes_copied;
            }

            if (last_ret <= 0)
            {
                if (error)
                    *error = last_ret;
                break;
            }

            if (length == 0)
            {
                break;
            }
        }
        co_return buf - origin_buf;
    }

    std::uint64_t offset() const
    {
        uint64_t buffered = _head <= _tail ?
            _tail - _head :
            SegLength * SegCount - _head + _tail;
        return _back_offset - buffered;
    }

private:
    /// \brief fetch one chunk, returning as soon as <waiting_bytes> have accumulated even when the
    ///        chunk stayed unfinished, so the caller is never blocked on data it did not ask for.
    ///        The answer is the last read's result -- 0 at end of file or a closed peer, negative
    ///        for an unrecoverable error, otherwise the bytes that read took -- plus the total
    ///        fetched by successful reads.
    yyasio::Task<std::tuple<int, size_t>> fetch_chunk(size_t waiting_bytes)
    {
        // When this function is called, the caller has drained all data in the buf,
        // so don't worry tail catching up head
        assert (_head == _tail);
        ssize_t bytes_to_read = std::min(SegLength, SegLength * SegCount - _tail);

        // _head == _tail can only ever mean "empty", so a fetch must never let _tail
        // wrap all the way back onto _head: the bytes just pulled in would then look
        // like an empty buffer, be skipped by read_buf and get overwritten by the next
        // fetch. that is only possible when a single segment spans the whole ring, i.e.
        // _head == _tail == 0 and SegLength == SegLength * SegCount, so leave one byte
        // of the ring unused in exactly that case.
        if (_head == 0 && bytes_to_read + _tail == SegLength * SegCount)
        {
            bytes_to_read -= 1;
        }

        assert (bytes_to_read > 0);

        size_t tot_read = 0;
        while (true)
        {
            // read_some, not read_exact: the point of a segment fetch is to hand back what arrived,
            // and a segment that comes back short is a normal state rather than a failure
            const Result<std::size_t> read = co_await io::read_some(
                _scheduler, _back_fd, _ring_buf + _tail, bytes_to_read, _back_offset);

            if (!read.ok())
            {
                co_return {read.err(), tot_read};
            }

            if (*read == 0)
            {
                co_return {0, tot_read};
            }

            const std::size_t ret = *read;
            tot_read += ret;
            _tail += ret;
            if (_tail == SegLength * SegCount)
                _tail = 0;
            bytes_to_read -= ret;
            if (_is_regular_file)
            {
                _back_offset += ret;
            }

            if (bytes_to_read == 0 || tot_read >= waiting_bytes)
                co_return {static_cast<int>(ret), tot_read};
        }
    }

    void move_forward(size_t bytes)
    {
        _head += bytes;
        if (_head >= SegLength * SegCount)
        {
            _head -= SegLength * SegCount;
        }
    }

    // copy as much bytes to buf
    // return bytes copied
    size_t read_buf(char* buf, size_t length)
    {
        if (_head <= _tail)
        {
            size_t copy_bytes = std::min(length, _tail - _head);
            std::memcpy(buf, _ring_buf + _head, copy_bytes);
            move_forward(copy_bytes);
            return copy_bytes;
        }

        size_t copy_bytes = std::min(length, SegLength * SegCount - _head);
        std::memcpy(buf, _ring_buf + _head, copy_bytes);
        move_forward(copy_bytes);

        length -= copy_bytes;
        buf += copy_bytes;

        if (length == 0)
        {
            return copy_bytes;
        }

        assert (_head <= _tail);
        size_t copy_bytes2 = std::min(length, _tail - _head);
        std::memcpy(buf, _ring_buf + _head, copy_bytes2);
        move_forward(copy_bytes2);
        return copy_bytes + copy_bytes2;
    }

    yyasio::Scheduler* _scheduler;
    int _back_fd;
    bool _is_regular_file;
    uint64_t _back_offset; // only used for file-type fd

    yyasio::Mutex _mutex;
    uint64_t _head = 0; // points to the first byte with valid data
    uint64_t _tail = 0; // points to the first byte with empty data
    uint8_t _ring_buf[SegLength * SegCount];
};

/// \brief read back what save_file_with_header_and_crc wrote, checking the header before trusting a
///        single byte of the body. <data> is written only on Success; a refusal says whether the
///        name was missing, the header contradicted itself, or a read failed, carrying the kernel's
///        errno beside the code whenever a syscall produced one
yyasio::Task<Result<void>> load_file_with_header_and_crc(
    yyasio::Scheduler* scheduler, int dirfd, const std::string& file,
    std::uint32_t magic, std::string* data);

/// \brief write <data> under <dirfd> as such a file, publishing it by rename
yyasio::Task<bool> save_file_with_header_and_crc(
    yyasio::Scheduler* scheduler, int dirfd, const std::string& file,
    std::uint32_t magic, const std::string& data);

/// \brief checksum the whole content of an already open regular file, reading it in chunks.
///        <res_crc32> is written only when the read succeeds; the answer is the number of bytes
///        read or the negative errno of the first failed read, and since reaching the end counts as
///        success, a caller that cares about the length has to compare what comes back with the
///        size it expects
yyasio::Task<ssize_t> get_file_crc32(
    yyasio::Scheduler* scheduler, int file_fd, std::uint32_t* res_crc32);

// collect entries under dir, as paths relative to dir separated by '/', e.g.
// dir "./a/b/c" holding d.txt and e/f.abc yields ["d.txt", "e/f.abc"].
// max_depth limits how many directory levels are traversed: -1 means unlimited
// (the whole tree), 0 lists only the entries directly under dir, 1 also descends
// one level into subdirectories, and so on.
// directory_only picks which entry kind is kept: true yields directories only,
// false (the default) yields regular files only.
inline std::vector<std::string> get_file_list(const std::string& dir, int max_depth = -1, bool directory_only = false)
{
    std::vector<std::string> files;
    const std::filesystem::path base(dir);
    std::error_code ec;
    std::filesystem::recursive_directory_iterator it(
        base, std::filesystem::directory_options::skip_permission_denied, ec);
    const std::filesystem::recursive_directory_iterator end;
    // a non-empty ec means dir is missing or unreadable, so there is nothing to list
    if (ec)
    {
        return files;
    }
    for (; it != end; it.increment(ec))
    {
        if (ec)
        {
            break;
        }
        // entries at depth() == max_depth are still collected, but disable
        // recursion so their subdirectories are never opened; max_depth < 0 is
        // the unlimited case and must never disable anything
        if (max_depth >= 0 && it.depth() >= max_depth)
        {
            it.disable_recursion_pending();
        }
        // exactly one kind per call: a caller that asked for files must not also get
        // the directories, which would land in the inventory as zero sized entries
        // because get_file_desc does not treat them as content
        const bool wanted = directory_only ? it->is_directory(ec) : it->is_regular_file(ec);
        if (wanted)
        {
            std::error_code relative_ec;
            files.push_back(std::filesystem::relative(it->path(), base, relative_ec).generic_string());
        }
    }
    // iteration order is unspecified, sort so the list is stable across calls
    std::sort(files.begin(), files.end());
    return files;
}

inline yyasio::Task<std::vector<std::string>> get_file_list_async(yyasio::Scheduler* scheduler, const std::string& dir, int* ec, int max_depth = -1, bool directory_only = false)
{
    auto [ret, file_list] = co_await yyasio::run_in_thread<std::vector<std::string>>(
        scheduler, [&dir, max_depth, directory_only]() -> std::vector<std::string> {
        return get_file_list(dir, max_depth, directory_only);
    });
    // ret is the hand-off code rather than an errno, and the callers of this ec print it with
    // strerror(): a worker that never ran is reported as ECANCELED, what the code used to carry
    *ec = (ret != yyasio::YYASIO_OK) ? ECANCELED : 0;
    co_return std::move(file_list);
}

// The same listing for a caller that only holds a descriptor, as a plain call: one directory, no
// recursion, regular files only, names sorted -- what readdir() hands back here is the whole list.
//
// The listing runs on a descriptor of its own, opened from <dirfd> rather than dup'd from it:
// fdopendir() takes ownership of the descriptor it is handed, so closedir() would otherwise close
// the caller's, and dup() alone would not be enough -- the copy shares the file offset with the
// original, so a second listing through the same <dirfd> would start where the first one stopped
// and come back empty.
//
// A failure lists nothing, the same way the path version above does.
inline std::vector<std::string> get_file_list(int dirfd)
{
    std::vector<std::string> names;

    const int list_fd = ::openat(dirfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (list_fd < 0)
    {
        return names;
    }

    DIR* dir = ::fdopendir(list_fd);
    if (dir == nullptr)
    {
        ::close(list_fd);
        return names;
    }

    while (true)
    {
        struct dirent* entry = ::readdir(dir);
        if (entry == nullptr)
        {
            break;
        }

        if (std::strcmp(entry->d_name, ".") == 0 || std::strcmp(entry->d_name, "..") == 0)
        {
            continue;
        }

        // not every filesystem fills d_type in, so an unknown entry is asked about explicitly:
        // a directory handed back here would later be opened as a file
        if (entry->d_type == DT_UNKNOWN)
        {
            struct stat st {};
            if (::fstatat(list_fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
            {
                continue;
            }
            if (!S_ISREG(st.st_mode))
            {
                continue;
            }
        }
        else if (entry->d_type != DT_REG)
        {
            continue;
        }

        names.emplace_back(entry->d_name);
    }
    ::closedir(dir);

    std::sort(names.begin(), names.end());
    return names;
}

// The same listing for a caller that only holds a descriptor: a segment keeps the directory it lives
// in and no path, and reading that directory through the descriptor is what keeps this working after
// the name is gone. Names come back relative to <dirfd>, separated by '/' as in the path version
// above -- "c.txt", "sub/d.txt" -- and sorted, so two calls return the same order.
//
// <max_depth> counts the way it does above: -1 (the default) walks the whole tree, 0 lists only the
// entries directly inside <dirfd>, 1 also descends one level, and so on. A subdirectory is opened
// only when the entries inside it are still within the limit, so the limit costs no IO below it.
//
// <directory_only> picks which kinds are kept: true yields directories only, while false -- unlike
// the path version, where it means regular files only -- yields both, files and directories, because
// a caller that holds a descriptor is usually describing a directory it owns whole. An entry that is
// neither a regular file nor a directory (a symlink, a socket) is left out either way.
//
// <ec> is the first error the listing hit -- the errno of the readdir sequence or of a directory that
// could not be opened, or ECANCELED when run_in_thread never started the worker at all (the hand-off
// code it reports is a yyasio::ErrorCode, not an errno, so it is translated rather than passed through).
// A subdirectory that cannot be read costs its own contents and nothing else, the way
// skip_permission_denied behaves in the path version. Unlike that version, an empty result with
// ec == 0 means an empty directory, which is a state callers have to tell apart.
inline yyasio::Task<std::vector<std::string>> get_file_list_by_fd_async(
    yyasio::Scheduler* scheduler, int dirfd, int* ec, int max_depth = -1,
    bool directory_only = false)
{
    auto [thread_ret, result] = co_await yyasio::run_in_thread<std::pair<int, std::vector<std::string>>>(
        scheduler, [dirfd, max_depth, directory_only]() -> std::pair<int, std::vector<std::string>> {
        std::vector<std::string> names;

        // one entry per directory still to be read: the descriptor to read it through, the prefix
        // its entries get, and the depth those entries sit at -- 0 for what is directly inside
        // <dirfd>, 1 for one level down, and so on
        struct Pending
        {
            int fd;
            std::string prefix;
            int depth;
        };

        // a descriptor of its own, opened from <dirfd> instead of dup'd: fdopendir() takes ownership
        // of the descriptor it is handed, so closedir() would otherwise close the caller's
        const int root_fd = ::openat(dirfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (root_fd < 0)
        {
            return { errno, std::move(names) };
        }

        // an explicit stack rather than recursion, so a deep tree cannot run the worker out of call
        // frames. errno is only meaningful right after a call reported failure, so the first error
        // seen is kept and a later success never clears it
        std::vector<Pending> stack;
        stack.push_back(Pending { root_fd, std::string(), 0 });
        int err = 0;

        while (!stack.empty())
        {
            const Pending pending = std::move(stack.back());
            stack.pop_back();

            DIR* dir = ::fdopendir(pending.fd);
            if (dir == nullptr)
            {
                if (err == 0)
                {
                    err = errno;
                }
                ::close(pending.fd);
                continue;
            }

            // the descriptor readdir() runs on, for the entries d_type left open
            const int list_fd = ::dirfd(dir);

            while (true)
            {
                // cleared before each call: anything the loop body leaves behind would otherwise
                // look like a failure of the readdir sequence
                errno = 0;
                struct dirent* entry = ::readdir(dir);
                if (entry == nullptr)
                {
                    // 0 at the end of the directory, the errno of the sequence otherwise
                    if (err == 0)
                    {
                        err = errno;
                    }
                    break;
                }

                const std::string name(entry->d_name);
                if (name == "." || name == "..")
                {
                    continue;
                }

                // not every filesystem fills d_type in, so an unknown entry is asked about
                // explicitly: the filter below has to know which kind it is, and the answer is
                // never taken from the entry's target -- a symlink is neither kind here
                bool is_dir = entry->d_type == DT_DIR;
                bool is_regular = entry->d_type == DT_REG;
                if (entry->d_type == DT_UNKNOWN)
                {
                    struct stat st {};
                    if (::fstatat(list_fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
                    {
                        continue;
                    }
                    is_dir = S_ISDIR(st.st_mode);
                    is_regular = S_ISREG(st.st_mode);
                }
                if (!is_dir && !is_regular)
                {
                    continue;
                }

                if (is_dir || !directory_only)
                {
                    names.push_back(pending.prefix + name);
                }

                // entered only when the caller wants what is inside it and the limit still allows
                // it: this directory's entries sit at pending.depth, so a subdirectory's entries
                // would sit one level deeper
                if (is_dir && (max_depth < 0 || pending.depth < max_depth))
                {
                    const int sub_fd =
                        ::openat(list_fd, entry->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                    if (sub_fd < 0)
                    {
                        // one unreadable subdirectory costs its own contents and nothing else
                        if (err == 0)
                        {
                            err = errno;
                        }
                        continue;
                    }
                    stack.push_back(
                        Pending { sub_fd, pending.prefix + name + "/", pending.depth + 1 });
                }
            }
            ::closedir(dir);
        }

        std::sort(names.begin(), names.end());
        return { err, std::move(names) };
    });

    // a worker that never ran is what run_in_thread reports, as a yyasio::ErrorCode: it becomes
    // ECANCELED here so that <ec> stays one errno channel for the caller to print and to put in a
    // Result. otherwise the listing's own errno
    *ec = (thread_ret != yyasio::YYASIO_OK) ? ECANCELED : result.first;
    co_return std::move(result.second);
}

// the path a descriptor names, through the /proc/self/fd symlink, for the few calls that only take
// one. <res> is written only on success; on failure errno is whatever readlink() set, so a caller
// reporting the refusal can say what the kernel said
inline bool fd_to_path(int fd, std::string* res)
{
    const std::string link = "/proc/self/fd/" + std::to_string(fd);
    char resolved[PATH_MAX] = {};
    const ssize_t len = ::readlink(link.c_str(), resolved, sizeof(resolved) - 1);
    if (len < 0)
    {
        return false;
    }
    *res = std::string(resolved, static_cast<std::size_t>(len));
    return true;
}

struct CleanupGuard
{
public:
    CleanupGuard(yyasio::Scheduler* scheduler)
        : _scheduler(scheduler) {}

    CleanupGuard(const CleanupGuard& other) = delete;
    CleanupGuard& operator=(const CleanupGuard& other) = delete;
    CleanupGuard(CleanupGuard&& other) = delete;
    CleanupGuard& operator=(CleanupGuard&& other) = delete;

    void add_fd_to_close(int fd) { _fd_to_close.push_back(fd); }
    void add_fds_to_close(const std::vector<int>& fds) { _fd_to_close.insert(_fd_to_close.end(), fds.begin(), fds.end()); }
    void add_dir_to_remove(const std::string& dir) { _dir_to_remove.push_back(dir); }
    void add_dir_to_remove_at(int parent_fd, const std::string& name) { _dir_to_removeat.push_back(std::make_tuple(parent_fd, name)); }
    [[nodiscard]] yyasio::Task<void> cleanup()
    {
        // members are read here, above the first suspension point
        yyasio::Scheduler* scheduler = _scheduler;

        std::vector<std::string> dirs_to_remove;
        dirs_to_remove.swap(_dir_to_remove);
        for (const auto& dir : dirs_to_remove)
        {
            // two separate silences to break: the worker's own error, and run_in_thread
            // failing to even start the worker (a code other than YYASIO_OK, e.g. the scheduler
            // is being stopped), which would otherwise look exactly like a successful removal
            auto [ret, err] = co_await yyasio::run_in_thread<int>(scheduler, [&dir]() -> int {
                std::error_code ec;
                assert (dir != "/");
                std::filesystem::remove_all(dir, ec);
                // no error also covers "the directory was not there", which is what a
                // successful publish leaves behind: the name has been renamed away, so this
                // removal is expected to delete nothing and must stay quiet
                return ec.value();
            });
            if (ret != yyasio::YYASIO_OK)
            {
                std::cerr << "CleanupGuard: remove " << dir
                          << " did not run: " << yyasio_error_name(ret) << std::endl;
            }
            else if (err != 0)
            {
                std::cerr << "CleanupGuard: remove " << dir
                          << " failed: " << strerror(err) << std::endl;
            }
        }

        std::vector<std::tuple<int, std::string>> dirs_to_removeat;
        dirs_to_removeat.swap(_dir_to_removeat);
        for (const auto& [parent_fd, name] : dirs_to_removeat)
        {
            // a path is needed here and no descriptor-relative removal recurses, so the directory
            // the caller handed over is turned back into one: /proc/self/fd/<fd> is a symlink to
            // exactly the directory that descriptor names, and <name> is the entry inside it
            auto [ret, err] = co_await yyasio::run_in_thread<int>(scheduler, [&parent_fd, &name]() -> int {
                std::string parent_path;
                if (!fd_to_path(parent_fd, &parent_path))
                {
                    return errno;
                }
                const std::string dir = parent_path + "/" + name;

                // two checks before the removal, because remove_all() is happy to be told about
                // nothing: an entry that is not there, or is not a directory, means this guard
                // and the tree on disk no longer agree -- a name that was replaced, a directory
                // that already went away, a descriptor whose number now belongs to something else
                struct stat st = {};
                if (::stat(dir.c_str(), &st) != 0)
                {
                    return errno;
                }
                if (!S_ISDIR(st.st_mode))
                {
                    return ENOTDIR;
                }
                // the root is never one of ours, and remove_all() would take the whole filesystem.
                // normalising is what catches ".." spelled past the root -- a string comparison
                // against "/" would let "//.." through
                if (std::filesystem::path(dir).lexically_normal() == "/")
                {
                    return EINVAL;
                }

                std::error_code ec;
                std::filesystem::remove_all(dir, ec);
                return ec.value();
            });
            if (ret != yyasio::YYASIO_OK)
            {
                std::cerr << "CleanupGuard: remove " << name << " in fd " << parent_fd
                          << " did not run: " << yyasio_error_name(ret) << std::endl;
            }
            else if (err != 0)
            {
                std::cerr << "CleanupGuard: remove " << name << " in fd " << parent_fd
                          << " failed: " << strerror(err) << std::endl;
            }
        }

        std::vector<int> fds_to_close;
        fds_to_close.swap(_fd_to_close);

        for (const int fd : fds_to_close)
        {
            const Result<void> closed = co_await io::close(scheduler, fd);
            if (!closed.ok())
            {
                // nothing to retry here: close(2) releases the descriptor whether or not it
                // reports an error, so re-closing the same number would instead free whatever
                // reused it. two causes are worth telling apart in the message: a delayed
                // write error resurfacing on the close of a network filesystem, and -EBADF,
                // which means this fd got closed twice, that is a bug in its owner
                std::cerr << "CleanupGuard: close fd " << fd
                          << " failed: " << strerror(-closed.err()) << std::endl;
            }
        }
    }

    yyasio::Scheduler* _scheduler;
    std::vector<std::string> _dir_to_remove;
    std::vector<std::tuple<int, std::string>> _dir_to_removeat;
    std::vector<int> _fd_to_close;
};

[[nodiscard]] inline yyasio::Task<void> close_fds(yyasio::Scheduler* scheduler, std::vector<int>& fds)
{
    for (const int fd : fds)
    {
        co_await io::close(scheduler, fd);
    }
    fds.clear();
}

/// \brief whether <name> is one that stays below the directory it is looked up in
/// Every component has to be non-empty and neither "." nor "..": those are the three ways a relative
/// name stops being about one place below the directory it is resolved against. A name that comes off
/// the wire may only pick a place inside the tree it is looked up in, and this is the one place that
/// decides it -- what the caller does with the name itself is its own business. The name does not have
/// to point at something that exists; an empty one is not safe, since it names nothing.
inline bool is_safe_name(const std::string& name)
{
    if (name.empty())
        return false;

    std::string_view rest(name);
    while (true)
    {
        const std::size_t slash = rest.find('/');
        const std::string_view component =
            slash == std::string_view::npos ? rest : rest.substr(0, slash);
        if (component.empty() || component == "." || component == "..")
            return false;
        if (slash == std::string_view::npos)
            return true;
        rest = rest.substr(slash + 1);
    }
}

// format a file or directory name that carries an index as its suffix: <prefix><index>, with the
// index always padded to the same width. The width is part of the name, so the names sort in index
// order and "segment_5" is never read as the same entry as "segment_00000000000000000005".
struct FileNameFormatter
{
public:
    constexpr static std::size_t kIndexDigitCount = 20;

    explicit FileNameFormatter(const std::string& prefix)
        : prefix(prefix) {}

    /// <index> zero-padded to the width every name carries
    static std::string padded_index(std::uint64_t index)
    {
        const std::string digits = std::to_string(index);
        return std::string(kIndexDigitCount - digits.size(), '0') + digits;
    }

    /// the name <index> is stored under
    std::string name(std::uint64_t index) const
    {
        return prefix + padded_index(index);
    }

    /// whether <name> is one this formatter writes, and the index it carries when it is
    bool is_valid_name(const std::string& name, std::uint64_t *index) const
    {
        if (name.size() != prefix.size() + kIndexDigitCount)
        {
            return false;
        }

        if (name.compare(0, prefix.size(), prefix) != 0)
        {
            return false;
        }

        std::uint64_t parsed = 0;
        const std::uint64_t kMaxIndex = std::numeric_limits<std::uint64_t>::max();

        for (std::size_t pos = prefix.size(); pos < name.size(); ++pos)
        {
            const char ch = name[pos];
            if (ch < '0' || ch > '9')
            {
                return false;
            }

            const std::uint64_t digit = static_cast<std::uint64_t>(ch - '0');
            if (parsed > (kMaxIndex - digit) / 10)
            {
                return false;
            }

            parsed = parsed * 10 + digit;
        }

        if (index != nullptr)
        {
            *index = parsed;
        }

        return true;
    }
private:
    std::string prefix;
};

inline std::string tx_to_str(const message::Transaction& tx)
{
    std::ostringstream os;
    os << "{IDX:" << tx.index;
    os << ",ID:" << hexlify(get_tx_id(tx));

    for (const auto& op : tx.operations)
    {
        if (const auto* raft_op = std::get_if<message::RaftOp>(&op))
        {
            const auto& inner = raft_op->op;
            if (const auto* add = std::get_if<message::AddWitness>(&inner))
            {
                os << ",[Add:" << hexlify(add->pubkeys[0]) << ',' << hexlify(add->pubkeys[1]) << ']';
            }
            else if (const auto* remove = std::get_if<message::RemoveWitness>(&inner))
            {
                os << ",[Remove:" << hexlify(remove->pubkeys[0]) << ',' << hexlify(remove->pubkeys[1]) << ']';
            }
            else if (const auto* elect = std::get_if<message::ElectLeader>(&inner))
            {
                os << ",[Elect:" << hexlify(elect->pubkey) << ']';
            }
        }
        else if (const auto* user_op = std::get_if<message::UserOp>(&op))
        {
            os << ",[User:N=" << user_op->nonce
               << ",E=" << user_op->expire_index
               << ",L=" << user_op->encoded.size() << ']';
        }
    }

    os << '}';
    return os.str();
}
/// \brief open <components...> under <parent_dir_fd>, creating the missing directories on the way
///
/// The walk keeps one directory descriptor per component, so no full path is ever assembled and a
/// component is always resolved against the directory above it. A component that does not exist is
/// created when <create_if_not_exist> is set -- only mkdirat is gated by it: the last component is
/// made when <open_flags> asks for a directory, while a file is created by O_CREAT in <open_flags>
/// whether this is set or not. The directories above the last one are always opened
/// O_DIRECTORY | O_RDONLY.
///
/// Every descriptor the walk opened is returned, in component order: result[i] is what components[i]
/// names, a directory for all but the last and whatever <open_flags> asked for in the last one. All
/// of them belong to the caller and all of them have to be closed by it. <parent_dir_fd> is not
/// among them: it is only read through here, never closed and never handed back.
///
/// A failure closes everything this call opened before returning, and answers with the refusal that
/// stopped the walk; a refusal this call did not reach on its own -- io::open or io::make_dir saying
/// no -- is passed on with the code and errno it came with, so the caller reads the same answer the
/// syscall gave. Nothing is handed out in that case, so a caller that got an error owns no descriptor
/// it would have to go looking for.
inline yyasio::Task<Result<std::vector<int>>> open_path(
    yyasio::Scheduler* scheduler,
    int parent_dir_fd,
    const std::vector<std::string>& components,
    bool create_if_not_exist = true,
    int open_flags = O_DIRECTORY | O_RDONLY)
{
    constexpr mode_t kCreatedDirMode = 0755;
    // only consulted when <open_flags> creates the last component
    constexpr mode_t kCreatedFileMode = 0644;

    std::vector<int> opened;
    int dir_fd = parent_dir_fd;

    for (std::size_t i = 0; i < components.size(); i++)
    {
        const bool is_last = (i + 1 == components.size());
        const int flags = is_last ? open_flags : (O_DIRECTORY | O_RDONLY);
        const bool create_as_dir = create_if_not_exist && (flags & O_DIRECTORY) != 0;

        Result<int> fd = co_await io::open(
            scheduler, dir_fd, components[i], flags, kCreatedFileMode);
        if (!fd.ok() && fd.code() == ErrCode::NotFound && create_as_dir)
        {
            const Result<void> made = co_await io::make_dir(
                scheduler, dir_fd, components[i], kCreatedDirMode);
            // a lost race is not a failure: somebody else created the directory this call wanted,
            // and the reopen below is the one that decides whether it is usable
            if (!made.ok() && made.code() != ErrCode::AlreadyExist)
            {
                // read before the cleanup: close_opened() suspends, and the refusal has to
                // survive it
                const ErrCode code = made.code();
                const int failed = made.err();
                co_await close_fds(scheduler, opened);
                co_return {code, failed};
            }
            fd = co_await io::open(
                scheduler, dir_fd, components[i], flags, kCreatedFileMode);
        }
        if (!fd.ok())
        {
            const ErrCode code = fd.code();
            const int failed = fd.err();
            co_await close_fds(scheduler, opened);
            co_return {code, failed};
        }

        dir_fd = *fd;
        opened.push_back(dir_fd);
    }

    co_return std::move(opened);
}

template<typename T>
class PinScoped
{
public:
    explicit PinScoped(T* obj)
        : _obj(obj)
    {
        _obj->pin();
    }

    ~PinScoped() { _obj->unpin(); }

    PinScoped(const PinScoped&) = delete;
    PinScoped& operator=(const PinScoped&) = delete;

private:
    T* _obj;
};


// Tracks which byte ranges of a file have arrived, for the receiving side of a remote
// file copy: chunks may land out of order or be re-sent after a retry, so on_received()
// records the half-open range [start, end) and merges it with whatever it touches. The
// received ranges are kept disjoint, so is_complete() only has to look at one entry.
class RangeRecord
{
public:
    RangeRecord(std::uint64_t size)
        : _size(size) {}

    // [start, end) is the half-open range that just arrived. <end> is clamped to the file
    // size first: a sender that pads its last chunk to a fixed block size describes bytes
    // past the file, which does not make the bytes it did send inside [0, _size) any less
    // received. What is left when start >= end is everything worth ignoring -- an empty or
    // reversed range, and a range that starts past the end of the file. Repeating a range is
    // not ignored, it is absorbed: the merge below keeps the recorded ranges disjoint and
    // non adjacent, which is what lets is_complete() look at a single entry.
    void on_received(std::uint64_t start, std::uint64_t end)
    {
        end = std::min(end, _size);

        if (start >= end)
            return;

        // a recorded range has to be merged in when it overlaps or merely touches the new
        // one, so the walk starts at the range whose end can still reach start
        auto iter = _ranges.upper_bound(start);
        if (iter != _ranges.begin() && std::prev(iter)->second >= start)
            --iter;

        std::uint64_t merged_start = start;
        std::uint64_t merged_end = end;
        while (iter != _ranges.end() && iter->first <= end)
        {
            merged_start = std::min(merged_start, iter->first);
            merged_end = std::max(merged_end, iter->second);
            iter = _ranges.erase(iter);
        }
        _ranges[merged_start] = merged_end;
    }

    bool is_complete() const
    {
        if (_size == 0)
            return true;        // an empty file holds nothing to receive
        // >= rather than == because <end> is clamped, so the last recorded range always
        // ends exactly at _size: no range can ever be written past it
        return _ranges.size() == 1
            && _ranges.begin()->first == 0
            && _ranges.begin()->second >= _size;
    }

private:
    std::uint64_t _size;
    // start -> end (half-open), disjoint and non adjacent, ordered by start
    std::map<std::uint64_t, std::uint64_t> _ranges;
};

} // namespace tool

} // namespace yyraft
