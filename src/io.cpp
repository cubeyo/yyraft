#include "io.h"

#include <cerrno>

namespace yyraft
{
namespace io
{

namespace
{

// The errnos a caller branches on, and nothing else: everything outside this list is a refusal
// the caller can only report, so it stays IOError with the errno beside it. Adding a case here is
// a promise that some caller acts on it, which is why the list is this short.
ErrCode classify(int err)
{
    switch (-err)
    {
    case ENOENT:
        return ErrCode::NotFound;
    case EEXIST:
        return ErrCode::AlreadyExist;
    default:
        return ErrCode::IOError;
    }
}

} // namespace

// The name-level calls below do not repeat anything on EINTR: they go through io_uring, where the
// request is queued and the kernel completes it, so a signal cannot leave one half done the way it
// can with a blocking open(2).

yyasio::Task<Result<int>> open(
    yyasio::Scheduler* scheduler, int dir_fd, std::string path, int flags, mode_t mode)
{
    // path is a parameter, so it lives in this frame: the SQE only carries its address
    const int ret = co_await yyasio::openat(scheduler, dir_fd, path.c_str(), flags, mode);
    if (ret < 0)
        co_return Result<int>(classify(ret), ret);
    co_return Result<int>(ret);
}

yyasio::Task<Result<void>> close(yyasio::Scheduler* scheduler, int fd)
{
    const int ret = co_await yyasio::close(scheduler, fd);
    if (ret < 0)
        co_return Result<void>(ErrCode::IOError, ret);
    co_return Result<void>();
}

yyasio::Task<Result<void>> rename(yyasio::Scheduler* scheduler, int old_dir_fd,
    std::string from, int new_dir_fd, std::string to, unsigned flags)
{
    const int ret = co_await yyasio::renameat(
        scheduler, old_dir_fd, from.c_str(), new_dir_fd, to.c_str(), flags);
    if (ret < 0)
        co_return Result<void>(classify(ret), ret);
    co_return Result<void>();
}

yyasio::Task<Result<void>> unlink(
    yyasio::Scheduler* scheduler, int dir_fd, std::string path, int flags)
{
    const int ret = co_await yyasio::unlinkat(scheduler, dir_fd, path.c_str(), flags);
    if (ret < 0)
        co_return Result<void>(classify(ret), ret);
    co_return Result<void>();
}

yyasio::Task<Result<void>> make_dir(
    yyasio::Scheduler* scheduler, int dir_fd, std::string path, mode_t mode)
{
    const int ret = co_await yyasio::mkdirat(scheduler, dir_fd, path.c_str(), mode);
    if (ret < 0)
        co_return Result<void>(classify(ret), ret);
    co_return Result<void>();
}

yyasio::Task<Result<struct statx>> stat(
    yyasio::Scheduler* scheduler, int dir_fd, std::string path, int flags)
{
    // zeroed and owned here: statx() fills it in after this coroutine has suspended, and the
    // kernel wrote into a frame local rather than into whatever the caller had lying around
    struct statx stx {};
    const int ret = co_await yyasio::statx(scheduler, dir_fd, path.c_str(), &stx, flags);
    if (ret < 0)
        co_return Result<struct statx>(classify(ret), ret);
    co_return Result<struct statx>(stx);
}

yyasio::Task<Result<bool>> exist(
    yyasio::Scheduler* scheduler, int dir_fd, std::string path, bool* is_directory)
{
    // the name has to survive the suspension, so it moves into stat()'s frame rather than being
    // read out of this one afterwards
    const Result<struct statx> found =
        co_await yyraft::io::stat(scheduler, dir_fd, std::move(path));

    // absence is the answer, not a refusal: everything else is passed on with its errno intact
    if (found.code() == ErrCode::NotFound)
        co_return false;
    if (!found.ok())
        co_return Result<bool>(found.code(), found.err());

    *is_directory = S_ISDIR(found->stx_mode) != 0;
    co_return true;
}

// A request the ring never submitted is reported as a negative value too, so the two cases are
// told apart by value: -EINTR is the only one that moved nothing and is therefore repeated. Every
// other negative value goes back to the caller untouched -- retrying a broken descriptor or a
// scheduler that is stopping would only hide which one it was.
yyasio::Task<Result<std::size_t>> read_exact(
    yyasio::Scheduler* scheduler, int fd, void* buffer, std::size_t len, std::size_t offset)
{
    auto* bytes = static_cast<char*>(buffer);
    std::size_t done = 0;
    while (done < len)
    {
        const int ret = co_await yyasio::read(scheduler, fd, bytes + done, len - done, offset + done);
        if (ret == -EINTR)
            continue;
        if (ret < 0)
            co_return Result<std::size_t>(ErrCode::IOError, ret);
        if (ret == 0)
            break;              // end of file: the caller gets the bytes it did fill
        done += static_cast<std::size_t>(ret);
    }
    co_return done;
}

yyasio::Task<Result<std::size_t>> read_some(
    yyasio::Scheduler* scheduler, int fd, void* buffer, std::size_t len, std::size_t offset)
{
    int ret = 0;
    do
    {
        // EAGAIN is in here for the sockets: on a nowait-capable fd io_uring arms a poll wait
        // instead of reporting it, but a fd opened without that support still can
        ret = co_await yyasio::read(scheduler, fd, buffer, len, offset);
    }
    while (ret == -EINTR || ret == -EAGAIN);

    if (ret < 0)
        co_return Result<std::size_t>(ErrCode::IOError, ret);
    co_return static_cast<std::size_t>(ret);
}

yyasio::Task<Result<std::size_t>> write_exact(
    yyasio::Scheduler* scheduler, int fd, const void* buffer, std::size_t len, std::size_t offset)
{
    const auto* bytes = static_cast<const char*>(buffer);
    std::size_t done = 0;
    while (done < len)
    {
        const int ret =
            co_await yyasio::write(scheduler, fd, bytes + done, len - done, offset + done);
        if (ret == -EINTR)
            continue;
        if (ret < 0)
            co_return Result<std::size_t>(ErrCode::IOError, ret);
        if (ret == 0)
        {
            // bytes are still owed but the kernel took none: the file is full or the device said
            // something this layer cannot name, and repeating the same write would spin forever
            co_return Result<std::size_t>(ErrCode::IOError, -EIO);
        }
        done += static_cast<std::size_t>(ret);
    }
    co_return done;
}

yyasio::Task<Result<void>> fsync(yyasio::Scheduler* scheduler, int fd, unsigned flags)
{
    int ret = 0;
    do
    {
        ret = co_await yyasio::fsync(scheduler, fd, flags);
    }
    while (ret == -EINTR);

    if (ret < 0)
        co_return Result<void>(ErrCode::IOError, ret);
    co_return Result<void>();
}

yyasio::Task<Result<void>> fdatasync(yyasio::Scheduler* scheduler, int fd)
{
    // our own fsync, spelled out: <unistd.h> puts ::fsync in the global namespace and an
    // unqualified call here would find both
    co_return co_await yyraft::io::fsync(scheduler, fd, IORING_FSYNC_DATASYNC);
}

yyasio::Task<Result<void>> ftruncate(yyasio::Scheduler* scheduler, int fd, std::int64_t len)
{
    int ret = 0;
    do
    {
        ret = co_await yyasio::ftruncate(scheduler, fd, static_cast<off_t>(len));
    }
    while (ret == -EINTR);

    if (ret < 0)
        co_return Result<void>(ErrCode::IOError, ret);
    co_return Result<void>();
}

} // namespace io
} // namespace yyraft
