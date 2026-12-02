#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/stat.h>

#include "error_code.h"
#include "yyasio.h"

/// Every file operation the tree performs, in one place, answered the same way.
///
/// Two things are done here that the raw calls in yyasio leave to each caller:
///
///   * The part a single syscall does not do is finished -- a read or a write that stops short is
///     continued, EINTR is retried -- so a caller never sees a partial transfer.
///   * The answer is a Result: ErrCode says what the caller can act on, err() keeps the negative
///     errno that said it. What used to be "false" for four different reasons is now
///     "NotFound", "AlreadyExist", "IOError/-ENOSPC" or "IOError/-EIO", and none of them is a
///     guess: the errno is the kernel's own word.
///
/// Paths are taken by value on purpose. The io_uring SQE carries a pointer to the characters, not
/// the characters themselves, so the wrapper has to own them for as long as the kernel holds the
/// request; a reference parameter would leave that to the caller and to whichever temporary it
/// happened to pass.
///
/// What these deliberately do not do: they do not retry a real failure. A retry is only sound when
/// repeating the operation leaves nothing behind, which is a property of the operation rather than
/// of the syscall -- re-running "append this transaction" is safe, re-running "rename this file
/// into the bin" is not. That belongs to the layer that owns the operation.
namespace yyraft
{
namespace io
{

// ------------------------------------------------------------------ descriptors --

/// \brief openat(2); the descriptor is the value, so a refusal never looks like an fd
/// -ENOENT comes back as NotFound and -EEXIST as AlreadyExist, which is what a caller about to
/// create a file usually branches on. The descriptor is the caller's from here: io.h neither owns
/// nor closes it.
yyasio::Task<Result<int>> open(
    yyasio::Scheduler* scheduler, int dir_fd, std::string path, int flags, mode_t mode = 0);

/// \brief close(2)
/// A close that fails has one honest reading -- the descriptor is gone either way, and what the
/// kernel refused to say was whether the data reached the device -- so the refusal is reported
/// rather than swallowed.
yyasio::Task<Result<void>> close(yyasio::Scheduler* scheduler, int fd);

// ------------------------------------------------------------------------ names --

/// \brief renameat(2), passing <flags> through including RENAME_NOREPLACE
/// That flag is how a staging file is published without ever overwriting a name that is already
/// there, and -EEXIST comes back as AlreadyExist so a caller can tell "someone else won the race"
/// from "the disk refused".
yyasio::Task<Result<void>> rename(
    yyasio::Scheduler* scheduler, int old_dir_fd, std::string from, int new_dir_fd,
    std::string to, unsigned flags = 0);

/// \brief unlinkat(2)
/// -ENOENT comes back as NotFound: removing a name that is already gone is usually what the caller
/// wanted, but it is reported rather than assumed, because a removal that never happened is also how
/// a file the caller still owes the disk is lost.
yyasio::Task<Result<void>> unlink(
    yyasio::Scheduler* scheduler, int dir_fd, std::string path, int flags = 0);

/// \brief mkdirat(2)
/// -EEXIST comes back as AlreadyExist rather than as a failure: whether "it is already there" is a
/// problem is the caller's call, not this layer's.
yyasio::Task<Result<void>> make_dir(
    yyasio::Scheduler* scheduler, int dir_fd, std::string path, mode_t mode = 0755);

// --------------------------------------------------------------------- metadata --

/// \brief statx(2), the basic stats
/// -ENOENT comes back as NotFound, which is what the callers using this as an existence check branch
/// on; everything else is IOError with the errno kept.
yyasio::Task<Result<struct statx>> stat(
    yyasio::Scheduler* scheduler, int dir_fd, std::string path, int flags = 0);

/// \brief whether <path> is there, and if it is, whether it is a directory
/// Answered with statx(2), which follows symlinks: the question is what the name resolves to, not
/// what the name itself is. A missing name is the answer "no" rather than a refusal, so NotFound
/// comes back as Success with false, while every other errno stays an IOError -- a permission or IO
/// failure says nothing about whether the entry is there, and reporting it as "no" is how a caller
/// talks itself into overwriting something. <is_directory> is written only when the answer is true.
yyasio::Task<Result<bool>> exist(
    yyasio::Scheduler* scheduler, int dir_fd, std::string path, bool* is_directory);

// ------------------------------------------------------------------------- data --

/// \brief read <len> bytes at <offset>, continuing where a short read stopped
/// Success with *result < len means the file ended first -- nothing past it is invented; IOError
/// with err() carrying the negative errno means the read stopped there after filling what came
/// before. EINTR is retried inside, because a read it interrupted moved nothing.
yyasio::Task<Result<std::size_t>> read_exact(
    yyasio::Scheduler* scheduler, int fd, void* buffer, std::size_t len, std::size_t offset = 0);

/// \brief one read(2), with the interruptions absorbed and nothing else
/// For readers that consume a stream rather than a known range -- a ring buffer segment, a socket
/// frame -- where a short return is the point rather than a problem to fix. EINTR and EAGAIN are
/// retried, since neither moved anything; Success reports how much arrived, 0 included, and IOError
/// keeps the errno.
yyasio::Task<Result<std::size_t>> read_some(
    yyasio::Scheduler* scheduler, int fd, void* buffer, std::size_t len, std::size_t offset = 0);

/// \brief write <len> bytes at <offset>, continuing where a short write stopped
/// Success only ever means *result == len: a partial write reported as success is exactly how torn
/// data gets published. A write that reports having taken nothing while bytes are still owed is
/// IOError/-EIO rather than retried forever.
yyasio::Task<Result<std::size_t>> write_exact(
    yyasio::Scheduler* scheduler, int fd, const void* buffer, std::size_t len,
    std::size_t offset = 0);

/// \brief fsync(2) through io_uring, retried on EINTR
/// <flags> is what the fsync row of io_uring takes: IORING_FSYNC_DATASYNC drops the timestamp update
/// and keeps the data.
yyasio::Task<Result<void>> fsync(yyasio::Scheduler* scheduler, int fd, unsigned flags = 0);

/// \brief the data on its own, i.e. fsync with IORING_FSYNC_DATASYNC
/// What a journal record or a snapshot file needs: the bytes and the size are the durability point,
/// the file's timestamps are not.
yyasio::Task<Result<void>> fdatasync(yyasio::Scheduler* scheduler, int fd);

/// \brief ftruncate(2), retried on EINTR
yyasio::Task<Result<void>> ftruncate(yyasio::Scheduler* scheduler, int fd, std::int64_t len);

} // namespace io
} // namespace yyraft
