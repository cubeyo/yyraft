#include <array>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <sstream>
#include <unistd.h>

#include "encryption.h"
#include "io.h"
#include "log.h"
#include "message.h"
#include "tool.h"
#include "yyasio.h"

static auto sLogger = yyraft::log::get_logger("tool");

namespace yyraft
{
namespace tool
{

yyasio::Task<Result<void>> load_file_with_header_and_crc(yyasio::Scheduler* scheduler, int dirfd, const std::string& file, const std::uint32_t magic, std::string* data)
{
    const Result<int> opened = co_await io::open(scheduler, dirfd, file, O_RDONLY);
    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenFileFailed")
            ("FileName", file)
            ("Err", opened.err())
            ("Error", strerror(-opened.err()));
        co_return {opened.code(), opened.err()};
    }
    const int file_fd = *opened;

    std::string buffer(8, 0);

    const Result<std::size_t> header_read =
        co_await io::read_exact(scheduler, file_fd, buffer.data(), buffer.size(), 0);
    if (!header_read.ok() || *header_read != buffer.size())
    {
        LOG_ERROR(sLogger)
            ("Event", "ReadFileFailed")
            ("FileName", file)
            ("Err", header_read.err())
            ("Read", header_read.ok() ? *header_read : 0u)
            ("Expected", buffer.size());
        co_await io::close(scheduler, file_fd);
        if (!header_read.ok())
            co_return {ErrCode::IOError};
        else
            co_return {ErrCode::DataCorrupt};
    }

    std::stringstream is(buffer);
    uint32_t file_magic = 0;
    uint32_t crc32 = 0;
    if (!(message::unpack(is, &file_magic) && message::unpack(is, &crc32)))
    {
        LOG_ERROR(sLogger)
            ("Event", "FileHeaderUnpackFailed")
            ("FileName", file);
        co_await io::close(scheduler, file_fd);
        co_return {ErrCode::DataCorrupt};
    }

    if (file_magic != magic)
    {
        LOG_ERROR(sLogger)
            ("Event", "FileMagicMismatch")
            ("FileName", file)
            ("Expected", magic)
            ("Actual", file_magic);
        co_await io::close(scheduler, file_fd);
        co_return {ErrCode::DataCorrupt};
    }

    std::string file_data;
    constexpr std::size_t kBufferSize = 256 * 1024;
    std::vector<char> read_buffer(kBufferSize);
    std::size_t offset = 8;

    while (true)
    {
        // a short count is the file ending, not a failure: read_exact only stops early when the
        // bytes are not there, so this is the same loop as before with the EINTR case absorbed
        const Result<std::size_t> chunk = co_await io::read_exact(
            scheduler, file_fd, read_buffer.data(), read_buffer.size(), offset);
        if (!chunk.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "ReadFileFailed")
                ("FileName", file)
                ("Err", chunk.err())
                ("Error", strerror(-chunk.err()));
            co_await io::close(scheduler, file_fd);
            co_return {ErrCode::IOError};
        }
        if (*chunk == 0)
        {
            break;
        }
        file_data.append(read_buffer.data(), *chunk);
        offset += *chunk;
    }

    auto computed_crc32 = encryption::crc32_init();
    computed_crc32 = encryption::crc32_update(computed_crc32, file_data.data(), file_data.size());
    computed_crc32 = encryption::crc32_final(computed_crc32);

    if (computed_crc32 != crc32)
    {
        LOG_ERROR(sLogger)
            ("Event", "FileCRC32Mismatch")
            ("FileName", file)
            ("Expected", crc32)
            ("Actual", computed_crc32);
        co_await io::close(scheduler, file_fd);
        co_return {ErrCode::DataCorrupt};
    }

    *data = std::move(file_data);
    co_await io::close(scheduler, file_fd);
    co_return {};
}

yyasio::Task<bool> save_file_with_header_and_crc(yyasio::Scheduler* scheduler, int dirfd, const std::string& file, const std::uint32_t magic, const std::string& data)
{
    auto now = std::chrono::system_clock::now();
    auto timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
    const std::string tmp_file_name = file + "." + std::to_string(timestamp) + ".tmp";
    const Result<int> opened =
        co_await io::open(scheduler, dirfd, tmp_file_name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SaveFileFailed")
            ("FileName", tmp_file_name)
            ("Err", opened.err())
            ("Error", strerror(-opened.err()));
        co_return false;
    }
    const int file_fd = *opened;

    auto crc32 = encryption::crc32_init();
    crc32 = encryption::crc32_update(crc32, data.data(), data.size());
    crc32 = encryption::crc32_final(crc32);

    std::ostringstream oss;
    message::pack(oss, magic);
    message::pack(oss, crc32);
    const std::string full_data = oss.str() + data;

    const Result<std::size_t> written =
        co_await io::write_exact(scheduler, file_fd, full_data.data(), full_data.size(), 0);
    if (!written.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "WriteFileFailed")
            ("FileName", tmp_file_name)
            ("Err", written.err())
            ("Expected", full_data.size());
        co_await io::close(scheduler, file_fd);
        co_return false;
    }

    // the content must be on disk before the name of the file becomes visible. fdatasync, not
    // sync_file_range: these bytes extend the file, so i_size and the block mapping have to
    // reach the inode too, which sync_file_range never flushes.
    const Result<void> synced = co_await io::fdatasync(scheduler, file_fd);
    if (!synced.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SyncFileFailed")
            ("FileName", tmp_file_name)
            ("Err", synced.err())
            ("Error", strerror(-synced.err()));
        co_await io::close(scheduler, file_fd);
        co_return false;
    }
    co_await io::close(scheduler, file_fd);

    const Result<void> renamed = co_await io::rename(scheduler, dirfd, tmp_file_name, dirfd, file);
    if (!renamed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "RenameFileFailed")
            ("OldFileName", tmp_file_name)
            ("NewFileName", file)
            ("Err", renamed.err())
            ("Error", strerror(-renamed.err()));
        co_return false;
    }

    const Result<void> dir_synced = co_await io::fsync(scheduler, dirfd);
    if (!dir_synced.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SyncDirFailed")
            ("FileName", file)
            ("Err", dir_synced.err())
            ("Error", strerror(-dir_synced.err()));
        co_return false;
    }
    co_return true;
}

yyasio::Task<ssize_t> get_file_crc32(yyasio::Scheduler* scheduler, int file_fd, std::uint32_t *res_crc32)
{
    constexpr std::size_t bufferSize = 256 * 1024;
    std::array<char, bufferSize> buffer;
    ssize_t tot_read = 0;
    auto crc32 = encryption::crc32_init();
    while (true)
    {
        const Result<std::size_t> chunk = co_await io::read_exact(
            scheduler, file_fd, buffer.data(), buffer.size(), static_cast<std::size_t>(tot_read));
        if (!chunk.ok())
            co_return chunk.err();
        if (*chunk == 0)
            break;
        crc32 = encryption::crc32_update(crc32, buffer.data(), *chunk);
        tot_read += static_cast<ssize_t>(*chunk);
    }

    crc32 = encryption::crc32_final(crc32);
    *res_crc32 = crc32;
    co_return tot_read;
}

} // namespace tool
} // namespace yyraft
