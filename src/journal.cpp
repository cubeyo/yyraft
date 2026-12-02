#include <cstdint>
#include <iterator>
#include <fcntl.h>
#include <linux/fs.h>
#include <openssl/types.h>
#include <optional>
#include <string_view>
#include "yyasio.h"
#include "io.h"
#include "journal.h"
#include "log.h"
#include "tool.h"

static auto sLogger = yyraft::log::get_logger("raft");

namespace yyraft
{
namespace raft
{

namespace detail
{

// What is about a journal file rather than about a descriptor: the repair of a torn tail, and the
// cleanup a failure path has to run. The read and write loops themselves are io::read_exact and
// io::write_exact, which carry the errno a bare -1 used to throw away.

/// cut the file back to <len> and make the cut durable
yyasio::Task<Result<void>> truncate_and_sync(yyasio::Scheduler* scheduler, int fd, off_t len)
{
    const Result<void> truncated = co_await io::ftruncate(scheduler, fd, len);
    if (!truncated.ok())
        co_return truncated;
    co_return co_await io::fdatasync(scheduler, fd);
}

/// close every file opened so far and the directory, so a failure path leaves no descriptor behind
yyasio::Task<void> close_journal_files_and_dir(
    yyasio::Scheduler* scheduler,
    int dir_fd,
    std::map<std::uint64_t, std::unique_ptr<JournalFile>>& files)
{
    for (auto& item : files)
    {
        co_await item.second->unload();
    }
    files.clear();
    if (dir_fd >= 0)
        co_await io::close(scheduler, dir_fd);
}

/// drop a file this call just created, which holds no record yet
yyasio::Task<void> discard_journal_file(
    yyasio::Scheduler* scheduler,
    const int journal_dir_fd,
    const std::string& file_name,
    std::unique_ptr<JournalFile>* file)
{
    co_await (*file)->unload();
    file->reset();

    const Result<void> removed = co_await io::unlink(scheduler, journal_dir_fd, file_name);
    if (!removed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "DiscardJournalFileFailed")
            ("FileName", file_name)
            ("Err", removed.err())
            ("Error", strerror(-removed.err()));
    }
}

/// cut the bytes of a run that will not be recorded away, and make the cut durable; the run starts
/// at <offset> and is what the caller wrote without the record table learning about it. a cut that
/// fails itself is reported under <event>, because the file then still holds those bytes
yyasio::Task<void> cut_failed_run(
    yyasio::Scheduler* scheduler, int fd, off_t offset, const char* event)
{
    const Result<void> truncated = co_await truncate_and_sync(scheduler, fd, offset);
    if (!truncated.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", event)
            ("Fd", fd)
            ("Offset", offset)
            ("Err", truncated.err())
            ("Error", strerror(-truncated.err()));
    }
}

}

/// create the file for <index>, holding only its header, and publish it atomically
yyasio::Task<Result<void>> JournalHelper::create(int parent_fd, std::uint64_t index, std::uint32_t tx_capacity)
{
    assert (tx_capacity > 0);

    auto file_name = journal_file_name(index);
    auto tmp_name = tmp_journal_file_name(index);

    const Result<int> opened = co_await io::open(_scheduler, parent_fd, tmp_name,
        O_RDWR | O_CREAT | O_EXCL, 0644);
    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenJournalFileFailed")
            ("Filename", file_name)
            ("TmpName", tmp_name)
            ("Err", opened.err())
            ("Error", strerror(-opened.err()));
        co_return {opened.code(), opened.err()};
    }

    Result<void> ret;
    const int fd = *opened;
    auto name_to_remove = tmp_name;

    do {
        FileHeader header{};
        header.magic = FileHeader::kMagic;
        header.version = FileHeader::kVersion;
        header.tx_capacity = tx_capacity;

        std::ostringstream os;
        message::pack(os, header);
        std::string data = os.str();

        assert (data.size() == file_header_wire_length());
        const Result<std::size_t> written =
            co_await io::write_exact(_scheduler, fd, data.data(), data.size(), 0);
        if (!written.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "WriteJournalHeaderFailed")
                ("Filename", file_name)
                ("TmpName", tmp_name)
                ("Err", written.err())
                ("Error", strerror(-written.err()));
            ret = {written.code(), written.err()};
            break;
        }

        const Result<void> synced = co_await io::fdatasync(_scheduler, fd);
        if (!synced.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "SyncJournalHeaderFailed")
                ("Filename", file_name)
                ("TmpName", tmp_name)
                ("Err", synced.err())
                ("Error", strerror(-synced.err()));
            ret = {synced.code(), synced.err()};
            break;
        }

        const Result<void> renamed = co_await io::rename(
            _scheduler, parent_fd, tmp_name, parent_fd, file_name, RENAME_NOREPLACE);
        if (!renamed.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "RenameJournalFileFailed")
                ("Filename", file_name)
                ("TmpName", tmp_name)
                ("Err", renamed.err())
                ("Error", strerror(-renamed.err()));
            ret = {renamed.code(), renamed.err()};
            break;
        }

        name_to_remove = file_name;
        const Result<void> dir_synced = co_await io::fsync(_scheduler, parent_fd);
        if (!dir_synced.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "SyncJournalDirFailed")
                ("Filename", file_name)
                ("Err", dir_synced.err())
                ("Error", strerror(-dir_synced.err()));
            ret = {dir_synced.code(), dir_synced.err()};
            break;
        }
        ret = {};
    } while (false);

    auto closed = co_await io::close(_scheduler, fd);
    if (!closed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "CloseJournalFileFailed")
            ("Filename", file_name)
            ("TmpName", tmp_name)
            ("Err", closed.err())
            ("Error", strerror(-closed.err()));
    }

    if (!ret.ok())
    {
        auto unlinked = co_await io::unlink(_scheduler, parent_fd, name_to_remove);
        if (!unlinked.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "UnlinkStagingJournalFileFailed")
                ("FileName", name_to_remove)
                ("Err", unlinked.err())
                ("Error", strerror(-unlinked.err()));
        }
    }
    co_return ret;
}

/// read and check the header a file starts with
yyasio::Task<Result<void>> JournalHelper::get_file_header(int fd, FileHeader* header)
{
    const size_t header_size = file_header_wire_length();

    std::string buf(header_size, 0);
    const Result<std::size_t> ret = co_await io::read_exact(_scheduler, fd, buf.data(), buf.size(), 0);
    // a short count means the file ends inside its own header, so there is no header to unpack
    if (!ret.ok() || *ret != buf.size())
    {
        LOG_ERROR(sLogger)
            ("Event", "ReadHeaderFailed")
            ("Err", ret.err())
            ("ReadBytes", ret.ok() ? *ret : 0u)
            ("HeaderSize", buf.size());
        // the read that failed says why; a short one ran into the end of the file inside its header
        if (ret.ok())
            co_return {ErrCode::DataCorrupt};
        co_return {ret.code(), ret.err()};
    }

    std::stringstream is(buf);
    raft::FileHeader header_;
    if (!message::unpack(is, &header_))
    {
        LOG_ERROR(sLogger)
            ("Event", "FileHeaderUnpackFailed");
        co_return {ErrCode::DataCorrupt};
    }

    if (header_.magic != FileHeader::kMagic || header_.version != FileHeader::kVersion || header_.tx_capacity == 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "InvalidFileHeader")
            ("Magic", header_.magic)
            ("Version", header_.version)
            ("TxCapacity", header_.tx_capacity);
        co_return {ErrCode::DataCorrupt};
    }

    *header = header_;
    co_return {};
}

using JournalFileReader = tool::RingStreamBuffer<256 * 1024, 4>;

/// walk every block into the offset table; a torn last block is reported through <corrupted_tail>
yyasio::Task<Result<void>> JournalHelper::load_transactions(int fd, std::vector<TxDesc>* txs, off_t* next_offset, bool* corrupted_tail)
{
    const size_t block_header_siz = block_header_wire_length();
    const size_t file_header_siz = file_header_wire_length();

    uint64_t current_tx_offset = file_header_siz;

    JournalFileReader reader(_scheduler, fd, current_tx_offset);
    std::string block_header_buffer(block_header_siz, 0);
    std::vector<TxDesc> descriptors;
    bool has_partial_block = false;
    while (true)
    {
        int err;
        auto ret = co_await reader.read(block_header_buffer.data(), block_header_buffer.size(), &err);
        if (ret == 0 && err == 0)
        {
            // read exactly to the end of the file
            break;
        }

        if (ret != block_header_buffer.size())
        {
            if (err == 0)
            {
                has_partial_block = true;
                break;
            }
            else
            {
                LOG_ERROR(sLogger)
                    ("Event", "ReadBlockHeaderFailed")
                    ("Ret", ret)
                    ("Fd", fd)
                    ("Offset", current_tx_offset)
                    ("Err", err);
                co_return {ErrCode::IOError, err};
            }
        }

        BlockHeader header;
        {
            std::stringstream is(block_header_buffer);
            bool suc = message::unpack(is, &header);
            if (!suc)
            {
                LOG_ERROR(sLogger)
                    ("Event", "ShortBlockHeader")
                    ("Fd", fd)
                    ("Offset", current_tx_offset)
                    ("Gcount", is.gcount());
                co_return Result<void>(ErrCode::DataCorrupt);
            }
        }

        if (header.magic != BlockHeader::kBlockHeaderMagic)
        {
            LOG_ERROR(sLogger)
                ("Event", "InvalidBlockHeaderMagic")
                ("Fd", fd)
                ("Offset", current_tx_offset)
                ("Magic", header.magic);
            co_return {ErrCode::DataCorrupt};
        }

        // a length that cannot be right: the bytes are there, the number in front of them is not
        if (header.body_length > kTxBodyMaxLength || header.sig_length > kTxSigMaxLength)
        {
            LOG_ERROR(sLogger)
                ("Event", "InvalidBlockHeaderLengths")
                ("Fd", fd)
                ("Offset", current_tx_offset)
                ("BodyLength", header.body_length)
                ("SigLength", header.sig_length);
            co_return {ErrCode::DataCorrupt};
        }

        std::string tx_buf(header.body_length, 0);
        ret = co_await reader.read(tx_buf.data(), tx_buf.size(), &err);
        if (ret != tx_buf.size())
        {
            if (err == 0)
            {
                has_partial_block = true;
                break;
            }
            else
            {
                LOG_ERROR(sLogger)
                    ("Event", "ReadBlockBodyFailed")
                    ("Ret", ret)
                    ("Fd", fd)
                    ("Offset", current_tx_offset + block_header_siz)
                    ("Err", err);
                co_return {ErrCode::IOError, err};
            }
        }

        message::Transaction tx;
        {
            std::stringstream is(tx_buf);
            if (!message::unpack(is, &tx))
            {
                LOG_ERROR(sLogger)
                    ("Event", "TxUnpackFailed")
                    ("Fd", fd)
                    ("Offset", current_tx_offset + block_header_siz);
                co_return {ErrCode::DataCorrupt};
            }
            if (tool::get_tx_id(tx) != header.tx_id)
            {
                LOG_ERROR(sLogger)
                    ("Event", "TxIdMismatch")
                    ("Fd", fd)
                    ("TxId", tool::hexlify(header.tx_id))
                    ("CalculatedTxId", tool::hexlify(tool::get_tx_id(tx)));
                co_return {ErrCode::DataCorrupt};
            }
            if (!descriptors.empty() && tx.index <= descriptors.back().index)
            {
                LOG_ERROR(sLogger)
                    ("Event", "TxIndexNotIncreasing")
                    ("Fd", fd)
                    ("Offset", current_tx_offset + block_header_siz)
                    ("PreviousIndex", descriptors.back().index)
                    ("CurrentIndex", tx.index);
                co_return {ErrCode::DataCorrupt};
            }
        }

        std::string sig_buf(header.sig_length, 0);
        ret = co_await reader.read(sig_buf.data(), sig_buf.size(), &err);
        if (ret != sig_buf.size())
        {
            if (err == 0)
            {
                has_partial_block = true;
                break;
            }
            else
            {
                LOG_ERROR(sLogger)
                    ("Event", "ReadBlockSignaturesFailed")
                    ("Ret", ret)
                    ("Fd", fd)
                    ("Offset", current_tx_offset + block_header_siz + header.body_length)
                    ("Err", err);
                co_return {ErrCode::IOError, err};
            }
        }
        auto sig_crc = encryption::crc32(sig_buf);
        if (header.sig_crc != sig_crc)
        {
            LOG_ERROR(sLogger)
                ("Event", "SignatureCRCMismatch")
                ("Fd", fd)
                ("Offset", current_tx_offset + block_header_siz + header.body_length)
                ("ExpectedCRC", header.sig_crc)
                ("ActualCRC", sig_crc);
            co_return {ErrCode::DataCorrupt};
        }

        descriptors.push_back(TxDesc {tx.index, current_tx_offset, header.tx_id});
        current_tx_offset += (block_header_siz + header.body_length + header.sig_length);
    }

    LOG_INFO(sLogger)
        ("Event", "JournalFileLoaded")
        ("TransactionCount", descriptors.size())
        ("ScannedOffset", current_tx_offset)
        ("PartialTailBlock", has_partial_block);

    txs->swap(descriptors);
    *next_offset = current_tx_offset;
    *corrupted_tail = has_partial_block;
    co_return {};
}

/// append one block at <offset>, returning how many bytes it took. the block is only written here:
/// making it durable and cutting it away again after a failure belong to the caller, which is the
/// one that knows where its run of records started
yyasio::Task<Result<size_t>> JournalHelper::add_transaction(int fd, off_t offset, const message::Transaction& tx, const message::SigSet& signatures)
{
    std::ostringstream os;
    BlockHeader header {
        BlockHeader::kBlockHeaderMagic,
        tool::get_tx_id(tx),
        0, 0, 0
    };
    message::pack(os, header);
    auto header_tail = os.tellp();
    message::pack(os, tx);
    auto tx_tail = os.tellp();
    message::pack(os, signatures);
    auto sig_tail = os.tellp();
    header.body_length = static_cast<uint32_t>(tx_tail - header_tail);
    header.sig_length = static_cast<uint32_t>(sig_tail - tx_tail);

    if (header.body_length > kTxBodyMaxLength || header.sig_length > kTxSigMaxLength)
    {
        LOG_ERROR(sLogger)
            ("Event", "TxLengthExceedsLimit")
            ("Fd", fd)
            ("Offset", offset)
            ("BodyLength", header.body_length)
            ("SigLength", header.sig_length)
            ("BodyMaxLength", kTxBodyMaxLength)
            ("SigMaxLength", kTxSigMaxLength);
        co_return {ErrCode::Invalid};
    }

    const std::string_view packed = os.view();
    header.sig_crc = encryption::crc32(
        packed.data() + static_cast<std::size_t>(tx_tail), header.sig_length);

    os.seekp(0);
    message::pack(os, header);
    const auto wire = os.view();
    auto written = co_await io::write_exact(_scheduler, fd, wire.data(), wire.size(), offset);

    if (!written.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "WriteTxFailed")
            ("Index", tx.index)
            ("SignatureCount", signatures.size())
            ("Fd", fd)
            ("Err", written.err())
            ("DataSize", wire.size());
        co_return {written.code(), written.err()};
    }

    assert (*written == wire.size());
    co_return wire.size();
}

/// read the block at <offset> back, checked against what its header recorded
yyasio::Task<Result<void>> JournalHelper::get_transaction(int fd, off_t offset, message::Transaction* tx, message::SigSet* signatures)
{
    const std::size_t block_header_siz = block_header_wire_length();

    std::string block_header_buffer(block_header_siz, 0);
    const auto header_read = co_await io::read_exact(_scheduler, fd, block_header_buffer.data(), block_header_buffer.size(), offset);
    if (!header_read.ok() || *header_read != block_header_buffer.size())
    {
        LOG_ERROR(sLogger)
            ("Event", "ReadBlockHeaderFailed")
            ("Fd", fd)
            ("Offset", offset)
            ("Err", header_read.err())
            ("ReadBytes", header_read.ok() ? *header_read : 0u);
        if (header_read.ok())
        {
            co_return {ErrCode::DataCorrupt};
        }
        co_return {ErrCode::IOError, header_read.err()};
    }

    BlockHeader header;
    {
        std::stringstream is(block_header_buffer);
        if (!message::unpack(is, &header))
        {
            LOG_ERROR(sLogger)
                ("Event", "ShortBlockHeader")
                ("Fd", fd)
                ("Offset", offset);
            co_return {ErrCode::DataCorrupt};
        }
        if (header.magic != BlockHeader::kBlockHeaderMagic)
        {
            LOG_ERROR(sLogger)
                ("Event", "InvalidBlockHeaderMagic")
                ("Fd", fd)
                ("Offset", offset)
                ("Magic", header.magic);
            co_return {ErrCode::DataCorrupt};
        }
        if (header.body_length > kTxBodyMaxLength || header.sig_length > kTxSigMaxLength)
        {
            LOG_ERROR(sLogger)
                ("Event", "TxLengthExceedsLimit")
                ("Fd", fd)
                ("Offset", offset)
                ("BodyLength", header.body_length)
                ("SigLength", header.sig_length)
                ("BodyMaxLength", kTxBodyMaxLength)
                ("SigMaxLength", kTxSigMaxLength);
            co_return {ErrCode::DataCorrupt};
        }
    }

    std::string body(header.body_length, 0);
    const Result<std::size_t> body_read = co_await io::read_exact(_scheduler, fd, body.data(),
        body.size(), offset + block_header_siz);
    if (!body_read.ok() || *body_read != body.size())
    {
        LOG_ERROR(sLogger)
            ("Event", "ReadBlockBodyFailed")
            ("Fd", fd)
            ("Err", body_read.err())
            ("ReadBytes", body_read.ok() ? *body_read : 0u)
            ("Offset", offset + block_header_siz);
        if (body_read.ok())
            co_return {ErrCode::DataCorrupt};
        co_return {ErrCode::IOError, body_read.err()};
    }

    message::Transaction parsed_tx;
    {
        std::stringstream is(body);
        if (!message::unpack(is, &parsed_tx))
        {
            LOG_ERROR(sLogger)
                ("Event", "TxUnpackFailed")
                ("Fd", fd)
                ("Offset", offset + block_header_siz);
            co_return {ErrCode::DataCorrupt};
        }

        // the digest covers the body alone, so this is what proves the bytes are the transaction promised
        const message::TransactionIdType calculated_tx_id = tool::get_tx_id(parsed_tx);
        if (calculated_tx_id != header.tx_id)
        {
            LOG_ERROR(sLogger)
                ("Event", "TxIdMismatch")
                ("Fd", fd)
                ("Index", parsed_tx.index)
                ("Offset", offset)
                ("TxId", tool::hexlify(header.tx_id))
                ("CalculatedTxId", tool::hexlify(calculated_tx_id));
            co_return {ErrCode::DataCorrupt};
        }
    }

    std::string sig_data(header.sig_length, 0);
    const Result<std::size_t> sig_read = co_await io::read_exact(_scheduler, fd, sig_data.data(),
        sig_data.size(), offset + block_header_siz + header.body_length);
    if (!sig_read.ok() || *sig_read != sig_data.size())
    {
        LOG_ERROR(sLogger)
            ("Event", "ReadBlockSignaturesFailed")
            ("Fd", fd)
            ("Err", sig_read.err())
            ("ReadBytes", sig_read.ok() ? *sig_read : 0u)
            ("Offset", offset + block_header_siz + header.body_length);
        if (sig_read.ok())
            co_return {ErrCode::DataCorrupt};
        co_return {ErrCode::IOError, sig_read.err()};
    }

    if (header.sig_crc != encryption::crc32(sig_data))
    {
        LOG_ERROR(sLogger)
            ("Event", "SignatureCRCMismatch")
            ("Fd", fd)
            ("Offset", offset + block_header_siz + header.body_length)
            ("ExpectedCRC", header.sig_crc)
            ("ActualCRC", encryption::crc32(sig_data));
        co_return {ErrCode::DataCorrupt};
    }

    std::set<encryption::signature_t> parsed_sigs;
    {
        std::stringstream is(sig_data);
        if (!message::unpack(is, &parsed_sigs))
        {
            LOG_ERROR(sLogger)
                ("Event", "SignaturesUnpackFailed")
                ("Fd", fd)
                ("Offset", offset + block_header_siz + header.body_length);
            co_return {ErrCode::DataCorrupt};
        }
    }

    *tx = std::move(parsed_tx);
    signatures->swap(parsed_sigs);
    co_return {};
}

/// collect the indices of the journal files the directory holds
yyasio::Task<Result<std::set<std::uint64_t>>> JournalHelper::list_journals(int dirfd)
{
    int ec;
    const std::vector<std::string> file_list =
        co_await tool::get_file_list_by_fd_async(_scheduler, dirfd, &ec, 0, false);
    if (ec != 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "ListJournalDirFailed")
            ("Fd", dirfd)
            ("Ec", ec)
            ("Error", strerror(ec));
        co_return {ErrCode::IOError, -ec};
    }

    std::set<std::uint64_t> journal_indices;
    for (const auto& file_name : file_list)
    {
        std::uint64_t file_index = 0;
        if (!is_journal_file_name(file_name, &file_index))
        {
            // a staging name from a create that died before its rename: only the name tells it apart
            LOG_DEBUG(sLogger)
                ("Event", "SkipNonJournalFile")
                ("Fd", dirfd)
                ("File", file_name);
            continue;
        }

        journal_indices.insert(file_index);
    }
    co_return std::move(journal_indices);
}

/// append one transaction with its signatures, then extend the record table. the index has to be
/// above the file's last one, which is the only order this one file enforces
yyasio::Task<Result<void>> JournalFile::append(const message::Transaction& tx, const message::SigSet& signatures)
{
    assert (is_loaded());

    if (!empty() && tx.index <= last_index())
    {
        LOG_ERROR(sLogger)
            ("Event", "TxIndexNotAfterLastRecord")
            ("TxIndex", tx.index)
            ("NextIndex", last_index());
        co_return {ErrCode::Invalid};
    }

    auto added = co_await JournalHelper(_scheduler).add_transaction(_fd, _next_offset, tx, signatures);
    if (!added.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "AddTransactionFailed")
            ("Index", tx.index)
            ("SignatureCount", signatures.size())
            ("Fd", _fd)
            ("Err", added.err());
        co_await detail::cut_failed_run(
            _scheduler, _fd, _next_offset, "TruncateAfterFailedWriteFailed");
        co_return {added.code(), added.err()};
    }

    // one record is one durability point: the bytes reach the disk before the table says they are
    // there, so a crash leaves either the whole record or none of it
    const Result<void> synced = co_await io::fdatasync(_scheduler, _fd);
    if (!synced.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SyncTxToFileFailed")
            ("Index", tx.index)
            ("SignatureCount", signatures.size())
            ("Fd", _fd)
            ("Err", synced.err())
            ("Error", strerror(-synced.err()));
        co_await detail::cut_failed_run(
            _scheduler, _fd, _next_offset, "TruncateAfterFailedSyncFailed");
        co_return {synced.code(), synced.err()};
    }

    _tx_indices.emplace_back(tx.index, _next_offset, tool::get_tx_id(tx));
    _next_offset += *added;
    co_return {};
}

// Append a whole batch and make it durable once. The blocks go down one after another, so the file
// still gains one record at a time, but the fdatasync runs once for the batch instead of once for
// every record -- an fsync being the expensive half of an append, that is what a batch is for.
//
// A refusal has to leave the file as it was, and a batch is in the file whole or not at all: the
// table is extended as each block lands, so a failure anywhere cuts the run back to where the batch
// started and drops the entries it added. Cutting only the block that failed away would not do --
// the blocks before it are not accounted for either, and bytes the table does not know about leave
// a file that load() refuses.
yyasio::Task<Result<void>> JournalFile::append_batch(std::span<const TxWithSignatures> txs)
{
    assert (is_loaded());

    if (txs.empty())
        co_return {};

    // a file keeps its records in increasing order and never holds more than its header allows, so
    // the whole batch is checked before the first block is written rather than discovered halfway
    // through it. kIndexNotExist can never be followed by a record, so an empty file takes any
    // index -- the same rule append() applies to its one record
    std::uint64_t prev_index = empty() ? JournalFile::kIndexNotExist : last_index();
    for (const TxWithSignatures& entry : txs)
    {
        const message::Transaction* tx = std::get<0>(entry);
        assert (tx);

        if (prev_index != JournalFile::kIndexNotExist && tx->index <= prev_index)
        {
            LOG_ERROR(sLogger)
                ("Event", "TxIndexNotAfterLastRecord")
                ("TxIndex", tx->index)
                ("LastIndex", prev_index)
                ("BatchSize", txs.size());
            co_return {ErrCode::Invalid};
        }
        prev_index = tx->index;
    }

    if (txs.size() > remaining_capacity())
    {
        LOG_ERROR(sLogger)
            ("Event", "AppendBatchExceedsFileCapacity")
            ("BatchSize", txs.size())
            ("RemainingCapacity", remaining_capacity())
            ("TxCapacity", _header.tx_capacity)
            ("Fd", _fd);
        co_return {ErrCode::Invalid};
    }

    const std::size_t table_size = _tx_indices.size();
    const off_t batch_offset = _next_offset;

    JournalHelper helper(_scheduler);
    for (const TxWithSignatures& entry : txs)
    {
        const message::Transaction* tx = std::get<0>(entry);
        const message::SigSet& signatures = std::get<1>(entry);

        // written, not synced: the one sync below covers every block of the batch
        const Result<size_t> added = co_await helper.add_transaction(_fd, _next_offset, *tx, signatures);
        if (!added.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "WriteBatchTransactionFailed")
                ("Index", tx->index)
                ("SignatureCount", signatures.size())
                ("Fd", _fd)
                ("Offset", _next_offset)
                ("BatchOffset", batch_offset)
                ("Err", added.err())
                ("Error", strerror(-added.err()));
            _tx_indices.resize(table_size);
            _next_offset = batch_offset;
            co_await detail::cut_failed_run(
                _scheduler, _fd, batch_offset, "TruncateAfterFailedBatchWriteFailed");
            co_return {added.code(), added.err()};
        }

        _tx_indices.emplace_back(tx->index, _next_offset, tool::get_tx_id(*tx));
        _next_offset += *added;
    }

    const Result<void> synced = co_await io::fdatasync(_scheduler, _fd);
    if (!synced.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "SyncBatchToFileFailed")
            ("FirstIndex", std::get<0>(txs.front())->index)
            ("LastIndex", prev_index)
            ("BatchSize", txs.size())
            ("Fd", _fd)
            ("BatchOffset", batch_offset)
            ("Err", synced.err())
            ("Error", strerror(-synced.err()));
        _tx_indices.resize(table_size);
        _next_offset = batch_offset;
        co_await detail::cut_failed_run(
            _scheduler, _fd, batch_offset, "TruncateAfterFailedBatchSyncFailed");
        co_return {synced.code(), synced.err()};
    }

    LOG_DEBUG(sLogger)
        ("Event", "AppendBatchCompleted")
        ("FirstIndex", std::get<0>(txs.front())->index)
        ("LastIndex", prev_index)
        ("BatchSize", txs.size())
        ("Fd", _fd)
        ("NextOffset", _next_offset);
    co_return {};
}

/// open the file, check its header, and load its record table into memory. with <allow_partial> a
/// torn tail is cut off and the file loads without it; otherwise it is refused
yyasio::Task<Result<void>> JournalFile::load(int parent_fd, const std::string& filename, bool allow_partial)
{
    assert (!is_loaded());

    auto opened = co_await io::open(_scheduler, parent_fd, filename, O_RDWR);
    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenFailed")
            ("FileName", filename)
            ("Fd", parent_fd)
            ("Err", opened.err())
            ("Error", strerror(-opened.err()));
        co_return {opened.code(), opened.err()};
    }

    const int fd = *opened;
    struct stat st;
    int ret = ::fstat(fd, &st);
    if (ret < 0)
    {
        LOG_ERROR(sLogger)
            ("Event", "FstatFailed")
            ("File", filename)
            ("Fd", fd);
        co_await io::close(_scheduler, fd);
        co_return {ErrCode::IOError};
    }

    auto fsize = st.st_size;

    JournalHelper helper {_scheduler};
    FileHeader header;
    auto got_header = co_await helper.get_file_header(fd, &header);
    if (!got_header.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "GetFileHeaderFailed")
            ("FileName", filename)
            ("Fd", fd)
            ("Err", got_header.err())
            ("Error", strerror(-got_header.err()));
        co_await io::close(_scheduler, fd);
        co_return got_header;
    }

    std::vector<TxDesc> txs;
    bool corrupted_tail = false;
    off_t next_offset = 0;
    auto loaded = co_await helper.load_transactions(fd, &txs, &next_offset, &corrupted_tail);
    if (!loaded.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "LoadTransactionsFailed")
            ("FileName", filename)
            ("Fd", fd)
            ("Err", loaded.err())
            ("Error", strerror(-loaded.err()));
        co_await io::close(_scheduler, fd);
        co_return loaded;
    }

    if (corrupted_tail && !allow_partial)
    {
        LOG_ERROR(sLogger)
            ("Event", "CorruptedTail")
            ("FileName", filename)
            ("Fd", fd);
        co_await io::close(_scheduler, fd);
        co_return {ErrCode::DataCorrupt};
    }

    if (corrupted_tail)
    {
        LOG_INFO(sLogger)
            ("Event", "TruncatingCorruptedTail")
            ("FileName", filename)
            ("Fd", fd)
            ("Offset", next_offset)
            ("Fsize", fsize);
        // the tail was never a complete record, so cutting it away loses nothing
        const Result<void> truncated = co_await detail::truncate_and_sync(_scheduler, fd, next_offset);
        if (!truncated.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "TruncatePartialBlockFailed")
                ("Fd", fd)
                ("Offset", next_offset)
                ("Fsize", fsize)
                ("Err", truncated.err())
                ("Error", strerror(-truncated.err()));
            co_await io::close(_scheduler, fd);
            co_return truncated;
        }
        fsize = static_cast<int64_t>(next_offset);
    }

    if (next_offset != fsize)
    {
        LOG_ERROR(sLogger)
            ("Event", "JournalFileLengthMismatch")
            ("FileName", filename)
            ("Expected", next_offset)
            ("Actual", fsize);
        co_await io::close(_scheduler, fd);
        co_return {ErrCode::DataCorrupt};
    }

    LOG_INFO(sLogger)
        ("Event", "JournalFileLoaded")
        ("FileName", filename)
        ("Fd", fd)
        ("FileSize", fsize)
        ("TxCount", txs.size())
        ("TxCapacity", header.tx_capacity);

    _fd = fd;
    _next_offset = next_offset;
    _tx_indices.swap(txs);
    _header = header;
    co_return {};
}

/// close the file and forget what was loaded from it
yyasio::Task<void> JournalFile::unload()
{
    int fd_to_close = -1;
    std::swap(fd_to_close, _fd);
    if (fd_to_close >= 0)
        co_await io::close(_scheduler, fd_to_close);

    LOG_INFO(sLogger)
        ("Event", "JournalFileUnloaded")
        ("TxCount", _tx_indices.size())
        ("Fd", fd_to_close);

    _tx_indices.clear();
    _next_offset = 0;
    _header = {};
    _fd = -1;
}

/// read the record at position <pos> of the record table back from disk
yyasio::Task<Result<void>> JournalFile::get_by_pos(std::uint32_t pos, message::Transaction* tx, message::SigSet* signatures)
{
    assert (is_loaded());
    if (tx == nullptr || signatures == nullptr)
        co_return Result<void>(ErrCode::Invalid);

    const auto desc = get_tx_desc_by_pos(pos);
    message::Transaction got_tx;
    message::SigSet sigs;
    auto got = co_await JournalHelper(_scheduler).get_transaction(_fd, desc.offset, &got_tx, &sigs);
    if (!got.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "GetTransactionFailed")
            ("Fd", _fd)
            ("Offset", desc.offset)
            ("Index", desc.index)
            ("Err", got.err())
            ("Error", strerror(-got.err()));
        co_return got;
    }

    if (got_tx.index != desc.index)
    {
        LOG_ERROR(sLogger)
            ("Event", "TransactionIndexMismatch")
            ("Fd", _fd)
            ("Offset", desc.offset)
            ("ExpectedIndex", desc.index)
            ("ActualIndex", got_tx.index);
        co_return {ErrCode::DataCorrupt};
    }
    *tx = std::move(got_tx);
    signatures->swap(sigs);
    co_return {};
}

/// crc32 over the whole file, together with the byte count it covered
yyasio::Task<Result<std::uint32_t>> JournalFile::checksum(size_t* bytes_read)
{
    assert (is_loaded());
    std::uint32_t crc32 = 0;
    auto size = co_await tool::get_file_crc32(_scheduler, _fd, &crc32);
    if (size < 0)
    {
        co_return {ErrCode::IOError, static_cast<int>(size)};
    }
    assert (static_cast<uint64_t>(size) == _next_offset);
    *bytes_read = size;
    co_return crc32;
}

/// open the directory and load every journal file in it, in index order
yyasio::Task<Result<void>> JournalSet::load(int parent_fd, const std::string& directory, std::uint64_t base_index)
{
    if (is_loaded())
    {
        LOG_INFO(sLogger)
            ("Event", "LoadJournalFileSetAlreadyLoaded")
            ("Fd", _journal_dir_fd)
            ("JournalFileCount", _files.size());
        co_return {};
    }

    const Result<int> opened = co_await io::open(
        _scheduler, parent_fd, directory, O_DIRECTORY | O_RDONLY);
    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenJournalDirFailed")
            ("Fd", parent_fd)
            ("Dir", directory)
            ("Err", opened.err())
            ("Error", strerror(-opened.err()));
        co_return {ErrCode::IOError, opened.err()};
    }

    int journal_dir_fd = *opened;
    std::map<std::uint64_t, std::unique_ptr<JournalFile>> files;

    auto listed = co_await JournalHelper(_scheduler).list_journals(journal_dir_fd);
    if (!listed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "ListJournalDirFailed")
            ("Fd", journal_dir_fd)
            ("Dir", directory)
            ("Err", listed.err())
            ("Error", strerror(-listed.err()));
        co_await detail::close_journal_files_and_dir(_scheduler, journal_dir_fd, files);
        co_return {listed.code(), listed.err()};
    }

    auto journal_indices = std::move(*listed);
    if (journal_indices.empty())
    {
        LOG_INFO(sLogger)
            ("Event", "LoadJournalFileSetCompleted")
            ("Fd", journal_dir_fd)
            ("JournalFileCount", 0);
        _journal_dir_fd = journal_dir_fd;
        _base_index = base_index;
        co_return {};
    }

    std::uint64_t first_index_in_all_files = JournalFile::kIndexNotExist;
    for (auto iter = journal_indices.rbegin(); iter != journal_indices.rend(); ++iter)
    {
        const bool allow_partial = iter == journal_indices.rbegin();
        auto loaded_file = std::make_unique<JournalFile>(_scheduler);
        auto filename = JournalHelper::journal_file_name(*iter);
        auto loaded = co_await loaded_file->load(journal_dir_fd, filename, allow_partial);
        if (!loaded.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "LoadJournalFileFailed")
                ("Fd", journal_dir_fd)
                ("FileIndex", *iter)
                ("File", filename)
                ("AllowPartial", allow_partial)
                ("Err", loaded.err())
                ("Error", strerror(-loaded.err()));
            co_await detail::close_journal_files_and_dir(_scheduler, journal_dir_fd, files);
            co_return loaded;
        }

        auto next_iter = files.begin();
        files.emplace(*iter, std::move(loaded_file));
        assert (files.begin()->first == *iter);
        const auto& current_file = files.begin()->second;

        if (_force_consecutive && !current_file->is_consecutive())
        {
            LOG_ERROR(sLogger)
                ("Event", "JournalFileNotConsecutive")
                ("Fd", journal_dir_fd)
                ("FileIndex", *iter)
                ("File", filename)
                ("AllowPartial", allow_partial);
            co_await detail::close_journal_files_and_dir(_scheduler, journal_dir_fd, files);
            co_return {ErrCode::DataCorrupt};
        }

        if (next_iter != files.end())
        {
            // a file that is not the newest must hold records
            if (current_file->empty())
            {
                LOG_ERROR(sLogger)
                    ("Event", "JournalFileEmpty")
                    ("Dir", directory)
                    ("FileIndex", *iter)
                    ("File", filename)
                    ("CurrentFileName", filename)
                    ("NextFileName", JournalHelper::journal_file_name(next_iter->first));
                co_await detail::close_journal_files_and_dir(_scheduler, journal_dir_fd, files);
                co_return {ErrCode::DataCorrupt};
            }

            // the two neighbours must not overlap, and must tile when continuity is required
            const auto& next_file = next_iter->second;

            if (next_file->empty())
            {
                continue;
            }

            std::uint64_t current_last_index = current_file->last_index();
            std::uint64_t next_first_index = next_file->first_index();
            std::string event;
            if (current_last_index >= next_first_index)
            {
                event = "JournalFileIndexOverlapped";
            }
            else if (_force_consecutive && current_last_index + 1 != next_first_index)
            {
                event = "JournalFileIndexGapped";
            }
            if (!event.empty())
            {
                LOG_ERROR(sLogger)
                    ("Event", event)
                    ("Fd", journal_dir_fd)
                    ("FileIndex", *iter)
                    ("File", filename)
                    ("CurrentFileName", filename)
                    ("CurrentLastIndex", current_last_index)
                    ("NextFileName", JournalHelper::journal_file_name(next_iter->first))
                    ("NextFirstIndex", next_first_index);
                co_await detail::close_journal_files_and_dir(_scheduler, journal_dir_fd, files);
                co_return {ErrCode::DataCorrupt};
            }
        }

        if (!current_file->empty())
            first_index_in_all_files = current_file->first_index();
    }

    if (first_index_in_all_files != JournalFile::kIndexNotExist)
    {
        if (first_index_in_all_files <= base_index || (_force_consecutive && first_index_in_all_files != base_index + 1))
        {
            LOG_ERROR(sLogger)
                ("Event", "JournalFileIndexInvalid")
                ("Fd", journal_dir_fd)
                ("FileIndex", first_index_in_all_files)
                ("BaseIndex", base_index)
                ("ForceConsecutive", _force_consecutive);
            co_await detail::close_journal_files_and_dir(_scheduler, journal_dir_fd, files);
            co_return {ErrCode::DataCorrupt};
        }
    }

    _journal_dir_fd = journal_dir_fd;
    _files = std::move(files);
    _base_index = base_index;
    co_return {};
}

/// create the file that starts at <index>, load it, and make it the newest one of the set
yyasio::Task<Result<void>> JournalSet::create_journal_file(std::uint64_t start_index)
{
    auto created = co_await JournalHelper(_scheduler).create(_journal_dir_fd, start_index, _tx_per_file);
    if (!created.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "CreateJournalFileFailed")
            ("StartIndex", start_index)
            ("Err", created.err())
            ("Error", strerror(-created.err()));
        co_return created;
    }

    auto new_file = std::make_unique<JournalFile>(_scheduler);
    std::string file_name = JournalHelper::journal_file_name(start_index);
    auto loaded = co_await new_file->load(_journal_dir_fd, file_name, false);
    if (!loaded.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "LoadNewJournalFileFailed")
            ("FileName", file_name)
            ("StartIndex", start_index)
            ("Err", loaded.err())
            ("Error", strerror(-loaded.err()));
        co_await detail::discard_journal_file(_scheduler, _journal_dir_fd, file_name, &new_file);
        co_return loaded;
    }

    _files.emplace(start_index, std::move(new_file));
    co_return {};
}

/// append one transaction to the newest file, creating one when that file is full
yyasio::Task<Result<void>> JournalSet::append(
    const message::Transaction& tx, const message::SigSet& signatures)
{
    assert (is_loaded());

    auto guard = pin_scope();

    // the directory is not re-read here: one removed underneath a loaded set shows up on the next
    // load(), and reading it on every commit is the cost this path exists to avoid
    auto cur_last_index = last_index();
    if ((tx.index <= cur_last_index ||
         (_force_consecutive && tx.index != cur_last_index + 1)))
    {
        LOG_ERROR(sLogger)
            ("Event", "TxIndexInvalid")
            ("TxIndex", tx.index)
            ("LastIndex", cur_last_index)
            ("ForceConsecutive", _force_consecutive);
        co_return {ErrCode::Invalid};
    }

    bool new_file_created = false;
    if (_files.empty() || _files.rbegin()->second->is_full())
    {
        const Result<void> created = co_await create_journal_file(tx.index);
        if (!created.ok())
            co_return created;
        new_file_created = true;
    }

    assert (!_files.empty());

    auto appended = co_await _files.rbegin()->second->append(tx, signatures);
    if (!appended.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "AppendToJournalFileFailed")
            ("TxIndex", tx.index)
            ("FileName", JournalHelper::journal_file_name(_files.rbegin()->first))
            ("Err", appended.err())
            ("Error", strerror(-appended.err()));
        co_return appended;
    }

    LOG_DEBUG(sLogger)
        ("Event", "AppendTransactionSuccess")
        ("TxIndex", tx.index)
        ("JournalFile", JournalHelper::journal_file_name(_files.rbegin()->first))
        ("CreatedFile", new_file_created);
    co_return {};
}

// Append a whole batch, all of it or none of it, into one journal file. The batch goes into the
// newest file when that one has room for all of it, and into a file of its own otherwise -- a batch
// is never split across the boundary, because a part here and the rest there would be two syncs and
// two outcomes. One file means one fdatasync for the whole run, however many records it holds.
//
// The batch is one run of the log, so only its first record is compared against what the set holds:
// each one after it has to follow the record before it. That, and the room the batch needs, are
// checked before anything is written, so a refusal leaves the set exactly as it was: the file that
// was being written into cuts its bytes away, and a file this call created for the batch -- which
// holds no record either -- is dropped again.
yyasio::Task<Result<void>> JournalSet::append_batch(const std::vector<TxWithSignatures>& txs)
{
    assert (is_loaded());

    if (txs.empty())
        co_return {};

    // one file holds at most _tx_per_file records, so a batch above that can never be written as one
    // run: it is refused here rather than split over several files
    if (txs.size() > _tx_per_file)
    {
        LOG_ERROR(sLogger)
            ("Event", "AppendBatchLargerThanJournalFile")
            ("BatchSize", txs.size())
            ("TxPerFile", _tx_per_file);
        co_return {ErrCode::Invalid};
    }

    auto guard = pin_scope();

    auto cur_last_index = last_index();
    for (const TxWithSignatures& entry : txs)
    {
        const message::Transaction* tx = std::get<0>(entry);
        if (tx == nullptr)
        {
            LOG_ERROR(sLogger)
                ("Event", "AppendBatchNullTransaction")
                ("LastIndex", cur_last_index);
            co_return {ErrCode::Invalid};
        }

        if (tx->index <= cur_last_index ||
            (_force_consecutive && tx->index != cur_last_index + 1))
        {
            LOG_ERROR(sLogger)
                ("Event", "TxIndexInvalid")
                ("TxIndex", tx->index)
                ("LastIndex", cur_last_index)
                ("ForceConsecutive", _force_consecutive);
            co_return {ErrCode::Invalid};
        }
        cur_last_index = tx->index;
    }

    const message::Transaction* first_tx = std::get<0>(txs.front());

    // the newest file takes the batch only when it has room for the whole of it -- what it still
    // has left is left to a later append, which keeps this run to one file and one sync
    bool created_file = false;
    if (_files.empty() || _files.rbegin()->second->remaining_capacity() < txs.size())
    {
        const Result<void> created = co_await create_journal_file(first_tx->index);
        if (!created.ok())
            co_return created;
        created_file = true;
    }

    assert (!_files.empty());

    const std::uint64_t file_index = _files.rbegin()->first;
    const std::string file_name = JournalHelper::journal_file_name(file_index);

    const Result<void> wrote = co_await _files.rbegin()->second->append_batch(txs);
    if (!wrote.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "AppendBatchToJournalFileFailed")
            ("FirstTxIndex", first_tx->index)
            ("TxCount", txs.size())
            ("FileName", file_name)
            ("Err", wrote.err())
            ("Error", strerror(-wrote.err()));

        if (created_file)
        {
            // the batch wrote nothing, so the file created for it holds no record either: dropping
            // it leaves the set exactly where it started
            std::unique_ptr<JournalFile> file = std::move(_files.rbegin()->second);
            _files.erase(file_index);
            co_await detail::discard_journal_file(_scheduler, _journal_dir_fd, file_name, &file);
        }
        co_return wrote;
    }

    LOG_DEBUG(sLogger)
        ("Event", "AppendBatchSuccess")
        ("FirstTxIndex", first_tx->index)
        ("LastTxIndex", std::get<0>(txs.back())->index)
        ("TxCount", txs.size())
        ("JournalFile", file_name)
        ("CreatedFile", created_file);
    co_return {};
}

/// describe the full files a receiver has to download: name, size and crc32 over the bytes
yyasio::Task<Result<std::vector<message::FileDesc>>> JournalSet::list_files()
{
    if (!is_loaded())
    {
        LOG_ERROR(sLogger)
            ("Event", "ListFilesUnloadedJournalFileSet");
        co_return Result<std::vector<message::FileDesc>>(ErrCode::Invalid);
    }

    auto guard = pin_scope();
    std::vector<std::uint64_t> indices_to_list;
    for (const auto& [index, file] : _files)
    {
        if (!file->is_full())
            break;
        indices_to_list.push_back(index);
    }

    std::vector<message::FileDesc> descs;
    descs.reserve(indices_to_list.size());
    for (const auto& index : indices_to_list)
    {
        auto& file = _files.at(index);

        size_t file_size = 0;
        std::string file_name = JournalHelper::journal_file_name(index);
        // described through the descriptor the set already holds open, so name, size and crc all
        // describe the bytes load() read rather than whatever the name resolves to by now
        auto res = co_await file->checksum(&file_size);
        if (!res.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "ChecksumJournalFileFailed")
                ("FileName", file_name)
                ("StartIndex", index)
                ("Err", res.err())
                ("Why", strerror(-res.err()));
            co_return {res.code(), res.err()};
        }

        message::FileDesc desc;
        desc.file_name = JournalHelper::journal_file_name(index);
        desc.file_size = file_size;
        desc.crc32 = *res;
        desc.is_directory = false;
        descs.emplace_back(std::move(desc));
    }

    LOG_INFO(sLogger)
        ("Event", "ListJournalFilesCompleted")
        ("JournalFileCount", descs.size());
    co_return descs;
}

/// close the directory and every file in it
yyasio::Task<Result<void>> JournalSet::unload()
{
    assert (!is_pinned()); // caller should check pin before call this

    int fd = -1;
    std::swap(fd, _journal_dir_fd);

    auto journal_cnt = _files.size();
    std::map<std::uint64_t, std::unique_ptr<JournalFile>> files_to_close;

    files_to_close.swap(_files);

    co_await detail::close_journal_files_and_dir(_scheduler, fd, files_to_close);

    assert (_files.empty() && files_to_close.empty());

    LOG_INFO(sLogger)
        ("Event", "UnloadJournalFileSetCompleted")
        ("JournalFileCount", journal_cnt);
    co_return {};
}

/// how many records the loaded files hold altogether
size_t JournalSet::transaction_count() const
{
    assert(is_loaded());

    size_t count = 0;
    for (const auto& item : _files)
    {
        count += item.second->transaction_count();
    }
    return count;
}

/// fill <status> with what this file reports about itself
void JournalFile::dump_status(JournalFileStatus* status) const
{
    status->first_index = first_index();
    status->last_index = last_index();

    status->header.magic = _header.magic;
    status->header.version = _header.version;
    status->header.tx_capacity = _header.tx_capacity;
}

/// fill <status> with the window the set covers and one entry per file, in index order
void JournalSet::dump_status(JournalFileSetStatus* status) const
{
    status->files.clear();
    status->loaded = is_loaded();
    status->pin_cnt = _pin_cnt;
    status->first_index = 0;
    status->last_index = 0;
    if (!is_loaded())
        return;

    status->first_index = first_index();
    status->last_index = last_index();

    for (const auto& [index, file] : _files)
    {
        JournalFileStatus one;
        file->dump_status(&one);
        one.file_name = JournalHelper::journal_file_name(index);
        status->files.push_back(std::move(one));
    }
}

/// the file and position of the first record whose index is >= <index>
JournalFile* JournalSet::lower_bound_pos(std::uint64_t index, std::int32_t* pos)
{
    assert (is_loaded());
    for (const auto& [_, file] : _files)
    {
        if (file->empty())
            continue;
        if (file->last_index() >= index)
        {
            *pos = file->lower_bound_pos(index);
            return file.get();
        }
    }
    return nullptr;
}

/// a cursor at the first record whose index is >= <index>, end() when there is none
JournalSet::TxIterator JournalSet::lower_bound(std::uint64_t index)
{
    int32_t file_pos = 0;
    auto file = lower_bound_pos(index, &file_pos);
    if (!file)
    {
        return end();
    }
    return TxIterator(this, file_pos, file);
}

/// a cursor at the record carrying <index>, end() when the set does not hold it
JournalSet::TxIterator JournalSet::find(std::uint64_t index)
{
    assert (is_loaded());
    int32_t pos = 0;
    auto file = lower_bound_pos(index, &pos); // first record >= index
    if (!file || file->get_tx_desc_by_pos(pos).index != index)
    {
        return end();
    }
    return TxIterator(this, pos, file);
}

/// the digest the journal recorded for <index>, empty when it holds no such record
std::optional<message::TransactionIdType> JournalSet::get_tx_id(std::uint64_t index)
{
    auto iter = find(index);
    if (iter == end())
    {
        return std::nullopt;
    }
    auto tx_id = iter.get_tx_id();
    return tx_id;
}

/// the digest of the record the cursor points at
message::TransactionIdType JournalSet::TxIterator::get_tx_id()
{
    assert (_file);
    return _file->get_tx_desc_by_pos(_file_pos).tx_id;
}

/// read the record the cursor points at, with its signatures
yyasio::Task<Result<void>> JournalSet::TxIterator::get(message::Transaction* tx, message::SigSet* signatures)
{
    assert (_file && _file_pos >= 0);
    assert (tx != nullptr && signatures != nullptr);

    auto got = co_await _file->get_by_pos(_file_pos, tx, signatures);
    co_return got;
}

/// advance in place, or become end() when the set holds no further record
void JournalSet::TxIterator::forward()
{
    assert (_file && _file_pos >= 0);
    if (static_cast<size_t>(_file_pos) + 1 < _file->transaction_count())
    {
        ++_file_pos;
        return;
    }

    std::int32_t file_pos = 0;
    auto file = _set->lower_bound_pos(_file->last_index() + 1, &file_pos);
    if (!file)
    {
        _file = nullptr;
        _file_pos = -1;
        return;
    }

    assert (file_pos == 0); // should got next tx as next file's first tx

    _file = file;
    _file_pos = file_pos;
}


} // namespace raft

} // namespace yyraft
