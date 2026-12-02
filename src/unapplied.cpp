#include <algorithm>
#include <iterator>
#include <limits>

#include "cache.h"
#include "io.h"
#include "log.h"
#include "tool.h"
#include "unapplied.h"

static auto sLogger = yyraft::log::get_logger("raft");

namespace yyraft
{
namespace raft
{

yyasio::Task<Result<void>> UnappliedTxManager::load(
    int fd, const std::string& directory, std::uint64_t applied_index, TransactionCache* cache)
{
    assert (!is_loaded());
    assert (cache != nullptr);

    const auto opened = co_await io::open(_scheduler, fd, directory, O_DIRECTORY | O_RDONLY);
    if (!opened.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "OpenDirFailed")
            ("Dir", directory)
            ("Err", opened.err())
            ("Error", strerror(-opened.err()));
        co_return Result<void>(ErrCode::IOError, opened.err());
    }

    int dirfd = *opened;
    auto listed = co_await list_unapplied_journal_dirs(_scheduler, dirfd);
    if (!listed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "ListUnappliedDirFailed")
            ("ParentDir", directory)
            ("Err", listed.err())
            ("Error", strerror(-listed.err()));
        co_await io::close(_scheduler, dirfd);
        co_return {listed.code(), listed.err()};
    }

    const std::set<std::uint64_t>& indices = *listed;
    for (const auto& index : indices)
    {
        LOG_DEBUG(sLogger)
            ("Event", "GotUnappliedJournalDir")
            ("Dir", directory)
            ("Index", index);
    }

    // the journals to read, oldest first
    std::vector<std::uint64_t> to_load;
    if (indices.empty())
    {
        // nothing to continue: the first journal is named after the index the caller loaded over,
        // the same way every later one is named after the record that starts it
        auto created = co_await create_unapplied_journal_dir(_scheduler, dirfd, applied_index);
        if (!created.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "CreateJournalDirFailed")
                ("ParentDir", directory)
                ("Err", created.err())
                ("Error", strerror(-created.err()));
            co_await io::close(_scheduler, dirfd);
            co_return created;
        }
        to_load.push_back(applied_index);
    }
    else
    {
        // the reading starts at the last journal based at or below applied_index: an older one holds
        // nothing but records the chain has moved past, so nothing below it is worth reading
        auto first = indices.upper_bound(applied_index);
        if (first != indices.begin())
            --first;
        to_load.assign(first, indices.end());
    }

    // every journal but the newest is only read: its records are added to the cache and the set is
    // unloaded again. The newest is the one the next append continues, so it stays open
    std::unique_ptr<JournalSet> newest;
    for (std::size_t i = 0; i < to_load.size(); i++)
    {
        const std::string journal_dir_name = unapplied_journal_dir_name(to_load[i]);
        auto journal = std::make_unique<JournalSet>(_scheduler, false, _tx_per_file);
        const Result<void> loaded = co_await journal->load(dirfd, journal_dir_name, to_load[i]);
        if (!loaded.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "LoadUnappliedJournalFailed")
                ("Dir", journal_dir_name)
                ("Err", loaded.err())
                ("Error", strerror(-loaded.err()));
            if (journal->is_loaded())
                co_await journal->unload();
            co_await io::close(_scheduler, dirfd);
            co_return loaded;
        }

        // what the chain has already applied is not a vote this node still holds: the records worth
        // keeping are the ones above applied_index
        Result<void> got {};
        {
            auto iter = journal->lower_bound(applied_index + 1);
            while (iter != journal->end())
            {
                message::Transaction tx;
                message::SigSet sigs;
                got = co_await iter.get(&tx, &sigs);
                if (!got.ok())
                    break;
                // the journal keeps the record, not the proof: the vote is restored by signing the
                // record again, which the caller does once this load has filled the cache
                assert (sigs.empty());
                cache->add(tx);
                iter.forward();
            }
        } // the cursor has to be gone before the set is unloaded

        if (!got.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "GetTransactionFromJournalFailed")
                ("Dir", journal_dir_name)
                ("Err", got.err())
                ("Error", strerror(-got.err()));
            co_await journal->unload();
            co_await io::close(_scheduler, dirfd);
            co_return got;
        }

        if (i + 1 == to_load.size())
        {
            newest = std::move(journal);
        }
        else
        {
            co_await journal->unload();
        }
    }

    _dirfd = dirfd;
    _journal = std::move(newest);
    co_return {};
}

yyasio::Task<Result<void>> UnappliedTxManager::unload()
{
    int dir_to_close = -1;
    std::swap(dir_to_close, _dirfd);
    std::unique_ptr<JournalSet> journal_to_unload;
    journal_to_unload.swap(_journal);

    if (dir_to_close >= 0)
    {
        co_await io::close(_scheduler, dir_to_close);
    }

    if (journal_to_unload && journal_to_unload->is_loaded())
    {
        co_await journal_to_unload->unload();
    }
    co_return {};
}

yyasio::Task<Result<void>> UnappliedTxManager::switch_journal(std::uint64_t index)
{
    assert (is_loaded());
    auto created = co_await create_unapplied_journal_dir(_scheduler, _dirfd, index);
    if (!created.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "CreateJournalDirFailed")
            ("Dir", unapplied_journal_dir_name(index))
            ("Err", created.err())
            ("Error", strerror(-created.err()));
        co_return created;
    }

    auto journal_dir_name = unapplied_journal_dir_name(index);
    auto journal = std::make_unique<JournalSet>(_scheduler, false, _tx_per_file);
    const Result<void> loaded = co_await journal->load(_dirfd, journal_dir_name, index);
    if (!loaded.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "LoadUnappliedJournalFailed")
            ("Dir", journal_dir_name)
            ("Err", loaded.err())
            ("Error", strerror(-loaded.err()));
        auto removed = co_await io::unlink(_scheduler, _dirfd, journal_dir_name, AT_REMOVEDIR);
        if (!removed.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "RemoveTempJournalDirFailed")
                ("Dir", journal_dir_name)
                ("Err", removed.err())
                ("Error", strerror(-removed.err()));
        }
        co_return loaded;
    }

    journal.swap(_journal);

    // the directory left behind stays where it is: whether it still holds a record the chain has not
    // moved past is a question about the applied index, and truncate_journal() answers it from there
    if (journal && journal->is_loaded())
        co_await journal->unload();

    co_return {};
}

yyasio::Task<void> UnappliedTxManager::truncate_journal(std::uint64_t applied_index)
{
    assert (is_loaded());
    assert (_recycle_handler);

    auto listed = co_await list_unapplied_journal_dirs(_scheduler, _dirfd);
    if (!listed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "ListUnappliedDirFailed")
            ("Err", listed.err())
            ("Error", strerror(-listed.err()));
        co_return;
    }

    const std::set<std::uint64_t>& indices = *listed;

    // the journal to keep is the last one based at or below applied_index: it is the only one that can
    // still hold a record the chain has not moved past. It is kept, and so is every journal newer
    // than it -- the one being written falls into that range by construction
    auto keep = indices.upper_bound(applied_index);
    if (keep == indices.begin())
        co_return;
    --keep;

    for (auto iter = indices.begin(); iter != keep; ++iter)
    {
        const std::string dir_name = unapplied_journal_dir_name(*iter);
        const bool moved = co_await _recycle_handler->delete_path(_dirfd, dir_name);
        if (!moved)
        {
            LOG_ERROR(sLogger)
                ("Event", "TruncateJournalDirFailed")
                ("Dir", dir_name)
                ("Index", *iter)
                ("AppliedIndex", applied_index);
            continue;
        }
        LOG_INFO(sLogger)
            ("Event", "TruncateJournalDir")
            ("Dir", dir_name)
            ("Index", *iter)
            ("AppliedIndex", applied_index);
    }
}

std::optional<std::uint64_t> UnappliedTxManager::last_index() const
{
    assert (is_loaded());

    if (_journal->transaction_count() == 0)
        return std::nullopt;
    return _journal->last_index();
}

yyasio::Task<Result<void>> UnappliedTxManager::append(const message::Transaction& tx)
{
    assert (is_loaded());
    if (_journal->transaction_count() >= _tx_per_dir)
    {
        // the new journal is loaded over the index just below the record that starts it: a set
        // refuses an append whose index is not greater than the index it was loaded over, and the
        // directory is named after that same index, the way the first load() names its own
        auto switched = co_await switch_journal(tx.index - 1);
        if (!switched.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "SwitchJournalFailed")
                ("TxIndex", tx.index)
                ("Err", switched.err())
                ("Error", strerror(-switched.err()));
            co_return switched;
        }
        assert (is_loaded());
        assert (size() == 0);
    }

    const Result<void> appended = co_await _journal->append(tx, {});
    if (!appended.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "AppendSignedTransactionFailed")
            ("TxIndex", tx.index)
            ("TxId", tool::hexlify(tool::get_tx_id(tx)))
            ("Err", appended.err())
            ("Error", strerror(-appended.err()));
        co_return appended;
    }
    co_return {};
}

yyasio::Task<Result<std::size_t>> UnappliedTxManager::append_batch(std::span<message::Transaction> txs)
{
    assert (is_loaded());
    if (txs.empty())
        co_return std::size_t{0};

    if (_journal->transaction_count() >= _tx_per_dir)
    {
        // the same rollover the single-record path does, and for the same reason: a set refuses a
        // record whose index is not above the one it was loaded over, so the new directory is named
        // after the index the run continues from
        auto switched = co_await switch_journal(txs.front().index - 1);
        if (!switched.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "SwitchJournalFailed")
                ("TxIndex", txs.front().index)
                ("Err", switched.err())
                ("Error", strerror(-switched.err()));
            co_return {switched.code(), switched.err()};
        }
        assert (is_loaded());
        assert (size() == 0);
    }

    // callers trim the run to dir_remaining_capacity() before it gets here, so this only cuts when
    // the run was built against another view of the directory; keeping the cut means a record never
    // spills into a directory named after a different index
    const std::size_t count = std::min(txs.size(), dir_remaining_capacity());

    std::vector<TxWithSignatures> items;
    items.reserve(count);
    for (std::size_t i = 0; i < count; i++)
        items.emplace_back(&txs[i], message::SigSet{});

    const Result<void> appended = co_await _journal->append_batch(items);
    if (!appended.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "AppendSignedTransactionsBatchFailed")
            ("FirstIndex", txs.front().index)
            ("Count", count)
            ("Err", appended.err())
            ("Error", strerror(-appended.err()));
        co_return {appended.code(), appended.err()};
    }

    LOG_DEBUG(sLogger)
        ("Event", "AppendSignedTransactionsBatchSuccess")
        ("FirstIndex", txs.front().index)
        ("LastIndex", txs[count - 1].index)
        ("Count", count);
    co_return count;
}

std::size_t UnappliedTxManager::dir_remaining_capacity() const
{
    assert (is_loaded());
    const std::size_t used = _journal->transaction_count();
    // a full directory rolls over on the next append_batch(), and the run that starts it has a whole
    // _tx_per_dir to spend, so that is what it takes
    return used < _tx_per_dir ? static_cast<std::size_t>(_tx_per_dir) - used
                              : static_cast<std::size_t>(_tx_per_dir);
}

size_t UnappliedTxManager::size() const
{
    assert (is_loaded());
    return _journal->transaction_count();
}

void UnappliedTxManager::dump_status(UnappliedStatus* status) const
{
    status->journal = JournalFileSetStatus{};
    if (is_loaded())
    {
        _journal->dump_status(&status->journal);
    }
}

}
}
