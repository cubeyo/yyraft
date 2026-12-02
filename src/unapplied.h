#pragma once

#include <limits>
#include <memory>
#include <span>

#include "io.h"
#include "recycle.h"
#include "config.h"
#include "journal.h"
#include "message.h"
#include "tool.h"
#include "yyasio.h"

namespace yyraft
{
namespace raft
{

class TransactionCache;

/// \brief what the unapplied-transaction module reports to the status endpoint
/// Holds scalar fields and other status structs only: a report is a copy taken while the manager
/// stands still, so it stays valid after the manager has moved on
struct UnappliedStatus
{
    /// the journal the pending transactions are backed by
    JournalFileSetStatus journal;
};

class UnappliedTxManager
{
public:
    constexpr static std::uint64_t kIndexNotExist = std::numeric_limits<std::uint64_t>::max();

public:
    static const tool::FileNameFormatter& dir_name_formatter()
    {
        static const tool::FileNameFormatter formatter("unapplied_");
        return formatter;
    }

    /// the name the file created for <index> is stored under
    static std::string unapplied_journal_dir_name(std::uint64_t index)
    {
        return dir_name_formatter().name(index);
    }

    /// whether <name> is a journal file name, and the index it carries when it is
    static bool is_unapplied_journal_dir_name(const std::string& name, std::uint64_t* index)
    {
        return dir_name_formatter().is_valid_name(name, index);
    }

    static yyasio::Task<Result<std::set<std::uint64_t>>> list_unapplied_journal_dirs(yyasio::Scheduler* scheduler, int parent_dir_fd)
    {
        std::set<std::uint64_t> indices;
        int ec = 0;
        const std::vector<std::string> dir_list =
            co_await tool::get_file_list_by_fd_async(scheduler, parent_dir_fd, &ec, 0, true);
        if (ec != 0)
            co_return {ErrCode::IOError, -ec};
        for (const auto& name : dir_list)
        {
            std::uint64_t index;
            if (is_unapplied_journal_dir_name(name, &index))
                indices.insert(index);
        }
        co_return {std::move(indices)};
    }

    static yyasio::Task<Result<void>> create_unapplied_journal_dir(yyasio::Scheduler* scheduler, int parent_dir_fd, std::uint64_t index)
    {
        const std::string dir_name = unapplied_journal_dir_name(index);
        const Result<void> created = co_await io::make_dir(scheduler, parent_dir_fd, dir_name);
        if (!created.ok())
        {
            co_return created;
        }
        co_return {};
    }

public:
    explicit UnappliedTxManager(
        yyasio::Scheduler* scheduler,
        const Config& config,
        RecycleHandler* recycle_handler)
        : _scheduler(scheduler)
        , _tx_per_file(config.raft.uncommitted_journal_tx_per_file)
        , _tx_per_dir(config.raft.uncommitted_journal_tx_per_dir)
        , _recycle_handler(recycle_handler)
    {
        // a run the journal cannot take as one batch would be refused as a whole, turning every
        // append_batch() into a permanent failure rather than a loud one
        assert (config.raft.unapplied_append_batch_size > 0);
        assert (config.raft.unapplied_append_batch_size <= _tx_per_file);
    }

    ~UnappliedTxManager()
    {
        if (_dirfd >= 0)
            ::close(_dirfd);
        _dirfd = -1;
    }

    yyasio::Task<Result<void>> load(
        int fd, const std::string& directory, std::uint64_t applied_index, TransactionCache* cache);
    yyasio::Task<Result<void>> unload();
    bool is_loaded() const { return _dirfd >= 0; }

    std::optional<std::uint64_t> last_index() const;

    yyasio::Task<Result<void>> append(const message::Transaction& tx);

    /// \brief persist a consecutive run of transactions with one fdatasync, answering how many went in
    /// The run goes in as one batch: either every record reaches the disk or none does. A run longer
    /// than what the current directory still takes is cut at the directory boundary, so the caller
    /// signs exactly what was persisted. Callers build the run against dir_remaining_capacity(), which
    /// keeps that cut from happening in practice.
    yyasio::Task<Result<std::size_t>> append_batch(std::span<message::Transaction> txs);

    /// \brief how many records the current directory still takes before it rolls over
    /// A directory already at its limit rolls over on the next append_batch(), so what it takes is what
    /// a fresh one takes. That keeps the answer usable as a run bound: it never comes back 0, and a
    /// caller trimming a run to it needs no rollover case.
    std::size_t dir_remaining_capacity() const;
    size_t size() const;

    yyasio::Task<void> truncate_journal(std::uint64_t applied_index);

    /// \brief fill <status> with what this manager reports (see UnappliedStatus)
    void dump_status(UnappliedStatus* status) const;

private:
    yyasio::Task<Result<void>> switch_journal(std::uint64_t index);

    yyasio::Scheduler* _scheduler;
    std::uint32_t _tx_per_file;
    std::uint32_t _tx_per_dir;
    RecycleHandler* _recycle_handler;

    int _dirfd = -1;
    std::unique_ptr<JournalSet> _journal;
};

}
}
