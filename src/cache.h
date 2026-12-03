#pragma once

#include <memory>
#include <algorithm>
#include <set>
#include <variant>
#include <vector>
#include <map>
#include <list>

#include "message.h"
#include "encryption.h"
#include "tool.h"

namespace yyraft
{
namespace raft
{

struct SigFeedQueueItem
{
    message::TxInfo tx_info {0, {}};
    encryption::signature_t sig {};
};

struct TxAdvertiseQueueItem
{
    message::TxInfo tx_info {0, {}};
};

using TxSignatureMap = std::map<encryption::signature_t, std::tuple<std::uint64_t, encryption::pubkey_t>>;

struct TxItem
{
    explicit TxItem (const message::Transaction& tx, std::uint64_t tx_advertise_index)
        : tx(tx)
        , tx_id(tool::get_tx_id(tx))
        , advertise_index(tx_advertise_index)
    {
    }

    message::Transaction tx;
    message::TransactionIdType tx_id;
    std::uint64_t advertise_index = 0;
    TxSignatureMap signatures;
    std::set<encryption::pubkey_t> signers;

    bool has_signature(const encryption::signature_t& sig) const
    {
        return signatures.contains(sig);
    }

    bool add_signature(const encryption::signature_t& sig, std::uint64_t feed_queue_idx)
    {
        assert (!signatures.contains(sig));

        encryption::pubkey_t pubkey {};
        if (encryption::recover_pubkey(tx_id, sig, &pubkey))
        {
            signatures[sig] = std::make_tuple(feed_queue_idx, pubkey);
            signers.insert(pubkey);
            return true;
        }
        return false;
    }

    bool is_signed_by(encryption::pubkey_t signer) const
    {
        return signers.contains(signer);
    }

    bool is_vote_for(encryption::pubkey_t new_leader) const
    {
        auto iter = std::find_if(tx.operations.begin(), tx.operations.end(), [](auto& op){
            return std::holds_alternative<message::RaftOp>(op) &&
                std::holds_alternative<message::ElectLeader>(std::get<message::RaftOp>(op).op);
        });
        if (iter == tx.operations.end())
            return false;
        return std::get<message::ElectLeader>(std::get<message::RaftOp>(*iter).op).pubkey == new_leader;
    }

    bool has_raft_op() const
    {
        return std::any_of(tx.operations.begin(), tx.operations.end(), [](auto& op) {
            return std::holds_alternative<message::RaftOp>(op);
        });
    }
};

using TxItemPtr = std::shared_ptr<TxItem>;

using TxMap = std::map<message::TxInfo, TxItemPtr, message::TxInfoCmp>;

/// \brief a half-open range over the entries of one index in the cache
/// The cache is keyed by <index, tx_id>, so the entries of one index are contiguous and callers that
/// only iterate them need no container of their own: the old get(index) built a vector of <TxInfo,
/// TxItemPtr> tuples, which on the apply path is one allocation per index for nothing.
template<typename Iter>
struct TxRange
{
    Iter first;
    Iter last;

    Iter begin() const { return first; }
    Iter end() const { return last; }

    bool empty() const { return first == last; }

    std::size_t size() const { return static_cast<std::size_t>(std::distance(first, last)); }
};

struct TransactionCacheStatus
{
    std::uint64_t smallest_index = 0;
    std::uint64_t largest_index = 0;
    std::size_t size = 0;
    std::size_t pending_signatures = 0;
};

// in-memory transaction cache
class TransactionCache
{
public:
    /// \brief add tx into cache, return true if the tx is new
    bool add(const message::Transaction& tx)
    {
        const auto tx_id = tool::get_tx_id(tx);
        message::TxInfo tx_info {tx.index, tx_id};
        auto [iter, is_new] = _cache.try_emplace(tx_info);

        if (!is_new)
            return false;

        auto advertise_seq = add_txinfo_to_advertise_queue(tx_info);
        iter->second = std::make_shared<TxItem>(TxItem {tx, advertise_seq});

        auto iter2 = _pending_signatures.find(tx_info);
        if (iter2 == _pending_signatures.end())
            return true;

        for (const auto& sig : iter2->second)
        {
            assert (!iter->second->has_signature(sig));
            auto sig_feed_seq = add_sig_to_feed_queue(tx_info, sig);
            bool added = iter->second->add_signature(sig, sig_feed_seq);
            if (!added)
            {
                erase_sig_feed_item(sig_feed_seq);
            }
        }

        _pending_signatures.erase(iter2);
        return true;
    }


    /// \brief merge signatures for already exist tx
    /// if the transaction is not cached, add the signatures to _pending_signatures
    size_t add_signatures(const message::TxInfo& tx_info, const message::SigSet& sigs, bool* tx_exists)
    {
        size_t add_cnt = 0;
        auto iter = _cache.find(tx_info);
        if (iter == _cache.end())
        {
            _pending_signatures[tx_info].insert(sigs.begin(), sigs.end());
            *tx_exists = false;
            return add_cnt;
        }

        auto& item = iter->second;
        for (const auto& sig: sigs)
        {
            if (item->has_signature(sig))
                continue;
            auto sig_feed_index = add_sig_to_feed_queue(tx_info, sig);
            bool added = item->add_signature(sig, sig_feed_index);
            if (!added)
            {
                erase_sig_feed_item(sig_feed_index);
            }
            else
            {
                ++add_cnt;
            }
        }
        *tx_exists = true;
        return add_cnt;
    }

    size_t add_signature(const message::TxInfo& tx_info, const encryption::signature_t& sig, bool* tx_exists)
    {
        return add_signatures(tx_info, {sig}, tx_exists);
    }

    // truncate all transactions with smaller or equal index
    void truncate(std::uint64_t applied_index)
    {
        message::TxInfo tx_info {applied_index + 1, {0}};
        {
            auto iter_end = _cache.lower_bound(tx_info);
            auto iter = _cache.begin();
            while (iter != iter_end)
            {
                auto& item = iter->second;
                erase_tx_advertise_item(item->advertise_index);
                for (const auto& [sig, val] : item->signatures)
                    erase_sig_feed_item(std::get<0>(val));
                iter = _cache.erase(iter);
            }
        }

        _pending_signatures.erase(_pending_signatures.begin(), _pending_signatures.lower_bound(tx_info));
    }

    const TxItemPtr get(const message::TxInfo& tx_info) const
    {
        auto iter = _cache.find(tx_info);
        if (iter == _cache.end())
            return nullptr;
        return iter->second;
    }

    /// \brief get all tx with same index
    std::vector<std::tuple<message::TxInfo, TxItemPtr>> get(std::uint64_t index) const
    {
        std::vector<std::tuple<message::TxInfo, TxItemPtr>> txs;
        message::TxInfo tx_info {index, {0}};
        auto iter = _cache.upper_bound(tx_info);
        while (iter != _cache.end() && iter->first.index == index)
        {
            txs.push_back(std::make_tuple(iter->first, iter->second));
            ++iter;
        }
        return txs;
    }

    /// \brief the entries at <index>, without copying them out of the map
    TxRange<TxMap::iterator> range(std::uint64_t index)
    {
        return {_cache.lower_bound(message::TxInfo {index, {0}}),
                _cache.lower_bound(message::TxInfo {index + 1, {0}})};
    }

    TxRange<TxMap::const_iterator> range(std::uint64_t index) const
    {
        return {_cache.lower_bound(message::TxInfo {index, {0}}),
                _cache.lower_bound(message::TxInfo {index + 1, {0}})};
    }

    bool contains(const message::TxInfo& tx_info) const
    {
        return _cache.contains(tx_info);
    }

    const TxMap& cache() const
    {
        return _cache;
    }

    size_t size() const
    {
        return _cache.size();
    }

    std::uint64_t largest_index() const
    {
        assert (_cache.size() > 0);
        return _cache.rbegin()->first.index;
    }

    std::uint64_t smallest_index() const
    {
        assert (_cache.size() > 0);
        return _cache.begin()->first.index;
    }

    /// \brief fill <status> with what this cache reports (see TransactionCacheStatus)
    void dump_status(TransactionCacheStatus* status) const
    {
        status->size = _cache.size();
        status->pending_signatures = _pending_signatures.size();
        status->smallest_index = _cache.empty()
            ? std::numeric_limits<std::uint64_t>::max() : _cache.begin()->first.index;
        status->largest_index = _cache.empty()
            ? std::numeric_limits<std::uint64_t>::max() : _cache.rbegin()->first.index;
    }

    void get_tx_to_advertise(
        std::uint64_t* advertised_seq,
        const message::TxInfoSet& txs_they_advertised,
        const message::TxInfoSet& txs_they_newly_advertised,
        std::uint64_t peer_applied_index,
        message::TxInfoSet* txs_to_advertise,
        std::uint32_t max_cnt)
    {
        assert (txs_to_advertise);
        std::uint64_t last_seq = *advertised_seq;
        auto iter = _transaction_advertise_queue.upper_bound(last_seq);

        while (max_cnt > 0 && iter != _transaction_advertise_queue.end())
        {
            if (iter->second.tx_info.index > peer_applied_index &&
                !txs_they_advertised.contains(iter->second.tx_info) &&
                !txs_they_newly_advertised.contains(iter->second.tx_info))
            {
                txs_to_advertise->insert(iter->second.tx_info);
                max_cnt--;
            }
            last_seq = iter->first;
            iter++;
        }

        *advertised_seq = last_seq;
    }

    void get_signatures_to_feed(
        std::uint64_t* scanned_index,
        const message::TxSigMap& sigs_they_advertised,
        const message::TxSigMap& sigs_we_advertised,
        std::uint64_t peer_applied_index,
        message::TxSigMap* sigs_to_feed,
        std::uint32_t max_cnt)
    {
        assert (sigs_to_feed);

        auto iter = _signature_feed_queue.upper_bound(*scanned_index);
        std::uint64_t last_index_scanned = *scanned_index;

        while (max_cnt > 0 && iter != _signature_feed_queue.end())
        {
            auto& [tx_info, sig] = iter->second;
            bool has_advertised = tx_info.index <= peer_applied_index;
            if (!has_advertised)
            {
                auto iter2 = sigs_we_advertised.find(tx_info);
                if (iter2 != sigs_we_advertised.end() && iter2->second.contains(sig))
                    has_advertised = true;
            }
            if (!has_advertised)
            {
                auto iter2 = sigs_they_advertised.find(tx_info);
                if (iter2 != sigs_they_advertised.end() && iter2->second.contains(sig))
                    has_advertised = true;
            }
            if (!has_advertised)
            {
               (*sigs_to_feed)[tx_info].insert(sig);
               max_cnt--;
            }
            last_index_scanned = iter->first;
            iter++;
        }
        *scanned_index = last_index_scanned;
    }

private:
    std::uint64_t add_sig_to_feed_queue(const message::TxInfo& tx_info, const encryption::signature_t& sig)
    {
        _signature_feed_queue_last_seq++;
        _signature_feed_queue.emplace_hint(
            _signature_feed_queue.end(),
             _signature_feed_queue_last_seq,
              SigFeedQueueItem {tx_info, sig});
        return _signature_feed_queue_last_seq;
    }

    std::uint64_t add_txinfo_to_advertise_queue(const message::TxInfo& tx_info)
    {
        _tx_advertise_queue_last_seq++;
        _transaction_advertise_queue.emplace_hint(
            _transaction_advertise_queue.end(),
             _tx_advertise_queue_last_seq,
              TxAdvertiseQueueItem {tx_info});
        return _tx_advertise_queue_last_seq;
    }

    void erase_tx_advertise_item(std::uint64_t seq)
    {
        _transaction_advertise_queue.erase(seq);
    }

    void erase_sig_feed_item(std::uint64_t seq)
    {
        _signature_feed_queue.erase(seq);
    }

private:
    TxMap _cache;
    std::map<message::TxInfo, message::SigSet, message::TxInfoCmp> _pending_signatures;

    std::map<std::uint64_t, TxAdvertiseQueueItem> _transaction_advertise_queue;
    std::map<std::uint64_t, SigFeedQueueItem> _signature_feed_queue;

    std::uint64_t _signature_feed_queue_last_seq = 0;
    std::uint64_t _tx_advertise_queue_last_seq = 0;
};

}
}
