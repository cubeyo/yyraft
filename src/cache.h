#pragma once

#include <memory>
#include <algorithm>
#include <set>
#include <variant>
#include <vector>
#include <map>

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

using TxSignatureMap = std::map<encryption::signature_t,
    std::tuple<
        std::uint64_t, // feed queue index
        encryption::pubkey_t, // signer pubkey recovered
        std::set<message::NodeId> // peers known to hold this signature
    >>;

/// \brief one "this peer holds this signature of this transaction" fact
using PeerKnownSignatureKey = std::tuple<message::NodeId, message::TxInfo, encryption::signature_t>;

/// \brief orders the facts by peer first, so that everything one peer holds is one range
/// TxInfo has no operator< of its own, it only comes with TxInfoCmp, so the tuple cannot be
/// compared element by element
struct PeerKnownSignatureCmp
{
    bool operator()(const PeerKnownSignatureKey& a, const PeerKnownSignatureKey& b) const
    {
        if (std::get<0>(a) != std::get<0>(b))
            return std::get<0>(a) < std::get<0>(b);

        message::TxInfoCmp tx_cmp;
        if (tx_cmp(std::get<1>(a), std::get<1>(b)))
            return true;
        if (tx_cmp(std::get<1>(b), std::get<1>(a)))
            return false;

        return std::get<2>(a) < std::get<2>(b);
    }
};

/// \brief the index above turned round by peer, so that one disconnection can drop every entry it
/// holds. it mirrors the third element of TxSignatureMap and has to be kept in step with it
using PeerKnownSignatureSet = std::set<PeerKnownSignatureKey, PeerKnownSignatureCmp>;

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
            signatures[sig] = std::make_tuple(feed_queue_idx, pubkey, std::set<message::NodeId> {});
            signers.insert(pubkey);
            return true;
        }
        return false;
    }

    /// \brief the peers known to hold <sig>, empty when the signature itself is not here
    const std::set<message::NodeId>& known_by(const encryption::signature_t& sig) const
    {
        static const std::set<message::NodeId> none;
        auto iter = signatures.find(sig);
        return iter == signatures.end() ? none : std::get<2>(iter->second);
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
    /// (peer, transaction, signature) entries in the peer index, the price of the seen sets
    std::size_t peer_known_signatures = 0;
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

        for (const auto& [sig, seen] : iter2->second)
        {
            assert (!iter->second->has_signature(sig));
            auto sig_feed_seq = add_sig_to_feed_queue(tx_info, sig);
            bool added = iter->second->add_signature(sig, sig_feed_seq);
            if (!added)
            {
                erase_sig_feed_item(sig_feed_seq);
                continue;
            }
            for (const auto& peer : seen)
                mark_known(peer, tx_info, sig);
        }

        _pending_signatures.erase(iter2);
        return true;
    }


    /// \brief merge signatures for already exist tx
    /// the signatures carry the peers known to hold them; when the transaction is not cached the
    /// same pairs go to _pending_signatures and are replayed by add()
    size_t add_signatures(const message::TxInfo& tx_info, const message::SigSeenMap& sigs, bool* tx_exists)
    {
        size_t add_cnt = 0;
        auto iter = _cache.find(tx_info);
        if (iter == _cache.end())
        {
            auto& pending = _pending_signatures[tx_info];
            for (const auto& [sig, seen] : sigs)
                pending[sig].insert(seen.begin(), seen.end());
            *tx_exists = false;
            return add_cnt;
        }

        auto& item = iter->second;
        for (const auto& [sig, seen] : sigs)
        {
            bool valid = item->has_signature(sig);
            if (!valid)
            {
                auto sig_feed_index = add_sig_to_feed_queue(tx_info, sig);
                valid = item->add_signature(sig, sig_feed_index);
                if (!valid)
                {
                    erase_sig_feed_item(sig_feed_index);
                }
                else
                {
                    ++add_cnt;
                }
            }
            // a signature we failed to recover gets no index entry
            if (valid)
            {
                for (const auto& peer : seen)
                    mark_known(peer, tx_info, sig);
            }
        }
        *tx_exists = true;
        return add_cnt;
    }

    size_t add_signatures(const message::TxInfo& tx_info, const message::SigSet& sigs, bool* tx_exists)
    {
        message::SigSeenMap seen_sigs;
        for (const auto& sig : sigs)
            seen_sigs[sig];
        return add_signatures(tx_info, seen_sigs, tx_exists);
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

        // the peer index mirrors the per-signature sets dropped above, so the same range goes with it
        auto fact_iter = _peer_known_signatures.begin();
        while (fact_iter != _peer_known_signatures.end())
        {
            if (std::get<1>(*fact_iter).index <= applied_index)
                fact_iter = _peer_known_signatures.erase(fact_iter);
            else
                ++fact_iter;
        }
    }

    /// \brief the peers we believe hold <sig> of <tx_info>
    const std::set<message::NodeId>& known_by(const message::TxInfo& tx_info, const encryption::signature_t& sig) const
    {
        static const std::set<message::NodeId> none;
        auto iter = _cache.find(tx_info);
        if (iter == _cache.end())
            return none;
        return iter->second->known_by(sig);
    }

    /// \brief whether we believe <peer> holds <sig> of <tx_info>
    bool has_known(const message::NodeId& peer, const message::TxInfo& tx_info, const encryption::signature_t& sig) const
    {
        return _peer_known_signatures.contains(PeerKnownSignatureKey {peer, tx_info, sig});
    }

    /// \brief record that <peer> holds <sig> of <tx_info>, idempotent
    void mark_known(const message::NodeId& peer, const message::TxInfo& tx_info, const encryption::signature_t& sig)
    {
        auto iter = _cache.find(tx_info);
        if (iter == _cache.end())
            return;

        auto sig_iter = iter->second->signatures.find(sig);
        if (sig_iter == iter->second->signatures.end())
            return;

        if (!_peer_known_signatures.emplace(peer, tx_info, sig).second)
            return;

        std::get<2>(sig_iter->second).insert(peer);
    }

    void mark_known(const message::NodeId& peer, const message::TxInfo& tx_info, const message::SigSet& sigs)
    {
        for (const auto& sig : sigs)
            mark_known(peer, tx_info, sig);
    }

    void mark_known(const std::set<message::NodeId>& peers, const message::TxInfo& tx_info, const encryption::signature_t& sig)
    {
        for (const auto& peer : peers)
            mark_known(peer, tx_info, sig);
    }

    /// \brief forget what <peer> holds, so that it is fed again once it comes back
    void on_peer_disconnected(const message::NodeId& peer)
    {
        auto iter = _peer_known_signatures.lower_bound(PeerKnownSignatureKey {peer, {0, {}}, {}});
        while (iter != _peer_known_signatures.end() && std::get<0>(*iter) == peer)
        {
            const auto& tx_info = std::get<1>(*iter);
            const auto& sig = std::get<2>(*iter);
            auto cache_iter = _cache.find(tx_info);
            if (cache_iter != _cache.end())
            {
                auto sig_iter = cache_iter->second->signatures.find(sig);
                if (sig_iter != cache_iter->second->signatures.end())
                    std::get<2>(sig_iter->second).erase(peer);
            }
            iter = _peer_known_signatures.erase(iter);
        }

        // signatures still waiting for their transaction carry the same pairs
        for (auto& [tx_info, sigs] : _pending_signatures)
            for (auto& [sig, seen] : sigs)
                seen.erase(peer);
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
        status->peer_known_signatures = _peer_known_signatures.size();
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
        const message::NodeId& peer,
        std::uint64_t peer_applied_index,
        std::uint64_t* scanned_index,
        message::TxSigMap* sigs_to_feed,
        std::uint32_t max_cnt)
    {
        assert (sigs_to_feed);

        auto iter = _signature_feed_queue.upper_bound(*scanned_index);
        std::uint64_t last_index_scanned = *scanned_index;

        while (max_cnt > 0 && iter != _signature_feed_queue.end())
        {
            auto& [tx_info, sig] = iter->second;
            last_index_scanned = iter->first;
            iter++;

            // the peer applied past this index, or we already know it holds the signature: either
            // way there is nothing to hand over
            if (tx_info.index <= peer_applied_index || has_known(peer, tx_info, sig))
                continue;

            auto cache_iter = _cache.find(tx_info);
            if (cache_iter == _cache.end())
                continue;

            // the holders travel with the signature, so the set as it stands now is the message's
            // seen set; the peers fed in this round are merged in by the caller
            (*sigs_to_feed)[tx_info][sig] = cache_iter->second->known_by(sig);
            max_cnt--;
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
    message::TxSigMap _pending_signatures;
    PeerKnownSignatureSet _peer_known_signatures;

    std::map<std::uint64_t, TxAdvertiseQueueItem> _transaction_advertise_queue;
    std::map<std::uint64_t, SigFeedQueueItem> _signature_feed_queue;

    std::uint64_t _signature_feed_queue_last_seq = 0;
    std::uint64_t _tx_advertise_queue_last_seq = 0;
};

}
}
