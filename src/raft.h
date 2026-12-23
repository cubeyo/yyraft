#pragma once

#include <chrono>
#include <cstddef>
#include <limits>
#include <set>
#include <map>
#include <string>
#include <vector>
#include <algorithm>

#include "config.h"
#include "encryption.h"
#include "message.h"
#include "tool.h"
#include "yyasio.h"
#include "state.h"
#include "segment.h"
#include "segment_fetcher.h"
#include "cache.h"
#include "unapplied.h"
#include "include/yyraft.h"

namespace yyraft
{

namespace raft
{

using SegmentDataDescSet = std::set<message::SegmentFileDataDesc, message::SegmentFileDataDescCmp>;

// in-memory record of each peer during connection lifecycle
// 1. transaction we advertised to this peer
// 2. transaction this peer advertised to us
// which signatures a peer holds is kept by the transaction cache, not here: it has to survive the
// connection, and it is what the seen sets carried in a feed message are recorded into
struct PeerStatus
{
    // discard all in-memory records with index <= applied_index
    void truncate(std::uint64_t applied_index)
    {
        assert (applied_index != message::RaftMessage::kInvalidIndex);
        std::uint64_t cur_before = applied_index + 1;
        message::TxInfo tx_info {cur_before, {0}};
        tx_they_advertised.erase(tx_they_advertised.begin(), tx_they_advertised.lower_bound(tx_info));
        tx_they_newly_advertised.erase(tx_they_newly_advertised.begin(), tx_they_newly_advertised.lower_bound(tx_info));
        // don't truncate tx_they_want here, it will be cleared when feeding
    }

    void on_message_received()
    {
        last_receive_timestamp = std::chrono::steady_clock::now().time_since_epoch().count();
    }

    void on_message_send()
    {
        last_send_timestamp = std::chrono::steady_clock::now().time_since_epoch().count();
    }

    std::uint64_t inactive_time() const
    {
        if (last_receive_timestamp == 0)
            return std::numeric_limits<std::uint64_t>::max();

        using clock = std::chrono::steady_clock;
        const clock::time_point last_received {
            clock::duration {static_cast<clock::duration::rep>(last_receive_timestamp)} };
        const clock::time_point now = clock::now();
        // a timestamp ahead of the clock means it went backwards; reporting 0 keeps the unsigned
        // result from wrapping into an enormous "inactive" value
        if (now <= last_received)
            return 0;
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(now - last_received).count());
    }

    std::uint64_t time_since_last_send() const
    {
        if (last_send_timestamp == 0)
            return std::numeric_limits<std::uint64_t>::max();

        using clock = std::chrono::steady_clock;
        const clock::time_point last_send {
            clock::duration {static_cast<clock::duration::rep>(last_send_timestamp)} };
        const clock::time_point now = clock::now();
        // a timestamp ahead of the clock means it went backwards; reporting 0 keeps the unsigned
        // result from wrapping into an enormous "inactive" value
        if (now <= last_send)
            return 0;
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(now - last_send).count());
    }

    int ref_cnt = 0;
    std::uint64_t last_receive_timestamp = 0;
    std::uint64_t last_send_timestamp = 0;

    std::uint64_t applied_index = message::RaftMessage::kInvalidIndex;
    std::uint64_t largest_segment_index = message::RaftMessage::kInvalidIndex;
    std::uint64_t smallest_segment_index = message::RaftMessage::kInvalidIndex;

    // peer advertised some tx and we haven't processed the advertisement
    message::TxInfoSet tx_they_newly_advertised;
    // after processing peer's advertisement, place tx info here
    message::TxInfoSet tx_they_advertised;
    std::uint64_t tx_we_advertised_seq = 0;
    /// position of the signature feed queue this peer has been scanned up to. it is the record of
    /// what was handed out, so a second pass over an unchanged queue offers nothing
    std::uint64_t sigs_feeded_seq = 0;

    struct LeaderHbInfo
    {
        message::LeaderHeartbeat hb_msg;
        encryption::pubkey_t hb_signer;
    };
    std::optional<LeaderHbInfo> leader_hb_they_advertised;
    std::chrono::steady_clock::time_point leader_hb_arrival_ts;

    message::LeaderHeartbeat leader_hb_we_advertised {};

    std::set<std::uint64_t> tx_they_want;

    std::uint64_t last_segment_acquire_timestamp = 0;
    std::uint64_t segment_they_want = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t segment_we_advertised = std::numeric_limits<std::uint64_t>::max();
    SegmentDataDescSet segment_data_they_want;
};

struct RaftStatus
{
    /// the id peers know this node by: sha256 of its compressed public key
    std::string node_id;

    /// the compressed public key of this node
    std::string pubkey;

    /// \brief what this node has done since it started, for benchmark runs
    /// These exist so a measurement does not have to mine microseconds out of DEBUG logs, which is
    /// both slow to read and a load of its own (logging was measured at ~60 lines per transaction).
    /// A run reads them before and after, takes the difference and divides by the transactions that
    /// committed in between, so a restarted node does not carry old runs into the numbers.
    struct Counters
    {
        // gossip volume, counted where the messages change hands to p2p. Counting there rather than
        // at the producers means a payload merged into a pending message is counted once, which is
        // exactly the question the counters are for
        std::uint64_t tx_msgs_sent = 0;
        std::uint64_t tx_payloads_sent = 0;
        std::uint64_t raft_msgs_sent = 0;
        std::uint64_t tx_msgs_received = 0;
        std::uint64_t sigs_received = 0;

        // loop driving. tx_msgs_sent / feed_rounds is the coalescing ratio: one per round means a
        // round had a single signature to pass on, which is the behaviour under study
        std::uint64_t feed_rounds = 0;
        std::uint64_t apply_rounds = 0;
        // rounds that woke and found the next transaction not yet signed by a quorum
        std::uint64_t apply_skips = 0;

        // transactions this node committed. it is the denominator for every per-entry ratio the
        // benchmark derives, so the ratios survive a node that has been running for days
        std::uint64_t committed = 0;
    };

    Counters counters;

    /// \brief one leader heartbeat as a report
    /// The signature itself is not reported: what it says is which key signed it, and a 64 byte array
    /// is nothing to read in a response
    struct LeaderHeartbeatStatus
    {
        std::uint64_t index = 0;
        std::uint64_t timestamp = 0;
        std::uint64_t random = 0;
        std::uint64_t arrival_timestamp = 0;
        /// the key the signature recovers to, hexlified; empty when it recovers to no key at all
        std::string signer;
    };

    /// the newest heartbeat this node holds
    LeaderHeartbeatStatus leader_hb;

    /// \brief one <peer, index> pair a segment fetch failed at
    struct SegmentBlacklistEntry
    {
        std::string node_id;
        std::uint64_t index = 0;
    };

    std::vector<SegmentBlacklistEntry> segment_blacklist;

    /// \brief what one peer reports about itself
    /// Every non-collection field is copied as it stands; every collection is reported as its element
    /// count, because a report is meant to fit one response
    struct PeerStatus_
    {
        std::string node_id;

        /// steady-clock ticks, as PeerStatus keeps them
        std::uint64_t last_receive_timestamp = 0;
        std::uint64_t last_send_timestamp = 0;
        std::uint64_t last_segment_acquire_timestamp = 0;

        std::uint64_t applied_index = 0;
        std::uint64_t largest_segment_index = 0;
        std::uint64_t smallest_segment_index = 0;

        /// the segment this peer wants, and the one we advertised to it; max when there is none
        std::uint64_t segment_they_want = 0;
        std::uint64_t segment_we_advertised = 0;

        LeaderHeartbeatStatus leader_hb_they_advertised;
        LeaderHeartbeatStatus leader_hb_we_advertised;

        std::size_t tx_they_newly_advertised = 0;
        std::size_t tx_they_advertised = 0;
        std::size_t sigs_we_advertised_id = 0;
        std::size_t tx_they_want = 0;
        std::size_t segment_data_they_want = 0;
    };

    std::vector<PeerStatus_> peers;

    /// \brief a transaction this node is fetching, and who it is fetching it from
    struct FetchingItemStatus
    {
        std::uint64_t index = 0;
        /// sha256 of the transaction payload, hexlified
        std::string tx_id;
        /// the peer the request went to, hexlified
        std::string peer;
        /// steady-clock ticks the request was emitted at
        std::uint64_t emit_at = 0;
        /// peers that advertised the same transaction too; tried again when the request times out
        std::size_t backup_peer_count = 0;
    };

    /// \brief the fetches in flight towards one peer
    struct FetchingPeerStatus
    {
        std::string node_id;
        std::size_t inflight_count = 0;
    };

    /// \brief the transactions this node has requested and not yet received
    struct FetchingDBStatus
    {
        std::size_t inflight_count = 0;
        /// entries whose peer disconnected; they are popped first, without waiting for the timeout
        std::size_t dangling_count = 0;
        std::vector<FetchingItemStatus> items;
        std::vector<FetchingPeerStatus> peers;
    };

    FetchingDBStatus fetching_db;
    SegmentStatus segments;
    UnappliedStatus unapplied;
    TransactionCacheStatus cache;
    StateMachineStatus state;
};

struct FetchingDB
{
    void add_fetching(message::TxInfo tx_info, std::chrono::steady_clock::time_point emit_at, message::NodeId peer)
    {
        std::uint64_t uid = _next_uid;
        auto [_, inserted] = _by_txinfo.insert({tx_info, uid});
        if (!inserted)
            return;
        _by_emit_ts.emplace(emit_at, uid);
        _by_peer.emplace(peer, uid);
        _items.emplace(uid, FetchingItem(uid, tx_info, emit_at, peer));
        _peer_inflight[peer]++;
        _next_uid++;
    }

    std::optional<message::NodeId> is_fetching(message::TxInfo tx_info) const
    {
        auto iter = _by_txinfo.find(tx_info);
        if (iter == _by_txinfo.end())
            return std::nullopt;
        auto uid = iter->second;
        return _items.at(uid).peer;
    }

    bool is_fetching(std::uint64_t index) const
    {
        auto iter = _by_txinfo.lower_bound({index, {}});
        if (iter == _by_txinfo.end())
        {
            return false;
        }
        return iter->first.index == index;
    }

    void add_backup_peer(message::TxInfo tx_info, message::NodeId peer)
    {
        auto iter = _by_txinfo.find(tx_info);
        if (iter == _by_txinfo.end())
            return;
        auto uid = iter->second;
        _items.at(uid).backup_peers.insert(peer);
    }

    size_t inflight_by_peer(message::NodeId peer) const
    {
        auto iter = _peer_inflight.find(peer);
        return iter == _peer_inflight.end() ? 0 : iter->second;
    }

    size_t inflight_count() const
    {
        return _items.size();
    }

    void on_tx_received(const message::TxInfo& tx_info)
    {
        auto iter = _by_txinfo.find(tx_info);
        if (iter == _by_txinfo.end())
            return;

        remove_by_uid(iter->second);
    }

    /// \brief fill <status> with the fetches in flight (see RaftStatus::FetchingDBStatus)
    /// The report reads the same indexes the node's loops mutate, so it has to be taken on the thread
    /// the node runs on
    void dump_status(RaftStatus::FetchingDBStatus* status) const;

    // return true if any timeout fetching is popped
    // if true returned, backup_peers will be swapped,
    // caller should pass empty set as argument
    bool pop_fetching(
        std::chrono::steady_clock::time_point expire_ts,
        message::TxInfo* tx_info,
        message::NodeId* peer,
        std::set<message::NodeId>* backup_peers)
    {
        std::uint64_t uid_to_remove = 0;
        if (_dangling_uids.size() > 0)
        {
            uid_to_remove = *_dangling_uids.begin();
        }
        else
        {
            auto iter = _by_emit_ts.begin();
            if (iter == _by_emit_ts.end() || std::get<0>(*iter) >= expire_ts)
                return false;
            uid_to_remove = std::get<1>(*iter);
        }

        backup_peers->clear();

        auto& item = _items.at(uid_to_remove);
        *tx_info = item.tx_info;
        *peer = item.peer;
        backup_peers->swap(item.backup_peers);
        remove_by_uid(uid_to_remove);
        return true;
    }

    void on_peer_disconnected(message::NodeId peer)
    {
        auto iter = _by_peer.lower_bound({peer, 0});
        while (iter != _by_peer.end() && std::get<0>(*iter) == peer)
        {
            _dangling_uids.insert(std::get<1>(*iter));
            iter = _by_peer.erase(iter);
        }
        _peer_inflight.erase(peer);
    }

private:
    struct FetchingItem
    {
        explicit FetchingItem(std::uint64_t uid, message::TxInfo tx_info, std::chrono::steady_clock::time_point emit_at, message::NodeId peer)
        : uid(uid)
        , tx_info(tx_info)
        , emit_at(emit_at)
        , peer(peer)
        {}
        std::uint64_t uid;
        message::TxInfo tx_info;
        std::chrono::steady_clock::time_point emit_at;
        message::NodeId peer; // which peer we are fetching from
        // the backuped peers also advertised this tx to us,
        // in case fetching timeout, we can try these peers
        std::set<message::NodeId> backup_peers;
    };

    void remove_by_uid(std::uint64_t uid)
    {
        auto iter = _items.find(uid);
        if (iter == _items.end())
            return;

        _by_txinfo.erase(iter->second.tx_info);
        _by_emit_ts.erase({iter->second.emit_at, uid});
        auto erased = _dangling_uids.erase(uid);
        if (erased == 0)
        { // peer not disconnected, should be maintained in _by_peer index
            _by_peer.erase({iter->second.peer, uid});
            assert (_peer_inflight.at(iter->second.peer) > 0);
            _peer_inflight[iter->second.peer]--;
            if (_peer_inflight[iter->second.peer] == 0)
                _peer_inflight.erase(iter->second.peer);
        }

        _items.erase(iter);
    }

    std::uint64_t _next_uid = 0;
    std::map<std::uint64_t, FetchingItem> _items;
    std::map<message::TxInfo, std::uint64_t, message::TxInfoCmp> _by_txinfo; // tx_info -> uid
    std::set<std::tuple<std::chrono::steady_clock::time_point, std::uint64_t>> _by_emit_ts; // <emit_at, uid>
    std::set<std::tuple<message::NodeId, std::uint64_t>> _by_peer; // <peer, uid>
    std::set<std::uint64_t> _dangling_uids; // dangling fetching uids caused by peer disconnection
    std::map<message::NodeId, size_t> _peer_inflight; // peer -> inflight count
};

inline void FetchingDB::dump_status(RaftStatus::FetchingDBStatus* status) const
{
    status->inflight_count = _items.size();
    status->dangling_count = _dangling_uids.size();

    // emitted in uid order, which is the order the requests were made in
    for (const auto& entry : _items)
    {
        const FetchingItem& item = entry.second;

        RaftStatus::FetchingItemStatus one;
        one.index = item.tx_info.index;
        one.tx_id = tool::hexlify(item.tx_info.tx_id);
        one.peer = tool::hexlify(item.peer);
        one.emit_at = static_cast<std::uint64_t>(item.emit_at.time_since_epoch().count());
        one.backup_peer_count = item.backup_peers.size();
        status->items.push_back(std::move(one));
    }

    for (const auto& entry : _peer_inflight)
    {
        RaftStatus::FetchingPeerStatus one;
        one.node_id = tool::hexlify(entry.first);
        one.inflight_count = entry.second;
        status->peers.push_back(std::move(one));
    }
}

class Node
{
public:
    explicit Node(
        yyasio::Scheduler* scheduler,
        UserNode* user_node,
        const encryption::seckey_t* key,
        const Config& config)
    : _scheduler(scheduler)
    , _user_node(user_node)
    , _key(key)
    , _recycle_bin(scheduler, config.raft.recycle_dir, config.raft.recycle_loop_trigger_seconds)
    // the unapplied journal is recycled through the same bin as everything else: repairing a fork
    // drops records from the journal directory, and that must stay recoverable
    , _unapplied_tx_manager(
        scheduler,
        config,
        _recycle_bin.register_handler("UncommittedJournal",
            config.raft.uncommitted_journal_recycle_preserve_count))
    , _state(user_node)
    , _segment_manager(
        scheduler,
        &_state,
        &_recycle_bin,
        config)
    , _config(config)
    , _keepalive_loop_event(scheduler)
    , _advertise_loop_event(scheduler)
    , _fetch_transaction_loop_event(scheduler)
    , _feed_loop_event(scheduler)
    // the initializer list follows declaration order: _feed_segment_loop_event is declared
    // before _apply_transaction_loop_event even though the apply loop is the busier of the two
    , _feed_segment_loop_event(scheduler)
    , _apply_transaction_loop_event(scheduler)
    , _process_transaction_loop_event(scheduler)
    , _message_ready_doorbell(scheduler)
    {}

    // update peer status and return true if success
    // return false if message is invalid
    bool on_raft_message_received(message::NodeId, const message::RaftMessage& msg);
    bool on_transaction_message_received(message::NodeId, const message::TransactionMessage& msg);
    bool on_acquire_segment_message_received(message::NodeId, const message::AcquireSegmentMessage& msg);
    bool on_segment_message_received(message::NodeId, const message::SegmentMessage& msg);
    bool on_acquire_segment_file_message_received(message::NodeId, const message::AcquireSegmentFileMessage& msg);
    bool on_segment_file_data_message_received(message::NodeId, const message::SegmentFileDataMessage& msg);
    bool on_segment_error_message_received(message::NodeId, const message::SegmentErrorMessage& msg);

    yyasio::Event<int>* get_message_ready_doorbell() { return &_message_ready_doorbell; }
    void signal_message_ready() { _message_ready_doorbell.set(0); }

    using MsgSetType = std::map<message::NodeId, std::vector<message::MessageBody>>;
    MsgSetType get_messages_to_send();

    /// \brief fill <status> with what this node reports (see RaftStatus)
    /// The report reads the containers the node's loops mutate, so it has to be taken on the thread the
    /// node runs on -- the scheduler thread, where the http handler runs too
    void dump_status(RaftStatus* status) const;

    /// \brief read back the transaction stored at <index>, applied or still waiting to be applied,
    ///        answering NotFound when nothing holds it
    /// An index the state machine has applied is answered by the segment that stores it; one past that
    /// by the transaction cache, where the records not settled yet live. The two ranges do not overlap,
    /// since the cache is truncated at the applied index and no segment journal holds a record past it.
    /// A forked index, which the cache can hold more than one record for, answers with the first one in
    /// tx id order. Like dump_status this reads what the node's loops mutate, so it belongs on the
    /// scheduler thread.
    yyasio::Task<Result<void>> get_transaction(std::uint64_t index, message::Transaction* tx);

    void register_peer(message::NodeId peer);
    void unregister_peer(message::NodeId peer);

    yyasio::Task<void> run();
    yyasio::Task<void> stop();

    struct OpInfo
    {
        std::uint64_t index;
        message::TransactionIdType tx_id;
        std::uint32_t op_index;
    };

    using ProcessOpResult = Result<void>;
    // submit and wait for apply
    yyasio::Task<ProcessOpResult> process_user_op(std::uint32_t nonce,
        const std::string& encoded_op,
        std::uint64_t expire_index);

    bool is_state_initialized() const;
    encryption::pubkey_t local_pubkey() const;
    encryption::pubkey_t current_leader() const;

    using SubmitOpResult = Result<OpInfo>;
    // submit and return immediately with packed transaction information
    // not waiting for apply
    yyasio::Task<SubmitOpResult> submit_user_op(
        std::uint32_t nonce,
        const std::string& encoded_op,
        std::uint64_t expire_index);
    yyasio::Task<SubmitOpResult> add_witnesses(const std::array<encryption::pubkey_t, 2>& witnesses);
    yyasio::Task<SubmitOpResult> remove_witnesses(const std::array<encryption::pubkey_t, 2>& witnesses);
    yyasio::Task<SubmitOpResult> switch_leader(const encryption::pubkey_t& new_leader);

private:
    yyasio::Scheduler* _scheduler;
    UserNode* _user_node;
    const encryption::seckey_t* _key; // the secret key of this node, used to sign messages if I am one of the witnesses
    RecycleBin _recycle_bin;
    UnappliedTxManager _unapplied_tx_manager; // journals for unapplied transactions
    State _state; // state machine to apply transactions
    SegmentManager _segment_manager;
    const Config& _config;

private:
    /// this section defines the main event loops

    yyasio::Task<void> _keepalive_task;
    yyasio::TimeoutEvent _keepalive_loop_event;
    yyasio::Task<void> keepalive_loop();
    void trigger_keepalive() { _keepalive_loop_event.set(); }
    void do_keepalive();

    yyasio::Task<void> _advertise_task;
    yyasio::TimeoutEvent _advertise_loop_event;
    yyasio::Task<void> advertise_loop();
    void trigger_advertise() { _advertise_loop_event.set(); }
    void do_advertise();

    yyasio::Task<void> _fetch_task;
    yyasio::TimeoutEvent _fetch_transaction_loop_event;
    yyasio::Task<void> fetch_transaction_loop();
    void trigger_fetch_transaction() { _fetch_transaction_loop_event.set(); }
    void do_fetch_transaction();

    yyasio::Task<void> _feed_task;
    yyasio::TimeoutEvent _feed_loop_event;
    yyasio::Task<void> feed_loop();
    void trigger_feed() { _feed_loop_event.set(); }
    yyasio::Task<void> do_feed();

    yyasio::Task<void> _feed_segment_task;
    yyasio::Event<int> _feed_segment_loop_event;
    yyasio::Task<void> feed_segment_loop();
    void trigger_feed_segment() { _feed_segment_loop_event.set(1); }
    yyasio::Task<void> do_feed_segment();

    yyasio::Task<void> _apply_transaction_task;
    yyasio::TimeoutEvent _apply_transaction_loop_event;
    yyasio::Task<void> apply_transaction_loop();
    void trigger_apply_transaction() { _apply_transaction_loop_event.set(); }
    yyasio::Task<void> do_apply_transaction();
    yyasio::Task<size_t> try_apply_transaction();
    std::vector<
        std::tuple<message::Transaction*, message::SigSet>
    > get_appliable_batch();

    yyasio::Task<void> _process_task;
    yyasio::Event<int> _process_transaction_loop_event;
    yyasio::Task<void> process_loop();
    yyasio::Task<void> do_process_transaction();
    void trigger_process_transaction() { _process_transaction_loop_event.set(1); }
    bool vote(const TxSignatureMap& signatures,
        message::SigSet* counted_signatures = nullptr) const;
    encryption::signature_t sign_tx(const message::TransactionIdType& tx_id) const;
    // to verify all cached index has been signed by our key
    bool verify_all_signed(std::uint64_t start_index, std::uint64_t end_index);
    yyasio::Task<size_t> sign_pending_transactions(std::uint64_t index, bool is_leader,
        encryption::pubkey_t leader_pubkey, encryption::pubkey_t next_leader);
    void leader_build_transactions(std::uint64_t index);
    
    // answers waiters whose transaction has not been applied within the configured timeout, so a
    // caller parked in process_user_op cannot stay parked for the life of the process
    yyasio::Task<void> _cleanup_waiters_task;
    yyasio::Task<void> cleanup_timeout_waiters_loop();
    void cleanup_timeout_waiters();

    yyasio::Task<void> _monitor_task;
    yyasio::Task<void> monitor_loop();
    void do_monitor(uint64_t grace_timestamp);
    void vote_next_leader();

    yyasio::Task<void> fetch_segment();
    // choose a peer to fetch segment from
    yyasio::Task<bool> choose_peer_to_fetch_segment(message::NodeId* peer, std::uint64_t* index);
    std::uint64_t neighbors_smallest_available_index() const;
    std::uint32_t active_neighbor_cnt() const {
        return std::count_if(_peer_status.begin(), _peer_status.end(), [threshold = _config.raft.sync_status_with_peers_seconds * 2](const auto& p) {
            return p.second->inactive_time() < threshold;
        });
    }

    bool is_leader() const;
    bool is_witness() const;

    /// Datastructures for submitting operations when node is leader
    using SubmitOpQueuedEvent = yyasio::Event<SubmitOpResult>;
    using ApplyTxEvent = yyasio::Event<Result<void>>;
    struct SubmitItem
    {
        message::Transaction::op_type op;
        SubmitOpQueuedEvent* enqueued_event;
        ApplyTxEvent* applied_event = nullptr;
    };
    std::deque<std::unique_ptr<SubmitItem>> _submit_queue;
    using ApplyTxWaiter = std::pair<std::uint32_t, ApplyTxEvent*>;
    std::map<message::TxInfo,
        std::tuple<std::chrono::steady_clock::time_point, std::deque<ApplyTxWaiter>>,
        message::TxInfoCmp> _apply_tx_waiters;

    yyasio::Task<SubmitOpResult> submit_op(message::Transaction::op_type&& op, ApplyTxEvent* applied_event = nullptr);
    void drain_submit_queue(ErrCode err);
    void drain_apply_tx_queue(ErrCode err);
    void on_transaction_applied(const message::Transaction& tx_info, bool landed,
        const std::set<std::uint32_t>& rejected_nonces);

    /// \brief sign every transaction <cache> holds, the votes a restored journal stands for
    void resign_cache(TransactionCache* cache);
    bool sign_heartbeat(message::LeaderHeartbeat* msg);

    // functions used to prepare messages
    void catchup_applied_index(std::uint64_t largest_applied_index);
    void refetch_transactions(std::uint64_t largest_applied_index);
    void fetch_transactions(std::uint64_t largest_applied_index);
    void advertise_transactions();
    void feed_signatures();
    void feed_transactions_fast(std::uint64_t applied_index);
    void broadcast_leader_heartbeat();
    void keepalive_with_peers();
    yyasio::Task<void> feed_transactions_slow(std::uint64_t applied_index);
    yyasio::Task<void> feed_segment_meta();
    yyasio::Task<void> feed_segment_data();

    uint32_t get_feed_tx_quota(const message::NodeId& peer) const
    {
        auto quota = _config.raft.max_transactions_to_feed_per_batch;
        auto iter = _msgs_to_send.find(peer);
        if (iter == _msgs_to_send.end())
            return quota;

        // every pending TransactionMessage counts, not just the first one seen.
        // add_tx_feed_message opens a new message when a batch is full, so several can be
        // waiting; reading only the first overstated the quota and let a round feed past
        // max_transactions_to_feed_per_batch per peer.
        for (const auto& msg: iter->second)
        {
            const auto* tx_msg = std::get_if<message::TransactionMessage>(&msg);
            if (tx_msg == nullptr)
                continue;

            const auto pending = tx_msg->transactions.size();
            if (pending >= quota)
                return 0;
            quota -= static_cast<decltype(quota)>(pending);
        }
        return quota;
    }

    uint32_t advertise_tx_quota(const message::NodeId& peer) const
    {
        auto quota = _config.raft.max_transactions_to_advertise_per_batch;
        auto iter = _msgs_to_send.find(peer);
        if (iter == _msgs_to_send.end())
            return quota;
        for (auto& msg: _msgs_to_send.at(peer))
        {
            if (std::holds_alternative<message::RaftMessage>(msg))
            {
                auto pending = std::get<message::RaftMessage>(msg).transactions_to_advertise.size();
                if (pending >= quota)
                    return 0;
                return quota - pending;
            }
        }
        return quota;
    }

    void add_raft_message(const message::NodeId& peer, std::function<void(message::RaftMessage*)> modifier)
    {
        message::RaftMessage* exist = nullptr;
        for (auto& msg: _msgs_to_send[peer])
        {
            if (std::holds_alternative<message::RaftMessage>(msg))
            {
                exist = &std::get<message::RaftMessage>(msg);
            }
        }
        if (!exist)
        {
            message::RaftMessage new_msg;
            if (!_segment_manager.empty())
            {
                new_msg.smallest_segment_index = _segment_manager.smallest_index();
                new_msg.largest_segment_index = _segment_manager.largest_index();
            }

            if (_state.is_initialized())
            {
                new_msg.applied_index = _state.index();
            }
            _msgs_to_send[peer].emplace_back(std::move(new_msg));
            _tx_msg_sizes[peer].push_back(0);
            exist = &std::get<message::RaftMessage>(_msgs_to_send[peer].back());
        }

        modifier(exist);
    }

    void add_tx_feed_message(
        const message::NodeId& peer,
        const message::TxInfo& tx_info,
        std::optional<message::Transaction> tx_to_feed,
        message::SigSeenMap sigs_to_feed)
    {
        // MessageBody carries a 4-byte variant index before the TransactionMessage body, and the
        // map adds a 4-byte entry count: both count against the p2p body limit.
        static constexpr std::size_t kTxMessageOverhead = sizeof(std::uint32_t) * 2;
        const std::size_t tx_info_size = message::packed_size(tx_info);

        auto& messages = _msgs_to_send[peer];
        auto& message_sizes = _tx_msg_sizes[peer];
        for (std::size_t idx = 0; idx < messages.size(); ++idx)
        {
            auto* tx_msg = std::get_if<message::TransactionMessage>(&messages[idx]);
            if (!tx_msg)
                continue;

            const std::size_t current_size = message_sizes[idx];
            auto existing = tx_msg->transactions.find(tx_info);
            if (existing != tx_msg->transactions.end())
            {
                message::TransactionWithSigs merged = existing->second;
                if (tx_to_feed && !merged.transaction)
                    merged.transaction = tx_to_feed;
                for (const auto& [sig, seen] : sigs_to_feed)
                {
                    auto& target = merged.signatures[sig];
                    target.insert(seen.begin(), seen.end());
                }

                const std::size_t old_entry_size =
                    tx_info_size + message::packed_size(existing->second);
                const std::size_t new_entry_size =
                    tx_info_size + message::packed_size(merged);
                const std::size_t delta = new_entry_size - old_entry_size;
                if (current_size + delta <= message::MAX_MSG_SIZE)
                {
                    existing->second = std::move(merged);
                    message_sizes[idx] += delta;
                    return;
                }
                continue;
            }

            if (tx_msg->transactions.size() >= _config.raft.max_transactions_to_feed_per_batch)
                continue;

            message::TransactionWithSigs candidate;
            candidate.transaction = tx_to_feed;
            candidate.signatures = sigs_to_feed;
            const std::size_t entry_size = tx_info_size + message::packed_size(candidate);
            if (current_size + entry_size <= message::MAX_MSG_SIZE)
            {
                tx_msg->transactions.emplace(tx_info, std::move(candidate));
                message_sizes[idx] += entry_size;
                return;
            }
        }

        messages.emplace_back(message::TransactionMessage{});
        message_sizes.push_back(kTxMessageOverhead);
        auto* tx_msg = &std::get<message::TransactionMessage>(messages.back());
        message::TransactionWithSigs candidate;
        candidate.transaction = std::move(tx_to_feed);
        candidate.signatures = std::move(sigs_to_feed);
        const std::size_t entry_size = tx_info_size + message::packed_size(candidate);
        tx_msg->transactions.emplace(tx_info, std::move(candidate));
        message_sizes.back() += entry_size;
    }

    template<typename MsgType, typename... Args>
    void add_message_to_send(const message::NodeId& peer, Args&&... args)
    {
        _msgs_to_send[peer].emplace_back(MsgType { std::forward<Args>(args)... });
        _tx_msg_sizes[peer].push_back(0);
    }

    template<typename MsgType>
    void add_message_to_send(const message::NodeId& peer, MsgType msg)
    {
        _msgs_to_send[peer].emplace_back(std::move(msg));
        _tx_msg_sizes[peer].push_back(0);
    }

    bool is_transaction_acceptable(const message::Transaction& tx);

private:

    encryption::pubkey_t _pubkey {}; // derived from _key
    int _working_dir_fd = -1;

    TransactionCache _cache;

    message::LeaderHeartbeat _leader_hb {};
    std::chrono::steady_clock::time_point _leader_hb_arrival_ts;

    // only valid when we are fetching segment from another peer
    std::unique_ptr<SegmentFetcher> _segment_fetcher {};
    // blacklist <peer, index> if fetch segment fails
    std::set<std::tuple<message::NodeId, std::uint64_t>> _segment_blacklist;


    // The p2p module waits on this doorbell, if messages are prepared in
    // _msgs_to_send, set this doorbell to notify p2p module to drain
    // prepared messages
    yyasio::Event<int> _message_ready_doorbell;
    MsgSetType _msgs_to_send;
    // packed body bytes for each queued message, parallel to _msgs_to_send (zero for non
    // TransactionMessage entries); used to split feed messages below MAX_MSG_SIZE
    std::map<message::NodeId, std::vector<std::size_t>> _tx_msg_sizes;
    // the work this node has done, reported verbatim by dump_status. plain counters, not atomics:
    // every one of them is touched on the thread that runs the scheduler, and so is the read
    RaftStatus::Counters _counters;

    // peer node id -> PeerStatus
    // PeerStatus maintains raft related status for one peer
    // On peer handshaked, it need to register itself to raft node
    std::map<message::NodeId, std::shared_ptr<PeerStatus>> _peer_status;
    FetchingDB _fetching_db;

    bool _is_running = false;
};

} // namespace raft

} // namespace yyraft
