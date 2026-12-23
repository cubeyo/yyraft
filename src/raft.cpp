#include <algorithm>
#include <cassert>
#include <chrono>
#include <cerrno>
#include <limits>
#include <optional>
#include <sstream>
#include <random>
#include <variant>

#include "raft.h"
#include "encryption.h"
#include "log.h"
#include "segment.h"
#include "tool.h"
#include "message.h"
#include "yyasio.h"

static auto sLogger = yyraft::log::get_logger("raft");

namespace yyraft
{

namespace raft
{

namespace detail
{
uint64_t now_in_ms()
{
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}

// The key that signed <heartbeat>, recovered from the signature it carries: the digest is sha256
// over the index, the timestamp and the random packed in that order, exactly what
// message::LeaderHeartbeat documents. Recovering rather than verifying is on purpose -- the message
// carries no key, and the recovered key is the answer being looked for. nullopt when the signature
// recovers to no key at all.
static std::optional<encryption::pubkey_t> get_heartbeat_signer(const message::LeaderHeartbeat& heartbeat)
{
    if (heartbeat.empty())
        return std::nullopt;

    std::ostringstream os;
    message::pack(os, heartbeat.index);
    message::pack(os, heartbeat.timestamp);
    message::pack(os, heartbeat.random);

    const encryption::sha256_t digest = encryption::sha256(os.str());

    encryption::pubkey_t signer {};
    if (!encryption::recover_pubkey(digest, heartbeat.signature, &signer))
        return std::nullopt;
    return signer;
}

// ErrCode::Success cannot travel through Result<void>'s (code, errno) constructor: it asserts the
// code is not Success, while Success is exactly the answer "the operation landed". The success case
// is therefore spelled as a default-constructed Result rather than as a code
static Result<void> to_result(ErrCode code)
{
    return code == ErrCode::Success ? Result<void>{} : Result<void>{code};
}

} // namespace detail

bool Node::on_raft_message_received(message::NodeId peer, const message::RaftMessage& msg)
{
    LOG_DEBUG(sLogger)
        ("Event", "GotRaftMessage")
        ("From", tool::hexlify(peer))
        ("AppliedIndex", msg.applied_index);

    if (msg.largest_segment_index != message::RaftMessage::kInvalidIndex &&
        msg.smallest_segment_index != message::RaftMessage::kInvalidIndex &&
        msg.smallest_segment_index > msg.largest_segment_index)
    {
        return false;
    }

    if (msg.applied_index != message::RaftMessage::kInvalidIndex &&
        msg.largest_segment_index != message::RaftMessage::kInvalidIndex &&
        msg.largest_segment_index > msg.applied_index)
    {
        return false;
    }

    auto iter = _peer_status.find(peer);
    if (iter == _peer_status.end())
    {
        return false;
    }

    auto& status = iter->second;

    status->on_message_received();

    bool new_acquirement_received = false;
    bool new_advertisement_received = false;

    for (const auto& tx_info : msg.transactions_to_advertise)
    {
        auto [_, inserted] = status->tx_they_newly_advertised.insert(tx_info);
        new_advertisement_received = new_advertisement_received || inserted;
    }

    for (const auto& index: msg.transactions_to_fetch)
    {
        auto [_, inserted] = status->tx_they_want.insert(index);
        new_acquirement_received = new_acquirement_received || inserted;
    }

    if (msg.leader_heartbeat.has_value())
    {
        auto& hb_msg = *msg.leader_heartbeat;
        auto signer = detail::get_heartbeat_signer(hb_msg);
        if (signer)
        {
            status->leader_hb_they_advertised = {hb_msg, *signer};
            status->leader_hb_arrival_ts = std::chrono::steady_clock::now();
        }
    }

    // even if it's invalid index, record it
    status->applied_index = msg.applied_index;
    status->largest_segment_index = msg.largest_segment_index;
    status->smallest_segment_index = msg.smallest_segment_index;

    if (new_acquirement_received)
    {
        trigger_feed();
    }

    if (new_advertisement_received)
    {
        trigger_fetch_transaction();
    }

    return true;
}

bool Node::on_transaction_message_received(message::NodeId peer, const message::TransactionMessage& msg)
{
    LOG_DEBUG(sLogger)
        ("Event", "GotTransactionMessage")
        ("From", tool::hexlify(peer))
        ("Size", msg.transactions.size());

    auto iter = _peer_status.find(peer);
    if (iter == _peer_status.end())
        return false;

    auto& status = iter->second;
    status->on_message_received();
    ++_counters.tx_msgs_received;

    bool new_advertisement_received = false;
    bool new_tx_received = false;
    bool new_sig_received = false;
    for (const auto& [tx_info, tx_with_sigs] : msg.transactions)
    {
        if (tx_with_sigs.transaction)
        {
            const auto& tx = *tx_with_sigs.transaction;
            // one digest per received transaction: it is both the check against what the
            // sender advertised and the key the cache entry is created under
            const auto arrived_id = tool::get_tx_id(tx);
            if (tx.index != tx_info.index || arrived_id != tx_info.tx_id)
            {
                LOG_ERROR(sLogger)
                    ("Event", "TransactionInfoMismatch")
                    ("Peer", tool::hexlify(peer))
                    ("TxIndex", tx.index)
                    ("TxId", tool::hexlify(arrived_id))
                    ("ExpectedIndex", tx_info.index)
                    ("ExpectedId", tool::hexlify(tx_info.tx_id));
                return false;
            }

            _fetching_db.on_tx_received(tx_info);

            if (!is_transaction_acceptable(tx))
            {
                // also skip processing signatures with this tx
                continue;
            }

            new_tx_received |= _cache.add(tx);
            status->tx_they_advertised.insert(tx_info);
        }
        else
        {
            // we have not received the tx body, add to newly_advertised, to trigger fetching tx
            status->tx_they_newly_advertised.insert(tx_info);
            if (!_cache.contains(tx_info))
                new_advertisement_received = true;
        }
        // the sender holds these signatures by definition, so it goes into the seen set before the
        // pairs are recorded: that is what stops them being fed back to it
        message::SigSeenMap sigs = tx_with_sigs.signatures;
        for (auto& [sig, seen] : sigs)
            seen.insert(peer);

        _counters.sigs_received += sigs.size();
        bool tx_exists = false;
        auto add_cnt = _cache.add_signatures(tx_info, sigs, &tx_exists);
        if (add_cnt > 0)
            new_sig_received = true;
    }
    if (new_advertisement_received)
    {
        trigger_fetch_transaction();
    }
    if (new_sig_received || new_tx_received)
    {
        trigger_apply_transaction();
    }
    if (new_sig_received)
    {
        // the sig maybe leader's
        trigger_process_transaction();
        trigger_feed();
    }
    if (new_tx_received)
    {
        trigger_process_transaction();
        trigger_advertise();
    }
    return true;
}

bool Node::on_acquire_segment_message_received(message::NodeId peer, const message::AcquireSegmentMessage& msg)
{
    auto iter = _peer_status.find(peer);
    if (iter == _peer_status.end())
        return false;
    auto& status = iter->second;
    status->on_message_received();

    // set <we_advertised> different from <they_want>, to notify send msg loop
    // that we have snapshot to advertise to this peer
    status->segment_they_want = msg.index;
    status->segment_we_advertised = std::numeric_limits<std::uint64_t>::max();
    status->segment_data_they_want.clear();
    trigger_feed_segment();
    return true;
}

bool Node::on_segment_message_received(message::NodeId peer, const message::SegmentMessage& msg)
{
    if (!_segment_fetcher)
    {
        LOG_ERROR(sLogger)
            ("Event", "GotSegmentMessageUnexpectedly")
            ("Peer", tool::hexlify(peer))
            ("SegmentIndex", msg.index);
        return false;
    }

    if (_segment_fetcher->peer_id() != peer || _segment_fetcher->index() != msg.index)
    {
        LOG_ERROR(sLogger)
            ("Event", "SnapshotFetcherSourceMismatch")
            ("ReceivedFrom", tool::hexlify(peer))
            ("ReceivedIndex", msg.index)
            ("ExpectedFrom", tool::hexlify(_segment_fetcher->peer_id()))
            ("ExpectedIndex", _segment_fetcher->index());
        return false;
    }

    return _segment_fetcher->on_segment_message_received(msg);
}

bool Node::on_acquire_segment_file_message_received(message::NodeId peer, const message::AcquireSegmentFileMessage& msg)
{
    auto iter = _peer_status.find(peer);
    if (iter == _peer_status.end())
        return false;
    auto& status = iter->second;
    status->on_message_received();
    status->segment_data_they_want.insert(msg.desc.begin(), msg.desc.end());
    trigger_feed_segment();
    return true;
}

bool Node::on_segment_file_data_message_received(message::NodeId peer, const message::SegmentFileDataMessage& msg)
{
    if (!_segment_fetcher)
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentFetcherNotFound")
            ("Peer", tool::hexlify(peer));
        return false;
    }
    if (_segment_fetcher->peer_id() != peer || _segment_fetcher->index() != msg.desc.index)
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentFetcherDataSourceMismatch")
            ("ReceivedFrom", tool::hexlify(peer))
            ("ReceivedIndex", msg.desc.index)
            ("ExpectedFrom", tool::hexlify(_segment_fetcher->peer_id()))
            ("ExpectedIndex", _segment_fetcher->index());
        return false;
    }
    return _segment_fetcher->on_file_data_received(msg);
}

bool Node::on_segment_error_message_received(message::NodeId peer, const message::SegmentErrorMessage& msg)
{
    LOG_INFO(sLogger)
        ("Event", "SegmentErrorMessageReceived")
        ("Peer", tool::hexlify(peer))
        ("SegmentIndex", msg.index);

    if (!_segment_fetcher)
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentFetcherNotFound")
            ("Peer", tool::hexlify(peer))
            ("SegmentIndex", msg.index);
        return false;
    }
    if (_segment_fetcher->peer_id() != peer || _segment_fetcher->index() != msg.index)
    {
        LOG_ERROR(sLogger)
            ("Event", "SegmentFetcherPeerMismatch")
            ("ReceivedFrom", tool::hexlify(peer))
            ("ReceivedIndex", msg.index)
            ("ExpectedFrom", tool::hexlify(_segment_fetcher->peer_id()))
            ("ExpectedIndex", _segment_fetcher->index());
        return false;
    }
    _segment_blacklist.insert(std::make_tuple(peer, msg.index));
    return _segment_fetcher->on_segment_error_message_received(msg);
}

void Node::register_peer(message::NodeId peer)
{
    if (_peer_status.find(peer) == _peer_status.end())
        _peer_status[peer] = std::make_shared<PeerStatus>();

    _peer_status[peer]->ref_cnt++;

    LOG_INFO(sLogger)
        ("Event", "PeerRegistered")
        ("Peer", tool::hexlify(peer));

    // a peer that just came up has not told us its applied index, and we have not told it ours:
    // feed_signatures skips a peer whose applied index is still unknown, so a signature made right
    // after the connection comes up would wait for the next keepalive tick before it can be handed
    // over. one round now -- also a no-op while the state machine has no genesis yet -- is what
    // starts the exchange at connect time instead of up to sync_status_with_peers_seconds later
    trigger_keepalive();
}

void Node::unregister_peer(message::NodeId peer)
{
    if (!_peer_status.contains(peer))
        return;

    auto& item = _peer_status[peer];
    if (item->ref_cnt > 0)
        _peer_status[peer]->ref_cnt--;
    if (item->ref_cnt == 0)
    {
        size_t removed = _peer_status.erase(peer);
        assert(removed == 1);
        _fetching_db.on_peer_disconnected(peer);
        // what this peer holds goes with it: after it comes back it has to be fed again
        _cache.on_peer_disconnected(peer);
        LOG_INFO(sLogger)
            ("Event", "PeerUnregistered")
            ("Peer", tool::hexlify(peer));
    }
    else
    {
        LOG_INFO(sLogger)
            ("Event", "PeerStatusDereferenced")
            ("Peer", tool::hexlify(peer));
    }
}

yyasio::Task<void> Node::run()
{
    _is_running = true;

    bool suc = encryption::pubkey_from_seckey(*_key, &_pubkey);
    LOG_FATAL_IF_NOT(suc, sLogger)
        ("Event", "PubkeyDerivationFailed")
        ("HasSeckey", _key != nullptr)
        ("PubkeyDerivationSuccess", suc);

    LOG_INFO(sLogger)
        ("Event", "NodeStartup");

    _recycle_bin.run();
    LOG_INFO(sLogger)
        ("Event", "RecycleBinStarted");

    _working_dir_fd = co_await yyasio::openat(_scheduler, AT_FDCWD, _config.raft.data_dir.c_str(), O_RDONLY | O_DIRECTORY);
    LOG_FATAL_IF(_working_dir_fd < 0, sLogger)
        ("Event", "OpenWorkingDirFailed")
        ("Dir", _config.raft.data_dir)
        ("Err", _working_dir_fd)
        ("Why", strerror(-_working_dir_fd));
    LOG_INFO(sLogger)
        ("Event", "WorkingDirOpened")
        ("Fd", _working_dir_fd);

    for (const auto& dir : {_config.raft.segment_dir, _config.raft.uncommitted_journal_dir})
    {
        auto made = co_await io::make_dir(_scheduler, _working_dir_fd, dir);
        LOG_FATAL_IF_NOT(made.ok() || made.code() == ErrCode::AlreadyExist, sLogger)
            ("Event", "MakeDirFailed")
            ("Dir", dir)
            ("Err", made.err())
            ("Error", strerror(-made.err()));
    }

    LOG_INFO(sLogger)
        ("Event", "SegmentDirPrepared")
        ("Dir", _config.raft.segment_dir);


    auto opened = co_await _segment_manager.open(_working_dir_fd, _config.raft.segment_dir);
    LOG_FATAL_IF_NOT(opened.ok(), sLogger)
        ("Event", "OpenSegmentDirFailed")
        ("Dir", _config.raft.segment_dir)
        ("Err", opened.err())
        ("Error", strerror(-opened.err()));
    LOG_INFO(sLogger)
        ("Event", "SegmentDirOpened")
        ("Dir", _config.raft.segment_dir);

    // load snapshot and apply logs
    auto loaded2 = co_await _segment_manager.load_segments();
    LOG_FATAL_IF_NOT(loaded2.ok(), sLogger)
        ("Event", "LoadSegmentsFailed")
        ("Err", loaded2.err())
        ("Error", strerror(-loaded2.err()));


    if (!_segment_manager.empty())
    {
        LOG_INFO(sLogger)
            ("Event", "SegmentsLoaded")
            ("FromIndex", _segment_manager.smallest_index())
            ("ToIndex", _segment_manager.largest_index())
            ("JournalIndex", _segment_manager.largest_journal_index());
        auto setuped = co_await _segment_manager.setup_latest_segment();
        LOG_FATAL_IF_NOT(setuped.ok(), sLogger)
            ("Event", "SetupLatestSegmentFailed")
            ("Err", setuped.err())
            ("Error", strerror(-setuped.err()));
    }

    // if load segment failed, or segment is empty, we will load all unapplied tx and fill into cache
    auto applied_index = _state.is_initialized() ? _state.index() : 0;
    // the cache the journal fills is a local one: it only becomes the live cache once every record the
    // journal handed back stands for a vote again
    TransactionCache cache;
    auto loaded = co_await _unapplied_tx_manager.load(
        _working_dir_fd, _config.raft.uncommitted_journal_dir, applied_index, &cache);
    LOG_FATAL_IF_NOT(loaded.ok(), sLogger)
        ("Event", "LoadUnappliedTxStorageFailed")
        ("Dir", _config.raft.uncommitted_journal_dir)
        ("AppliedIndex", applied_index)
        ("Err", loaded.err())
        ("Error", strerror(-loaded.err()));
    LOG_INFO(sLogger)
        ("Event", "PendingTxStorageLoaded")
        ("AppliedIndex", applied_index)
        ("Dir", _config.raft.uncommitted_journal_dir)
        ("PendingCount", cache.size());

    resign_cache(&cache);
    LOG_INFO(sLogger)
        ("Event", "CacheResigned")
        ("AppliedIndex", applied_index)
        ("CacheSize", cache.size());

    _cache = std::move(cache);

    _keepalive_task = keepalive_loop();
    _keepalive_task.detach();

    _advertise_task = advertise_loop();
    _advertise_task.detach();

    _fetch_task = fetch_transaction_loop();
    _fetch_task.detach();

    _feed_task = feed_loop();
    _feed_task.detach();

    _feed_segment_task = feed_segment_loop();
    _feed_segment_task.detach();

    _apply_transaction_task = apply_transaction_loop();
    _apply_transaction_task.detach();

    _process_task = process_loop();
    _process_task.detach();

    _monitor_task = monitor_loop();
    _monitor_task.detach();

    _cleanup_waiters_task = cleanup_timeout_waiters_loop();
    _cleanup_waiters_task.detach();
    co_return;
}

yyasio::Task<void> Node::stop()
{
    LOG_INFO(sLogger) ("Event", "NodeStop");

    if (!_is_running)
        co_return;

    _is_running = false;

    if (_segment_fetcher)
        _segment_fetcher->stop();

    trigger_process_transaction();
    trigger_feed_segment();
    trigger_apply_transaction();

    while (true)
    {
        bool keepalive_stopped = _keepalive_task.is_finished();
        bool advertise_stopped = _advertise_task.is_finished();
        bool fetch_stopped = _fetch_task.is_finished();
        bool feed_stopped = _feed_task.is_finished();
        bool feed_segment_stopped = _feed_segment_task.is_finished();
        bool apply_transaction_stopped = _apply_transaction_task.is_finished();
        bool process_stopped = _process_task.is_finished();
        bool monitor_stopped = _monitor_task.is_finished();
        bool cleanup_waiters_stopped = _cleanup_waiters_task.is_finished();
        bool segment_fetcher_stopped = _segment_fetcher == nullptr;
        if (keepalive_stopped &&
            advertise_stopped &&
            fetch_stopped &&
            feed_stopped &&
            feed_segment_stopped &&
            apply_transaction_stopped &&
            process_stopped &&
            monitor_stopped &&
            cleanup_waiters_stopped &&
            segment_fetcher_stopped)
            break;

        LOG_INFO(sLogger)
            ("Event", "NodeStopping")
            ("KeepaliveStopped", keepalive_stopped)
            ("AdvertiseStopped", advertise_stopped)
            ("FetchStopped", fetch_stopped)
            ("FeedStopped", feed_stopped)
            ("FeedSegmentStopped", feed_segment_stopped)
            ("ApplyTransactionStopped", apply_transaction_stopped)
            ("ProcessStopped", process_stopped)
            ("MonitorStopped", monitor_stopped)
            ("CleanupWaitersStopped", cleanup_waiters_stopped)
            ("SegmentFetcherStopped", segment_fetcher_stopped);
        co_await yyasio::sleep(_scheduler, std::chrono::milliseconds(100));
    }

    LOG_INFO(sLogger)("Event", "AllEventLoopStopped");

    LOG_INFO(sLogger)("Event", "UnloadingSegments");
    co_await _segment_manager.force_unload_segments();
    co_await _segment_manager.close();

    _state.reset();

    LOG_INFO(sLogger)("Event", "UnloadingUnappliedTxStorage");
    co_await _unapplied_tx_manager.unload();

    LOG_INFO(sLogger)("Event", "StoppingRecycleBin");
    co_await _recycle_bin.stop();

    LOG_INFO(sLogger)
        ("Event", "ClosingWorkingDir");
    int fd = -1;
    std::swap(fd, _working_dir_fd);
    auto closed = co_await io::close(_scheduler, fd);
    if (!closed.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "CloseWorkingDirFailed")
            ("Fd", fd)
            ("Err", closed.err())
            ("Error", strerror(-closed.err()));
    }

    LOG_INFO(sLogger)("Event", "StoppingSubmitQueue")("Item", _submit_queue.size());
    drain_submit_queue(ErrCode::NotRunning);
    LOG_INFO(sLogger)("Event", "StoppingApplyTxQueue")("Tx", _apply_tx_waiters.size());
    // nothing applies a transaction from here on, so a waiter still parked would never be resumed
    // and its frame never released: the queue is answered before the node gives the scheduler back
    drain_apply_tx_queue(ErrCode::NotRunning);
    co_return;
}

// verify transaction against current state machine
// if tx.index is not state's next index, the caller should ensure there is no witness add/remove between the gap
bool Node::vote(const TxSignatureMap& signatures, message::SigSet* counted_signatures) const
{
    std::map<encryption::pubkey_t, encryption::signature_t> voted;
    const auto& witnesses = _state.get_witnesses();
    size_t quorum = witnesses->size() / 2 + 1;
    for (const auto& [sig, val] : signatures)
    {
        const auto& pubkey = std::get<1>(val);
        if (witnesses->contains(pubkey))
        {
            voted[pubkey] = sig;
        }
        if (voted.size() >= quorum)
            break;
    }

    if (voted.size() < quorum)
        return false;

    if (counted_signatures)
    {
        for (const auto& [pubkey, sig] : voted)
            counted_signatures->insert(sig);
    }
    return true;
}

encryption::signature_t Node::sign_tx(const message::TransactionIdType& tx_id) const
{
    assert (_key != nullptr);
    return encryption::sign_digest(*_key, tx_id);
}

void Node::catchup_applied_index(std::uint64_t applied_index)
{
    if (_fetching_db.inflight_count() >= _config.raft.max_transactions_to_fetch_in_flight)
        return;

    size_t tot_inflight_quota = _config.raft.max_transactions_to_fetch_in_flight - _fetching_db.inflight_count();

    std::vector<std::tuple<message::NodeId, PeerStatus*>> peer_ahead_of_us;

    for (const auto& [peer, peer_status] : _peer_status)
    {
        if (peer_status->applied_index == message::RaftMessage::kInvalidIndex ||
            peer_status->smallest_segment_index == message::RaftMessage::kInvalidIndex)
            continue;

        if (peer_status->applied_index <= applied_index) // the peer is behind us
            continue;

        peer_ahead_of_us.push_back({peer, peer_status.get()});
    }

    if (peer_ahead_of_us.empty())
        return;

    std::sort(peer_ahead_of_us.begin(), peer_ahead_of_us.end(),
        [](const auto& a, const auto& b)
        {
            return std::get<1>(a)->smallest_segment_index < std::get<1>(b)->smallest_segment_index;
        });

    std::uint64_t cur_idx = applied_index + 1;

    for (const auto& [peer, status] : peer_ahead_of_us)
    {
        if (_fetching_db.inflight_by_peer(peer) >= _config.raft.max_transactions_to_fetch_in_flight_per_peer)
            continue;

        size_t peer_quota = _config.raft.max_transactions_to_fetch_in_flight_per_peer - _fetching_db.inflight_by_peer(peer);

        while (_fetching_db.is_fetching(cur_idx))
            cur_idx++;

        if (cur_idx <= status->smallest_segment_index)
        {
            // peer_ahead of us is sorted by smallest_snapshot_index
            // this means all following peers, whose smallest_snapshot_index
            // are even greater, can not provide txs with cur_idx
            break;
        }

        std::set<std::uint64_t> indices_to_fetch;
        auto quota = std::min(peer_quota, tot_inflight_quota);
        auto now = std::chrono::steady_clock::now();
        while (cur_idx <= status->applied_index && indices_to_fetch.size() < quota)
        {
            if (_fetching_db.is_fetching(cur_idx))
            {
                cur_idx++;
                continue;
            }

            indices_to_fetch.insert(cur_idx);
            _fetching_db.add_fetching({cur_idx, {}}, now, peer);
            cur_idx++;
        }
        if (indices_to_fetch.empty())
            continue;

        tot_inflight_quota -= indices_to_fetch.size();

        add_raft_message(peer, [&indices_to_fetch](message::RaftMessage* msg)
        {
            if (msg->transactions_to_fetch.empty())
            {
                msg->transactions_to_fetch.swap(indices_to_fetch);
            }
            else
            {
                msg->transactions_to_fetch.merge(std::move(indices_to_fetch));
            }
        });
    }
}

void Node::refetch_transactions(std::uint64_t largest_applied_index)
{
    auto now = std::chrono::steady_clock::now();
    auto expire_ts = now - std::chrono::seconds(_config.raft.transaction_fetch_timeout_seconds);
    message::TxInfo poped_tx_info;
    message::NodeId poped_fetching_peer;
    std::set<message::NodeId> poped_backup_peers;
    std::map<message::NodeId, std::set<std::uint64_t>> to_fetch;
    while (_fetching_db.pop_fetching(
        expire_ts,
        &poped_tx_info,
        &poped_fetching_peer,
        &poped_backup_peers))
    {
        if (poped_tx_info.index <= largest_applied_index)
            continue;

        if (_cache.contains(poped_tx_info))
            continue;

        message::NodeId chosen_peer_to_refetch {};
        if (_peer_status.contains(poped_fetching_peer))
            chosen_peer_to_refetch = poped_fetching_peer;

        for (const auto& peer : poped_backup_peers)
        {
            if (!_peer_status.contains(peer))
                continue;
            if (_fetching_db.inflight_by_peer(peer) < _config.raft.max_transactions_to_fetch_in_flight_per_peer)
            {
                chosen_peer_to_refetch = peer;
                break;
            }
        }

        if (chosen_peer_to_refetch == message::NodeId{})
        {
            LOG_ERROR(sLogger)
                ("Event", "NoPeerToRefetch")
                ("TxIndex", poped_tx_info.index)
                ("PreviousPeer", tool::hexlify(poped_fetching_peer));
            continue;
        }
        to_fetch[chosen_peer_to_refetch].insert(poped_tx_info.index);
        _fetching_db.add_fetching(poped_tx_info, now, chosen_peer_to_refetch);
    }

    for (auto& [peer, indices_to_fetch] : to_fetch)
    {
        add_raft_message(peer, [&indices_to_fetch](message::RaftMessage* msg)
        {
            if (msg->transactions_to_fetch.empty())
            {
                msg->transactions_to_fetch.swap(indices_to_fetch);
            }
            else
            {
                msg->transactions_to_fetch.merge(std::move(indices_to_fetch));
            }
        });
    }
}

void Node::fetch_transactions(std::uint64_t largest_applied_index)
{
    if (_fetching_db.inflight_count() >= _config.raft.max_transactions_to_fetch_in_flight)
        return;

    auto tot_inflight_quota = _config.raft.max_transactions_to_fetch_in_flight - _fetching_db.inflight_count();

    auto current_ts = std::chrono::steady_clock::now();

    message::TxInfoSet in_fetching;

    // TODO: shuffle peers, avoid fetching from same peer repeatedly
    for (const auto& [peer, peer_status] : _peer_status)
    {
        size_t peer_inflight = _fetching_db.inflight_by_peer(peer);
        if (peer_inflight >= _config.raft.max_transactions_to_fetch_in_flight_per_peer)
            continue;

        size_t quota = std::min(
            tot_inflight_quota,
            _config.raft.max_transactions_to_fetch_in_flight_per_peer - peer_inflight
        );

        std::set<std::uint64_t> indices_to_fetch;
        auto& advertised = peer_status->tx_they_newly_advertised;

        while (indices_to_fetch.size() < quota && !advertised.empty())
        {
            auto tx_info = *advertised.begin();
            advertised.erase(advertised.begin());
            peer_status->tx_they_advertised.insert(tx_info);

            if (tx_info.index <= largest_applied_index ||
                _cache.contains(tx_info))
            {
                continue;
            }

            auto fetching_peer = _fetching_db.is_fetching(tx_info);
            if (fetching_peer)
            {
                if (*fetching_peer != peer)
                    _fetching_db.add_backup_peer(tx_info, peer);
                continue;
            }

            indices_to_fetch.insert(tx_info.index);
            _fetching_db.add_fetching(tx_info, current_ts, peer);
        }

        tot_inflight_quota -= indices_to_fetch.size();

        if (!indices_to_fetch.empty())
        {
            add_raft_message(peer, [&indices_to_fetch](message::RaftMessage* msg)
            {
                if (msg->transactions_to_fetch.empty())
                {
                    msg->transactions_to_fetch.swap(indices_to_fetch);
                }
                else
                {
                    msg->transactions_to_fetch.merge(std::move(indices_to_fetch));
                }
            });
        }
    }
}

yyasio::Task<void> Node::feed_segment_meta()
{
    std::map<message::NodeId, std::shared_ptr<PeerStatus>> peers_to_feed_segment;
    for (const auto& [peer, peer_status] : _peer_status)
    {
        if (peer_status->segment_they_want != peer_status->segment_we_advertised)
            peers_to_feed_segment[peer] = peer_status;
    }

    for (const auto& [peer, peer_status] : peers_to_feed_segment)
    {
        if (peer_status->segment_they_want != peer_status->segment_we_advertised)
        {
            message::SegmentMessage msg;
            bool suc = co_await _segment_manager.get_segment_meta(
                peer_status->segment_they_want, &msg);
            if (!suc)
            {
                message::SegmentErrorMessage err_msg;
                err_msg.index = peer_status->segment_they_want;
                err_msg.type = message::SegmentErrorMessage::INDEX_NOT_FOUND;
                add_message_to_send(peer, std::move(err_msg));
            }
            else
            {
                add_message_to_send(peer, std::move(msg));
            }
            peer_status->segment_we_advertised = peer_status->segment_they_want;
        }
    }
}

yyasio::Task<void> Node::feed_segment_data()
{
    std::map<message::NodeId, std::shared_ptr<PeerStatus>> peers_to_feed;
    for (const auto& [peer, peer_status] : _peer_status)
    {
        if (!peer_status->segment_data_they_want.empty())
            peers_to_feed[peer] = peer_status;
    }

    std::uint32_t tot_bytes_in_flight = 0;
    for (const auto& [peer, peer_status] : peers_to_feed)
    {
        while (!peer_status->segment_data_they_want.empty())
        {
            const auto file_desc = *peer_status->segment_data_they_want.begin();
            std::string data;
            message::SegmentFileDataMessage msg;
            bool suc = co_await _segment_manager.get_segment_data(file_desc, &data);
            msg.success = suc ? 1 : 0;
            msg.desc = file_desc;
            if (!suc)
            {
                msg.crc32 = 0;
                msg.data.clear();
            }
            else
            {
                tot_bytes_in_flight += data.size();
                msg.crc32 = encryption::crc32(data);
                msg.data = std::move(data);
            }
            add_message_to_send(peer, std::move(msg));
            peer_status->segment_data_they_want.erase(file_desc);
            if (tot_bytes_in_flight >= _config.raft.segment_feed_memory_limit)
                co_return;
        }
    }
}

bool Node::is_leader() const
{
    return _pubkey == _state.leader();
}

bool Node::is_state_initialized() const
{
    return _state.is_initialized();
}

encryption::pubkey_t Node::local_pubkey() const
{
    return _pubkey;
}

encryption::pubkey_t Node::current_leader() const
{
    return _state.is_initialized() ? _state.leader() : encryption::pubkey_t {};
}

bool Node::is_witness() const
{
    return _state.get_witnesses()->contains(_pubkey);
}

yyasio::Task<Node::ProcessOpResult> Node::process_user_op(
    std::uint32_t nonce, const std::string& encoded_op, std::uint64_t expire_index)
{
    message::UserOp op;
    op.nonce = nonce;
    op.expire_index = expire_index;
    op.encoded = encoded_op;
    ApplyTxEvent applied_event {_scheduler};
    auto submitted = co_await submit_op(std::move(op), &applied_event);
    if (!submitted.ok())
    {
        // the waiter is only ever registered by leader_build_transactions, so a submit that did not
        // get that far leaves nothing behind to be answered
        co_return {submitted.code(), submitted.err()};
    }

    // waiting here is bounded by raft.apply_tx_wait_timeout_seconds: past it the answer is
    // ErrCode::Timeout, which says the outcome is unknown rather than that the op failed -- the
    // transaction it was packed into may still be applied later
    auto applied = co_await applied_event.wait();
    if (!applied.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "ApplyUserOpFailed")
            ("Nonce", nonce)
            ("ExpireIndex", expire_index)
            ("Err", applied.err());
    }
    co_return applied;
}

yyasio::Task<Node::SubmitOpResult> Node::submit_user_op(
    std::uint32_t nonce, const std::string& encoded_op, std::uint64_t expire_index)
{
    message::UserOp op;
    op.nonce = nonce;
    op.expire_index = expire_index;
    op.encoded = encoded_op;

    co_return co_await submit_op(std::move(op));
}

yyasio::Task<Node::SubmitOpResult> Node::add_witnesses(const std::array<encryption::pubkey_t, 2>& witnesses)
{
    if (!_state.is_initialized())
    {
        co_return {ErrCode::Invalid};
    }

    if (witnesses[0] == witnesses[1])
    {
        co_return {ErrCode::Invalid};
    }

    message::RaftOp op;
    message::AddWitness add_witness;
    add_witness.pubkeys = witnesses;
    op.op = add_witness;
    co_return co_await submit_op(std::move(op));
}

yyasio::Task<Node::SubmitOpResult> Node::remove_witnesses(const std::array<encryption::pubkey_t, 2>& witnesses)
{
    if (!_state.is_initialized())
    {
        co_return {ErrCode::Invalid};
    }

    if (witnesses[0] == witnesses[1])
    {
        co_return {ErrCode::Invalid};
    }

    message::RaftOp op;
    message::RemoveWitness remove_witness;
    remove_witness.pubkeys = witnesses;
    op.op = remove_witness;
    co_return co_await submit_op(std::move(op));
}

yyasio::Task<Node::SubmitOpResult> Node::switch_leader(const encryption::pubkey_t& leader)
{
    if (!_state.is_initialized())
    {
        co_return {ErrCode::Invalid};
    }

    auto new_leader = _state.get_next_leader();
    if (leader != new_leader)
    {
        co_return {ErrCode::Invalid};
    }

    message::RaftOp op;
    message::ElectLeader elect_leader;
    elect_leader.pubkey = leader;
    op.op = elect_leader;
    co_return co_await submit_op(std::move(op));
}

yyasio::Task<Node::SubmitOpResult> Node::submit_op(message::Transaction::op_type&& op, ApplyTxEvent* applied_event)
{
    if (!_state.is_initialized())
    {
        LOG_ERROR(sLogger)
            ("Event", "SubmitOpBeforeStateInitialized");
        co_return {ErrCode::Invalid};
    }

    if (!is_leader())
    {
        LOG_ERROR(sLogger)
            ("Event", "SubmitOpOnNonLeader");
        co_return {ErrCode::Invalid};
    }

    if (_submit_queue.size() > _config.raft.submit_queue_max_size)
    {
        LOG_ERROR(sLogger)
            ("Event", "SubmitQueueOverflow")
            ("QueueSize", _submit_queue.size());
        co_return {ErrCode::Busy};
    }

    // the event lives on this frame and the waiter is resumed from the scheduler's wakeup
    // queue, so the frame has to outlive the set() that hands it over: it does, because nothing
    // between here and co_await frees it
    SubmitOpQueuedEvent submit_event{_scheduler};
    auto item = std::make_unique<SubmitItem>(std::move(op), &submit_event, applied_event);
    _submit_queue.push_back(std::move(item));
    trigger_process_transaction();
    auto res = co_await submit_event.wait();
    if (!res.ok())
    {
        LOG_ERROR(sLogger) ("Event", "SubmitOpFailed") ("Err", res.err());
    }
    co_return res;
}

void Node::drain_submit_queue(ErrCode err)
{
    for (auto& item : _submit_queue)
    {
        item->enqueued_event->set(err);
    }
    _submit_queue.clear();
}

void Node::drain_apply_tx_queue(ErrCode err)
{
    const auto result = detail::to_result(err);
    for (auto& [tx_info, waiters] : _apply_tx_waiters)
    {
        for (auto& [nonce, event] : std::get<1>(waiters))
            event->set(result);
    }
    _apply_tx_waiters.clear();
}

void Node::on_transaction_applied(const message::Transaction& tx, bool landed,
    const std::set<std::uint32_t>& rejected_nonces)
{
    if (_apply_tx_waiters.empty())
        return;

    auto tx_id = tool::get_tx_id(tx);
    while (!_apply_tx_waiters.empty())
    {
        const auto& [waited_tx_info, waiters] = *_apply_tx_waiters.begin();
        if (waited_tx_info.index > tx.index)
            break;

        ErrCode err = landed ? ErrCode::Success : ErrCode::Failed;

        if (waited_tx_info.index < tx.index)
        {
            err = ErrCode::Timeout;
        }
        else if (waited_tx_info.tx_id != tx_id)
        {
            err = ErrCode::NotApplied;
        }

        for (const auto& [nonce, event] : std::get<1>(waiters))
        {
            const ErrCode waiter_err =
                err == ErrCode::Success && rejected_nonces.contains(nonce)
                ? ErrCode::UserError
                : err;
            event->set(detail::to_result(waiter_err));
        }

        _apply_tx_waiters.erase(_apply_tx_waiters.begin());
    }
}

void Node::cleanup_timeout_waiters()
{
    if (_apply_tx_waiters.empty())
        return;

    const auto deadline = std::chrono::steady_clock::now()
        - std::chrono::seconds(_config.raft.apply_tx_wait_timeout_seconds);

    // the waiters are appended in index order and the map is ordered by (index, tx_id), so the head
    // holds the oldest wait and the first entry still inside the window ends the scan. A second
    // transaction id under the same index (the index rebuilt after losing the leadership) does not
    // order against its sibling by time, so such an entry can be answered one timeout later than it
    // should have been -- the answer is Timeout either way, so nothing is decided wrongly
    std::size_t timed_out = 0;
    for (auto iter = _apply_tx_waiters.begin(); iter != _apply_tx_waiters.end();)
    {
        if (std::get<0>(iter->second) >= deadline)
            break;

        for (auto& [nonce, event] : std::get<1>(iter->second))
        {
            event->set(detail::to_result(ErrCode::Timeout));
            ++timed_out;
        }
        iter = _apply_tx_waiters.erase(iter);
    }

    if (timed_out != 0)
    {
        LOG_WARNING(sLogger)
            ("Event", "ApplyTxWaitersTimedOut")
            ("Count", timed_out)
            ("Remaining", _apply_tx_waiters.size())
            ("AppliedIndex", _state.is_initialized() ? _state.index() : 0)
            ("TimeoutSeconds", _config.raft.apply_tx_wait_timeout_seconds);
    }
}

void Node::resign_cache(TransactionCache* cache)
{
    assert (cache != nullptr);

    for (const auto& entry : cache->cache())
    {
        bool tx_exists = false;
        cache->add_signature(entry.first, sign_tx(entry.first.tx_id), &tx_exists);
        assert (tx_exists);
    }
}

bool Node::verify_all_signed(std::uint64_t start_index, std::uint64_t end_index)
{
    for (auto index = start_index; index <= end_index; index++)
    {
        const auto items = _cache.range(index);
        if (items.size() == 0)
            return false;
        bool has_signed = false;
        for (const auto& [tx_info, item] : items)
        {
            if (item->is_signed_by(_pubkey))
            {
                assert (!has_signed);
                has_signed = true;
            };
        }
        if (!has_signed)
            return false;
    }
    return true;
}

void Node::leader_build_transactions(std::uint64_t index)
{
    while (!_submit_queue.empty())
    {
        message::Transaction tx;
        tx.index = index;

        std::ostringstream pack_stream;
        message::pack(pack_stream, tx.index);
        // the count is only known once the loop below is done, so it goes in as a placeholder and
        // is filled in after it: its encoding is fixed width, so the layout does not move
        const auto count_pos = pack_stream.tellp();
        message::pack(pack_stream, static_cast<std::uint32_t>(0));

        std::vector<SubmitOpQueuedEvent*> submitted_events;
        std::vector<std::pair<std::uint32_t, ApplyTxEvent*>> applied_waiters;

        std::streamoff packed_end = pack_stream.tellp();
        while (!_submit_queue.empty())
        {
            // a raft op owns its transaction: it is batched neither with what was taken before
            // nor with what follows it
            if (std::holds_alternative<message::RaftOp>(_submit_queue.front()->op)
                && !tx.operations.empty())
            {
                break;
            }

            const auto op_start = pack_stream.tellp();
            message::pack(pack_stream, _submit_queue.front()->op);
            if (static_cast<std::size_t>(pack_stream.tellp()) > message::MAX_TRANSACTION_SIZE)
            {
                if (!tx.operations.empty())
                {
                    pack_stream.seekp(op_start);
                    break;
                }

                // single operator caused message to exceed size limit
                auto item = std::move(_submit_queue.front());
                _submit_queue.pop_front();
                LOG_ERROR(sLogger)
                    ("Event", "SubmittedOpTooLarge")
                    ("Size", static_cast<std::size_t>(pack_stream.tellp() - op_start))
                    ("MaxTransactionSize", message::MAX_TRANSACTION_SIZE);
                item->enqueued_event->set(SubmitOpResult {ErrCode::Invalid});
                pack_stream.seekp(op_start);
                continue;
            }

            packed_end = pack_stream.tellp();
            auto item = std::move(_submit_queue.front());
            _submit_queue.pop_front();
            tx.operations.push_back(std::move(item->op));

            submitted_events.push_back(item->enqueued_event);
            
            if (item->applied_event)
            {
                const auto& user_op = std::get<message::UserOp>(*tx.operations.rbegin());
                applied_waiters.emplace_back(user_op.nonce, item->applied_event);
            }

            if (std::holds_alternative<message::RaftOp>(*tx.operations.rbegin()))
            {
                break;
            }
        }

        if (tx.operations.empty())
            continue; // everything the queue had was refused above, and it may hold more

        // fill in the count the layout left room for, then cut the operation that did not fit
        pack_stream.seekp(count_pos);
        message::pack(pack_stream, static_cast<std::uint32_t>(tx.operations.size()));
        pack_stream.seekp(packed_end);
        std::string packed = std::move(pack_stream).str();
        packed.resize(static_cast<std::size_t>(packed_end));

        // the id handed to the waiting handlers comes off the bytes just packed, which is exactly
        // what pack(tx) writes. the cache entry derives its own copy, and does the same work
        const auto tx_id = encryption::sha256(packed);
        message::TxInfo tx_info {index, tx_id};
    
        _cache.add(tx);
        for (std::size_t op_idx = 0; op_idx < submitted_events.size(); op_idx++)
        {
            submitted_events[op_idx]->set(OpInfo {index, tx_id, static_cast<std::uint32_t>(op_idx)});
        }
        // the wait starts when the operation leaves the submit queue, and the first operation to
        // join a transaction sets the deadline the rest of them share. try_emplace rather than
        // operator[] on purpose: a default-constructed time_point is the epoch, which the cleanup
        // loop would read as a wait that expired long ago
        const auto registered_at = std::chrono::steady_clock::now();
        for (const auto& [nonce, applied_event] : applied_waiters)
        {
            // the operations packed into one transaction share a single entry: the transaction is
            // answered once, so its waiters are appended to whatever the entry already holds. an
            // entry for this tx_info already exists whenever the transaction carries more than one
            // operation of this caller. each waiter carries its op's nonce so a non-fatal
            // rejection can be reported only to the caller whose operation was refused.
            auto iter = _apply_tx_waiters.try_emplace(
                tx_info, registered_at, std::deque<ApplyTxWaiter>{});
            std::get<1>(iter.first->second).emplace_back(nonce, applied_event);
        }
        index++;
    }
}

// sign pending transactions starting from index
yyasio::Task<size_t> Node::sign_pending_transactions(std::uint64_t index, bool is_leader,
    encryption::pubkey_t leader_pubkey, encryption::pubkey_t next_leader)
{
    size_t signed_cnt = 0;
    while (true)
    {
        // phase one: collect the run the journal will take, in index order. The bodies are copied out
        // of the cache because the await below lets the apply loop run, and its truncate() frees the
        // items these entries point at
        std::vector<message::Transaction> to_persist;
        std::vector<message::TxInfo> to_sign_infos;
        bool stops_the_run = false;

        const std::size_t quota = std::min<std::size_t>(
            _config.raft.unapplied_append_batch_size, _unapplied_tx_manager.dir_remaining_capacity());
        for (std::size_t i = 0; i < quota; i++)
        {
            const auto items = _cache.range(index + i);

            if (items.size() == 0)
                break;

            for (const auto& [tx_info, item] : items)
            {
                assert (!item->is_signed_by(_pubkey));
            }

            TxItemPtr to_sign_item;
            for (const auto& [tx_info, item] : items)
            {
                if (is_leader ||
                    item->is_signed_by(leader_pubkey) ||
                    item->is_vote_for(next_leader))
                {
                    to_sign_item = item;
                    break;
                }
            }

            if (!to_sign_item)
                break;

            to_persist.push_back(to_sign_item->tx);
            // the item's id was computed when it entered the cache. re-deriving it here
            // would pack and hash the transaction a third time on the leader
            to_sign_infos.push_back(message::TxInfo {to_sign_item->tx.index,
                to_sign_item->tx_id});
            if (to_sign_item->has_raft_op())
            {
                // a raft op owns its transaction: nothing follows it in the same run
                stops_the_run = true;
                break;
            }
        }

        if (to_persist.empty())
            break;

        // phase two: one fdatasync covers the run, then a signature each. Only what the journal took
        // gets signed: a vote for a record it does not hold is the thing the single-record path
        // refused to leave behind, and a run follows the same rule
        auto persisted = co_await _unapplied_tx_manager.append_batch(to_persist);
        if (!persisted.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "AppendTransactionFailed")
                ("Index", to_persist.front().index)
                ("Count", to_persist.size())
                ("Err", persisted.err());
            break;
        }

        for (std::size_t i = 0; i < *persisted; i++)
        {
            auto sig = sign_tx(to_sign_infos[i].tx_id);
            bool tx_exists = false;
            _cache.add_signature(to_sign_infos[i], sig, &tx_exists);
            signed_cnt++;
            assert (tx_exists);
        }

        index += *persisted;
        if (stops_the_run || *persisted < to_persist.size())
            break;
    }
    co_return signed_cnt;
}

yyasio::Task<void> Node::do_process_transaction()
{
    if (!_state.is_initialized())
    {
        drain_submit_queue(ErrCode::NotLeader);
        co_return;
    }

    bool is_witness_ = is_witness();
    bool is_leader_ = is_leader();
    // the two keys the signing loop decides by are read here, before the awaits below: the state they
    // come from may be reset while this coroutine is suspended
    const encryption::pubkey_t leader_pubkey = _state.leader();
    const encryption::pubkey_t next_leader = _state.get_next_leader();

    if (_cache.size() == 0 && _submit_queue.empty())
    {
        co_return;
    }

    const std::uint64_t applied_index = _state.index();

    co_await _unapplied_tx_manager.truncate_journal(applied_index);
    _cache.truncate(applied_index);

    if (!is_witness_ || !is_leader_)
    {
        drain_submit_queue(ErrCode::NotLeader);
    }

    assert (_cache.size() == 0 || _cache.smallest_index() > applied_index);
    auto index = applied_index + 1;
    auto signed_index = _unapplied_tx_manager.last_index();
    bool pending_raft_op = false;
    if (signed_index)
    {
        assert (verify_all_signed(applied_index + 1, *signed_index));
        if (*signed_index > applied_index)
        {
            auto items = _cache.range(*signed_index);
            assert (items.size() != 0);
            TxItemPtr signed_item;
            for (const auto& [tx_info, item] : items)
            {
                if (item->is_signed_by(_pubkey))
                {
                    assert (!signed_item);
                    signed_item = item;
                }
            }
            assert (signed_item);
            pending_raft_op = signed_item->has_raft_op();
        }
        index = std::max(*signed_index + 1, index);
    }

    if (pending_raft_op)
        co_return;

    if (is_leader_)
    {
        // fetch pending operations from submit queue, build transactions from <index>
        // and add transaction to cache
        leader_build_transactions(index);
    }

    auto signed_cnt = co_await sign_pending_transactions(index, is_leader_, leader_pubkey, next_leader);
    if (signed_cnt > 0)
    {
        trigger_feed();
        trigger_apply_transaction();
    }
}

yyasio::Task<void> Node::process_loop()
{
    while (_is_running)
    {
        co_await _process_transaction_loop_event.wait();
        co_await do_process_transaction();
    }
}

void Node::advertise_transactions()
{
    for (const auto& [peer, peer_status] : _peer_status)
    {
        if (peer_status->applied_index == message::RaftMessage::kInvalidIndex)
        {
            continue;
        }

        message::TxInfoSet txs_to_advertise;
        _cache.get_tx_to_advertise(
            &peer_status->tx_we_advertised_seq,
            peer_status->tx_they_advertised,
            peer_status->tx_they_newly_advertised,
            peer_status->applied_index,
            &txs_to_advertise,
            advertise_tx_quota(peer));

        if (txs_to_advertise.empty())
            continue;

        add_raft_message(peer, [&txs_to_advertise](message::RaftMessage* msg)
        {
            if (msg->transactions_to_advertise.empty())
            {
                msg->transactions_to_advertise.swap(txs_to_advertise);
            }
            else
            {
                msg->transactions_to_advertise.insert(txs_to_advertise.begin(), txs_to_advertise.end());
            }
        });
    }
}

void Node::feed_signatures()
{
    // the round is planned before anything is marked: a peer's message has to name the others that
    // are fed in the same round, or the receiver feeds them the same signature all over again
    std::vector<std::pair<message::NodeId, message::TxSigMap>> plan;
    std::map<message::TxInfo, message::SigSeenMap, message::TxInfoCmp> fed_this_round;

    for (const auto& [peer, peer_status] : _peer_status)
    {
        if (peer_status->applied_index == message::RaftMessage::kInvalidIndex)
            continue;

        message::TxSigMap feed;
        _cache.get_signatures_to_feed(
            peer,
            peer_status->applied_index,
            &peer_status->sigs_feeded_seq,
            &feed,
            _config.raft.max_signatures_to_feed_per_batch);

        if (feed.empty())
            continue;

        for (const auto& [tx_info, sigs] : feed)
            for (const auto& [sig, seen] : sigs)
                fed_this_round[tx_info][sig].insert(peer);

        plan.emplace_back(peer, std::move(feed));
    }

    if (plan.empty())
        return;

    for (const auto& [tx_info, sigs] : fed_this_round)
        for (const auto& [sig, peers] : sigs)
            _cache.mark_known(peers, tx_info, sig);

    for (const auto& [peer, feed] : plan)
    {
        for (const auto& [tx_info, sigs] : feed)
        {
            message::SigSeenMap to_feed;
            for (const auto& [sig, seen] : sigs)
            {
                auto& holders = to_feed[sig];
                holders = seen;
                const auto& round_holders = fed_this_round[tx_info][sig];
                holders.insert(round_holders.begin(), round_holders.end());
                holders.erase(peer);
            }
            add_tx_feed_message(peer, tx_info, {}, std::move(to_feed));
        }
    }
}

void Node::feed_transactions_fast(std::uint64_t applied_index)
{
    // who is handed what, and who therefore holds it once the round is over
    std::vector<std::pair<message::NodeId, std::vector<message::TxInfo>>> plan;
    std::map<message::TxInfo, std::set<message::NodeId>, message::TxInfoCmp> holders;

    for (const auto& [peer, peer_status] : _peer_status)
    {
        auto quota = get_feed_tx_quota(peer);
        std::vector<message::TxInfo> fed;
        auto iter = peer_status->tx_they_want.lower_bound(applied_index + 1);
        while (iter != peer_status->tx_they_want.end())
        {
            auto arr = _cache.range(*iter);
            if (arr.empty())
            {
                iter++;
                continue;
            }

            if (quota < arr.size())
                break;

            for (const auto& [tx_info, item] : arr)
            {
                fed.push_back(tx_info);
                holders[tx_info].insert(peer);
            }
            iter = peer_status->tx_they_want.erase(iter);
            quota -= static_cast<std::uint32_t>(arr.size());
        }

        if (!fed.empty())
            plan.emplace_back(peer, std::move(fed));
    }

    if (plan.empty())
        return;

    for (const auto& [tx_info, peers] : holders)
    {
        auto item = _cache.get(tx_info);
        if (!item)
            continue;
        for (const auto& [sig, val] : item->signatures)
            _cache.mark_known(peers, tx_info, sig);
    }

    for (const auto& [peer, fed] : plan)
    {
        for (const auto& tx_info : fed)
        {
            auto item = _cache.get(tx_info);
            if (!item)
                continue;

            message::SigSeenMap sigs;
            for (const auto& [sig, val] : item->signatures)
            {
                auto& seen = sigs[sig];
                seen = std::get<2>(val);
                seen.insert(holders[tx_info].begin(), holders[tx_info].end());
                seen.erase(peer);
            }
            add_tx_feed_message(peer, tx_info, item->tx, std::move(sigs));
        }
    }
}

yyasio::Task<void> Node::feed_transactions_slow(std::uint64_t applied_index)
{
    std::map<message::NodeId, std::shared_ptr<PeerStatus>> peers_to_feed;
    for (const auto& [peer, peer_status] : _peer_status)
    {
        if (!peer_status->tx_they_want.empty())
            peers_to_feed[peer] = peer_status;
    }

    for (const auto& [peer, peer_status] : peers_to_feed)
    {
        auto quota = get_feed_tx_quota(peer);

        auto iter = peer_status->tx_they_want.begin();
        while (
            quota > 0 &&
            iter != peer_status->tx_they_want.end() &&
            *iter <= applied_index)
        {
            message::Transaction tx;
            message::SigSet sigs;
            auto got = co_await _segment_manager.get(*iter, &tx, &sigs);
            if (got.ok())
            {
                quota--;
                message::TxInfo tx_info(tx.index, tool::get_tx_id(tx));
                // these signatures come out of the journal of an applied transaction, the cache no
                // longer holds it, so nothing is known about who holds them
                message::SigSeenMap feed;
                for (const auto& sig : sigs)
                    feed[sig];
                add_tx_feed_message(peer, tx_info, std::move(tx), std::move(feed));
                iter = peer_status->tx_they_want.erase(iter);
            }
            else if (got.code() == ErrCode::NotFound)
            {
                iter = peer_status->tx_they_want.erase(iter);
            }
            else
            {
                LOG_ERROR(sLogger)
                    ("Event", "FailedToFindTransactionToFeed")
                    ("ToPeer", tool::hexlify(peer))
                    ("Index", *iter)
                    ("Err", got.err())
                    ("Error", strerror(-got.err()));
                iter++;
            }
        }
    }
}

bool Node::is_transaction_acceptable(const message::Transaction& tx)
{
    bool has_raft_op = false;
    bool has_user_op = false;
    for (const auto& op : tx.operations)
    {
        if (std::holds_alternative<message::RaftOp>(op))
            has_raft_op = true;
        else
            has_user_op = true;
    }

    if (has_raft_op && has_user_op)
    {
        LOG_ERROR(sLogger)
            ("Event", "InvalidTransaction")
            ("Reason", "MixedRaftAndUserOperations")
            ("Index", tx.index);
        return false;
    }

    if (!has_raft_op && !has_user_op)
    {
        LOG_ERROR(sLogger)
            ("Event", "InvalidTransaction")
            ("Reason", "NoRaftOrUserOperations")
            ("Index", tx.index);
        return false;
    }

    if (has_raft_op && tx.operations.size() > 1)
    {
        LOG_ERROR(sLogger)
            ("Event", "InvalidTransaction")
            ("Reason", "MultipleRaftOperations")
            ("Index", tx.index);
        return false;
    }

    // the two keys of a witness change have to be different: a pair of identical keys would be
    // admitted as one change and applied as one, leaving the witness count even
    if (has_raft_op)
    {
        const auto& raft_op = std::get<message::RaftOp>(tx.operations.front());
        bool duplicate_keys = false;
        if (const auto* add = std::get_if<message::AddWitness>(&raft_op.op))
            duplicate_keys = add->pubkeys[0] == add->pubkeys[1];
        else if (const auto* remove = std::get_if<message::RemoveWitness>(&raft_op.op))
            duplicate_keys = remove->pubkeys[0] == remove->pubkeys[1];

        if (duplicate_keys)
        {
            LOG_ERROR(sLogger)
                ("Event", "InvalidTransaction")
                ("Reason", "DuplicateWitnessKeys")
                ("Index", tx.index);
            return false;
        }
    }

    if (_state.is_initialized())
    {
        if (tx.index <= _state.index())
            return false;
    }
    return true;
}

void Node::broadcast_leader_heartbeat()
{
    if (!_state.is_initialized())
        return;

    for (const auto& [peer, peer_status] : _peer_status)
    {
        if (!peer_status->leader_hb_they_advertised)
            continue;

        const auto& hb_info = *peer_status->leader_hb_they_advertised;
        if (hb_info.hb_signer != _state.leader())
            continue;

        // the newest one is the greater one in the order LeaderHeartbeat defines: ledger
        // index first, then the timestamp the signer stamped it with, then the random it was
        // signed over
        if (_leader_hb < hb_info.hb_msg)
        {
            _leader_hb = hb_info.hb_msg;
            _leader_hb_arrival_ts = peer_status->leader_hb_arrival_ts;
        }
    }

    std::set<message::NodeId> peers_to_send_hb;
    for (const auto& [peer, peer_status] : _peer_status)
    {
        if (peer_status->leader_hb_we_advertised == _leader_hb)
            continue;

        if (!peer_status->leader_hb_they_advertised)
        {
            peers_to_send_hb.insert(peer);
            continue;
        }

        const auto& hb_info = *peer_status->leader_hb_they_advertised;
        if (hb_info.hb_signer != _state.leader())
        {
            peers_to_send_hb.insert(peer);
            continue;
        }

        if (hb_info.hb_msg < _leader_hb)
        {
            peers_to_send_hb.insert(peer);
            continue;
        }
    }

    for (const auto& peer : peers_to_send_hb)
    {
        const message::LeaderHeartbeat heartbeat = _leader_hb;
        add_raft_message(peer, [&heartbeat](message::RaftMessage* msg)
        {
            msg->leader_heartbeat = heartbeat;
        });
        _peer_status.at(peer)->leader_hb_we_advertised = heartbeat;
    }
}

void Node::do_keepalive()
{
    broadcast_leader_heartbeat();
    keepalive_with_peers();
    signal_message_ready();
}

yyasio::Task<void> Node::keepalive_loop()
{
    while (_is_running)
    {
        co_await _keepalive_loop_event.wait_until(std::chrono::seconds(3));
        do_keepalive();
    }
}

void Node::do_fetch_transaction()
{
    if (_peer_status.empty())
        return;

    if (!_state.is_initialized())
    {
        return;
    }

    std::uint64_t applied_index = _state.index();
    std::uint64_t largest_applied_index = applied_index;
    for (auto& [peer, peer_status] : _peer_status)
    {
        peer_status->truncate(applied_index);

        if (peer_status->applied_index == message::RaftMessage::kInvalidIndex)
            continue;

        largest_applied_index = std::max(largest_applied_index, peer_status->applied_index);
    }

    refetch_transactions(largest_applied_index);
    fetch_transactions(largest_applied_index);
    catchup_applied_index(applied_index);
    signal_message_ready();
}

yyasio::Task<void> Node::fetch_transaction_loop()
{
    while (_is_running)
    {
        co_await _fetch_transaction_loop_event.wait_until(std::chrono::seconds(1));
        do_fetch_transaction();
    }
}

void Node::do_advertise()
{
    advertise_transactions();
    signal_message_ready();
}

yyasio::Task<void> Node::advertise_loop()
{
    while (_is_running)
    {
        co_await _advertise_loop_event.wait_until(std::chrono::seconds(3));
        do_advertise();
    }
}

yyasio::Task<void> Node::do_feed()
{
    if (_peer_status.empty())
        co_return;

    if (!_state.is_initialized())
        co_return;

    std::uint64_t applied_index = _state.index();
    feed_transactions_fast(applied_index);
    feed_signatures();
    co_await feed_transactions_slow(applied_index);
    signal_message_ready();
}

yyasio::Task<void> Node::feed_loop()
{
    while (_is_running)
    {
        co_await _feed_loop_event.wait_until(std::chrono::seconds(3));
        ++_counters.feed_rounds;
        co_await do_feed();
    }
}

yyasio::Task<void> Node::do_feed_segment()
{
    co_await feed_segment_meta();
    co_await feed_segment_data();
    signal_message_ready();
}

yyasio::Task<void> Node::feed_segment_loop()
{
    while (_is_running)
    {
        co_await _feed_segment_loop_event.wait();
        co_await do_feed_segment();
    }
}

yyasio::Task<bool> Node::choose_peer_to_fetch_segment(message::NodeId* peer, std::uint64_t* index)
{
    // wait for enough peers to connect
    auto timeout = std::chrono::steady_clock::now()
            + std::chrono::seconds(_config.raft.segment_fetch_trigger_wait_seconds);

    while (_is_running)
    {
        co_await yyasio::sleep(_scheduler, std::chrono::seconds(1));

        if (std::chrono::steady_clock::now() > timeout)
            break;

        if (_peer_status.empty())
            continue;

        size_t active_cnt = active_neighbor_cnt();

        if (active_cnt == 0)
            continue;

        if (active_cnt >= _config.raft.segment_fetch_trigger_peer_count)
            break;
    }

    std::uint64_t cur_largest_segment_index = 0;
    message::NodeId cur_best_peer {};

    for (const auto& [peer, peer_status] : _peer_status)
    {
        if (peer_status->inactive_time() > _config.raft.sync_status_with_peers_seconds * 2)
            continue;

        if (peer_status->largest_segment_index == message::RaftMessage::kInvalidIndex)
            continue;

        if (_segment_blacklist.contains(std::make_tuple(peer, peer_status->largest_segment_index)))
            continue;

        if (peer_status->largest_segment_index >= cur_largest_segment_index)
        {
            cur_largest_segment_index = peer_status->largest_segment_index;
            cur_best_peer = peer;
        }
    }

    if (cur_best_peer == message::NodeId{})
    {
        co_return false;
    }

    *peer = cur_best_peer;
    *index = cur_largest_segment_index;
    co_return true;
}

yyasio::Task<void> Node::fetch_segment()
{
    if (_segment_fetcher)
    {
        LOG_ERROR(sLogger)
            ("Event", "SnapshotFetcherAlreadyExistOnFetching");
        co_return;
    }

    LOG_DEBUG(sLogger)
        ("Event", "StartFetchSegment")
        ("PeerCount", _peer_status.size())
        ("Timeout", _config.raft.segment_fetch_trigger_wait_seconds);

    _segment_fetcher = std::make_unique<SegmentFetcher>(_scheduler, &_recycle_bin, _config);

    auto loaded = co_await _segment_fetcher->load(_working_dir_fd, _config.raft.segment_fetch_dir);
    if (!loaded.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "LoadSegmentFetcherFailed")
            ("Err", loaded.err())
            ("Error", strerror(-loaded.err()));
        _segment_fetcher = nullptr;
        co_return;
    }

    if (_segment_fetcher->peer_id() == message::NodeId())
    {
        // loaded an empty segment fetcher
        message::NodeId peer {};
        std::uint64_t index = 0;
        if (co_await choose_peer_to_fetch_segment(&peer, &index))
        {
            LOG_INFO(sLogger)
                ("Event", "SelectedPeerToFetchSegment")
                ("Peer", tool::hexlify(peer))
                ("SegmentIndex", index);

            _segment_fetcher->set_target(peer, index);
        }
        else
        {
            LOG_ERROR(sLogger)
                ("Event", "CanNotSelectPeerToFetchSegment");
            co_await _segment_fetcher->unload();
            _segment_fetcher = nullptr;
            co_return;
        }
    }

    if (!_is_running)
    {
        LOG_INFO(sLogger)
            ("Event", "StopSegmentFetcherDueToNodeStopping");

        co_await _segment_fetcher->unload();
        _segment_fetcher = nullptr;
        co_return;
    }

    // run segment fetcher, until all segment data is fetched
    bool suc = co_await _segment_fetcher->run([this](const message::NodeId& peer, message::MessageBody&& msg) {
        _msgs_to_send[peer].emplace_back(std::move(msg));
        _tx_msg_sizes[peer].push_back(0);
        signal_message_ready();
    });

    if (!suc || _segment_fetcher->get_status() != SegmentFetcher::VerifiedFiles)
    {
        co_await _segment_fetcher->unload();
        _segment_fetcher = nullptr;
        co_return;
    }

    auto prepared = co_await _segment_manager.prepare_for_install(_segment_fetcher->index());
    if (!prepared.ok())
    {
        LOG_ERROR(sLogger)
            ("Event", "PrepareForInstallFailed")
            ("Peer", tool::hexlify(_segment_fetcher->peer_id()))
            ("SegmentIndex", _segment_fetcher->index())
            ("Err", prepared.err())
            ("Error", strerror(-prepared.err()));
        co_await _segment_fetcher->unload();
        _segment_fetcher = nullptr;
        co_return;
    }

    auto [dirfd, dir_name] = *prepared;
    // install fecthed segment to segment manager
    if (co_await _segment_fetcher->install(dirfd, dir_name))
    {
        auto res = co_await _segment_manager.load_segments();
        if (!res.ok() || _segment_manager.empty())
        {
            LOG_ERROR(sLogger)
                ("Event", "LoadSegmentsFailed")
                ("Peer", tool::hexlify(_segment_fetcher->peer_id()))
                ("SegmentIndex", _segment_fetcher->index());
            _segment_blacklist.insert(std::make_tuple(_segment_fetcher->peer_id(), _segment_fetcher->index()));
        }
    }
    else
    {
        LOG_ERROR(sLogger)
            ("Event", "InstallSegmentFailed")
            ("Peer", tool::hexlify(_segment_fetcher->peer_id()))
            ("SegmentIndex", _segment_fetcher->index());
    }
    co_await _segment_fetcher->unload();
    _segment_fetcher = nullptr;
}

void Node::keepalive_with_peers()
{
    if (!_state.is_initialized())
        return;

    for (const auto& [peer, peer_status] : _peer_status)
    {
        if (peer_status->time_since_last_send() > _config.raft.sync_status_with_peers_seconds)
        {
            add_raft_message(peer, [](message::RaftMessage*){});
        }
    }
}

Node::MsgSetType Node::get_messages_to_send()
{
    Node::MsgSetType ret;
    ret.swap(_msgs_to_send);
    _tx_msg_sizes.clear();

    for (const auto& [peer, msgs] : ret)
    {
        // an entry with nothing in it is not a send, and a peer that was unregistered while its
        // messages were queued has no status left to stamp
        if (msgs.empty())
            continue;

        // counted at the hand-off rather than at the producers: add_tx_feed_message merges a
        // payload into a message that is still waiting, so this is the number of writes the peer
        // will actually see, and payloads per message is what says whether that merging happened
        for (const auto& msg : msgs)
        {
            if (const auto* tx_msg = std::get_if<message::TransactionMessage>(&msg))
            {
                ++_counters.tx_msgs_sent;
                _counters.tx_payloads_sent += tx_msg->transactions.size();
            }
            else if (std::holds_alternative<message::RaftMessage>(msg))
            {
                ++_counters.raft_msgs_sent;
            }
        }

        auto iter = _peer_status.find(peer);
        if (iter != _peer_status.end())
            iter->second->on_message_send();
    }

    return ret;
}

namespace
{
// One heartbeat as the report carries it: the ledger index, the timestamp and the random the
// digest was signed over, and the key the signature recovers to -- the signature itself says
// nothing else. When it arrived is not part of the heartbeat, so the caller fills it in.
RaftStatus::LeaderHeartbeatStatus heartbeat_status(const message::LeaderHeartbeat& heartbeat)
{
    RaftStatus::LeaderHeartbeatStatus status;
    status.index = heartbeat.index;
    status.timestamp = heartbeat.timestamp;
    status.random = heartbeat.random;

    if (const std::optional<encryption::pubkey_t> signer = detail::get_heartbeat_signer(heartbeat))
        status.signer = tool::hexlify(*signer);
    return status;
}
} // namespace

void Node::dump_status(RaftStatus* status) const
{
    // the id peers know this node by: sha256 of its compressed public key, which run() derives
    status->node_id = tool::hexlify(encryption::pubkey_hash(_pubkey));
    status->pubkey = tool::hexlify(_pubkey);

    status->leader_hb = heartbeat_status(_leader_hb);
    // the arrival stamp is only worth reporting for a heartbeat this node actually holds: the setup
    // path re-bases it to keep the monitor quiet, which is not the leader being heard
    if (!_leader_hb.empty())
    {
        status->leader_hb.arrival_timestamp =
            static_cast<std::uint64_t>(_leader_hb_arrival_ts.time_since_epoch().count());
    }

    for (const auto& entry : _segment_blacklist)
    {
        RaftStatus::SegmentBlacklistEntry item;
        item.node_id = tool::hexlify(std::get<0>(entry));
        item.index = std::get<1>(entry);
        status->segment_blacklist.push_back(std::move(item));
    }

    for (const auto& entry : _peer_status)
    {
        const PeerStatus& peer_status = *entry.second;

        RaftStatus::PeerStatus_ item;
        item.node_id = tool::hexlify(entry.first);

        item.last_receive_timestamp = peer_status.last_receive_timestamp;
        item.last_send_timestamp = peer_status.last_send_timestamp;
        item.last_segment_acquire_timestamp = peer_status.last_segment_acquire_timestamp;

        item.applied_index = peer_status.applied_index;
        item.largest_segment_index = peer_status.largest_segment_index;
        item.smallest_segment_index = peer_status.smallest_segment_index;

        item.segment_they_want = peer_status.segment_they_want;
        item.segment_we_advertised = peer_status.segment_we_advertised;

        if (peer_status.leader_hb_they_advertised)
        {
            item.leader_hb_they_advertised =
                heartbeat_status(peer_status.leader_hb_they_advertised->hb_msg);
            item.leader_hb_they_advertised.arrival_timestamp =
                static_cast<std::uint64_t>(peer_status.leader_hb_arrival_ts.time_since_epoch().count());
        }
        item.leader_hb_we_advertised = heartbeat_status(peer_status.leader_hb_we_advertised);

        // collections are reported as their element counts; the containers themselves say the same
        // thing one element at a time, which is not what a status report is for
        item.tx_they_advertised = peer_status.tx_they_advertised.size();
        item.tx_they_newly_advertised = peer_status.tx_they_newly_advertised.size();
        item.sigs_we_advertised_id = peer_status.sigs_feeded_seq;
        item.tx_they_want = peer_status.tx_they_want.size();
        item.segment_data_they_want = peer_status.segment_data_they_want.size();

        status->peers.push_back(std::move(item));
    }

    _fetching_db.dump_status(&status->fetching_db);
    _segment_manager.dump_status(&status->segments);
    _unapplied_tx_manager.dump_status(&status->unapplied);
    _cache.dump_status(&status->cache);
    _state.dump_status(&status->state);
    status->counters = _counters;
}

yyasio::Task<Result<void>> Node::get_transaction(std::uint64_t index, message::Transaction* tx)
{
    if (tx == nullptr)
        co_return {ErrCode::Invalid};

    const std::uint64_t applied_index = _state.is_initialized() ? _state.index() : 0;
    if (index > applied_index)
    {
        // not applied yet: only the cache has it, the segment journals stop at the state
        const auto items = _cache.range(index);
        if (items.empty())
            co_return {ErrCode::NotFound};

        *tx = items.begin()->second->tx;
        co_return {};
    }

    // applied: the segment that stores <index> answers, and it stays pinned for the read so a trim
    // cannot recycle the directory the record is being read out of
    message::SigSet sigs;
    co_return co_await _segment_manager.get(index, tx, &sigs);
}

std::uint64_t Node::neighbors_smallest_available_index() const
{
    std::uint64_t neighbours_smallest_index = std::numeric_limits<std::uint64_t>::max();
    for (const auto& [peer, status] : _peer_status)
    {
        if (status->inactive_time() > _config.raft.sync_status_with_peers_seconds * 2)
            continue;
        if (status->smallest_segment_index == message::RaftMessage::kInvalidIndex)
            continue;
        // a peer whose window does not reach past our journal has nothing to hand over: it can
        // neither feed us a record we lack nor offer a segment newer than the one we hold, so it
        // must not hold the fetch back. two nodes that meet while both are still at the genesis
        // are the case this keeps apart: each would otherwise take the other's empty window for
        // the reason not to fetch, and neither of them would ever start
        if (status->largest_segment_index <= _segment_manager.largest_journal_index())
            continue;
        neighbours_smallest_index = std::min(neighbours_smallest_index, status->smallest_segment_index);
    }
    return neighbours_smallest_index;
}

std::vector<
    std::tuple<message::Transaction*, message::SigSet>
> Node::get_appliable_batch()
{
    std::vector<std::tuple<message::Transaction*, message::SigSet>> ret;
    std::uint64_t index = _state.index();
    while (ret.size() < _config.raft.transaction_write_per_batch)
    {
        index++;
        const auto items = _cache.range(index);
        bool has_raft_op = false;
        bool has_appliable = false;
        for (const auto& [tx_info, item] : items)
        {
            assert (tx_info.index == index);
            assert (item->tx.index == index);

            if (item->signatures.size() < _state.quorum())
            {
                ++_counters.apply_skips;
                LOG_DEBUG(sLogger)
                    ("Event", "AppliableBatchSkipped")
                    ("Reason", "NotEnoughSignatures")
                    ("Index", index)
                    ("TxId", tool::hexlify(tx_info.tx_id).substr(0, 8))
                    ("SignatureCount", item->signatures.size())
                    ("Quorum", _state.quorum())
                    ("ItemCount", items.size());
                continue;
            }

            message::SigSet counted_signatures;
            auto success = vote(item->signatures, &counted_signatures);
            if (!success)
            {
                ++_counters.apply_skips;
                LOG_DEBUG(sLogger)
                    ("Event", "AppliableBatchSkipped")
                    ("Reason", "NoVote")
                    ("Index", index)
                    ("TxId", tool::hexlify(tx_info.tx_id).substr(0, 8))
                    ("SignatureCount", item->signatures.size())
                    ("Quorum", _state.quorum())
                    ("ItemCount", items.size());
                continue;
            }
            // one commit per transaction that joins the batch heading to the segment journal.
            // it is the denominator for every per-entry ratio the benchmark report derives
            ++_counters.committed;

            ret.push_back(std::make_tuple(&item->tx, std::move(counted_signatures)));
            has_appliable = true;
            has_raft_op = has_raft_op || item->has_raft_op();
            break;
        }

        if (!has_appliable || has_raft_op)
            break;
    }
    return ret;
}

yyasio::Task<size_t> Node::try_apply_transaction()
{
    size_t applied_count = 0;

    while (true)
    {
        auto batch = get_appliable_batch();

        if (batch.empty())
            break;

        auto added = co_await _segment_manager.batch_add_transaction(batch);
        if (!added.ok())
        {
            LOG_ERROR(sLogger)
                ("Event", "BatchAddTransactionFailed")
                ("FirstIndex", std::get<0>(batch.at(0))->index)
                ("BatchSize", batch.size())
                ("Err", added.err());
            break;
        }

        for (const auto& [tx, signatures] : batch)
        {
            LOG_DEBUG(sLogger)
                ("Event", "ApplyTransaction")
                ("Tx", tool::tx_to_str(*tx));
            const encryption::pubkey_t leader_before = _state.leader();
            std::set<std::uint32_t> rejected_nonces;
            bool landed = co_await _state.apply(*tx, _scheduler, &rejected_nonces);
            on_transaction_applied(*tx, landed, rejected_nonces);
            if (_state.leader() != leader_before)
                _leader_hb_arrival_ts = std::chrono::steady_clock::now();
        }
        applied_count += batch.size();
    }
    co_return applied_count;
}

yyasio::Task<void> Node::do_apply_transaction()
{
    if (_state.is_initialized())
    {
        size_t applied = co_await try_apply_transaction();
        LOG_DEBUG(sLogger)
            ("Event", "AppliedTransaction")
            ("Count", applied)
            ("CurrentIndex", _state.index());
    }

    auto neighbors_smallest_index = neighbors_smallest_available_index();
    if (_segment_manager.empty() ||
        (neighbors_smallest_index != message::RaftMessage::kInvalidIndex &&
         _segment_manager.largest_journal_index() < neighbors_smallest_index &&
         active_neighbor_cnt() >= _config.raft.segment_fetch_trigger_peer_count))
        // place active_neighbor_cnt after neighbors_smallest_available_index() call to
        // ensure active neighbors are all counted
    {
        if (_segment_manager.empty())
        {
            LOG_INFO(sLogger)
                ("Event", "FetchSegmentForEmptySegmentManager");
        }
        else
        {
            LOG_INFO(sLogger)
                ("Event", "FetchSegmentToCatchupJournalIndex")
                ("NeighborsSmallestIndex", neighbors_smallest_index)
                ("SegmentLargestJournalIndex", _segment_manager.largest_journal_index());
        }
        _state.reset();
        co_await fetch_segment();
    }

    if (!_state.is_initialized() && !_segment_manager.empty())
    {
        // avoid monitor loop re-trigger leader vote immediately
        _leader_hb_arrival_ts = std::chrono::steady_clock::now();

        auto setuped = co_await _segment_manager.setup_latest_segment();
        LOG_FATAL_IF_NOT(setuped.ok(), sLogger)
            ("Event", "SetupLatestSegmentFailed")
            ("Index", _segment_manager.largest_index());

        assert (_state.is_initialized());
        LOG_INFO(sLogger)
            ("Event", "SetupLatestSegmentOK")
            ("State", _state.is_initialized())
            ("StateIndex", _state.index())
            ("SegmentSmallestIndex", _segment_manager.smallest_index())
            ("SegmentLargestIndex", _segment_manager.largest_index())
            ("JournalIndex", _segment_manager.largest_journal_index());
        co_return;
    }
}

yyasio::Task<void> Node::apply_transaction_loop()
{
    while (_is_running)
    {
        co_await _apply_transaction_loop_event.wait_until(std::chrono::seconds(1));
        ++_counters.apply_rounds;
        co_await do_apply_transaction();
    }
}

yyasio::Task<void> Node::cleanup_timeout_waiters_loop()
{
    // one second is the granularity a waiter can overshoot its configured timeout by. The scan is
    // O(expired) and the map is empty in the ordinary case, so a finer tick buys nothing while the
    // empty rounds would cost a scheduler wakeup each
    while (_is_running)
    {
        co_await yyasio::sleep(_scheduler, std::chrono::seconds(1));
        // the wait hands the frame back to the scheduler for up to a tick, so _is_running has to be
        // read again: a stop() that landed in between must not leave one more round of work behind
        if (!_is_running)
            co_return;
        cleanup_timeout_waiters();
    }
}

bool Node::sign_heartbeat(message::LeaderHeartbeat* msg)
{
    std::uint64_t index = _state.index();
    message::LeaderHeartbeat msg_;
    msg_.index = index;
    if (index < _leader_hb.index)
    {
        // not expected to happen
        LOG_WARNING(sLogger)
            ("Event", "LeaderHeartbeatEarlierThanCurrentIndex")
            ("CurrentIndex", index)
            ("HeartbeatIndex", _leader_hb.index);
        return false;
    }
    msg_.timestamp = detail::now_in_ms();

    static std::mt19937_64 rng{std::random_device{}()};
    msg_.random = rng();

    std::ostringstream os;
    message::pack(os, msg_.index);
    message::pack(os, msg_.timestamp);
    message::pack(os, msg_.random);
    const encryption::sha256_t digest = encryption::sha256(os.str());

    msg_.signature = encryption::sign_digest(*_key, digest);
    *msg = msg_;
    return true;
}

void Node::vote_next_leader()
{
    assert (_state.is_initialized());
    assert (is_witness());

    const encryption::pubkey_t next_leader = _state.get_next_leader();

    message::Transaction tx;
    tx.index = _state.index() + 1;
    tx.operations.emplace_back(message::RaftOp {message::ElectLeader {next_leader}});

    const message::TxInfo tx_info {tx.index, tool::get_tx_id(tx)};

    LOG_INFO(sLogger)
        ("Event", "VoteNextLeader")
        ("TxIndex", tx.index)
        ("TxId", tool::hexlify(tx_info.tx_id))
        ("Leader", tool::hexlify(_state.leader()))
        ("NextLeader", tool::hexlify(next_leader));

    _cache.add(tx);
    trigger_process_transaction();
}

void Node::do_monitor(uint64_t grace_timestamp)
{
    if (!_state.is_initialized())
        return;

    auto now = detail::now_in_ms();
    if (is_leader())
    {
        if (now - _leader_hb.timestamp > _config.raft.leader_heartbeat_seconds * 1000)
        {
            if (sign_heartbeat(&_leader_hb))
            {
                trigger_keepalive();
            }
        }
        return;
    }

    if (!is_witness() || now <= grace_timestamp)
    {
        return;
    }

    if (std::chrono::steady_clock::now() - _leader_hb_arrival_ts <
        std::chrono::seconds(_config.raft.leader_heartbeat_seconds * 2))
    {
        return;
    }

    const std::optional<std::uint64_t> last_signed = _unapplied_tx_manager.last_index();
    if (last_signed && *last_signed > _state.index())
    {
        return;
    }

    LOG_INFO(sLogger)
        ("Event", "VoteNextLeader")
        ("CurrentIndex", _state.index())
        ("LastSignedIndex", last_signed.value_or(0))
        ("Leader", tool::hexlify(_state.leader()))
        ("NextLeader", tool::hexlify(_state.get_next_leader()))
        ("SecondsSinceHeartbeatArrival", std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - _leader_hb_arrival_ts).count());

    vote_next_leader();
}

yyasio::Task<void> Node::monitor_loop()
{
    auto grace_timestamp = detail::now_in_ms() + _config.raft.leader_heartbeat_seconds * 2 * 1000;
    while (_is_running)
    {
        co_await yyasio::sleep(_scheduler, std::chrono::seconds(1));
        do_monitor(grace_timestamp);
    }
}

} // namespace raft

} // namespace yyraft
