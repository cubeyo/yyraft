#pragma once

#include <cassert>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>

namespace yyraft
{

struct Config
{
    struct
    {
        // when true, RaftNode serves the JSON control/debug endpoints on sock_file:
        // GET /raft/status, GET /p2p/status, POST /raft/submit, POST /raft/get_tx,
        // POST /raft/switch_leader, POST /shutdown, POST /stop
        bool enabled = false;
        std::string sock_file = "./yyraft.sock";
    } http;

    struct
    {
        std::string data_dir = "data/";

        // index gap to cut segment (take snapshot)
        std::string segment_dir = "segment";
        std::uint32_t segment_gap = 100000;
        std::uint32_t segment_preserve_count = 10;
        std::uint32_t transaction_per_journal_file = 100000;
        std::uint32_t segment_recycle_preserve_count = 20;

        std::uint32_t transaction_write_per_batch = 50;

        // how many consecutive pending transactions are persisted (and then signed) as one batch:
        // one fdatasync covers the whole run. Kept at or below uncommitted_journal_tx_per_file,
        // since a run larger than a journal file cannot be written as one batch
        std::uint32_t unapplied_append_batch_size = 50;

        // if peer need to fetch segment from other peer
        // temporary directory holding segment fetching related files
        std::string segment_fetch_dir = "segment_fetching";
        std::uint32_t segment_fetch_max_concurrency = 20;
        std::uint32_t segment_fetch_chunk_timeout = 60;
        std::uint32_t segment_fetch_max_idle_seconds = 60;
        // when fetching segment, process will be started on either of below conditions is met
        // 1. connected peer count >= <segment_fetch_trigger_peer_count>
        // 2. OR <segment_fetch_trigger_wait_seconds> seconds have passed and at least one peer is connected
        std::uint32_t segment_fetch_trigger_peer_count = 3;
        std::uint32_t segment_fetch_trigger_wait_seconds = 20;
        std::uint32_t segment_fetch_recycle_preserve_count = 3;

        // memory bound used by bufferred data when feed segment
        std::uint32_t segment_feed_memory_limit = 20 * 1024 * 1024;
        // prevent segment being recycled when we are feeding another peer this segment
        std::uint32_t segment_feed_preserve_seconds = 60;

        // directory holding journal files
        std::string uncommitted_journal_dir = "journal_uc";
        std::uint32_t uncommitted_journal_tx_per_file = 100000;
        std::uint32_t uncommitted_journal_tx_per_dir = 1000000;
        std::uint32_t uncommitted_journal_recycle_preserve_count = 100;

        std::uint32_t max_transactions_to_fetch_in_flight_per_peer = 1000;
        std::uint32_t max_transactions_to_fetch_in_flight = 10000;
        std::uint32_t max_transactions_to_feed_per_batch = 1000;
        std::uint32_t max_signatures_to_feed_per_batch = 2000;
        std::uint32_t transaction_fetch_timeout_seconds = 10;
        std::uint32_t max_transactions_to_advertise_per_batch = 2000;

        // directory holding recycled files from all modules
        std::string recycle_dir = "recycle";
        std::uint32_t recycle_loop_trigger_seconds = 60;

        // leader should broadcast heartbeat message every 15 seconds
        std::uint32_t leader_heartbeat_seconds = 15;

        // peer should sync status with its neighbors every 15 seconds
        std::uint32_t sync_status_with_peers_seconds = 15;

        std::uint32_t submit_queue_max_size = 1000;

        // how long a submitted user operation may wait for its transaction to be applied before the
        // waiting caller is answered with ErrCode::Timeout. Nothing is cancelled by it: the
        // transaction may still land afterwards, so a Timeout means the outcome is unknown, not
        // that the operation failed
        std::uint32_t apply_tx_wait_timeout_seconds = 30;
    } raft;

    struct
    {
        // only peers with same network_id can be connected
        std::string network_id = "test_network";

        // if set to 0.0.0.0, other peer will auto detect this node's ip
        std::string service_ip = "127.0.0.1";

        std::string peer_db_file = "peer_db.json";

        std::uint16_t listen_port = 7006;
        // raw 32 byte private key, generate with:
        // openssl rand -out key.bin 32
        std::string seckey_file = "key.bin";

        // if the peer does not send any message in this period, it will be marked as inactive
        int connection_inactive_threshold_in_seconds = 60;

        int accecpt_loop_wait_gap_in_ms = 10;
        std::uint32_t maximum_outbound_connections = 20;
        std::uint32_t maximum_inbound_connections = 200;

        // ---- periodic background work; values <= 0 are clamped to 1 second so a
        // misconfiguration cannot turn these loops into busy spins ----

        // how often heartbeat_loop looks for connections that went quiet
        int heartbeat_check_interval_in_seconds = 5;
        // send a heartbeat once a connection has had nothing to send for this long
        int heartbeat_idle_threshold_in_seconds = 30;
        // how often cleanup_connections_loop reaps connections that reached DEAD
        int connection_cleanup_interval_in_seconds = 1;
        // how often peer_connect_loop picks the next peers to dial
        int peer_connect_interval_in_seconds = 1;
        // how often request_address_loop asks peers for more addresses
        int address_request_interval_in_seconds = 10;
        // how often store_peerdb_loop flushes the peer database to disk
        int peer_db_store_interval_in_seconds = 10;

        int peer_advertisement_refresh_interval_in_seconds = 30;

        // how many peers we hand out in response to an AddressRequestMessage;
        // the advertised set is cached and refreshed every interval above
        int max_peers_to_advertise = 32;

        int message_timeout_seconds = 30;
        // consecutive dial failures after which PeerDB stops trying this peer;
        // the counter is cleared once the peer becomes reachable again
        // (see PeerDB::ConnectPolicy)
        int connect_peer_max_retries = 20;
    } p2p;
};

/// \brief what a storage call refuses, shared by every module built on these files
/// One enum for the whole tree rather than one per module: the layers answer for each other -- a
/// segment load reports what the journal directory said -- and a caller should not have to translate
/// between two vocabularies. The values are deliberately few: a caller can act on "already there",
/// "not there", "the data is not what was written" and "the IO failed"; the rest is a bug in the call
enum class ErrCode : std::uint8_t
{
    /// the call did what it says
    Success = 0,
    /// the name is taken: something is already at the place this call would have created
    AlreadyExist,
    /// a read, write, sync or rename failed; nothing about what was there can be concluded
    IOError,
    /// there is nothing under the name that was asked for
    NotFound,
    /// the bytes are there but do not hold together: whatever is on disk is not what was written
    DataCorrupt,
    /// the request contradicts the state of the object, so no IO was attempted
    Invalid,
    /// submit request to non-leader node
    NotLeader,
    /// error when calling user code
    UserError,
    /// error when system busy
    Busy,
    /// error when not running
    NotRunning,
    /// apply transaction timeout
    Timeout,
    /// the transaction not applied as expected
    NotApplied,
    /// process transaction failed to apply
    Failed
};

/// \brief either the value a call produced, or the reason it produced none
/// The pair is deliberate: ErrCode says what a caller can act on, while the errno beside it says what
/// the kernel said, and neither is folded into the other. A failure that never reached a syscall keeps
/// 0 there, so "the disk answered EIO" stays distinguishable from "the caller asked for something
/// impossible" -- which is what a retry policy has to tell apart.
template <typename T>
class Result
{
public:
    /// \brief an Invalid refusal rather than a value
    /// Only the promise behind a Task builds one of these, before the coroutine has handed its value
    /// over, so an unfinished Task can never be read as a successful call.
    Result()
        : _code(ErrCode::Invalid) {}

    Result(T value)
        : _code(ErrCode::Success)
        , _value(std::move(value)) {}

    /// \brief refuse with <code>; <err> is the negative errno a syscall reported and only means
    ///        something for ErrCode::IOError
    Result(ErrCode code, int err = 0)
        : _code(code)
        , _err(err)
    {
        assert (code != ErrCode::Success);
    }

    bool ok() const { return _code == ErrCode::Success; }

    explicit operator bool() const { return ok(); }

    ErrCode code() const { return _code; }

    int err() const { return _err; }

    T& operator*()
    {
        assert (ok());
        return *_value;
    }

    const T& operator*() const
    {
        assert (ok());
        return *_value;
    }

    T* operator->() { return &**this; }

    const T* operator->() const { return &**this; }

private:
    // deliberately not const: a Task<Result<T>> moves its result out of the promise's frame and
    // assigns it there, so const members would delete both operations -- and for a move-only T
    // (unique_ptr) they would delete the move constructor too, leaving a result that can never
    // leave the coroutine. The value is still read-only through the interface above.
    ErrCode _code;
    int _err = 0;
    std::optional<T> _value;
};

/// \brief the same pair for a call that has nothing to return but whether it did its job
/// Success is the default here on purpose: a void call that returns without a refusal is one that did
/// what it says, and `co_return {}` is the ordinary way to say so.
template <>
class Result<void>
{
public:
    Result() = default;

    Result(ErrCode code, int err = 0)
        : _code(code)
        , _err(err)
    {
        assert (code != ErrCode::Success);
    }

    bool ok() const { return _code == ErrCode::Success; }

    explicit operator bool() const { return ok(); }

    ErrCode code() const { return _code; }

    int err() const { return _err; }

private:
    ErrCode _code = ErrCode::Success;
    int _err = 0;
};

/// \brief the outcome of one user operation applied by UserNode
/// Rejected is a non-fatal business refusal: the operation did not change the user state, the
/// transaction still lands in raft, and the process_user_op caller receives ErrCode::UserError.
/// Fatal aborts the process as a state-machine failure, as a false apply used to do.
enum class ApplyStatus : std::uint8_t
{
    Applied = 0,
    Rejected,
    Fatal,
};

class UserNode
{
public:
    virtual ApplyStatus apply(const std::string& encoded_op) = 0;
    virtual bool take_snapshot(const std::string& snapshot_dir) = 0;
    virtual bool load_snapshot(const std::string& snapshot_dir) = 0;
};

/// \brief thread-safe facade over the internal raft and p2p nodes
/// The node owns a dedicated scheduler thread that runs all internal coroutines; callers on other
/// threads never touch internal state directly. The UserNode passed to register_user_node must stay
/// alive until stop() returns.
class RaftNode
{
public:
    RaftNode();
    ~RaftNode();

    RaftNode(const RaftNode&) = delete;
    RaftNode& operator=(const RaftNode&) = delete;

    /// \brief validate and store the config, loading the private key named by p2p.seckey_file
    ErrCode init(const Config& config);

    /// \brief attach the caller-owned state machine; call before run()
    ErrCode register_user_node(UserNode* user_node);

    /// \brief start the internal scheduler thread and return once raft and p2p have started
    ErrCode run();

    /// \brief stop the node and join the internal thread; safe to call more than once
    void stop() noexcept;

    /// \brief submit <encoded_op> through raft and block this thread until it is applied or fails
    /// Safe to call from multiple threads. Returns framework errors (Invalid when the state is not
    /// initialized or this node is not leader, Busy when the submit queue is full, Timeout when the
    /// apply wait expires with the outcome unknown, NotRunning while stopping, NotLeader when
    /// leadership is lost before submission, Failed/NotApplied when the transaction did not land,
    /// UserError when UserNode::apply returned ApplyStatus::Rejected).
    /// ApplyStatus::Fatal is a fatal state machine failure inside raft.
    Result<void> process_user_op(const std::string& encoded_op);

    /// \brief request a one-shot connection attempt to another p2p peer
    /// Safe to call from multiple threads after run(); returns NotRunning while the node is not
    /// running, Invalid for an empty address or zero port.
    ErrCode connect_to_peer(const std::string& node_ip, std::uint16_t port);

    /// \brief whether the cached snapshot currently sees this node as leader
    bool is_leader() const;

    /// \brief hex-encoded compressed public key of the cached current leader
    /// Returns NotRunning while the node is stopped/stopping and Invalid when raft state has not been
    /// initialized yet. The snapshot is refreshed periodically on the scheduler thread.
    Result<std::string> get_leader() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace yyraft
