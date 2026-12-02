#pragma once

#include <boost/mpl/bool.hpp>
#include <cstdint>
#include <string>
#include <array>
#include <map>
#include <random>
#include <vector>
#include <set>

#include "yyasio.h"
#include "config.h"

namespace yyraft
{

namespace p2p
{

// this is the only way to identify a peer in peer db
struct PeerKey
{
    // service ip of the peer
    std::string ip;
    // service port of the peer
    // (not always equal to connected peer, especially for inbound connections)
    uint16_t port {0};

    // ordered so PeerKey can be used as a std::map / std::set key
    bool operator<(const PeerKey& other) const
    {
        if (ip != other.ip)
            return ip < other.ip;
        return port < other.port;
    }
    bool operator==(const PeerKey& other) const
    {
        return ip == other.ip && port == other.port;
    }
    // a key is usable only when both halves identify a peer; either one missing
    // means we cannot tell who this is, so such keys must not be recorded
    bool empty() const
    {
        return ip.empty() || port == 0;
    }
    std::string to_string() const
    {
        return ip + ":" + std::to_string(port);
    }
};

struct AdvertiserRecord
{
    std::string node_id;
    uint64_t advertise_time_in_ms {0};
};

struct PeerRecord
{
    bool is_deleted {true}; // mark if this slot is deleted/empty

    std::string node_id;
    std::string ip;
    uint16_t port {0};
    // distinct advertisers, bounded by ConnectPolicy::max_advertisers_per_peer,
    // size() feeds the trust component of the score
    std::vector<AdvertiserRecord> advertisers;

    uint64_t first_seen_time_in_ms {0};  // epoch time
    uint64_t last_recv_time_in_ms {0};
    uint64_t last_send_time_in_ms {0};

    uint64_t tot_message_send {0};
    uint64_t tot_message_recv {0};

    uint64_t connect_success_count {0};
    uint64_t last_connect_success_time_in_ms {0};
    uint64_t connect_fail_count {0};
    uint64_t last_connect_fail_time_in_ms {0};
    uint64_t disconnect_count {0};
    uint64_t last_disconnect_time_in_ms {0};

    uint64_t last_attempt_time_in_ms {0}; // last time we actively dialed this peer
    uint64_t attempt_count {0};           // total dials, never reset

    // consecutive dial failures, reset to 0 once the peer is reachable again.
    // this is the backoff exponent and the give-up counter
    uint64_t consecutive_connect_fail {0};

    // last time a valid HelloMessage was exchanged, either direction.
    // only PeerDB::on_peer_handshake_ok sets it, the connection layer decides
    // what counts as a successful handshake
    uint64_t last_handshake_ok_time_in_ms {0};
};

// snapshot of connect backoff state, for status dump / http api
struct ConnectBackoffStatus
{
    std::string node_id;
    std::string ip;
    uint16_t port {0};
    uint64_t consecutive_connect_fail {0};
    uint64_t last_attempt_time_in_ms {0};
    uint64_t next_retry_time_in_ms {0};
};

// All knowledge about *which* peer to connect next, *when* to retry a failed
// one and *when* to give up lives here, not in the connection management code.
class PeerDB
{
public:
    // selection and backoff knobs. defaults are usable as is, Node overrides
    // the ones coming from the config file via apply_config()
    struct ConnectPolicy
    {
        // stop dialing after this many consecutive failures (the counter is reset
        // once the peer is reachable again, so an inbound connection revives it)
        int max_connect_retries {10};

        // wait before the n-th consecutive failure: initial << (n - 1), capped
        // by max_backoff_sec. the 1st failure (and the 1st attempt) waits initial
        int initial_backoff_sec {3};
        int max_backoff_sec {3600};
        // half life of the recency component of the score
        uint64_t score_half_life_in_ms {6ULL * 60 * 60 * 1000};
        // candidates are ranked by score, then picked at random among the top K
        // so that the dialed set does not always converge to the same peers
        size_t candidate_pool_size {10};
        // cap of PeerRecord::advertisers: a malicious neighbour could otherwise
        // grow it without bound by re-advertising the same address under made up
        // source names, blowing up memory and the db file. the score saturates
        // long before this, so a small cap costs nothing in accuracy
        size_t max_advertisers_per_peer {8};
        // peers with attempt_count below this threshold get a score bonus that
        // linearly decays from 1.0 to 0.0, giving new peers a chance to prove
        // themselves before established peers dominate the ranking
        uint64_t exploration_attempts {5};
    };

    PeerDB(const std::string& db_file, int connect_max_retries, yyasio::Scheduler* scheduler)
        : _scheduler(scheduler), _db_file(db_file)
    {
        _policy.max_connect_retries = connect_max_retries;
    }

    bool get_peer_record(const PeerKey& key, struct PeerRecord* record)
    {
        auto iter = _peer_index_by_address.find(key);
        if (iter != _peer_index_by_address.end())
        {
            *record = _peers[iter->second];
            return true;
        }
        else
        {
            return false;
        }
    }

    void apply_config(const yyraft::Config& config);
    void set_random_seed(uint32_t seed) { _rng.seed(seed); }

    // fills up to max_count candidates, best score first (randomized in the top pool),
    // excluding any address already in connected_peers
    void get_peers_to_connect(const std::vector<PeerKey>& connected_peers,
                              std::set<PeerKey>* peers_to_connect,
                              size_t max_count);

    void get_peers_to_advertise(std::set<PeerKey>* peers_to_advertise, size_t max_count);

    size_t connect_backoff_status(std::vector<ConnectBackoffStatus>* statuses) const;

    // ---- peer lifecycle events, reported by the connection management code ----
    void on_peer_advertised(const PeerKey& key, const std::string& advertiser);
    void on_peer_got_nodeid(const PeerKey& key, const std::string& node_id);
    void on_peer_msg_received(const PeerKey& key);
    void on_peer_msg_sent(const PeerKey& key);
    // called right before a connect attempt is issued, so that the same peer is
    // not picked again while the attempt is still in flight
    void on_peer_connect_attempted(const PeerKey& key);
    // a connect attempt failed, starts/extends the backoff window
    void on_peer_connect_fail(const PeerKey& key);
    // the peer is reachable: a transport-level connect succeeded (outbound) or a
    // link to it is up. clears the backoff and records a connect success, but
    // does NOT imply a completed handshake (that is on_peer_handshaked's job)
    void on_peer_connected(const PeerKey& key);
    // a live connection to the peer dropped: counted toward the churn penalty of
    // the score. not a connect failure, so it leaves the backoff state alone
    void on_peer_disconnected(const PeerKey& key);
    // a valid HelloMessage was accepted from/to this peer. reporting it is what
    // makes last_handshake_ok_time_in_ms move, PeerDB does not decide on its own
    // what a successful handshake is
    void on_peer_handshaked(const PeerKey& key);

    yyasio::Task<bool> store();

    // load is a blocking startup operation, no need to be a coroutine
    bool load();

    size_t size() const { return _peer_index_by_address.size(); }
    const ConnectPolicy& policy() const { return _policy; }

private:
    // ---- pure helpers, no state, directly covered by unit tests ----
    static uint64_t now_in_ms();
    // now - from, clamped to 0 so that a clock going backwards (NTP) cannot
    // turn into a huge unsigned value and freeze a peer forever
    static uint64_t elapsed_ms(uint64_t from, uint64_t now);
    static uint64_t backoff_in_ms(uint64_t consecutive_fail, const ConnectPolicy& policy);
    static uint64_t next_retry_time_in_ms(const PeerRecord& record, const ConnectPolicy& policy);
    static bool is_retry_due(const PeerRecord& record, uint64_t now, const ConnectPolicy& policy);
    static bool is_connect_candidate(const PeerRecord& record, const ConnectPolicy& policy);
    static double score_peer(const PeerRecord& record, uint64_t now, const ConnectPolicy& policy);

    // returns the record of the peer identified by key, creating the slot when the
    // key is seen for the first time; nullptr if key cannot identify a peer, in
    // which case the reported event must be dropped by the caller
    PeerRecord* search_or_insert_peer(const PeerKey& key);

    yyasio::Task<bool> do_store();

    // apply a newly learned node id to a record: when the address already maps
    // to a different id the machine behind it changed identity, so wipe the slot
    // and keep only the new id; when the record has no id yet just fill it in.
    static void set_record_node_id(PeerRecord& record, const PeerKey& key, const std::string& node_id);

    yyasio::Scheduler* _scheduler;
    const std::string _db_file;

    constexpr static int TOT_SLOTS = 1024;
    std::array<PeerRecord, TOT_SLOTS> _peers;
    std::map<PeerKey, int> _peer_index_by_address;

    ConnectPolicy _policy;
    bool _dirty {false};
    std::mt19937 _rng {std::random_device{}()};
};

}

} // namespace yyraft
