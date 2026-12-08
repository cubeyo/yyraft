#pragma once

#include <string>

namespace yyraft
{

struct Config
{
    struct
    {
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

}
