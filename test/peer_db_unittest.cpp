#define BOOST_TEST_MODULE PeerDBTest

// Access private members for testing
#define private public
#define protected public
#include "peer_db.h"
#undef private
#undef protected

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <future>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

#include "peer_db.h"
#include "nlohmann/json.hpp"

using namespace yyraft::p2p;

namespace {

// the constructor takes the give-up cap the node's config normally supplies; the tests below
// need it positive, since 0 means "never give up" and would disable the filter they check
constexpr int kMaxConnectRetries = 10;

// Write a JSON line for a peer record in the current (persisted) format.
// advertisers is an array of {node_id, advertise_time_in_ms} objects.
void write_peer_line(std::ofstream& ofs,
    const std::string& node_id,
    const std::string& ip,
    uint16_t port,
    const std::string& advertiser,
    uint64_t msg_send = 0,
    uint64_t msg_recv = 0)
{
    nlohmann::json j;
    j["node_id"] = node_id;
    j["ip"] = ip;
    j["port"] = port;
    j["advertisers"] = nlohmann::json::array({
        nlohmann::json{{"node_id", advertiser}, {"advertise_time_in_ms", 4000}}
    });
    j["first_seen_time_in_ms"] = 1000;
    j["last_recv_time_in_ms"] = 2000;
    j["last_send_time_in_ms"] = 2100;
    j["tot_message_send"] = msg_send;
    j["tot_message_recv"] = msg_recv;
    j["connect_success_count"] = 3;
    j["last_connect_success_time_in_ms"] = 3000;
    j["connect_fail_count"] = 1;
    j["last_connect_fail_time_in_ms"] = 1500;
    j["disconnect_count"] = 2;
    j["last_disconnect_time_in_ms"] = 2500;
    j["last_attempt_time_in_ms"] = 4000;
    j["attempt_count"] = 5;
    j["consecutive_connect_fail"] = 2;
    j["last_handshake_ok_time_in_ms"] = 4500;
    ofs << j.dump() << "\n";
}

// a peer that was seen right now, so that no freshness filter kicks in
PeerRecord make_fresh_peer(const std::string& ip, uint16_t port, uint64_t now)
{
    PeerRecord record{};
    record.is_deleted = false;
    record.ip = ip;
    record.port = port;
    record.first_seen_time_in_ms = now;
    record.last_recv_time_in_ms = now;
    return record;
}

bool has_advertiser(const PeerRecord& rec, const std::string& node_id)
{
    return std::any_of(rec.advertisers.begin(), rec.advertisers.end(),
        [&](const AdvertiserRecord& a) { return a.node_id == node_id; });
}

bool contains_addr(const std::set<PeerKey>& s,
                   const std::string& ip, uint16_t port)
{
    return s.count(PeerKey{ip, port}) == 1;
}

struct SchedulerFixture
{
    std::shared_ptr<yyasio::Scheduler> sched;
    std::thread thread;

    SchedulerFixture()
        : sched(std::make_shared<yyasio::Scheduler>())
    {
        // init must happen on the same thread as run() because of IORING_SETUP_SINGLE_ISSUER.
        // a shared_ptr<promise> rather than a stack barrier: the barrier is gone once the
        // constructor returns, while the worker thread still spins on the stack slot it left, so ASan reports an intermittent stack-buffer-overflow
        auto started = std::make_shared<std::promise<void>>();
        thread = std::thread([s = sched, started]() {
            auto err = s->init(64);
            (void)err;
            // run_in_thread's worker pool, on the ring thread before run() starts
            s->create_thread_pool(5);
            started->set_value();
            s->run();
        });
        started->get_future().wait();
    }

    ~SchedulerFixture()
    {
        sched->stop();
        if (thread.joinable())
            thread.join();
    }
};

} // anonymous namespace

BOOST_AUTO_TEST_SUITE(PeerDBTests)

// load from nonexistent file should return true
BOOST_AUTO_TEST_CASE(test_load_nonexistent_file)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_nonexistent.db";
    std::remove(db_file.c_str());

    SchedulerFixture fixture;

    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());
    BOOST_CHECK(db.load());

    BOOST_CHECK_EQUAL(db.size(), 0u);
}

// load from manually written JSON file and verify all fields
BOOST_AUTO_TEST_CASE(test_load_all_fields)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_fields.db";

    {
        std::ofstream ofs(db_file);
        write_peer_line(ofs, "node_a", "192.168.1.1", 8001, "adv1", 10, 20);
        write_peer_line(ofs, "node_b", "192.168.1.2", 8002, "adv2", 30, 40);
    }

    SchedulerFixture fixture;

    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());
    BOOST_CHECK(db.load());

    // verify record 1
    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"192.168.1.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.node_id, "node_a");
    BOOST_CHECK_EQUAL(rec.ip, "192.168.1.1");
    BOOST_CHECK_EQUAL(rec.port, 8001);
    BOOST_CHECK_EQUAL(rec.advertisers.size(), 1u);
    BOOST_CHECK(has_advertiser(rec, "adv1"));
    BOOST_CHECK_EQUAL(rec.first_seen_time_in_ms, 1000u);
    BOOST_CHECK_EQUAL(rec.last_recv_time_in_ms, 2000u);
    BOOST_CHECK_EQUAL(rec.last_send_time_in_ms, 2100u);
    BOOST_CHECK_EQUAL(rec.tot_message_send, 10u);
    BOOST_CHECK_EQUAL(rec.tot_message_recv, 20u);
    BOOST_CHECK_EQUAL(rec.connect_success_count, 3u);
    BOOST_CHECK_EQUAL(rec.last_connect_success_time_in_ms, 3000u);
    BOOST_CHECK_EQUAL(rec.connect_fail_count, 1u);
    BOOST_CHECK_EQUAL(rec.last_connect_fail_time_in_ms, 1500u);
    BOOST_CHECK_EQUAL(rec.disconnect_count, 2u);
    BOOST_CHECK_EQUAL(rec.last_disconnect_time_in_ms, 2500u);
    BOOST_CHECK_EQUAL(rec.last_attempt_time_in_ms, 4000u);
    BOOST_CHECK_EQUAL(rec.attempt_count, 5u);
    BOOST_CHECK_EQUAL(rec.consecutive_connect_fail, 2u);
    BOOST_CHECK_EQUAL(rec.last_handshake_ok_time_in_ms, 4500u);

    // verify record 2
    PeerRecord rec2{};
    BOOST_CHECK(db.get_peer_record({"192.168.1.2", 8002}, &rec2));
    BOOST_CHECK_EQUAL(rec2.node_id, "node_b");
    BOOST_CHECK_EQUAL(rec2.tot_message_send, 30u);
    BOOST_CHECK_EQUAL(rec2.tot_message_recv, 40u);

    // nonexistent peer should return false
    PeerRecord rec3{};
    BOOST_CHECK(!db.get_peer_record({"10.0.0.1", 9999}, &rec3));
    BOOST_CHECK_EQUAL(db.size(), 2u);

    std::remove(db_file.c_str());
}

// load from malformed file should skip bad lines and succeed
BOOST_AUTO_TEST_CASE(test_load_malformed_file)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_malformed.db";

    {
        std::ofstream ofs(db_file);
        ofs << "this is not json\n";
        ofs << "{\"ip\":\"10.0.0.1\",\"port\":9001}\n";  // valid but minimal
        ofs << "{\"broken\": }\n";
        ofs << "\n";  // empty line
        ofs << "{\"ip\":\"10.0.0.2\",\"port\":9002,\"node_id\":\"partial\"}\n";
    }

    SchedulerFixture fixture;

    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());
    BOOST_CHECK(db.load());

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 9001}, &rec));
    BOOST_CHECK_EQUAL(rec.ip, "10.0.0.1");
    BOOST_CHECK_EQUAL(rec.port, 9001);
    BOOST_CHECK_EQUAL(rec.node_id, "");  // not in json, defaults to ""
    BOOST_CHECK_EQUAL(rec.advertisers.size(), 0u);

    PeerRecord rec2{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.2", 9002}, &rec2));
    BOOST_CHECK_EQUAL(rec2.node_id, "partial");
    BOOST_CHECK_EQUAL(db.size(), 2u);

    std::remove(db_file.c_str());
}

// load from empty file should succeed with no records
BOOST_AUTO_TEST_CASE(test_load_empty_file)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_empty.db";

    {
        std::ofstream ofs(db_file);
    }

    SchedulerFixture fixture;

    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());
    BOOST_CHECK(db.load());

    PeerRecord rec{};
    BOOST_CHECK(!db.get_peer_record({"1.1.1.1", 1111}, &rec));
    BOOST_CHECK_EQUAL(db.size(), 0u);

    std::remove(db_file.c_str());
}

// invalid port: negative, zero, > 65535 should be skipped
BOOST_AUTO_TEST_CASE(test_load_invalid_port)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_badport.db";

    {
        std::ofstream ofs(db_file);
        ofs << "{\"ip\":\"10.0.0.1\",\"port\":-1}\n";       // negative
        ofs << "{\"ip\":\"10.0.0.2\",\"port\":0}\n";         // zero
        ofs << "{\"ip\":\"10.0.0.3\",\"port\":70000}\n";     // > 65535
        ofs << "{\"ip\":\"10.0.0.4\",\"port\":8080}\n";      // valid
    }

    SchedulerFixture fixture;

    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());
    BOOST_CHECK(db.load());

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.4", 8080}, &rec));
    BOOST_CHECK_EQUAL(db.size(), 1u);

    std::remove(db_file.c_str());
}

// invalid IP format should be skipped
BOOST_AUTO_TEST_CASE(test_load_invalid_ip)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_badip.db";

    {
        std::ofstream ofs(db_file);
        ofs << "{\"ip\":\"\",\"port\":1111}\n";                // empty
        ofs << "{\"ip\":\"not_an_ip\",\"port\":2222}\n";       // garbage
        ofs << "{\"ip\":\"999.999.999.999\",\"port\":3333}\n"; // out of range
        ofs << "{\"ip\":\"192.168.1.1\",\"port\":4444}\n";     // valid IPv4
        ofs << "{\"ip\":\"::1\",\"port\":5555}\n";             // valid IPv6
    }

    SchedulerFixture fixture;

    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());
    BOOST_CHECK(db.load());

    PeerRecord rec{};
    BOOST_CHECK(!db.get_peer_record({"", 1111}, &rec));
    BOOST_CHECK(!db.get_peer_record({"not_an_ip", 2222}, &rec));
    BOOST_CHECK(!db.get_peer_record({"999.999.999.999", 3333}, &rec));
    BOOST_CHECK(db.get_peer_record({"192.168.1.1", 4444}, &rec));
    BOOST_CHECK(db.get_peer_record({"::1", 5555}, &rec));
    BOOST_CHECK_EQUAL(db.size(), 2u);

    std::remove(db_file.c_str());
}

// duplicate (ip, port): old record should be marked deleted, new one wins
BOOST_AUTO_TEST_CASE(test_load_duplicate_peer)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_dup.db";

    {
        std::ofstream ofs(db_file);
        write_peer_line(ofs, "node_old", "10.0.0.1", 8001, "adv1", 100, 200);
        write_peer_line(ofs, "node_new", "10.0.0.1", 8001, "adv2", 300, 400);
    }

    SchedulerFixture fixture;

    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());
    BOOST_CHECK(db.load());

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.node_id, "node_new");
    BOOST_CHECK_EQUAL(rec.tot_message_send, 300u);
    BOOST_CHECK_EQUAL(rec.tot_message_recv, 400u);
    // duplicate key overwrites index, size should be 1 not 2
    BOOST_CHECK_EQUAL(db.size(), 1u);

    std::remove(db_file.c_str());
}

// search_or_insert_peer: peer already exists
BOOST_AUTO_TEST_CASE(test_search_or_insert_existing)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_soi_exist.db";

    {
        std::ofstream ofs(db_file);
        write_peer_line(ofs, "node_a", "192.168.1.1", 8001, "adv1");
    }

    SchedulerFixture fixture;

    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());
    BOOST_CHECK(db.load());

    PeerRecord* record = db.search_or_insert_peer({"192.168.1.1", 8001});
    BOOST_CHECK(record != nullptr);

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"192.168.1.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.node_id, "node_a");
    BOOST_CHECK_EQUAL(db.size(), 1u);

    std::remove(db_file.c_str());
}

// search_or_insert_peer: peer not exists, free slot available
BOOST_AUTO_TEST_CASE(test_search_or_insert_free_slot)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_soi_free.db";

    {
        std::ofstream ofs(db_file);
        write_peer_line(ofs, "node_a", "192.168.1.1", 8001, "adv1");
    }

    SchedulerFixture fixture;

    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());
    BOOST_CHECK(db.load());

    BOOST_CHECK_EQUAL(db.size(), 1u);

    PeerRecord* record = db.search_or_insert_peer({"10.0.0.1", 9001});
    BOOST_CHECK(record != nullptr);
    BOOST_CHECK_EQUAL(db.size(), 2u);

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 9001}, &rec));
    BOOST_CHECK_EQUAL(rec.ip, "10.0.0.1");
    BOOST_CHECK_EQUAL(rec.port, 9001);

    std::remove(db_file.c_str());
}

// search_or_insert_peer: no free slot, LRU eviction
BOOST_AUTO_TEST_CASE(test_search_or_insert_lru_eviction)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_soi_lru.db";

    // fill all 1024 slots with peers having incrementing last_recv_time_in_ms
    {
        std::ofstream ofs(db_file);
        for (int i = 0; i < 1024; i++)
        {
            nlohmann::json j;
            j["node_id"] = "node_" + std::to_string(i);
            // use unique ip:port for each peer
            j["ip"] = "10." + std::to_string(i / 256) + "." + std::to_string(i % 256) + ".1";
            j["port"] = 1000 + i;
            j["advertisers"] = nlohmann::json::array();
            j["first_seen_time_in_ms"] = 1000;
            // peer 0 is oldest (last_recv=0), peer 1023 is newest (last_recv=1023)
            j["last_recv_time_in_ms"] = i;
            j["tot_message_send"] = 0;
            j["tot_message_recv"] = 0;
            j["connect_success_count"] = 0;
            j["last_connect_success_time_in_ms"] = 0;
            j["connect_fail_count"] = 0;
            j["last_connect_fail_time_in_ms"] = 0;
            j["disconnect_count"] = 0;
            j["last_disconnect_time_in_ms"] = 0;
            ofs << j.dump() << "\n";
        }
    }

    SchedulerFixture fixture;

    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());
    BOOST_CHECK(db.load());

    BOOST_CHECK_EQUAL(db.size(), 1024u);

    // the oldest peer is 10.0.0.1:1000 (last_recv_time_in_ms = 0)
    PeerRecord oldest{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 1000}, &oldest));

    // insert a new peer, should evict the oldest (LRU) peer
    PeerRecord* record = db.search_or_insert_peer({"172.16.0.1", 5000});
    BOOST_CHECK(record != nullptr);

    // size should still be 1024 (one evicted, one inserted)
    BOOST_CHECK_EQUAL(db.size(), 1024u);

    // new peer should exist
    PeerRecord new_rec{};
    BOOST_CHECK(db.get_peer_record({"172.16.0.1", 5000}, &new_rec));

    // oldest peer should have been evicted
    PeerRecord evicted{};
    BOOST_CHECK(!db.get_peer_record({"10.0.0.1", 1000}, &evicted));

    std::remove(db_file.c_str());
}

// search_or_insert_peer: a key that cannot identify a peer is rejected, so events
// reported on a connection that has not finished the handshake never occupy a slot
BOOST_AUTO_TEST_CASE(test_search_or_insert_invalid_key)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_soi_invalid.db";

    {
        std::ofstream ofs(db_file);
        write_peer_line(ofs, "node_a", "192.168.1.1", 8001, "adv1");
    }

    SchedulerFixture fixture;

    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());
    BOOST_CHECK(db.load());
    BOOST_CHECK_EQUAL(db.size(), 1u);

    // empty ip, which is what an un-handshaked connection carries
    BOOST_CHECK(db.search_or_insert_peer({"", 0}) == nullptr);
    BOOST_CHECK(db.search_or_insert_peer({"", 8001}) == nullptr);
    // a recommended address with a usable ip but no port
    BOOST_CHECK(db.search_or_insert_peer({"10.0.0.9", 0}) == nullptr);

    // reports for such a connection are dropped without touching the table
    db.on_peer_msg_received({"", 0});
    db.on_peer_msg_sent({"", 8001});
    db.on_peer_advertised({"10.0.0.9", 0}, "adv1");
    BOOST_CHECK_EQUAL(db.size(), 1u);

    PeerRecord garbage{};
    BOOST_CHECK(!db.get_peer_record({"", 0}, &garbage));

    std::remove(db_file.c_str());
}

// on_peer_advertised: create new peer with advertiser and first_seen,
// re-advertisement from a different source adds a second entry without
// resetting first_seen, a repeat from the same source only refreshes the time
BOOST_AUTO_TEST_CASE(test_on_peer_advertised)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_adv.db";
    std::remove(db_file.c_str());

    SchedulerFixture fixture;
    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());

    db.on_peer_advertised({"10.0.0.1", 8001}, "192.168.1.1:9000");

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.advertisers.size(), 1u);
    BOOST_CHECK(has_advertiser(rec, "192.168.1.1:9000"));
    BOOST_CHECK(rec.first_seen_time_in_ms > 0);
    BOOST_CHECK_EQUAL(db.size(), 1u);

    uint64_t orig_first_seen = rec.first_seen_time_in_ms;

    // different source: appended, first_seen untouched
    db.on_peer_advertised({"10.0.0.1", 8001}, "192.168.1.2:9001");
    PeerRecord rec2{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec2));
    BOOST_CHECK_EQUAL(rec2.advertisers.size(), 2u);
    BOOST_CHECK(has_advertiser(rec2, "192.168.1.2:9001"));
    BOOST_CHECK_EQUAL(rec2.first_seen_time_in_ms, orig_first_seen);

    // same source again: no new entry, still 2
    db.on_peer_advertised({"10.0.0.1", 8001}, "192.168.1.1:9000");
    PeerRecord rec3{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec3));
    BOOST_CHECK_EQUAL(rec3.advertisers.size(), 2u);

    // empty advertiser: registers nothing, does not clear existing
    db.on_peer_advertised({"10.0.0.1", 8001}, "");
    PeerRecord rec4{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec4));
    BOOST_CHECK_EQUAL(rec4.advertisers.size(), 2u);

    std::remove(db_file.c_str());
}

// on_peer_got_nodeid: set node_id, and identity change wipes the stale record
BOOST_AUTO_TEST_CASE(test_on_peer_got_nodeid)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_nodeid.db";
    std::remove(db_file.c_str());

    SchedulerFixture fixture;
    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());

    db.on_peer_advertised({"10.0.0.1", 8001}, "adv");
    db.on_peer_got_nodeid({"10.0.0.1", 8001}, "abc123");

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.node_id, "abc123");

    // same id again keeps history (advertiser survives)
    db.on_peer_got_nodeid({"10.0.0.1", 8001}, "abc123");
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.advertisers.size(), 1u);

    // a different handshake-confirmed id means the address changed owner:
    // the slot is wiped and restarted, so the stale advertiser is gone
    db.on_peer_got_nodeid({"10.0.0.1", 8001}, "zzz999");
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.node_id, "zzz999");
    BOOST_CHECK_EQUAL(rec.advertisers.size(), 0u);
    BOOST_CHECK(rec.first_seen_time_in_ms > 0);

    std::remove(db_file.c_str());
}

// on_peer_msg_received: increment counter, update last_recv_time_in_ms
BOOST_AUTO_TEST_CASE(test_on_peer_msg_received)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_recv.db";
    std::remove(db_file.c_str());

    SchedulerFixture fixture;
    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());

    db.on_peer_msg_received({"10.0.0.1", 8001});
    db.on_peer_msg_received({"10.0.0.1", 8001});

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.tot_message_recv, 2u);
    BOOST_CHECK_EQUAL(rec.tot_message_send, 0u);
    BOOST_CHECK(rec.last_recv_time_in_ms > 0);
    BOOST_CHECK_EQUAL(rec.last_send_time_in_ms, 0u);

    std::remove(db_file.c_str());
}

// on_peer_msg_sent: increment counter, update last_send_time_in_ms
BOOST_AUTO_TEST_CASE(test_on_peer_msg_sent)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_sent.db";
    std::remove(db_file.c_str());

    SchedulerFixture fixture;
    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());

    db.on_peer_msg_sent({"10.0.0.1", 8001});

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.tot_message_send, 1u);
    BOOST_CHECK_EQUAL(rec.tot_message_recv, 0u);
    BOOST_CHECK(rec.last_send_time_in_ms > 0);
    BOOST_CHECK_EQUAL(rec.last_recv_time_in_ms, 0u);

    std::remove(db_file.c_str());
}

// on_peer_connect_fail: increment fail counter and consecutive_connect_fail,
// extend the backoff baseline, and never touch first_seen
BOOST_AUTO_TEST_CASE(test_on_peer_connect_fail)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_confail.db";
    std::remove(db_file.c_str());

    SchedulerFixture fixture;
    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());

    db.on_peer_connect_fail({"10.0.0.1", 8001});

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.connect_fail_count, 1u);
    BOOST_CHECK_EQUAL(rec.consecutive_connect_fail, 1u);
    BOOST_CHECK(rec.last_connect_fail_time_in_ms > 0);
    // connect_fail does not stamp first_seen
    BOOST_CHECK_EQUAL(rec.first_seen_time_in_ms, 0u);

    db.on_peer_connect_fail({"10.0.0.1", 8001});

    PeerRecord rec2{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec2));
    BOOST_CHECK_EQUAL(rec2.connect_fail_count, 2u);
    BOOST_CHECK_EQUAL(rec2.consecutive_connect_fail, 2u);
    BOOST_CHECK_EQUAL(rec2.first_seen_time_in_ms, 0u);

    std::remove(db_file.c_str());
}

// on_peer_handshaked: independent event that only moves last_handshake_ok_time
BOOST_AUTO_TEST_CASE(test_on_peer_handshaked)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_handshaked.db";
    std::remove(db_file.c_str());

    SchedulerFixture fixture;
    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());

    db.on_peer_handshaked({"10.0.0.1", 8001});

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec));
    BOOST_CHECK(rec.last_handshake_ok_time_in_ms > 0);
    // handshake alone does not touch success/fail counters
    BOOST_CHECK_EQUAL(rec.connect_success_count, 0u);
    BOOST_CHECK_EQUAL(rec.consecutive_connect_fail, 0u);

    std::remove(db_file.c_str());
}

// on_peer_disconnected: records one churn event, touching neither the backoff nor the handshake time
BOOST_AUTO_TEST_CASE(test_on_peer_disconnected)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_disc.db";
    std::remove(db_file.c_str());

    SchedulerFixture fixture;
    PeerDB db(db_file, kMaxConnectRetries, fixture.sched.get());

    db.on_peer_connected({"10.0.0.1", 8001});
    db.on_peer_handshaked({"10.0.0.1", 8001});
    db.on_peer_disconnected({"10.0.0.1", 8001});

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.disconnect_count, 1u);
    BOOST_CHECK(rec.last_disconnect_time_in_ms > 0);
    // a drop is not a connect failure: the backoff and the success counters stay untouched
    BOOST_CHECK_EQUAL(rec.consecutive_connect_fail, 0u);
    BOOST_CHECK_EQUAL(rec.connect_fail_count, 0u);
    BOOST_CHECK_EQUAL(rec.connect_success_count, 1u);
    BOOST_CHECK(rec.last_handshake_ok_time_in_ms > 0);

    // repeated drops accumulate
    db.on_peer_disconnected({"10.0.0.1", 8001});
    db.get_peer_record({"10.0.0.1", 8001}, &rec);
    BOOST_CHECK_EQUAL(rec.disconnect_count, 2u);

    std::remove(db_file.c_str());
}

// ============================================================================
// connect decision: backoff / eligibility / scoring are pure functions, so they
// are tested directly with an injected clock instead of a running scheduler
// ============================================================================

BOOST_AUTO_TEST_CASE(test_backoff_in_ms)
{
    PeerDB::ConnectPolicy policy;

    // even after the 1st attempt the wait is initial, so a half-open connection is not redialled every tick
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(0, policy), 3000u);
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(1, policy), 3000u);
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(2, policy), 6000u);
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(3, policy), 12000u);
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(10, policy), 3000u << 9);
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(11, policy), 3000u << 10);
    // once the cap is reached it stops doubling, and no shift overflows
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(12, policy), 3600u * 1000);
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(1000, policy), 3600u * 1000);

    PeerDB::ConnectPolicy custom;
    custom.initial_backoff_sec = 5;
    custom.max_backoff_sec = 12;
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(1, custom), 5000u);
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(2, custom), 10000u);
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(3, custom), 12000u);

    // an invalid configuration falls back to the default; it must never come out 0 and busy-poll
    PeerDB::ConnectPolicy broken;
    broken.initial_backoff_sec = 0;
    broken.max_backoff_sec = 0;
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(0, broken), 1000u);
    BOOST_CHECK_EQUAL(PeerDB::backoff_in_ms(50, broken), 1000u);
}

BOOST_AUTO_TEST_CASE(test_elapsed_ms_and_next_retry_time)
{
    const uint64_t base = 1700000000000ULL;
    PeerDB::ConnectPolicy policy;

    // a clock running backwards must not turn into a huge unsigned difference
    BOOST_CHECK_EQUAL(PeerDB::elapsed_ms(base, base + 1000), 1000u);
    BOOST_CHECK_EQUAL(PeerDB::elapsed_ms(base + 1000, base), 0u);
    BOOST_CHECK_EQUAL(PeerDB::elapsed_ms(base, base), 0u);

    PeerRecord record = make_fresh_peer("10.0.0.1", 8001, base);
    // never attempted: eligible at once
    BOOST_CHECK_EQUAL(PeerDB::next_retry_time_in_ms(record, policy), 0u);

    record.last_attempt_time_in_ms = base;
    BOOST_CHECK_EQUAL(PeerDB::next_retry_time_in_ms(record, policy), base + 3000u);

    record.consecutive_connect_fail = 3;
    BOOST_CHECK_EQUAL(PeerDB::next_retry_time_in_ms(record, policy), base + 12000u);
}

BOOST_AUTO_TEST_CASE(test_is_retry_due)
{
    const uint64_t base = 1700000000000ULL;
    PeerDB::ConnectPolicy policy;

    PeerRecord record = make_fresh_peer("10.0.0.1", 8001, base);
    BOOST_CHECK(PeerDB::is_retry_due(record, base, policy));

    record.last_attempt_time_in_ms = base;
    BOOST_CHECK(!PeerDB::is_retry_due(record, base + 2999, policy));
    BOOST_CHECK(PeerDB::is_retry_due(record, base + 3000, policy));

    record.consecutive_connect_fail = 4; // 24s
    BOOST_CHECK(!PeerDB::is_retry_due(record, base + 23000, policy));
    BOOST_CHECK(PeerDB::is_retry_due(record, base + 24000, policy));

    // last_attempt lies in the future (an NTP correction): no crash, no overflow, it only waits for the wall clock to catch up
    BOOST_CHECK(!PeerDB::is_retry_due(record, base, policy));
}

BOOST_AUTO_TEST_CASE(test_is_connect_candidate)
{
    const uint64_t now = 1700000000000ULL;
    PeerDB::ConnectPolicy policy;

    auto eligible = [&](const PeerRecord& record)
    {
        return PeerDB::is_connect_candidate(record, policy);
    };

    BOOST_CHECK(eligible(make_fresh_peer("10.0.0.1", 8001, now)));

    PeerRecord deleted = make_fresh_peer("10.0.0.1", 8001, now);
    deleted.is_deleted = true;
    BOOST_CHECK(!eligible(deleted));

    PeerRecord no_addr = make_fresh_peer("", 8001, now);
    BOOST_CHECK(!eligible(no_addr));
    PeerRecord no_port = make_fresh_peer("10.0.0.1", 0, now);
    BOOST_CHECK(!eligible(no_port));

    // gives up once consecutive failures reach the limit
    PeerRecord exhausted = make_fresh_peer("10.0.0.1", 8001, now);
    exhausted.consecutive_connect_fail = static_cast<uint64_t>(policy.max_connect_retries) - 1;
    BOOST_CHECK(eligible(exhausted));
    exhausted.consecutive_connect_fail = static_cast<uint64_t>(policy.max_connect_retries);
    BOOST_CHECK(!eligible(exhausted));
    // configured as 0 means no limit
    PeerDB::ConnectPolicy unlimited = policy;
    unlimited.max_connect_retries = 0;
    BOOST_CHECK(PeerDB::is_connect_candidate(exhausted, unlimited));
}

BOOST_AUTO_TEST_CASE(test_score_peer)
{
    const uint64_t now = 1700000000000ULL;
    PeerDB::ConnectPolicy policy;

    auto score = [&](const PeerRecord& record)
    {
        return PeerDB::score_peer(record, now, policy);
    };

    // every legal record has to yield a finite value (0/0 must not become NaN)
    PeerRecord empty = make_fresh_peer("10.0.0.1", 8001, now);
    BOOST_CHECK(std::isfinite(score(empty)));
    PeerRecord zero{};
    zero.is_deleted = false;
    zero.ip = "10.0.0.1";
    zero.port = 8001;
    BOOST_CHECK(std::isfinite(score(zero)));
    PeerRecord future = make_fresh_peer("10.0.0.1", 8001, now + 10 * policy.score_half_life_in_ms);
    BOOST_CHECK(std::isfinite(score(future)));

    // a higher success rate beats a lower one (everything else equal)
    PeerRecord good = make_fresh_peer("10.0.0.1", 8001, now);
    good.connect_success_count = 10;
    good.connect_fail_count = 0;
    PeerRecord flaky = make_fresh_peer("10.0.0.2", 8002, now);
    flaky.connect_success_count = 1;
    flaky.connect_fail_count = 9;
    BOOST_CHECK(score(good) > score(flaky));

    // traffic just now beats having been seen only long ago
    PeerRecord fresh = make_fresh_peer("10.0.0.3", 8003, now);
    PeerRecord old = make_fresh_peer("10.0.0.4", 8004, now - 7 * 24 * 3600 * 1000ULL);
    BOOST_CHECK(score(fresh) > score(old));

    // more messages received beats fewer, and log compression keeps it from swamping the other terms
    PeerRecord talkative = make_fresh_peer("10.0.0.5", 8005, now);
    talkative.tot_message_recv = 100000;
    BOOST_CHECK(score(talkative) > score(fresh));
    // log1p(100000) * 0.5 ~= 5.8, not 50000
    BOOST_CHECK(score(talkative) - score(fresh) < 10.0);

    // an address reported by several distinct sources is more credible
    PeerRecord multi_source = make_fresh_peer("10.0.0.6", 8006, now);
    multi_source.advertisers.push_back(AdvertiserRecord{"1.1.1.1:9000", now});
    multi_source.advertisers.push_back(AdvertiserRecord{"2.2.2.2:9000", now});
    multi_source.advertisers.push_back(AdvertiserRecord{"3.3.3.3:9000", now});
    BOOST_CHECK(score(multi_source) > score(fresh));

    // connects but churns often scores below a fresh address that was never tried
    PeerRecord churny = make_fresh_peer("10.0.0.7", 8007, now);
    churny.connect_success_count = 4;
    churny.disconnect_count = 40;
    PeerRecord unknown_peer = make_fresh_peer("10.0.0.8", 8008, now);
    BOOST_CHECK(score(churny) < score(unknown_peer));

    // whether the last attempt succeeded or failed has to show up in the score
    PeerRecord last_ok = make_fresh_peer("10.0.0.9", 8009, now);
    last_ok.last_connect_success_time_in_ms = now;
    last_ok.last_connect_fail_time_in_ms = now - 1000;
    PeerRecord last_fail = make_fresh_peer("10.0.0.10", 8010, now);
    last_fail.last_connect_success_time_in_ms = now - 1000;
    last_fail.last_connect_fail_time_in_ms = now;
    BOOST_CHECK(score(last_ok) > score(last_fail));
}

// ============================================================================
// PeerDB's connect state transitions plus candidate filtering (not which entry the random pick chose, only the boundaries of the set)
// ============================================================================

BOOST_AUTO_TEST_CASE(test_connect_attempt_and_fail_state)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_attempt.db";
    std::remove(db_file.c_str());

    PeerDB db(db_file, kMaxConnectRetries, nullptr); // these interfaces never touch the scheduler

    db.on_peer_advertised({"10.0.0.1", 8001}, "1.1.1.1:9000");
    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.attempt_count, 0u);
    BOOST_CHECK_EQUAL(rec.consecutive_connect_fail, 0u);
    BOOST_CHECK_EQUAL(rec.last_attempt_time_in_ms, 0u);

    // the same source advertising twice is still one advertiser; distinct sources accumulate
    db.on_peer_advertised({"10.0.0.1", 8001}, "1.1.1.1:9000");
    db.on_peer_advertised({"10.0.0.1", 8001}, "2.2.2.2:9000");
    db.get_peer_record({"10.0.0.1", 8001}, &rec);
    BOOST_CHECK_EQUAL(rec.advertisers.size(), 2u);
    BOOST_CHECK(has_advertiser(rec, "1.1.1.1:9000"));
    BOOST_CHECK(has_advertiser(rec, "2.2.2.2:9000"));

    db.on_peer_connect_attempted({"10.0.0.1", 8001});
    db.get_peer_record({"10.0.0.1", 8001}, &rec);
    BOOST_CHECK_EQUAL(rec.attempt_count, 1u);
    BOOST_CHECK(rec.last_attempt_time_in_ms > 0);
    // an attempt is not itself a failure
    BOOST_CHECK_EQUAL(rec.consecutive_connect_fail, 0u);
    BOOST_CHECK_EQUAL(rec.connect_fail_count, 0u);

    db.on_peer_connect_fail({"10.0.0.1", 8001});
    db.get_peer_record({"10.0.0.1", 8001}, &rec);
    BOOST_CHECK_EQUAL(rec.connect_fail_count, 1u);
    BOOST_CHECK_EQUAL(rec.consecutive_connect_fail, 1u);
    BOOST_CHECK_EQUAL(rec.attempt_count, 1u); // a failure does not count as another attempt
    uint64_t first_attempt = rec.last_attempt_time_in_ms;

    // a successful handshake is its own event and only advances last_handshake_ok_time_in_ms
    db.on_peer_handshaked({"10.0.0.1", 8001});
    db.get_peer_record({"10.0.0.1", 8001}, &rec);
    BOOST_CHECK(rec.last_handshake_ok_time_in_ms > 0);
    BOOST_CHECK_EQUAL(rec.connect_fail_count, 1u);
    BOOST_CHECK_EQUAL(rec.attempt_count, 1u);
    BOOST_CHECK_EQUAL(rec.last_attempt_time_in_ms, first_attempt);
    uint64_t handshake_time = rec.last_handshake_ok_time_in_ms;

    // the peer proved reachable: the backoff resets and one success is counted, but the handshake time does not move
    db.on_peer_connected({"10.0.0.1", 8001});
    db.get_peer_record({"10.0.0.1", 8001}, &rec);
    BOOST_CHECK_EQUAL(rec.consecutive_connect_fail, 0u);
    BOOST_CHECK_EQUAL(rec.connect_success_count, 1u);
    BOOST_CHECK(rec.last_connect_success_time_in_ms > 0);
    BOOST_CHECK_EQUAL(rec.last_handshake_ok_time_in_ms, handshake_time);

    std::remove(db_file.c_str());
}

// the advertisers set has to stay bounded, otherwise a neighbour could advertise the same address
// under fresh source names forever and blow the set and the db file up without limit
BOOST_AUTO_TEST_CASE(test_advertisers_cap)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_advcap.db";
    std::remove(db_file.c_str());

    PeerDB db(db_file, kMaxConnectRetries, nullptr);
    const size_t cap = db.policy().max_advertisers_per_peer;
    BOOST_CHECK(cap > 0u);

    const size_t total = cap * 3;
    for (size_t i = 0; i < total; i++)
        db.on_peer_advertised({"10.0.0.1", 8001}, "src-" + std::to_string(i));

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.0.0.1", 8001}, &rec));
    // the guarantee that matters: the set is capped instead of growing with every attempt to inflate it (it would reach total otherwise)
    BOOST_CHECK_EQUAL(rec.advertisers.size(), cap);
    // the oldest source was pushed out and the newest one is certainly kept (it was just inserted)
    BOOST_CHECK(!has_advertiser(rec, "src-0"));
    BOOST_CHECK(has_advertiser(rec, "src-" + std::to_string(total - 1)));

    std::remove(db_file.c_str());
}

BOOST_AUTO_TEST_CASE(test_get_peers_to_connect_filters)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_select.db";
    std::remove(db_file.c_str());

    PeerDB db(db_file, kMaxConnectRetries, nullptr);
    db.set_random_seed(20260924);

    std::vector<PeerKey> connected;
    std::set<PeerKey> out;

    // an empty db
    db.get_peers_to_connect(connected, &out, 5);
    BOOST_CHECK(out.empty());
    // max_count 0
    db.on_peer_advertised({"10.0.0.1", 8001}, "src");
    db.get_peers_to_connect(connected, &out, 0);
    BOOST_CHECK(out.empty());

    // gather three connectable candidates
    db.on_peer_advertised({"10.0.0.2", 8002}, "src");
    db.on_peer_advertised({"10.0.0.3", 8003}, "src");
    db.get_peers_to_connect(connected, &out, 5);
    BOOST_CHECK_EQUAL(out.size(), 3u);
    BOOST_CHECK(contains_addr(out, "10.0.0.1", 8001));
    BOOST_CHECK(contains_addr(out, "10.0.0.2", 8002));
    BOOST_CHECK(contains_addr(out, "10.0.0.3", 8003));

    // bounded by max_count
    db.get_peers_to_connect(connected, &out, 2);
    BOOST_CHECK_EQUAL(out.size(), 2u);

    // addresses already in connected_peers are excluded
    connected.push_back({"10.0.0.2", 8002});
    db.get_peers_to_connect(connected, &out, 5);
    BOOST_CHECK_EQUAL(out.size(), 2u);
    BOOST_CHECK(!contains_addr(out, "10.0.0.2", 8002));
    connected.clear();

    // registering an attempt opens the backoff window, so it cannot be picked again (no redialling every tick)
    db.on_peer_connect_attempted({"10.0.0.3", 8003});
    db.get_peers_to_connect(connected, &out, 5);
    BOOST_CHECK_EQUAL(out.size(), 2u);
    BOOST_CHECK(!contains_addr(out, "10.0.0.3", 8003));

    // a peer at the consecutive-failure limit is dropped for good (the give-up filter, separate from the backoff one)
    db.search_or_insert_peer({"10.0.0.1", 8001})->consecutive_connect_fail =
        static_cast<uint64_t>(db._policy.max_connect_retries);
    db.get_peers_to_connect(connected, &out, 5);
    BOOST_CHECK_EQUAL(out.size(), 1u);
    BOOST_CHECK(!contains_addr(out, "10.0.0.1", 8001));
    BOOST_CHECK(contains_addr(out, "10.0.0.2", 8002));

    std::remove(db_file.c_str());
}

// get_peers_to_advertise: the addresses we want to introduce to others. Eligibility follows the same
// rules as dialling out, except that the dial window (is_retry_due) plays no part -- one attempt
// in flight only says we tried this one first, not that the address is unworthy of a referral
BOOST_AUTO_TEST_CASE(test_get_peers_to_advertise_selection)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_advertise.db";
    std::remove(db_file.c_str());

    PeerDB db(db_file, kMaxConnectRetries, nullptr); // these interfaces never touch the scheduler
    db.set_random_seed(20261102);

    std::set<PeerKey> out;

    // an empty db has nothing to advertise
    db.get_peers_to_advertise(&out, 3);
    BOOST_CHECK(out.empty());

    db.on_peer_advertised({"10.0.0.1", 8001}, "src");
    // max_count 0
    db.get_peers_to_advertise(&out, 0);
    BOOST_CHECK(out.empty());

    db.on_peer_advertised({"10.0.0.2", 8002}, "src");
    db.on_peer_advertised({"10.0.0.3", 8003}, "src");

    // all three are candidates: while there are few enough, every one is handed out
    db.get_peers_to_advertise(&out, 5);
    BOOST_CHECK_EQUAL(out.size(), 3u);
    BOOST_CHECK(contains_addr(out, "10.0.0.1", 8001));
    BOOST_CHECK(contains_addr(out, "10.0.0.2", 8002));
    BOOST_CHECK(contains_addr(out, "10.0.0.3", 8003));

    // bounded by max_count
    db.get_peers_to_advertise(&out, 2);
    BOOST_CHECK_EQUAL(out.size(), 2u);

    // a given-up peer is no longer recommended: one we cannot reach should not be passed on
    db.search_or_insert_peer({"10.0.0.3", 8003})->consecutive_connect_fail =
        static_cast<uint64_t>(db._policy.max_connect_retries);
    db.get_peers_to_advertise(&out, 5);
    BOOST_CHECK_EQUAL(out.size(), 2u);
    BOOST_CHECK(!contains_addr(out, "10.0.0.3", 8003));

    // a peer inside its backoff window can still be recommended, which is exactly the difference from get_peers_to_connect
    db.on_peer_connect_attempted({"10.0.0.1", 8001});
    db.get_peers_to_advertise(&out, 5);
    BOOST_CHECK_EQUAL(out.size(), 2u);
    BOOST_CHECK(contains_addr(out, "10.0.0.1", 8001));

    std::remove(db_file.c_str());
}

// the roulette pick needs non-negative weights, so a score the churn penalty drives below zero is
// clamped to 0 rather than dropped: if every entry looked like that someone still has to be pickable
BOOST_AUTO_TEST_CASE(test_get_peers_to_advertise_clamps_negative_score)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_advertise_zero.db";
    std::remove(db_file.c_str());

    PeerDB db(db_file, kMaxConnectRetries, nullptr);
    db.set_random_seed(7);

    db.on_peer_advertised({"10.0.0.1", 8001}, "src");
    PeerRecord* record = db.search_or_insert_peer({"10.0.0.1", 8001});
    BOOST_REQUIRE(record != nullptr);
    // one success against a hundred thousand drops: the churn penalty after log1p pushes the total below 0
    record->connect_success_count = 1;
    record->disconnect_count = 100000;
    record->first_seen_time_in_ms = PeerDB::now_in_ms();
    BOOST_CHECK(PeerDB::score_peer(*record, PeerDB::now_in_ms(), db._policy) < 0.0);

    std::set<PeerKey> out;
    db.get_peers_to_advertise(&out, 5);
    BOOST_CHECK_EQUAL(out.size(), 1u);
    BOOST_CHECK(contains_addr(out, "10.0.0.1", 8001));

    std::remove(db_file.c_str());
}

BOOST_AUTO_TEST_CASE(test_connect_backoff_status)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_backoff_status.db";
    std::remove(db_file.c_str());

    PeerDB db(db_file, kMaxConnectRetries, nullptr);
    db.on_peer_advertised({"10.0.0.1", 8001}, "1.1.1.1:9000");
    db.on_peer_advertised({"10.0.0.2", 8002}, "1.1.1.1:9000");

    std::vector<ConnectBackoffStatus> statuses;
    BOOST_CHECK_EQUAL(db.connect_backoff_status(&statuses), 0u);
    BOOST_CHECK_EQUAL(db.connect_backoff_status(nullptr), 0u);

    db.on_peer_connect_attempted({"10.0.0.1", 8001});
    db.on_peer_connect_fail({"10.0.0.1", 8001});
    db.on_peer_connect_fail({"10.0.0.1", 8001});

    BOOST_CHECK_EQUAL(db.connect_backoff_status(&statuses), 1u);
    BOOST_CHECK_EQUAL(statuses[0].ip, "10.0.0.1");
    BOOST_CHECK_EQUAL(statuses[0].port, 8001);
    BOOST_CHECK_EQUAL(statuses[0].consecutive_connect_fail, 2u);
    BOOST_CHECK(statuses[0].last_attempt_time_in_ms > 0);
    // after the 2nd consecutive failure the backoff is 6s
    BOOST_CHECK_EQUAL(statuses[0].next_retry_time_in_ms, statuses[0].last_attempt_time_in_ms + 6000u);

    std::remove(db_file.c_str());
}

// store() is a coroutine, so it takes the whole event -> persist -> load back path.
//
// Task::detach() starts the coroutine body on the calling thread, and the first co_await in store()
// reaches Scheduler::schedule(), which asserts it runs on the ring thread of init()/run(). So this case
// holds the ring itself and detaches inside the ring thread: detaching from the test main thread trips the affinity assert.
BOOST_AUTO_TEST_CASE(test_store_load_persist_connect_state)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_persist.db";
    std::remove(db_file.c_str());

    auto sched = std::make_shared<yyasio::Scheduler>();
    bool inited = false;
    bool stored = false;

    std::thread ring([sched, &db_file, &inited, &stored] {
        inited = sched->init(64) == yyasio::YYASIO_OK;
        if (!inited)
            return;
        // run_in_thread's worker pool, on the thread that runs the ring
        sched->create_thread_pool(5);

        auto body = [](yyasio::Scheduler* s, const std::string& file, bool* result)
            -> yyasio::Task<void>
        {
            PeerDB db(file, kMaxConnectRetries, s);
            db.on_peer_advertised({"10.0.0.1", 8001}, "1.1.1.1:9000");
            db.on_peer_advertised({"10.0.0.1", 8001}, "2.2.2.2:9000");
            db.on_peer_got_nodeid({"10.0.0.1", 8001}, "node_a");
            db.on_peer_connect_attempted({"10.0.0.1", 8001});
            db.on_peer_connect_fail({"10.0.0.1", 8001});
            db.on_peer_msg_received({"10.0.0.1", 8001});
            db.on_peer_msg_sent({"10.0.0.1", 8001});

            *result = co_await db.store();
            s->stop();
            co_return;
        };
        body(sched.get(), db_file, &stored).detach();
        sched->run();
    });

    // run() only returns after the coroutine called stop(), so the join is what waits for store()
    ring.join();
    BOOST_REQUIRE(inited);
    BOOST_CHECK(stored);

    PeerDB reloaded(db_file, kMaxConnectRetries, nullptr);
    BOOST_CHECK(reloaded.load());

    PeerRecord rec{};
    BOOST_CHECK(reloaded.get_peer_record({"10.0.0.1", 8001}, &rec));
    BOOST_CHECK_EQUAL(rec.node_id, "node_a");
    BOOST_CHECK_EQUAL(rec.attempt_count, 1u);
    BOOST_CHECK(rec.last_attempt_time_in_ms > 0);
    BOOST_CHECK_EQUAL(rec.connect_fail_count, 1u);
    BOOST_CHECK_EQUAL(rec.consecutive_connect_fail, 1u);
    BOOST_CHECK_EQUAL(rec.tot_message_recv, 1u);
    BOOST_CHECK_EQUAL(rec.tot_message_send, 1u);
    BOOST_CHECK_EQUAL(rec.advertisers.size(), 2u);
    BOOST_CHECK(has_advertiser(rec, "1.1.1.1:9000"));
    BOOST_CHECK(has_advertiser(rec, "2.2.2.2:9000"));

    // a peer still inside its backoff window after a restart is not dialled again right away
    std::vector<PeerKey> connected;
    std::set<PeerKey> out;
    reloaded.get_peers_to_connect(connected, &out, 5);
    BOOST_CHECK(out.empty());

    std::remove(db_file.c_str());
}

// the old db format is no longer accepted: with advertisers missing the source set is simply empty, never derived from advertiser
BOOST_AUTO_TEST_CASE(test_load_missing_advertisers_field)
{
    std::string db_file = "/tmp/yyraft_test_peerdb_no_advset.db";

    {
        std::ofstream ofs(db_file);
        nlohmann::json j;
        j["node_id"] = "node_x";
        j["ip"] = "10.9.9.9";
        j["port"] = 9009;
        j["advertiser"] = "1.2.3.4:5000";  // legacy single field, must be ignored
        j["first_seen_time_in_ms"] = 1000;
        ofs << j.dump() << "\n";
    }

    PeerDB db(db_file, kMaxConnectRetries, nullptr);
    BOOST_CHECK(db.load());

    PeerRecord rec{};
    BOOST_CHECK(db.get_peer_record({"10.9.9.9", 9009}, &rec));
    BOOST_CHECK_EQUAL(rec.advertisers.size(), 0u);
    BOOST_CHECK_EQUAL(rec.attempt_count, 0u);
    BOOST_CHECK_EQUAL(rec.consecutive_connect_fail, 0u);
    BOOST_CHECK_EQUAL(rec.last_handshake_ok_time_in_ms, 0u);

    std::remove(db_file.c_str());
}

BOOST_AUTO_TEST_SUITE_END()
