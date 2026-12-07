#define BOOST_TEST_MODULE MessageTest
#include <boost/test/unit_test.hpp>
#include <sstream>
#include <streambuf>
#include <istream>
#include <fstream>
#include <memory>
#include <string>
#include <vector>
#include <array>
#include <limits>
#include <map>
#include <set>
#include <variant>
#include <cstdint>

#include "message.h"

using namespace yyraft::message;

// ============================================================================
// Helper: pack then unpack, return the result
// ============================================================================
template<typename T>
T roundtrip(const T& value)
{
    std::ostringstream os;
    pack(os, value);
    std::string data = os.str();
    std::istringstream is(data);
    T result{};
    // unpack says "not enough bytes / bad variant index" through its return value, and
    // a roundtrip that does not fully decode is a broken test rather than a broken
    // value, so require it here instead of letting the field checks below compare
    // whatever bytes happened to be left in result.
    BOOST_REQUIRE_MESSAGE(unpack(is, &result),
        "unpack failed on " << data.size() << " packed bytes");
    BOOST_REQUIRE_MESSAGE(is.good(),
        "unpack did not consume exactly what pack produced");
    return result;
}

// signature_t is a plain byte array and TxInfo is (index, tx_id): a tag byte in the
// first position is enough to keep the values these helpers build distinct, and
// non-zero so they never collide with a default-constructed key
yyraft::encryption::signature_t make_signature(uint8_t tag)
{
    yyraft::encryption::signature_t sig{};
    sig[0] = tag;
    return sig;
}

TxInfo make_tx_info(std::uint64_t index, uint8_t tx_id_tag)
{
    TxInfo info{};
    info.index = index;
    info.tx_id[0] = tx_id_tag;
    return info;
}

// a heartbeat whose fields are all distinct, so a swapped pair shows up as a
// mismatch instead of as two values that happen to be equal
LeaderHeartbeat make_leader_heartbeat()
{
    LeaderHeartbeat heartbeat;
    heartbeat.index = 0x1122334455667788ull;
    heartbeat.timestamp = 0x0102030405060708ull;
    heartbeat.random = 0xFEDCBA9876543210ull;
    for (std::size_t i = 0; i < heartbeat.signature.size(); ++i)
    {
        heartbeat.signature[i] = static_cast<uint8_t>(i + 1);
    }
    return heartbeat;
}

// ============================================================================
// Base types
// ============================================================================
BOOST_AUTO_TEST_SUITE(BaseTypes)

BOOST_AUTO_TEST_CASE(test_uint8_roundtrip)
{
    BOOST_CHECK_EQUAL(roundtrip<uint8_t>(0), 0);
    BOOST_CHECK_EQUAL(roundtrip<uint8_t>(42), 42);
    BOOST_CHECK_EQUAL(roundtrip<uint8_t>(255), 255);
}

BOOST_AUTO_TEST_CASE(test_uint16_roundtrip)
{
    BOOST_CHECK_EQUAL(roundtrip<uint16_t>(0), 0);
    BOOST_CHECK_EQUAL(roundtrip<uint16_t>(0x1234), 0x1234);
    BOOST_CHECK_EQUAL(roundtrip<uint16_t>(0xFFFF), 0xFFFF);
}

BOOST_AUTO_TEST_CASE(test_uint16_big_endian)
{
    std::ostringstream os;
    pack(os, static_cast<uint16_t>(0x0102));
    std::string data = os.str();
    BOOST_CHECK_EQUAL(data.size(), 2u);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[0]), 0x01);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[1]), 0x02);
}

BOOST_AUTO_TEST_CASE(test_uint32_roundtrip)
{
    BOOST_CHECK_EQUAL(roundtrip<uint32_t>(0), 0u);
    BOOST_CHECK_EQUAL(roundtrip<uint32_t>(0x12345678), 0x12345678u);
    BOOST_CHECK_EQUAL(roundtrip<uint32_t>(0xFFFFFFFF), 0xFFFFFFFFu);
}

BOOST_AUTO_TEST_CASE(test_uint32_big_endian)
{
    std::ostringstream os;
    pack(os, static_cast<uint32_t>(0x01020304));
    std::string data = os.str();
    BOOST_CHECK_EQUAL(data.size(), 4u);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[0]), 0x01);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[1]), 0x02);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[2]), 0x03);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[3]), 0x04);
}

BOOST_AUTO_TEST_CASE(test_uint64_roundtrip)
{
    BOOST_CHECK_EQUAL(roundtrip<uint64_t>(0), 0ull);
    BOOST_CHECK_EQUAL(roundtrip<uint64_t>(0x123456789ABCDEF0ull), 0x123456789ABCDEF0ull);
    BOOST_CHECK_EQUAL(roundtrip<uint64_t>(0xFFFFFFFFFFFFFFFFull), 0xFFFFFFFFFFFFFFFFull);
}

BOOST_AUTO_TEST_CASE(test_uint64_big_endian)
{
    std::ostringstream os;
    pack(os, static_cast<uint64_t>(0x0102030405060708ull));
    std::string data = os.str();
    BOOST_CHECK_EQUAL(data.size(), 8u);
    for (int i = 0; i < 8; ++i)
    {
        BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[i]), i + 1);
    }
}

BOOST_AUTO_TEST_CASE(test_string_roundtrip)
{
    BOOST_CHECK_EQUAL(roundtrip<std::string>(""), "");
    BOOST_CHECK_EQUAL(roundtrip<std::string>("hello"), "hello");
    BOOST_CHECK_EQUAL(roundtrip<std::string>("hello world!"), "hello world!");
}

BOOST_AUTO_TEST_CASE(test_string_length_prefix)
{
    std::ostringstream os;
    pack(os, std::string("abc"));
    std::string data = os.str();
    // 4 bytes length (big endian) + 3 bytes content
    BOOST_CHECK_EQUAL(data.size(), 7u);
    // length = 3 in big endian
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[0]), 0);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[1]), 0);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[2]), 0);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[3]), 3);
    BOOST_CHECK_EQUAL(data.substr(4), "abc");
}

BOOST_AUTO_TEST_CASE(test_bool_is_one_byte)
{
    // one byte, 1 for true and 0 for false: the optional tag below rides on the same
    // encoding, so the two have to agree on what a flag looks like
    std::ostringstream os;
    pack(os, true);
    pack(os, false);
    const std::string data = os.str();
    BOOST_REQUIRE_EQUAL(data.size(), 2u);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[0]), 1);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[1]), 0);

    BOOST_CHECK(roundtrip<bool>(true));
    BOOST_CHECK(!roundtrip<bool>(false));
}

BOOST_AUTO_TEST_CASE(test_bool_unpack_takes_any_non_zero_byte_as_true)
{
    // unpack answers "was the byte there", not "was it 0 or 1": a peer that sends 0x7f
    // gets a true out of it, and it is the caller's business whether that is acceptable
    std::istringstream is(std::string(1, '\x7f'));
    bool value = false;
    BOOST_REQUIRE(unpack(is, &value));
    BOOST_CHECK(value);

    // an empty stream is a short read and must not silently become false
    const std::string empty;
    std::istringstream empty_is(empty);
    bool absent = true;
    BOOST_CHECK(!unpack(empty_is, &absent));
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// Container types
// ============================================================================
BOOST_AUTO_TEST_SUITE(ContainerTypes)

BOOST_AUTO_TEST_CASE(test_vector_uint32_roundtrip)
{
    std::vector<uint32_t> v = {1, 2, 3, 100, 0xFFFFFFFF};
    auto result = roundtrip(v);
    BOOST_CHECK_EQUAL(result.size(), v.size());
    for (size_t i = 0; i < v.size(); ++i)
    {
        BOOST_CHECK_EQUAL(result[i], v[i]);
    }
}

BOOST_AUTO_TEST_CASE(test_vector_empty)
{
    std::vector<uint32_t> v;
    auto result = roundtrip(v);
    BOOST_CHECK(result.empty());
}

BOOST_AUTO_TEST_CASE(test_vector_string_roundtrip)
{
    std::vector<std::string> v = {"hello", "world", ""};
    auto result = roundtrip(v);
    BOOST_CHECK_EQUAL(result.size(), v.size());
    for (size_t i = 0; i < v.size(); ++i)
    {
        BOOST_CHECK_EQUAL(result[i], v[i]);
    }
}

BOOST_AUTO_TEST_CASE(test_array_roundtrip)
{
    std::array<uint8_t, 4> a = {0x01, 0x02, 0x03, 0x04};
    auto result = roundtrip(a);
    BOOST_CHECK_EQUAL(result[0], 0x01);
    BOOST_CHECK_EQUAL(result[1], 0x02);
    BOOST_CHECK_EQUAL(result[2], 0x03);
    BOOST_CHECK_EQUAL(result[3], 0x04);
}

BOOST_AUTO_TEST_CASE(test_array_sha256_roundtrip)
{
    yyraft::encryption::sha256_t digest{};
    for (size_t i = 0; i < digest.size(); ++i)
    {
        digest[i] = static_cast<uint8_t>(i * 8);
    }
    auto result = roundtrip(digest);
    BOOST_CHECK(result == digest);
}

BOOST_AUTO_TEST_CASE(test_set_of_signatures_roundtrip)
{
    // a signature set is what RaftMessage carries now, so it stands on its own here
    SigSet sigs {make_signature(0x01), make_signature(0x02), make_signature(0x01)};
    BOOST_REQUIRE_EQUAL(sigs.size(), 2u);   // the duplicate tag collapses, as a set must

    auto result = roundtrip(sigs);
    BOOST_CHECK(result == sigs);
}

BOOST_AUTO_TEST_CASE(test_txsigmap_roundtrip_keeps_tx_order)
{
    // TxSigMap orders by TxInfoCmp, index first and tx_id second, and that order is
    // what goes on the wire: several txs at the same index have to survive both keys
    TxSigMap map;
    map[make_tx_info(5, 0x02)][make_signature(0x22)];
    map[make_tx_info(4, 0x09)][make_signature(0x11)];
    map[make_tx_info(5, 0x01)][make_signature(0x33)];
    map[make_tx_info(5, 0x01)][make_signature(0x44)];

    auto result = roundtrip(map);
    BOOST_REQUIRE_EQUAL(result.size(), 3u);

    const std::vector<TxInfo> expected_order {
        make_tx_info(4, 0x09), make_tx_info(5, 0x01), make_tx_info(5, 0x02)};
    std::size_t i = 0;
    for (const auto& [tx_info, sigs] : result)
    {
        BOOST_REQUIRE(i < expected_order.size());
        BOOST_CHECK_EQUAL(tx_info.index, expected_order[i].index);
        BOOST_CHECK(tx_info.tx_id == expected_order[i].tx_id);
        ++i;
    }

    BOOST_CHECK_EQUAL(result.at(make_tx_info(5, 0x01)).size(), 2u);
    BOOST_CHECK_EQUAL(result.at(make_tx_info(4, 0x09)).count(make_signature(0x11)), 1u);
}

BOOST_AUTO_TEST_CASE(test_txsigmap_roundtrip_keeps_seen_sets)
{
    // the peers that already hold a signature travel with it, so that a receiver does not
    // feed it back to them; an empty set is a signature nobody has told us about
    TxSigMap map;
    map[make_tx_info(5, 0x01)][make_signature(0x11)] = {NodeId {0x01}, NodeId {0x02}};
    map[make_tx_info(5, 0x01)][make_signature(0x22)];

    const auto result = roundtrip(map);
    BOOST_REQUIRE_EQUAL(result.size(), 1u);

    const auto& sigs = result.at(make_tx_info(5, 0x01));
    BOOST_REQUIRE_EQUAL(sigs.size(), 2u);
    const std::set<NodeId> expected {NodeId {0x01}, NodeId {0x02}};
    BOOST_CHECK(sigs.at(make_signature(0x11)) == expected);
    BOOST_CHECK(sigs.at(make_signature(0x22)).empty());
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// std::optional
//
// One tag byte in front of the payload, and the payload only when the tag says so. An
// absent value is the tag alone, which is what makes RaftMessage's leader heartbeat
// cost a single byte on a message that carries none -- and what makes "no heartbeat"
// distinguishable from "a heartbeat whose fields are all zero".
// ============================================================================
BOOST_AUTO_TEST_SUITE(OptionalTests)

BOOST_AUTO_TEST_CASE(test_absent_optional_is_one_tag_byte)
{
    const std::optional<std::uint32_t> absent;
    std::ostringstream os;
    pack(os, absent);
    const std::string bytes = os.str();
    BOOST_REQUIRE_EQUAL(bytes.size(), 1u);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[0]), 0);

    const auto result = roundtrip(absent);
    BOOST_CHECK(!result.has_value());
}

BOOST_AUTO_TEST_CASE(test_present_optional_is_tag_then_payload)
{
    const std::optional<std::uint32_t> value = 0x11223344u;
    std::ostringstream os;
    pack(os, value);
    const std::string bytes = os.str();
    // the payload is encoded exactly as a bare uint32 would be, big endian
    BOOST_REQUIRE_EQUAL(bytes.size(), 1u + 4u);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[0]), 1);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[1]), 0x11);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[2]), 0x22);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[3]), 0x33);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[4]), 0x44);

    const auto result = roundtrip(value);
    BOOST_REQUIRE(result.has_value());
    BOOST_CHECK_EQUAL(*result, 0x11223344u);
}

BOOST_AUTO_TEST_CASE(test_present_optional_of_message_type_roundtrip)
{
    const std::optional<LeaderHeartbeat> value = make_leader_heartbeat();
    const auto result = roundtrip(value);
    BOOST_REQUIRE(result.has_value());
    BOOST_CHECK_EQUAL(result->timestamp, value->timestamp);
    BOOST_CHECK_EQUAL(result->random, value->random);
    BOOST_CHECK(result->signature == value->signature);
}

BOOST_AUTO_TEST_CASE(test_absent_optional_leaves_the_rest_of_the_stream_alone)
{
    // the tag is the whole encoding: nothing behind it belongs to this field, which is
    // what keeps the field order of the enclosing message intact
    std::string bytes;
    bytes.push_back('\x00');
    bytes.append("tail");
    std::istringstream is(bytes);
    std::optional<std::uint32_t> value = 7u;
    BOOST_REQUIRE(unpack(is, &value));
    BOOST_CHECK(!value.has_value());
    BOOST_CHECK_EQUAL(is.rdbuf()->in_avail(), 4);
}

BOOST_AUTO_TEST_CASE(test_absent_optional_clears_a_previously_held_value)
{
    // an absent value has to clear whatever the caller held, otherwise has_value() would
    // still be answering about the old bytes
    const std::string absent_bytes(1, '\x00');
    std::istringstream is(absent_bytes);
    std::optional<std::uint32_t> value = 7u;
    BOOST_REQUIRE(unpack(is, &value));
    BOOST_CHECK(!value.has_value());
}

BOOST_AUTO_TEST_CASE(test_short_payload_after_a_present_tag_is_rejected)
{
    // the tag says "here comes a uint32" and only two bytes follow: the read fails, and
    // the target keeps what it had instead of being turned into nullopt by a failed parse
    std::string bytes;
    bytes.push_back('\x01');
    bytes.append(2, '\x00');
    std::istringstream is(bytes);
    std::optional<std::uint32_t> value = 7u;
    BOOST_CHECK(!unpack(is, &value));
    BOOST_REQUIRE(value.has_value());
    BOOST_CHECK_EQUAL(*value, 7u);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// MessageHeader
// ============================================================================
BOOST_AUTO_TEST_SUITE(MessageHeaderTests)

BOOST_AUTO_TEST_CASE(test_header_default_values)
{
    MessageHeader hdr;
    BOOST_CHECK_EQUAL(hdr.magic, MSG_MAGIC);
    BOOST_CHECK_EQUAL(hdr.send_time_in_ms, 0ull);
    BOOST_CHECK_EQUAL(hdr.body_size, 0u);
}

BOOST_AUTO_TEST_CASE(test_header_roundtrip)
{
    MessageHeader hdr;
    hdr.magic = MSG_MAGIC;
    hdr.send_time_in_ms = 1234567890123ull;
    hdr.body_size = 42;

    auto result = roundtrip(hdr);
    BOOST_CHECK_EQUAL(result.magic, MSG_MAGIC);
    BOOST_CHECK_EQUAL(result.send_time_in_ms, 1234567890123ull);
    BOOST_CHECK_EQUAL(result.body_size, 42u);
}

BOOST_AUTO_TEST_CASE(test_header_size_matches_constant)
{
    MessageHeader hdr;
    std::ostringstream os;
    pack(os, hdr);
    BOOST_CHECK_EQUAL(os.str().size(), MESSAGE_HEADER_SIZE);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// HelloMessage
// ============================================================================
BOOST_AUTO_TEST_SUITE(HelloMessageTests)

BOOST_AUTO_TEST_CASE(test_hello_roundtrip)
{
    HelloMessage msg{};
    msg.network_id = "test_network";
    msg.ip = "192.168.1.1";
    msg.port = 8080;
    auto result = roundtrip(msg);
    BOOST_CHECK_EQUAL(result.network_id, msg.network_id);
    BOOST_CHECK(result.from == msg.from);
    BOOST_CHECK_EQUAL(result.ip, msg.ip);
    BOOST_CHECK_EQUAL(result.port, msg.port);
}

BOOST_AUTO_TEST_CASE(test_hello_default)
{
    HelloMessage msg{};
    BOOST_CHECK(msg.ip.empty());
    BOOST_CHECK_EQUAL(msg.port, 0u);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// HeartbeatMessage (empty)
// ============================================================================
BOOST_AUTO_TEST_SUITE(HeartbeatMessageTests)

BOOST_AUTO_TEST_CASE(test_heartbeat_roundtrip)
{
    HeartbeatMessage msg;
    std::ostringstream os;
    pack(os, msg);
    BOOST_CHECK_EQUAL(os.str().size(), 0u);

    std::istringstream is(os.str());
    HeartbeatMessage result;
    BOOST_REQUIRE(unpack(is, &result));
    BOOST_REQUIRE(is.good());
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// DisconnectMessage
// ============================================================================
BOOST_AUTO_TEST_SUITE(DisconnectMessageTests)

BOOST_AUTO_TEST_CASE(test_disconnect_roundtrip_all_reasons)
{
    const int reasons[] = {
        DisconnectMessage::NETWORK_ID_MISMATCH,
        DisconnectMessage::CONNECTION_DUPLICATE,
        DisconnectMessage::MESSAGE_INVALID,
        DisconnectMessage::TOO_MANY_CONNECTIONS,
    };
    for (int r : reasons)
    {
        DisconnectMessage msg;
        msg.reason = static_cast<decltype(msg.reason)>(r);

        auto result = roundtrip(msg);
        BOOST_CHECK_EQUAL(static_cast<int>(result.reason), r);
    }
}

BOOST_AUTO_TEST_CASE(test_disconnect_reason_is_single_byte)
{
    DisconnectMessage msg;
    msg.reason = DisconnectMessage::CONNECTION_DUPLICATE;
    std::ostringstream os;
    pack(os, msg);
    // reason is encoded as a single uint8; CONNECTION_DUPLICATE == 2
    BOOST_CHECK_EQUAL(os.str().size(), 1u);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(os.str()[0]), 2);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// AddressRequestMessage (empty)
// ============================================================================
BOOST_AUTO_TEST_SUITE(AddressRequestMessageTests)

BOOST_AUTO_TEST_CASE(test_address_request_roundtrip)
{
    AddressRequestMessage msg;
    std::ostringstream os;
    pack(os, msg);
    BOOST_CHECK_EQUAL(os.str().size(), 0u);

    std::istringstream is(os.str());
    AddressRequestMessage result;
    BOOST_REQUIRE(unpack(is, &result));
    BOOST_REQUIRE(is.good());
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// PeerAddress
// ============================================================================
BOOST_AUTO_TEST_SUITE(PeerAddressTests)

BOOST_AUTO_TEST_CASE(test_peer_address_roundtrip)
{
    PeerAddress addr("192.168.1.1", 8080);

    auto result = roundtrip(addr);
    BOOST_CHECK_EQUAL(result.ip, "192.168.1.1");
    BOOST_CHECK_EQUAL(result.port, 8080);
}

BOOST_AUTO_TEST_CASE(test_peer_address_empty_ip)
{
    PeerAddress addr("", 0);

    auto result = roundtrip(addr);
    BOOST_CHECK_EQUAL(result.ip, "");
    BOOST_CHECK_EQUAL(result.port, 0);
}

BOOST_AUTO_TEST_CASE(test_peer_address_max_port)
{
    PeerAddress addr("127.0.0.1", 65535);

    auto result = roundtrip(addr);
    BOOST_CHECK_EQUAL(result.port, 65535);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// AddressMessage
// ============================================================================
BOOST_AUTO_TEST_SUITE(AddressMessageTests)

BOOST_AUTO_TEST_CASE(test_address_message_empty)
{
    AddressMessage msg;
    auto result = roundtrip(msg);
    BOOST_CHECK(result.addresses.empty());
}

BOOST_AUTO_TEST_CASE(test_address_message_multiple)
{
    AddressMessage msg;
    for (int i = 0; i < 3; ++i)
    {
        msg.addresses.emplace_back("10.0.0." + std::to_string(i + 1), static_cast<uint16_t>(2000 + i));
    }

    auto result = roundtrip(msg);
    BOOST_CHECK_EQUAL(result.addresses.size(), 3u);
    for (int i = 0; i < 3; ++i)
    {
        BOOST_CHECK_EQUAL(result.addresses[i].ip, "10.0.0." + std::to_string(i + 1));
        BOOST_CHECK_EQUAL(result.addresses[i].port, 2000 + i);
    }
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// MessageBody (variant)
// ============================================================================
BOOST_AUTO_TEST_SUITE(MessageBodyTests)

BOOST_AUTO_TEST_CASE(test_variant_hello)
{
    MessageBody body = HelloMessage{};
    auto result = roundtrip(body);
    BOOST_CHECK_EQUAL(result.index(), 0u);
    BOOST_CHECK(std::holds_alternative<HelloMessage>(result));
}

BOOST_AUTO_TEST_CASE(test_variant_heartbeat)
{
    MessageBody body = HeartbeatMessage{};
    auto result = roundtrip(body);
    BOOST_CHECK_EQUAL(result.index(), 1u);
    BOOST_CHECK(std::holds_alternative<HeartbeatMessage>(result));
}

BOOST_AUTO_TEST_CASE(test_variant_disconnect)
{
    MessageBody body = DisconnectMessage{DisconnectMessage::CONNECTION_DUPLICATE};
    auto result = roundtrip(body);
    BOOST_CHECK_EQUAL(result.index(), 2u);
    BOOST_REQUIRE(std::holds_alternative<DisconnectMessage>(result));
    BOOST_CHECK_EQUAL(static_cast<int>(std::get<DisconnectMessage>(result).reason),
                      static_cast<int>(DisconnectMessage::CONNECTION_DUPLICATE));
}

BOOST_AUTO_TEST_CASE(test_variant_address_request)
{
    MessageBody body = AddressRequestMessage{};
    auto result = roundtrip(body);
    BOOST_CHECK_EQUAL(result.index(), 3u);
    BOOST_CHECK(std::holds_alternative<AddressRequestMessage>(result));
}

BOOST_AUTO_TEST_CASE(test_variant_address_message)
{
    AddressMessage addr_msg;
    addr_msg.addresses.emplace_back("172.16.0.1", 3030);

    MessageBody body = addr_msg;
    auto result = roundtrip(body);
    BOOST_CHECK_EQUAL(result.index(), 4u);
    BOOST_CHECK(std::holds_alternative<AddressMessage>(result));

    auto& unpacked = std::get<AddressMessage>(result);
    BOOST_CHECK_EQUAL(unpacked.addresses.size(), 1u);
    BOOST_CHECK_EQUAL(unpacked.addresses[0].ip, "172.16.0.1");
    BOOST_CHECK_EQUAL(unpacked.addresses[0].port, 3030);
}

BOOST_AUTO_TEST_CASE(test_variant_raft_message)
{
    RaftMessage raft;
    raft.smallest_segment_index = 3;
    raft.largest_segment_index = 9;
    raft.applied_index = 11;
    raft.transactions_to_fetch.insert(4);
    raft.transactions_to_advertise.insert(make_tx_info(7, 0x03));

    MessageBody body = raft;
    auto result = roundtrip(body);
    BOOST_CHECK_EQUAL(result.index(), 5u);
    BOOST_REQUIRE(std::holds_alternative<RaftMessage>(result));

    const auto& got = std::get<RaftMessage>(result);
    BOOST_CHECK_EQUAL(got.smallest_segment_index, 3u);
    BOOST_CHECK_EQUAL(got.largest_segment_index, 9u);
    BOOST_CHECK_EQUAL(got.applied_index, 11u);
    // this message carries no leader heartbeat, and an absent optional comes back absent
    BOOST_CHECK(!got.leader_heartbeat.has_value());
    BOOST_CHECK_EQUAL(got.transactions_to_fetch.size(), 1u);
    BOOST_CHECK_EQUAL(got.transactions_to_advertise.size(), 1u);
}

BOOST_AUTO_TEST_CASE(test_variant_acquire_segment)
{
    AcquireSegmentMessage ask;
    ask.index = 42;

    MessageBody body = ask;
    auto result = roundtrip(body);
    BOOST_CHECK_EQUAL(result.index(), 7u);
    BOOST_REQUIRE(std::holds_alternative<AcquireSegmentMessage>(result));
    BOOST_CHECK_EQUAL(std::get<AcquireSegmentMessage>(result).index, 42u);
}

BOOST_AUTO_TEST_CASE(test_variant_segment_meta)
{
    FileDesc file;
    file.file_name = "snapshot/raft.bin";
    file.is_directory = false;
    file.crc32 = 0xAABBCCDDu;
    file.file_size = 4096;

    SegmentMessage meta;
    meta.index = 7;
    meta.files.push_back(file);

    MessageBody body = meta;
    auto result = roundtrip(body);
    BOOST_CHECK_EQUAL(result.index(), 8u);
    BOOST_REQUIRE(std::holds_alternative<SegmentMessage>(result));

    const auto& got = std::get<SegmentMessage>(result);
    BOOST_CHECK_EQUAL(got.index, 7u);
    BOOST_REQUIRE_EQUAL(got.files.size(), 1u);
    BOOST_CHECK_EQUAL(got.files[0].file_name, "snapshot/raft.bin");
    BOOST_CHECK_EQUAL(got.files[0].crc32, 0xAABBCCDDu);
    BOOST_CHECK_EQUAL(got.files[0].file_size, 4096u);
    BOOST_CHECK(!got.files[0].is_directory);
}

BOOST_AUTO_TEST_CASE(test_variant_acquire_segment_file)
{
    SegmentFileDataDesc desc;
    desc.index = 7;
    desc.file_name = "journal/journal_0";
    desc.offset = 65536;
    desc.length = 4096;

    AcquireSegmentFileMessage ask;
    ask.desc.push_back(desc);

    MessageBody body = ask;
    auto result = roundtrip(body);
    BOOST_CHECK_EQUAL(result.index(), 9u);
    BOOST_REQUIRE(std::holds_alternative<AcquireSegmentFileMessage>(result));

    const auto& got = std::get<AcquireSegmentFileMessage>(result);
    BOOST_REQUIRE_EQUAL(got.desc.size(), 1u);
    BOOST_CHECK_EQUAL(got.desc[0].index, 7u);
    BOOST_CHECK_EQUAL(got.desc[0].file_name, "journal/journal_0");
    BOOST_CHECK_EQUAL(got.desc[0].offset, 65536u);
    BOOST_CHECK_EQUAL(got.desc[0].length, 4096u);
}

BOOST_AUTO_TEST_CASE(test_variant_segment_file_data)
{
    SegmentFileDataDesc desc;
    desc.index = 7;
    desc.file_name = "journal/journal_0";
    desc.offset = 0;
    desc.length = 7;

    SegmentFileDataMessage data;
    data.success = 1;
    data.desc = desc;
    data.crc32 = 0x11223344u;
    data.data = std::string("payload");

    MessageBody body = data;
    auto result = roundtrip(body);
    BOOST_CHECK_EQUAL(result.index(), 10u);
    BOOST_REQUIRE(std::holds_alternative<SegmentFileDataMessage>(result));

    const auto& got = std::get<SegmentFileDataMessage>(result);
    BOOST_CHECK_EQUAL(got.success, 1u);
    BOOST_CHECK_EQUAL(got.crc32, 0x11223344u);
    BOOST_CHECK_EQUAL(got.data, "payload");
    BOOST_CHECK_EQUAL(got.desc.file_name, "journal/journal_0");
    BOOST_CHECK_EQUAL(got.desc.offset, 0u);
    BOOST_CHECK_EQUAL(got.desc.length, 7u);
}

BOOST_AUTO_TEST_CASE(test_variant_segment_error)
{
    SegmentErrorMessage error;
    error.type = SegmentErrorMessage::INDEX_NOT_FOUND;
    error.index = 4;

    MessageBody body = error;
    auto result = roundtrip(body);
    BOOST_CHECK_EQUAL(result.index(), 11u);
    BOOST_REQUIRE(std::holds_alternative<SegmentErrorMessage>(result));

    const auto& got = std::get<SegmentErrorMessage>(result);
    BOOST_CHECK_EQUAL(static_cast<int>(got.type),
                      static_cast<int>(SegmentErrorMessage::INDEX_NOT_FOUND));
    BOOST_CHECK_EQUAL(got.index, 4u);
}

BOOST_AUTO_TEST_CASE(test_variant_index_encoding)
{
    // Verify that the variant index is encoded as uint32 big endian
    MessageBody body = AddressRequestMessage{}; // index = 3
    std::ostringstream os;
    pack(os, body);
    std::string data = os.str();
    // First 4 bytes should be index=3 in big endian
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[0]), 0);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[1]), 0);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[2]), 0);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(data[3]), 3);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// LeaderHeartbeat
//
// What a leader keeps broadcasting to prove it is still there. The signature is over
// sha256(pack(index) || pack(timestamp) || pack(random)), so the three numbers and the 65
// signature bytes have to come back byte for byte: a heartbeat that loses one of them reads as
// an invalid signature on the peer, and the leader looks dead.
// ============================================================================
BOOST_AUTO_TEST_SUITE(LeaderHeartbeatTests)

BOOST_AUTO_TEST_CASE(test_leader_heartbeat_roundtrip)
{
    const LeaderHeartbeat heartbeat = make_leader_heartbeat();
    const auto result = roundtrip(heartbeat);
    BOOST_CHECK_EQUAL(result.index, heartbeat.index);
    BOOST_CHECK_EQUAL(result.timestamp, heartbeat.timestamp);
    BOOST_CHECK_EQUAL(result.random, heartbeat.random);
    BOOST_CHECK(result.signature == heartbeat.signature);
}

BOOST_AUTO_TEST_CASE(test_leader_heartbeat_layout_is_index_timestamp_random_signature)
{
    const LeaderHeartbeat heartbeat = make_leader_heartbeat();
    std::ostringstream os;
    pack(os, heartbeat);
    const std::string bytes = os.str();

    // 8 + 8 + 8 + 65, in that order and nothing else: a field added or reordered here has
    // to fail here rather than show up as peers that disagree on what was signed
    BOOST_REQUIRE_EQUAL(bytes.size(), 8u + 8u + 8u + 65u);

    std::uint64_t index = 0;
    std::uint64_t timestamp = 0;
    std::uint64_t random = 0;
    for (std::size_t i = 0; i < 8; ++i)
    {
        index = (index << 8) | static_cast<uint8_t>(bytes[i]);
    }
    for (std::size_t i = 0; i < 8; ++i)
    {
        timestamp = (timestamp << 8) | static_cast<uint8_t>(bytes[8 + i]);
    }
    for (std::size_t i = 0; i < 8; ++i)
    {
        random = (random << 8) | static_cast<uint8_t>(bytes[16 + i]);
    }
    BOOST_CHECK_EQUAL(index, heartbeat.index);
    BOOST_CHECK_EQUAL(timestamp, heartbeat.timestamp);
    BOOST_CHECK_EQUAL(random, heartbeat.random);

    // the signature is opaque bytes: copied through, never interpreted
    for (std::size_t i = 0; i < heartbeat.signature.size(); ++i)
    {
        BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[24 + i]), heartbeat.signature[i]);
    }
}

BOOST_AUTO_TEST_CASE(test_all_zero_heartbeat_roundtrips_as_itself)
{
    // a default heartbeat must not be confused with "no heartbeat": that distinction
    // lives in the optional around it, not in the content
    const LeaderHeartbeat zero{};
    const auto result = roundtrip(zero);
    BOOST_CHECK_EQUAL(result.index, 0u);
    BOOST_CHECK_EQUAL(result.timestamp, 0u);
    BOOST_CHECK_EQUAL(result.random, 0u);
    BOOST_CHECK_EQUAL(result.signature[0], 0u);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// LeaderHeartbeat ordering
//
// The order is what decides which heartbeat a node keeps and passes on, so it has to
// read the ledger index first, the timestamp the signer stamped it with second and the random last.
// ============================================================================
BOOST_AUTO_TEST_SUITE(LeaderHeartbeatOrderTests)

BOOST_AUTO_TEST_CASE(test_index_decides_before_anything_else)
{
    LeaderHeartbeat older = make_leader_heartbeat();
    LeaderHeartbeat newer = make_leader_heartbeat();
    older.index = 10;
    older.timestamp = 100;
    older.random = 100;
    newer.index = 11;
    newer.timestamp = 1;
    newer.random = 1;
    BOOST_CHECK(older < newer);
    BOOST_CHECK(!(newer < older));
}

BOOST_AUTO_TEST_CASE(test_timestamp_decides_when_indexes_are_equal)
{
    LeaderHeartbeat older = make_leader_heartbeat();
    LeaderHeartbeat newer = make_leader_heartbeat();
    older.index = newer.index = 10;
    older.timestamp = 1;
    older.random = 100;
    newer.timestamp = 2;
    newer.random = 1;
    BOOST_CHECK(older < newer);
    BOOST_CHECK(!(newer < older));
}

BOOST_AUTO_TEST_CASE(test_random_decides_when_index_and_timestamp_are_equal)
{
    LeaderHeartbeat older = make_leader_heartbeat();
    LeaderHeartbeat newer = make_leader_heartbeat();
    older.index = newer.index = 10;
    older.timestamp = newer.timestamp = 3;
    older.random = 1;
    newer.random = 2;
    BOOST_CHECK(older < newer);
    BOOST_CHECK(!(newer < older));
}

BOOST_AUTO_TEST_CASE(test_identical_heartbeats_are_not_ordered)
{
    // the signature takes no part in the order: a node compares what the two sides hold
    // long before it looks at whether the bytes verify
    LeaderHeartbeat a = make_leader_heartbeat();
    LeaderHeartbeat b = make_leader_heartbeat();
    b.signature[0] ^= 0xFF;
    BOOST_CHECK(!(a < b));
    BOOST_CHECK(!(b < a));
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// RaftMessage heartbeat slot
// ============================================================================
BOOST_AUTO_TEST_SUITE(RaftMessageHeartbeatTests)

BOOST_AUTO_TEST_CASE(test_raft_message_carries_no_heartbeat_by_default)
{
    RaftMessage msg{};
    msg.applied_index = 5;
    const auto result = roundtrip(msg);
    BOOST_CHECK(!result.leader_heartbeat.has_value());
    BOOST_CHECK_EQUAL(result.applied_index, 5u);
}

BOOST_AUTO_TEST_CASE(test_raft_message_carries_the_heartbeat_it_was_given)
{
    RaftMessage msg{};
    msg.smallest_segment_index = 1;
    msg.largest_segment_index = 2;
    msg.applied_index = 3;
    msg.leader_heartbeat = make_leader_heartbeat();

    const auto result = roundtrip(msg);
    BOOST_REQUIRE(result.leader_heartbeat.has_value());
    BOOST_CHECK_EQUAL(result.leader_heartbeat->index, msg.leader_heartbeat->index);
    BOOST_CHECK_EQUAL(result.leader_heartbeat->timestamp, msg.leader_heartbeat->timestamp);
    BOOST_CHECK_EQUAL(result.leader_heartbeat->random, msg.leader_heartbeat->random);
    BOOST_CHECK(result.leader_heartbeat->signature == msg.leader_heartbeat->signature);
    BOOST_CHECK_EQUAL(result.largest_segment_index, 2u);
}

BOOST_AUTO_TEST_CASE(test_heartbeat_is_the_last_field_of_a_raft_message)
{
    // the heartbeat sits behind every transaction field: a message that carries one is
    // exactly one tag byte plus the heartbeat longer than the same message without it,
    // and the two share their prefix
    auto encode = [](const RaftMessage& msg)
    {
        std::ostringstream os;
        pack(os, msg);
        return os.str();
    };

    RaftMessage without{};
    without.applied_index = 9;
    RaftMessage with = without;
    with.leader_heartbeat = make_leader_heartbeat();

    const std::string shorter = encode(without);
    const std::string longer = encode(with);

    // both shapes carry the tag byte, so what a present heartbeat adds is only the
    // payload behind it -- 8 + 8 + 8 + 65, nothing more
    BOOST_REQUIRE_EQUAL(longer.size(), shorter.size() + 8u + 8u + 8u + 65u);

    // and everything up to the tag is the same message, which is what lets the tag stay
    // the last byte of the shared prefix
    const std::size_t tag_offset = shorter.size() - 1;
    BOOST_CHECK_EQUAL(longer.substr(0, tag_offset), shorter.substr(0, tag_offset));
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(shorter[tag_offset]), 0);   // absent
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(longer[tag_offset]), 1);    // present
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// TransactionMessage
// ============================================================================
BOOST_AUTO_TEST_SUITE(TransactionMessageTests)

BOOST_AUTO_TEST_CASE(test_empty_transaction_message_roundtrip)
{
    const auto result = roundtrip(TransactionMessage{});
    BOOST_CHECK(result.transactions.empty());
}

BOOST_AUTO_TEST_CASE(test_transaction_with_sigs_roundtrip_with_and_without_body)
{
    UserOp user;
    user.nonce = 0x12345678;
    user.expire_index = 0x0102030405060708ull;
    user.encoded = "transaction payload";

    Transaction tx;
    tx.index = 0x1122334455667788ull;
    tx.operations.push_back(user);
    tx.operations.push_back(RaftOp {ElectLeader {yyraft::encryption::pubkey_t {0x33}}});

    // the map key is the tx info: the body (when present) is the payload those
    // signatures were made over, so the key is not carried twice
    const TxInfo info_with_body = make_tx_info(tx.index, 0x42);
    const TxInfo info_without_body = make_tx_info(tx.index, 0x43);

    TransactionMessage msg;
    msg.transactions.emplace(info_with_body, TransactionWithSigs {tx,
        {{make_signature(0x11), {NodeId {0x01}}}, {make_signature(0x22), {}}}});
    msg.transactions.emplace(info_without_body, TransactionWithSigs {std::nullopt,
        {{make_signature(0x33), {}}}});

    const auto result = roundtrip(msg);
    BOOST_REQUIRE_EQUAL(result.transactions.size(), 2u);

    const auto first_iter = result.transactions.find(info_with_body);
    BOOST_REQUIRE(first_iter != result.transactions.end());
    const auto& first = first_iter->second;
    BOOST_REQUIRE(first.transaction.has_value());
    BOOST_CHECK_EQUAL(first.transaction->index, tx.index);
    BOOST_REQUIRE_EQUAL(first.transaction->operations.size(), 2u);
    const auto* decoded_user = std::get_if<UserOp>(&first.transaction->operations[0]);
    BOOST_REQUIRE(decoded_user != nullptr);
    BOOST_CHECK_EQUAL(decoded_user->nonce, user.nonce);
    BOOST_CHECK_EQUAL(decoded_user->expire_index, user.expire_index);
    BOOST_CHECK_EQUAL(decoded_user->encoded, user.encoded);
    BOOST_CHECK(std::holds_alternative<RaftOp>(first.transaction->operations[1]));
    const SigSeenMap expected_with_body {
        {make_signature(0x11), {NodeId {0x01}}}, {make_signature(0x22), {}}};
    BOOST_CHECK(first.signatures == expected_with_body);

    // a message that only carries signatures carries no body, and that absence is
    // part of what the roundtrip has to preserve
    const auto second_iter = result.transactions.find(info_without_body);
    BOOST_REQUIRE(second_iter != result.transactions.end());
    const auto& second = second_iter->second;
    BOOST_CHECK(!second.transaction.has_value());
    const SigSeenMap expected_without_body {{make_signature(0x33), {}}};
    BOOST_CHECK(second.signatures == expected_without_body);
}

BOOST_AUTO_TEST_CASE(test_transaction_message_keys_are_ordered_by_index_then_tx_id)
{
    TransactionMessage msg;
    msg.transactions.emplace(make_tx_info(5, 0x02), TransactionWithSigs {});
    msg.transactions.emplace(make_tx_info(4, 0x09), TransactionWithSigs {});
    msg.transactions.emplace(make_tx_info(4, 0x01), TransactionWithSigs {});

    const auto result = roundtrip(msg);
    BOOST_REQUIRE_EQUAL(result.transactions.size(), 3u);

    // the encoding follows the map order, which is TxInfoCmp: index first, then
    // tx_id -- the same order the de-duplication the cache relies on is built on
    std::vector<TxInfo> order;
    for (const auto& [tx_info, _] : result.transactions)
        order.push_back(tx_info);

    BOOST_REQUIRE_EQUAL(order.size(), 3u);
    BOOST_CHECK_EQUAL(order[0].index, 4u);
    BOOST_CHECK_EQUAL(order[0].tx_id[0], 0x01);
    BOOST_CHECK_EQUAL(order[1].index, 4u);
    BOOST_CHECK_EQUAL(order[1].tx_id[0], 0x09);
    BOOST_CHECK_EQUAL(order[2].index, 5u);
    BOOST_CHECK_EQUAL(order[2].tx_id[0], 0x02);
}

BOOST_AUTO_TEST_CASE(test_transaction_message_body_variant_index)
{
    MessageBody body = TransactionMessage{};
    std::ostringstream os;
    pack(os, body);
    const std::string bytes = os.str();
    BOOST_REQUIRE_GE(bytes.size(), 4u);
    const std::uint32_t index = (static_cast<std::uint32_t>(static_cast<uint8_t>(bytes[0])) << 24) |
        (static_cast<std::uint32_t>(static_cast<uint8_t>(bytes[1])) << 16) |
        (static_cast<std::uint32_t>(static_cast<uint8_t>(bytes[2])) << 8) |
        static_cast<uint8_t>(bytes[3]);
    BOOST_CHECK_EQUAL(index, 6u);

    const auto result = roundtrip(body);
    BOOST_REQUIRE(std::holds_alternative<TransactionMessage>(result));
    BOOST_CHECK(std::get<TransactionMessage>(result).transactions.empty());
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// RaftMessage metadata
// ============================================================================
BOOST_AUTO_TEST_SUITE(RaftMessageMetadataTests)

BOOST_AUTO_TEST_CASE(test_raft_message_metadata_roundtrip)
{
    RaftMessage msg{};
    msg.smallest_segment_index = 1;
    msg.largest_segment_index = 2;
    msg.applied_index = 3;
    msg.transactions_to_fetch = {4, 5, 6};
    msg.transactions_to_advertise.insert(make_tx_info(8, 0x03));

    const auto result = roundtrip(msg);
    BOOST_CHECK_EQUAL(result.smallest_segment_index, msg.smallest_segment_index);
    BOOST_CHECK_EQUAL(result.largest_segment_index, msg.largest_segment_index);
    BOOST_CHECK_EQUAL(result.applied_index, msg.applied_index);
    BOOST_CHECK(result.transactions_to_fetch == msg.transactions_to_fetch);
    BOOST_CHECK(result.transactions_to_advertise == msg.transactions_to_advertise);
    BOOST_CHECK(!result.leader_heartbeat.has_value());
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// Full Message (header + body)
// ============================================================================
BOOST_AUTO_TEST_SUITE(FullMessageTests)

BOOST_AUTO_TEST_CASE(test_message_with_hello)
{
    Message msg;
    msg.header.magic = MSG_MAGIC;
    msg.header.send_time_in_ms = 9999;
    msg.header.body_size = 0; // HelloMessage is empty
    msg.body = HelloMessage{};

    std::ostringstream os;
    pack(os, msg.header);
    pack(os, msg.body);

    std::istringstream is(os.str());
    MessageHeader hdr;
    MessageBody body;
    BOOST_REQUIRE(unpack(is, &hdr));
    BOOST_REQUIRE(unpack(is, &body));
    BOOST_REQUIRE(is.good());

    BOOST_CHECK_EQUAL(hdr.magic, MSG_MAGIC);
    BOOST_CHECK_EQUAL(hdr.send_time_in_ms, 9999ull);
    BOOST_CHECK(std::holds_alternative<HelloMessage>(body));
}

BOOST_AUTO_TEST_CASE(test_message_with_address)
{
    AddressMessage addr_msg;
    addr_msg.addresses.emplace_back("1.2.3.4", 5555);

    Message msg;
    msg.header.magic = MSG_MAGIC;
    msg.header.send_time_in_ms = 100;
    msg.body = addr_msg;

    // Pack header + body
    std::ostringstream os;
    pack(os, msg.header);
    pack(os, msg.body);

    // Unpack
    std::istringstream is(os.str());
    MessageHeader hdr;
    MessageBody body;
    BOOST_REQUIRE(unpack(is, &hdr));
    BOOST_REQUIRE(unpack(is, &body));
    BOOST_REQUIRE(is.good());

    BOOST_CHECK_EQUAL(hdr.magic, MSG_MAGIC);
    BOOST_CHECK(std::holds_alternative<AddressMessage>(body));
    auto& unpacked = std::get<AddressMessage>(body);
    BOOST_CHECK_EQUAL(unpacked.addresses.size(), 1u);
    BOOST_CHECK_EQUAL(unpacked.addresses[0].ip, "1.2.3.4");
    BOOST_CHECK_EQUAL(unpacked.addresses[0].port, 5555);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// Malformed input
//
// unpack() answers one question only: "were the bytes there". It reports a short
// read and an unknown variant alternative through its return value, and it leaves
// the output object partly written when it fails. Everything semantic -- magic,
// body_size framing, enum range, "is this length plausible" -- is the caller's
// business. The cases below pin both halves of that split, so that a future
// "improvement" to pack/unpack has to be an explicit decision rather than an
// accident.
//
// Every case runs against two stream shapes, because unpack(string) has two code
// paths:
//   - a string backed stream, where rdbuf()->in_avail() says how much is left, so a
//     declared length can be checked before anything is allocated, and
//   - a buffered stream that refills itself in small pieces and never reports a total
//     (what a filebuf or a future zero-copy reader looks like), where the length has
//     to be honoured by reading in chunks instead.
// The second is the one that used to misreject fields bigger than its buffer and write
// past the end of the destination, so nothing here may be tested only through the first.
// ============================================================================
namespace
{

template <typename T>
std::string packed(const T& value)
{
    std::ostringstream os;
    pack(os, value);
    return os.str();
}

// a reader over a memory block that hands out at most 4 KiB at a time and never says
// how much is left: in_avail() drops to 0 as soon as the get area is drained, which is
// exactly the situation the chunked branch of unpack(string) exists for
struct ChunkBuf : std::streambuf
{
    ChunkBuf(const char* data, std::size_t len) : _src(data), _left(len) { setg(_buf, _buf, _buf); }

    std::streamsize showmanyc() override { return 0; }

    std::size_t remaining() const
    {
        return _left + static_cast<std::size_t>(egptr() - gptr());
    }

protected:
    int_type underflow() override
    {
        if (_left == 0)
            return traits_type::eof();
        const std::size_t take = _left < sizeof(_buf) ? _left : sizeof(_buf);
        traits_type::copy(_buf, _src, take);
        _src += take;
        _left -= take;
        setg(_buf, _buf, _buf + take);
        return traits_type::to_int_type(*gptr());
    }

private:
    char _buf[4096];
    const char* _src;
    std::size_t _left;
};

// owns the bytes, the buffer over them and the stream, so a test cannot leave any of
// the three dangling; the members are declared in the order they must initialise in
struct ChunkedStream
{
    explicit ChunkedStream(std::string bytes)
        : _bytes(std::move(bytes))
        , _buf(_bytes.data(), _bytes.size())
        , _is(&_buf)
    {}

    std::istream& stream() { return _is; }
    std::size_t remaining() const { return _buf.remaining(); }

    std::string _bytes;
    ChunkBuf _buf;
    std::istream _is;
};

// high-water RSS of this process in KiB: a length field that is believed instead of
// bounded shows up here at once, because resize() touches what it asked for
std::size_t peak_rss_kib()
{
    std::ifstream status("/proc/self/status");
    std::string line;
    while (std::getline(status, line))
    {
        if (line.rfind("VmHWM:", 0) == 0)
        {
            std::istringstream values(line.substr(6));
            std::size_t kib = 0;
            values >> kib;
            return kib;
        }
    }
    BOOST_FAIL("cannot read VmHWM from /proc/self/status");
    return 0;
}

// No proper prefix of a serialized value may decode. Every type exercised here ends
// with a mandatory read, so cutting the tail off always lands inside a field: if any
// prefix starts passing, either a field became optional or this assumption went stale,
// and in both cases the failure message names the type and the prefix length.
//
// On failure the output object is deliberately not asserted: the container unpacks
// fill their target before they know they will fail, so a rejected buffer can leave
// them emptied or half-built, and callers must discard them.
template <typename T>
void expect_every_prefix_rejected(const T& value, const char* what)
{
    const std::string full = packed(value);
    BOOST_TEST_REQUIRE(!full.empty(),
        what << " serializes to nothing, truncation cannot be tested");

    // Positive control, on both shapes: the untouched encoding has to decode and to
    // consume exactly its own length. Without it, a type whose unpack always returns
    // false would pass the whole sweep below for free.
    {
        std::istringstream is(full);
        T accepted{};
        BOOST_TEST_REQUIRE(unpack(is, &accepted),
            what << ": string backed stream rejected its own encoding");
        BOOST_CHECK_EQUAL(is.rdbuf()->in_avail(), 0);

        ChunkedStream chunked(full);
        T accepted_chunked{};
        BOOST_TEST_REQUIRE(unpack(chunked.stream(), &accepted_chunked),
            what << ": buffered stream rejected its own encoding");
        BOOST_CHECK_EQUAL(chunked.remaining(), 0);

        BOOST_TEST_MESSAGE(what << ": " << full.size()
            << " bytes, every shorter prefix rejected on both stream shapes");
    }

    for (std::size_t keep = 0; keep < full.size(); ++keep)
    {
        const std::string prefix = full.substr(0, keep);
        {
            std::istringstream is(prefix);
            T scratch{};
            BOOST_TEST(!unpack(is, &scratch),
                what << ": string backed stream accepted a " << keep << "/" << full.size()
                << " byte prefix");
        }
        {
            ChunkedStream chunked(prefix);
            T scratch{};
            BOOST_TEST(!unpack(chunked.stream(), &scratch),
                what << ": buffered stream accepted a " << keep << "/" << full.size()
                << " byte prefix");
        }
    }
}

PeerAddress make_address()
{
    // fields set by hand instead of the two-argument constructor, which prints to
    // std::cerr and would bury the test output
    PeerAddress addr;
    addr.ip = "172.16.0.1";
    addr.port = 3030;
    return addr;
}

HelloMessage make_hello()
{
    HelloMessage hello;
    hello.network_id = "yyraft-test-net";
    hello.from = yyraft::encryption::sha256_t{};
    hello.ip = "10.0.0.7";
    hello.port = 7007;
    return hello;
}

FileDesc make_file_desc()
{
    FileDesc desc;
    desc.file_name = "ledger.state";
    // the interesting case for a segment's file list: a directory entry next to the files
    desc.is_directory = true;
    desc.crc32 = 0xAABBCCDDu;
    desc.file_size = 4096u;
    return desc;
}

SegmentFileDataDesc make_data_desc()
{
    SegmentFileDataDesc desc;
    desc.index = 3;
    desc.file_name = "ledger.state";
    desc.offset = 0;
    desc.length = 1024;
    return desc;
}

} // anonymous namespace

BOOST_AUTO_TEST_SUITE(MalformedInputTests)

BOOST_AUTO_TEST_CASE(test_truncation_rejected_by_scalars_and_containers)
{
    expect_every_prefix_rejected<std::uint8_t>(0xA5, "uint8_t");
    expect_every_prefix_rejected<std::uint16_t>(0x1234, "uint16_t");
    expect_every_prefix_rejected<std::uint32_t>(0x12345678u, "uint32_t");
    expect_every_prefix_rejected<std::uint64_t>(0x0102030405060708ull, "uint64_t");
    expect_every_prefix_rejected<bool>(true, "bool");

    expect_every_prefix_rejected<std::string>(std::string("hello world"), "string");
    // a zero-length payload is 4 bytes of prefix, and those 4 must be complete too
    expect_every_prefix_rejected<std::string>(std::string(), "empty string");

    expect_every_prefix_rejected<yyraft::encryption::sha256_t>(
        yyraft::encryption::sha256_t{}, "sha256_t");
    expect_every_prefix_rejected<yyraft::encryption::pubkey_t>(
        yyraft::encryption::pubkey_t{}, "pubkey_t");

    expect_every_prefix_rejected<std::vector<std::uint32_t>>(
        std::vector<std::uint32_t>{1, 2, 3, 4}, "vector<uint32_t>");
    expect_every_prefix_rejected<std::vector<std::string>>(
        std::vector<std::string>{"aa", "bbbb"}, "vector<string>");
    expect_every_prefix_rejected<std::vector<std::string>>(
        std::vector<std::string>{}, "empty vector<string>");
    expect_every_prefix_rejected<std::set<std::uint32_t>>(
        std::set<std::uint32_t>{7, 8, 9}, "set<uint32_t>");
    expect_every_prefix_rejected<std::vector<yyraft::encryption::signature_t>>(
        std::vector<yyraft::encryption::signature_t>(2, yyraft::encryption::signature_t{}),
        "vector<signature_t>");

    // plain array and map, not the encryption aliases and TxSigMap that stand in for them
    // everywhere else: those are an array<uint8_t, N> and a map with a struct key, so
    // neither pins the element/key type these templates are instantiated with here
    expect_every_prefix_rejected<std::array<std::uint32_t, 4>>(
        std::array<std::uint32_t, 4>{1, 2, 3, 4}, "array<uint32_t, 4>");
    expect_every_prefix_rejected<std::map<std::string, std::uint32_t>>(
        std::map<std::string, std::uint32_t>{{"alpha", 1}, {"beta", 2}},
        "map<string, uint32_t>");
    expect_every_prefix_rejected<std::map<std::string, std::uint32_t>>(
        std::map<std::string, std::uint32_t>{}, "empty map<string, uint32_t>");
}

BOOST_AUTO_TEST_CASE(test_truncation_rejected_by_message_types)
{
    MessageHeader header;
    header.send_time_in_ms = 1234567890ull;
    header.body_size = 42;
    expect_every_prefix_rejected<MessageHeader>(header, "MessageHeader");

    expect_every_prefix_rejected(make_hello(), "HelloMessage");

    DisconnectMessage disc;
    disc.reason = DisconnectMessage::TOO_MANY_CONNECTIONS;
    expect_every_prefix_rejected<DisconnectMessage>(disc, "DisconnectMessage");

    expect_every_prefix_rejected(make_address(), "PeerAddress");

    AddressMessage addresses;
    addresses.addresses.push_back(make_address());
    addresses.addresses.push_back(make_address());
    expect_every_prefix_rejected<AddressMessage>(addresses, "AddressMessage");
    // the empty list is only its count field, and that count must survive intact
    expect_every_prefix_rejected<AddressMessage>(AddressMessage{}, "empty AddressMessage");

    // the witness operations carry two keys (or one, for the vote), and RaftOp prefixes them
    // with the variant index that says which one it is
    const std::array<yyraft::encryption::pubkey_t, 2> pair {
        yyraft::encryption::pubkey_t {0x11}, yyraft::encryption::pubkey_t {0x22}};
    expect_every_prefix_rejected<AddWitness>(AddWitness {pair}, "AddWitness");
    expect_every_prefix_rejected<RemoveWitness>(RemoveWitness {pair}, "RemoveWitness");
    expect_every_prefix_rejected<ElectLeader>(
        ElectLeader {yyraft::encryption::pubkey_t {0x33}}, "ElectLeader");
    const RaftOp op {ElectLeader {yyraft::encryption::pubkey_t {0x33}}};
    expect_every_prefix_rejected<RaftOp>(op, "RaftOp");

    UserOp user;
    user.nonce = 3;
    user.expire_index = 99;
    user.encoded = "payload";
    expect_every_prefix_rejected<UserOp>(user, "UserOp");
    expect_every_prefix_rejected<UserOp>(UserOp{}, "empty UserOp");

    TxInfo info = make_tx_info(5, 0x01);
    expect_every_prefix_rejected<TxInfo>(info, "TxInfo");

    // TxSignatures is gone: the signature payload now rides on SigSet / TxSigMap, so
    // those containers carry the truncation contract that used to belong to it
    SigSet sigs {make_signature(0x11), make_signature(0x22)};
    expect_every_prefix_rejected<SigSet>(sigs, "SigSet");

    TxSigMap sig_map;
    sig_map[make_tx_info(5, 0x01)][make_signature(0x11)];
    sig_map[make_tx_info(5, 0x02)][make_signature(0x22)];
    expect_every_prefix_rejected<TxSigMap>(sig_map, "TxSigMap");

    Transaction tx;
    tx.index = 7;
    tx.operations.push_back(op);
    tx.operations.push_back(user);
    expect_every_prefix_rejected<Transaction>(tx, "Transaction");
    expect_every_prefix_rejected<Transaction>(Transaction{}, "empty Transaction");

    TransactionWithSigs tx_with_sigs;
    tx_with_sigs.transaction = tx;
    for (const auto& sig : sigs)
        tx_with_sigs.signatures[sig];
    tx_with_sigs.signatures[make_signature(0x33)].insert(NodeId {0x01});
    expect_every_prefix_rejected<TransactionWithSigs>(tx_with_sigs, "TransactionWithSigs");
    tx_with_sigs.transaction.reset();
    expect_every_prefix_rejected<TransactionWithSigs>(tx_with_sigs, "TransactionWithSigs without body");

    TransactionMessage transaction_msg;
    transaction_msg.transactions.emplace(info, tx_with_sigs);
    expect_every_prefix_rejected<TransactionMessage>(
        transaction_msg, "TransactionMessage");
    expect_every_prefix_rejected<TransactionMessage>(
        TransactionMessage{}, "empty TransactionMessage");

    RaftMessage raft;
    raft.applied_index = 11;
    raft.transactions_to_advertise.insert(make_tx_info(7, 0x03));
    raft.leader_heartbeat = make_leader_heartbeat();
    expect_every_prefix_rejected<RaftMessage>(raft, "RaftMessage");
    expect_every_prefix_rejected<RaftMessage>(RaftMessage{}, "empty RaftMessage");

    const LeaderHeartbeat heartbeat = make_leader_heartbeat();
    expect_every_prefix_rejected<LeaderHeartbeat>(heartbeat, "LeaderHeartbeat");

    // the optional tag is a byte like any other, so both of its shapes have to be complete
    expect_every_prefix_rejected<std::optional<LeaderHeartbeat>>(
        heartbeat, "optional heartbeat");
    expect_every_prefix_rejected<std::optional<LeaderHeartbeat>>(
        std::optional<LeaderHeartbeat>{}, "absent optional heartbeat");
    expect_every_prefix_rejected<std::optional<std::uint32_t>>(
        std::optional<std::uint32_t>{0x11223344u}, "optional<uint32_t>");

    expect_every_prefix_rejected(make_file_desc(), "FileDesc");
    expect_every_prefix_rejected(make_data_desc(), "SegmentFileDataDesc");

    AcquireSegmentMessage acq;
    acq.index = 1;
    expect_every_prefix_rejected<AcquireSegmentMessage>(acq, "AcquireSegmentMessage");

    SegmentMessage segment;
    segment.index = 2;
    segment.files.push_back(make_file_desc());
    expect_every_prefix_rejected<SegmentMessage>(segment, "SegmentMessage");

    AcquireSegmentFileMessage ask;
    ask.desc.push_back(make_data_desc());
    expect_every_prefix_rejected<AcquireSegmentFileMessage>(ask, "AcquireSegmentFileMessage");

    SegmentErrorMessage error;
    error.type = SegmentErrorMessage::INDEX_NOT_FOUND;
    error.index = 4;
    expect_every_prefix_rejected<SegmentErrorMessage>(error, "SegmentErrorMessage");

    SegmentFileDataMessage data;
    data.success = 1;
    data.desc = make_data_desc();
    data.crc32 = 0x11223344u;
    data.data = std::string(256, 'x');
    expect_every_prefix_rejected<SegmentFileDataMessage>(data, "SegmentFileDataMessage");

    // empty containers are their count field on its own, and that count has to survive too
    expect_every_prefix_rejected<SegmentMessage>(SegmentMessage{}, "empty SegmentMessage");
    expect_every_prefix_rejected<AcquireSegmentFileMessage>(
        AcquireSegmentFileMessage{}, "empty AcquireSegmentFileMessage");

    // the body variant puts a 4 byte alternative index in front of whatever it holds, so a
    // body that lost bytes has to be refused in that index or inside the alternative -- in
    // neither case may the reader fall back to the first alternative
    MessageBody body = addresses;
    expect_every_prefix_rejected<MessageBody>(body, "MessageBody");
}

BOOST_AUTO_TEST_CASE(test_variant_rejects_unknown_alternative_index)
{
    // The index is the first thing unpack(variant) reads, and it is not allowed to
    // silently fall back to the first alternative: that is how a malformed message
    // used to turn into a "valid" HelloMessage. Byte content behind it is a complete,
    // empty body, so only the index can be at fault.
    const std::size_t alternative_count = std::variant_size_v<MessageBody>;
    // the count is the wire index space: an alternative added or removed without a thought
    // about old peers would silently renumber everything behind it
    BOOST_TEST_REQUIRE(alternative_count == 12u);
    const std::vector<std::uint32_t> bad_indexes {
        static_cast<std::uint32_t>(alternative_count),
        static_cast<std::uint32_t>(alternative_count) + 1u,
        std::numeric_limits<std::uint32_t>::max(),
    };
    for (std::uint32_t index : bad_indexes)
    {
        std::ostringstream os;
        pack(os, index);
        pack(os, HeartbeatMessage{});

        std::istringstream is(os.str());
        MessageBody body{};
        BOOST_TEST(!unpack(is, &body), "MessageBody index " << index << " was accepted");
    }

    // the transaction op variant is a separate variant with its own bound
    using op_type = Transaction::op_type;
    BOOST_TEST_REQUIRE(std::variant_size_v<op_type> == 2u);
    std::ostringstream os;
    pack(os, static_cast<std::uint32_t>(std::variant_size_v<op_type>));
    std::istringstream is(os.str());
    op_type op{};
    BOOST_TEST(!unpack(is, &op), "Transaction op index 2 was accepted");
}

// A declared length that is bigger than what the stream can deliver must be refused on
// both stream shapes, and refusing must not itself cost memory: this is the shape of a
// corrupt journal record or a lying peer, where the prefix says 4 GiB and nothing
// follows it. Before the bounds were put into unpack(), the string case resized to the
// claim and the vector case did too, so reaching this code with a corrupt length ended
// the process (a throw inside a coroutine is std::terminate) instead of failing parse.
BOOST_AUTO_TEST_CASE(test_declared_length_beyond_the_stream_is_rejected_without_allocating)
{
    // a high-water mark only grows, so a spike anywhere in this process would stay
    // visible in every later measurement: 8 MiB of slack is generous for a unit test and
    // far below the gigabytes an unbounded resize would cost
    constexpr std::size_t kHeadRoomKiB = 8 * 1024;

    const std::vector<std::uint32_t> lies {
        65536u,                                            // past a 4 KiB buffer refill
        std::numeric_limits<std::uint32_t>::max() - 3u,    // 4 GiB minus a bit
    };

    for (std::uint32_t claim : lies)
    {
        // ---- string ----------------------------------------------------------
        {
            std::ostringstream os;
            pack(os, claim);
            os << "only a handful of bytes";
            const std::string bytes = os.str();

            const std::size_t before = peak_rss_kib();

            std::istringstream is(bytes);
            std::string value("preset");
            BOOST_TEST(!unpack(is, &value), "string: claim " << claim << " accepted");

            ChunkedStream chunked(bytes);
            std::string chunked_value("preset");
            BOOST_TEST(!unpack(chunked.stream(), &chunked_value),
                "string over a buffered stream: claim " << claim << " accepted");

            const std::size_t after = peak_rss_kib();
            BOOST_CHECK_MESSAGE(after < before + kHeadRoomKiB,
                "string: claim " << claim << " cost " << (after - before)
                << " KiB of resident memory to reject");

            // unpack(string) builds into a local and swaps only on success, so a refused
            // field cannot hand back half a value -- unlike the containers, which fill
            // their target as they go and leave that to the caller to discard
            BOOST_CHECK_EQUAL(value, "preset");
            BOOST_CHECK_EQUAL(chunked_value, "preset");
        }

        // ---- vector ----------------------------------------------------------
        {
            std::ostringstream os;
            pack(os, claim);
            os << "aaaaaaaa";                              // a few bytes posing as elements
            const std::string bytes = os.str();

            const std::size_t before = peak_rss_kib();

            std::istringstream is(bytes);
            std::vector<std::uint32_t> numbers;
            BOOST_TEST(!unpack(is, &numbers), "vector: claim " << claim << " accepted");

            ChunkedStream chunked(bytes);
            std::vector<std::uint32_t> chunked_numbers;
            BOOST_TEST(!unpack(chunked.stream(), &chunked_numbers),
                "vector over a buffered stream: claim " << claim << " accepted");

            const std::size_t after = peak_rss_kib();
            BOOST_CHECK_MESSAGE(after < before + kHeadRoomKiB,
                "vector: claim " << claim << " cost " << (after - before)
                << " KiB of resident memory to reject");

            // a string element is what makes this case mean something for the chunked
            // path too: the element's own length field is the unbounded one
            std::vector<std::string> words;
            ChunkedStream word_stream(bytes);
            BOOST_TEST(!unpack(word_stream.stream(), &words),
                "vector<string>: claim " << claim << " accepted");
        }
    }
}

// A field larger than the buffered stream's 4 KiB refill has to decode exactly like it
// does from a string backed stream: same bytes, same consumption. This is the case that
// catches the chunked path asking for the wrong amount (misrejecting a legal field,
// over-consuming the stream, or writing past the end of the destination).
BOOST_AUTO_TEST_CASE(test_fields_bigger_than_the_chunk_size_decode_on_both_streams)
{
    const std::vector<std::size_t> sizes { 4095u, 4096u, 4097u, 16u * 1024u - 1u,
                                           16u * 1024u, 16u * 1024u + 1u, 20480u, 300000u };

    for (std::size_t size : sizes)
    {
        std::string big(size, '\0');
        for (std::size_t i = 0; i < size; ++i)
            big[i] = static_cast<char>('A' + (i % 26));

        BOOST_TEST_CONTEXT("string field of " << size << " bytes")
        {
            std::ostringstream os;
            pack(os, big);
            pack(os, static_cast<std::uint32_t>(0x11223344));   // what has to come next
            const std::string bytes = os.str();

            std::istringstream is(bytes);
            std::string from_string;
            std::uint32_t marker_after_string = 0;
            BOOST_REQUIRE(unpack(is, &from_string));
            BOOST_REQUIRE(unpack(is, &marker_after_string));
            BOOST_CHECK_EQUAL(from_string, big);
            BOOST_CHECK_EQUAL(marker_after_string, 0x11223344u);
            BOOST_CHECK_EQUAL(is.rdbuf()->in_avail(), 0);

            ChunkedStream chunked(bytes);
            std::string from_chunked;
            std::uint32_t marker_after_chunked = 0;
            BOOST_REQUIRE(unpack(chunked.stream(), &from_chunked));
            BOOST_REQUIRE(unpack(chunked.stream(), &marker_after_chunked));
            BOOST_CHECK_EQUAL(from_chunked, big);
            BOOST_CHECK_EQUAL(marker_after_chunked, 0x11223344u);
            // exactly the field and its prefix, no more: an over-read here is what used to
            // shift every following field
            BOOST_CHECK_EQUAL(chunked.remaining(), 0u);
        }

        // the same for a container: its element count is the other unbounded number in
        // the format, and elements are read one at a time from the same buffered stream
        BOOST_TEST_CONTEXT("vector<string> of " << size << " total bytes")
        {
            std::vector<std::string> expected;
            std::size_t produced = 0;
            while (produced < size)
            {
                const std::size_t piece = std::min<std::size_t>(size - produced, 5000) + 1;
                expected.push_back(std::string(piece, 'q'));
                produced += piece;
            }

            std::ostringstream os;
            pack(os, expected);
            pack(os, static_cast<std::uint32_t>(0x11223344));
            const std::string bytes = os.str();

            ChunkedStream chunked(bytes);
            std::vector<std::string> got;
            std::uint32_t marker = 0;
            BOOST_REQUIRE(unpack(chunked.stream(), &got));
            BOOST_REQUIRE(unpack(chunked.stream(), &marker));
            BOOST_CHECK_EQUAL(got.size(), expected.size());
            BOOST_CHECK(got == expected);
            BOOST_CHECK_EQUAL(marker, 0x11223344u);
            BOOST_CHECK_EQUAL(chunked.remaining(), 0u);
        }
    }
}

BOOST_AUTO_TEST_CASE(test_trailing_bytes_are_not_reported)
{
    // unpack consumes exactly what the format asks for and stays silent about the rest,
    // which is why framing has to be enforced one level up (MessageHeader.body_size in
    // p2p, body_length/sig_length in the journal). Pinned so nobody reads a bare
    // "return true" as "the whole buffer was valid".
    std::ostringstream os;
    pack(os, static_cast<std::uint32_t>(0x11223344));
    os << "junk";

    std::istringstream is(os.str());
    std::uint32_t value = 0;
    BOOST_REQUIRE(unpack(is, &value));
    BOOST_CHECK_EQUAL(value, 0x11223344u);
    BOOST_CHECK(is.good());
    BOOST_CHECK_EQUAL(is.rdbuf()->in_avail(), 4);
}

BOOST_AUTO_TEST_CASE(test_semantically_wrong_but_well_formed_input_is_accepted)
{
    // Wrong magic and wrong version: neither is unpack's problem, they decode as cleanly as
    // anything else. The callers that check them (JournalFile::open magic,
    // JournalFile::load block magic / tx_id / index, p2p network_id) are where that
    // validation lives.
    std::ostringstream os;
    MessageHeader header;
    header.magic = 0xDEADBEEF;
    header.send_time_in_ms = 1;
    header.body_size = 2;
    pack(os, header);

    std::istringstream is(os.str());
    MessageHeader out{};
    BOOST_REQUIRE(unpack(is, &out));
    BOOST_CHECK_EQUAL(out.magic, 0xDEADBEEFu);
    BOOST_CHECK_EQUAL(out.send_time_in_ms, 1ull);
    BOOST_CHECK_EQUAL(out.body_size, 2u);

}

// A variant index is part of the encoding and unpack does check it: a RaftOp whose index names
// no operation is rejected instead of decoding into an unnamed body.
BOOST_AUTO_TEST_CASE(test_raft_op_index_outside_the_variant_is_rejected)
{
    std::ostringstream os;
    // the uint32 the variant packer writes for its index, followed by the body an operation of
    // that shape would carry
    pack(os, static_cast<std::uint32_t>(200));
    pack(os, std::array<yyraft::encryption::pubkey_t, 2> {});

    std::istringstream is(os.str());
    RaftOp op {};
    BOOST_CHECK_MESSAGE(!unpack(is, &op), "a RaftOp index outside its variant decoded");
}

// The three operations have to survive a roundtrip with their keys intact, and come back as the
// same alternative they went in as.
BOOST_AUTO_TEST_CASE(test_raft_op_roundtrip_covers_every_operation)
{
    const std::array<yyraft::encryption::pubkey_t, 2> pair {
        yyraft::encryption::pubkey_t {0x11}, yyraft::encryption::pubkey_t {0x22}};

    const RaftOp add = roundtrip(RaftOp {AddWitness {pair}});
    BOOST_CHECK(std::holds_alternative<AddWitness>(add.op));
    BOOST_CHECK(std::get<AddWitness>(add.op).pubkeys == pair);

    const RaftOp remove = roundtrip(RaftOp {RemoveWitness {pair}});
    BOOST_CHECK(std::holds_alternative<RemoveWitness>(remove.op));
    BOOST_CHECK(std::get<RemoveWitness>(remove.op).pubkeys == pair);

    const yyraft::encryption::pubkey_t leader {0x33};
    const RaftOp elect = roundtrip(RaftOp {ElectLeader {leader}});
    BOOST_CHECK(std::holds_alternative<ElectLeader>(elect.op));
    BOOST_CHECK(std::get<ElectLeader>(elect.op).pubkey == leader);
}

BOOST_AUTO_TEST_CASE(test_zero_field_messages_accept_empty_input)
{
    // The counterpart of the truncation sweep: HeartbeatMessage and
    // AddressRequestMessage have no field at all, so an empty buffer is the *correct*
    // encoding and must not be reported as a failure.
    {
        // not "istringstream is(std::string())" -- that parses as a function declaration
        const std::string empty_input;
        std::istringstream is(empty_input);
        HeartbeatMessage heartbeat{};
        BOOST_REQUIRE(unpack(is, &heartbeat));
        BOOST_CHECK_EQUAL(is.rdbuf()->in_avail(), 0);
    }
    {
        const std::string empty_input;
        std::istringstream is(empty_input);
        AddressRequestMessage request{};
        BOOST_REQUIRE(unpack(is, &request));
        BOOST_CHECK_EQUAL(is.rdbuf()->in_avail(), 0);
    }
}

BOOST_AUTO_TEST_CASE(test_body_size_framing_is_the_callers_job)
{
    // A header that promises 100 body bytes with nothing behind it decodes fine: the
    // check has to be "did I get body_size bytes" on the read, not on unpack's return
    // value. This mirrors what p2p does with MAX_MSG_SIZE before allocating.
    MessageHeader header;
    header.body_size = 100;
    std::ostringstream os;
    pack(os, header);
    pack(os, HeartbeatMessage{});   // ... and delivers 0

    std::istringstream is(os.str());
    MessageHeader out{};
    BOOST_REQUIRE(unpack(is, &out));
    BOOST_CHECK_EQUAL(out.body_size, 100u);
    BOOST_CHECK_EQUAL(is.rdbuf()->in_avail(), 0);
    BOOST_CHECK(out.body_size > static_cast<std::uint32_t>(is.rdbuf()->in_avail()));
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// FileDesc
//
// One entry of a segment's file list. is_directory sits between the name and the
// checksum, so a reader that skips it shifts every field behind it: the layout case
// below pins the position, and the roundtrip pins that the flag itself survives.
// ============================================================================
BOOST_AUTO_TEST_SUITE(FileDescTests)

BOOST_AUTO_TEST_CASE(test_file_desc_roundtrip_keeps_is_directory)
{
    FileDesc file;
    file.file_name = "journal";
    file.is_directory = true;
    file.crc32 = 0xAABBCCDDu;
    file.file_size = 0;

    const auto result = roundtrip(file);
    BOOST_CHECK_EQUAL(result.file_name, file.file_name);
    BOOST_CHECK(result.is_directory);
    BOOST_CHECK_EQUAL(result.crc32, file.crc32);
    BOOST_CHECK_EQUAL(result.file_size, file.file_size);
}

BOOST_AUTO_TEST_CASE(test_file_desc_regular_file_is_not_reported_as_a_directory)
{
    FileDesc file;
    file.file_name = "journal_0";
    file.is_directory = false;
    file.crc32 = 0;
    file.file_size = 128;

    const auto result = roundtrip(file);
    BOOST_CHECK(!result.is_directory);
    BOOST_CHECK_EQUAL(result.file_size, 128u);
}

BOOST_AUTO_TEST_CASE(test_file_desc_layout_is_name_then_is_directory_then_crc32)
{
    FileDesc file;
    file.file_name = "ab";              // 4 byte length prefix + 2 bytes
    file.is_directory = true;
    file.crc32 = 0x11223344u;
    file.file_size = 0x0102030405060708ull;

    std::ostringstream os;
    pack(os, file);
    const std::string bytes = os.str();
    BOOST_REQUIRE_EQUAL(bytes.size(), 4u + 2u + 1u + 4u + 8u);
    BOOST_CHECK_EQUAL(bytes.substr(4, 2), "ab");
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[6]), 1);          // is_directory
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[7]), 0x11);       // crc32, big endian
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[8]), 0x22);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[9]), 0x33);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[10]), 0x44);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[11]), 0x01);      // file_size, big endian
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(bytes[18]), 0x08);
}

BOOST_AUTO_TEST_CASE(test_file_desc_flag_survives_inside_a_segment_message)
{
    // what a peer actually receives: a list mixing a directory with the files under it
    SegmentMessage meta;
    meta.index = 4;
    meta.files.push_back(make_file_desc());

    FileDesc regular;
    regular.file_name = "journal_0";
    regular.is_directory = false;
    regular.crc32 = 0;
    regular.file_size = 64;
    meta.files.push_back(regular);

    const auto result = roundtrip(meta);
    BOOST_REQUIRE_EQUAL(result.files.size(), 2u);
    BOOST_CHECK(result.files[0].is_directory);
    BOOST_CHECK(!result.files[1].is_directory);
    BOOST_CHECK_EQUAL(result.files[1].file_name, "journal_0");
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// SegmentErrorMessage
//
// The type field goes on the wire as one byte in front of the index: pack()
// widens the enum explicitly and unpack() narrows it back with a cast, so a
// change to the underlying type or to the field order has to fail here rather
// than be discovered as peers that disagree on what an error message means.
// ============================================================================
BOOST_AUTO_TEST_SUITE(SegmentErrorMessageTests)

namespace
{

SegmentErrorMessage make_segment_error(SegmentErrorMessage::ErrorType type)
{
    SegmentErrorMessage msg;
    msg.type = type;
    msg.index = 9;
    return msg;
}

void check_segment_error(const SegmentErrorMessage& actual, const SegmentErrorMessage& expected)
{
    BOOST_CHECK_EQUAL(static_cast<int>(actual.type), static_cast<int>(expected.type));
    BOOST_CHECK_EQUAL(actual.index, expected.index);
}

} // anonymous namespace

BOOST_AUTO_TEST_CASE(test_every_error_type_roundtrips)
{
    const SegmentErrorMessage::ErrorType types[] = {
        SegmentErrorMessage::INDEX_NOT_FOUND,
    };
    for (SegmentErrorMessage::ErrorType type : types)
    {
        const SegmentErrorMessage msg = make_segment_error(type);
        check_segment_error(roundtrip(msg), msg);
    }
}

BOOST_AUTO_TEST_CASE(test_error_type_is_one_byte_ahead_of_the_index)
{
    const SegmentErrorMessage msg = make_segment_error(SegmentErrorMessage::INDEX_NOT_FOUND);
    std::ostringstream os;
    pack(os, msg);
    const std::string bytes = os.str();

    // 1 type + 8 index, nothing else: the payload that used to follow the index is gone
    BOOST_REQUIRE_EQUAL(bytes.size(), 1u + 8u);
    BOOST_CHECK_EQUAL(static_cast<std::uint8_t>(bytes[0]), 0);   // INDEX_NOT_FOUND

    // the index is big-endian right behind the type byte
    std::uint64_t index = 0;
    for (std::size_t i = 1; i < bytes.size(); ++i)
    {
        index = (index << 8) | static_cast<std::uint8_t>(bytes[i]);
    }
    BOOST_CHECK_EQUAL(index, msg.index);
}

// unpack() only asks "were the bytes there": a value outside the enum is carried through
// unchanged, and the caller decides whether it means anything
BOOST_AUTO_TEST_CASE(test_unknown_error_type_survives_the_roundtrip)
{
    SegmentErrorMessage msg = make_segment_error(SegmentErrorMessage::INDEX_NOT_FOUND);
    msg.type = static_cast<SegmentErrorMessage::ErrorType>(0x7f);
    check_segment_error(roundtrip(msg), msg);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// BufferWriter: the sink tool::get_tx_id packs a transaction into
// ============================================================================
BOOST_AUTO_TEST_SUITE(BufferWriterTests)

// the bytes must be exactly what packing into an ordinary stream produces, otherwise a
// digest taken over the buffer would not be the id the rest of the system keys on
BOOST_AUTO_TEST_CASE(test_buffer_writer_packs_the_same_bytes)
{
    UserOp user;
    user.nonce = 0x12345678;
    user.expire_index = 0x0102030405060708ull;
    user.encoded = std::string(64, 'y');

    Transaction tx;
    tx.index = 0x1122334455667788ull;
    tx.operations.push_back(user);
    tx.operations.push_back(RaftOp {ElectLeader {yyraft::encryption::pubkey_t {0x33}}});

    std::ostringstream oss;
    pack(oss, tx);

    char buf[64 * 1024];
    BufferWriter sink(buf, sizeof(buf));
    std::ostream out(&sink);
    pack(out, tx);

    BOOST_CHECK(out.good());
    BOOST_CHECK_GT(sink.size(), 0u);
    BOOST_CHECK_EQUAL(sink.size(), static_cast<std::size_t>(oss.tellp()));
    BOOST_CHECK_EQUAL(std::string(buf, sink.size()), oss.str());

    // and the packed form still round-trips, so nothing about the sink changed the format
    std::istringstream in(oss.str());
    Transaction back;
    BOOST_CHECK(unpack(in, &back));
    BOOST_CHECK_EQUAL(back.index, tx.index);
    BOOST_CHECK_EQUAL(back.operations.size(), tx.operations.size());
}

// a buffer that is too small fails the stream rather than writing past its end. this is
// what makes get_tx_id's fallback reachable instead of hashing a truncated prefix
BOOST_AUTO_TEST_CASE(test_buffer_writer_refuses_to_grow_the_buffer)
{
    UserOp user;
    user.nonce = 1;
    user.expire_index = 2;
    user.encoded = std::string(4096, 'z');

    Transaction tx;
    tx.index = 3;
    tx.operations.push_back(user);

    char buf[16];
    BufferWriter sink(buf, sizeof(buf));
    std::ostream out(&sink);
    pack(out, tx);

    BOOST_CHECK(!out.good());
    BOOST_CHECK_LE(sink.size(), sizeof(buf));
}

BOOST_AUTO_TEST_SUITE_END()
