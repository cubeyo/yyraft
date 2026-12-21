#pragma once

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <istream>
#include <limits>
#include <map>
#include <ostream>
#include <iostream>
#include <set>
#include <string>
#include <streambuf>
#include <tuple>
#include <unordered_set>
#include <variant>
#include <vector>
#include <optional>
#include "encryption.h"

namespace yyraft
{


namespace message
{

// Forward declarations of message types
struct MessageHeader;
struct HelloMessage;
struct HeartbeatMessage;
// this is send before disconnect, to tell some reason
struct DisconnectMessage;
struct AddressRequestMessage;
struct PeerAddress;
struct AddressMessage;
struct RaftOp;
struct UserOp;

// Forward declarations of pack/unpack functions for message types
inline void pack(std::ostream& os, const MessageHeader& value);
[[nodiscard]] inline bool unpack(std::istream& is, MessageHeader* value);

inline void pack(std::ostream& os, const HelloMessage& value);
[[nodiscard]] inline bool unpack(std::istream& is, HelloMessage* value);

inline void pack(std::ostream& os, const AddressRequestMessage& value);
[[nodiscard]] inline bool unpack(std::istream& is, AddressRequestMessage* value);

inline void pack(std::ostream& os, const PeerAddress& value);
[[nodiscard]] inline bool unpack(std::istream& is, PeerAddress* value);

inline void pack(std::ostream& os, const AddressMessage& value);
[[nodiscard]] inline bool unpack(std::istream& is, AddressMessage* value);

inline void pack(std::ostream& os, const RaftOp& value);
[[nodiscard]] inline bool unpack(std::istream& is, RaftOp* value);

inline void pack(std::ostream& os, const UserOp& value);
[[nodiscard]] inline bool unpack(std::istream& is, UserOp* value);

// base types
inline void pack(std::ostream& os, std::uint8_t value)
{
    os.write(reinterpret_cast<char*>(&value), 1);
}

[[nodiscard]] inline bool unpack(std::istream& is, std::uint8_t* value)
{
    is.read(reinterpret_cast<char*>(value), 1);
    return is.good();
}

inline void pack(std::ostream& os, bool value)
{
    pack(os, static_cast<uint8_t>(value ? 1 : 0));
}

[[nodiscard]] inline bool unpack(std::istream& is, bool* value)
{
    std::uint8_t v;
    if (!unpack(is, &v))
        return false;
    *value = v != 0;
    return true;
}

inline void pack(std::ostream& os, std::uint16_t value)
{
    std::uint8_t d[2];
    d[0] = (value >> 8) & 0xFF;
    d[1] = value & 0xFF;
    os.write(reinterpret_cast<char*>(d), 2);
}

[[nodiscard]] inline bool unpack(std::istream& is, std::uint16_t* value)
{
    std::uint8_t d[2];
    is.read(reinterpret_cast<char*>(d), 2);
    if (!is.good())
        return false;
    *value = (static_cast<std::uint16_t>(d[0]) << 8) | (static_cast<std::uint16_t>(d[1]));
    return true;
}

inline void pack(std::ostream &os, std::uint32_t value)
{
    std::uint8_t d[4];
    d[0] = (value >> 24) & 0xFF;
    d[1] = (value >> 16) & 0xFF;
    d[2] = (value >> 8) & 0xFF;
    d[3] = value & 0xFF;
    os.write(reinterpret_cast<char*>(d), 4);
}

[[nodiscard]] inline bool unpack(std::istream &is, std::uint32_t* value)
{
    std::uint8_t d[4];
    is.read(reinterpret_cast<char*>(d), 4);
    if (!is.good())
        return false;
    *value = (static_cast<std::uint32_t>(d[0]) << 24) |
             (static_cast<std::uint32_t>(d[1]) << 16) |
             (static_cast<std::uint32_t>(d[2]) << 8) |
             (static_cast<std::uint32_t>(d[3]));
    return true;
}

inline void pack(std::ostream& os, std::uint64_t value)
{
    std::uint8_t d[8];
    d[0] = (value >> 56) & 0xFF;
    d[1] = (value >> 48) & 0xFF;
    d[2] = (value >> 40) & 0xFF;
    d[3] = (value >> 32) & 0xFF;
    d[4] = (value >> 24) & 0xFF;
    d[5] = (value >> 16) & 0xFF;
    d[6] = (value >> 8) & 0xFF;
    d[7] = value & 0xFF;
    os.write(reinterpret_cast<char*>(d), 8);
}

[[nodiscard]] inline bool unpack(std::istream& is, std::uint64_t* value)
{
    std::uint8_t d[8];
    is.read(reinterpret_cast<char*>(d), 8);
    if (!is.good())
        return false;
    *value = (static_cast<std::uint64_t>(d[0]) << 56) |
             (static_cast<std::uint64_t>(d[1]) << 48) |
             (static_cast<std::uint64_t>(d[2]) << 40) |
             (static_cast<std::uint64_t>(d[3]) << 32) |
             (static_cast<std::uint64_t>(d[4]) << 24) |
             (static_cast<std::uint64_t>(d[5]) << 16) |
             (static_cast<std::uint64_t>(d[6]) << 8) |
             (static_cast<std::uint64_t>(d[7]));
    return true;
}

inline void pack(std::ostream& os, const std::string& value)
{
    assert(value.size() <= std::numeric_limits<std::uint32_t>::max());
    pack(os, static_cast<std::uint32_t>(value.size()));
    os.write(value.data(), value.size());
}

[[nodiscard]] inline bool unpack(std::istream& is, std::string* value)
{
    std::uint32_t size;
    if (!unpack(is, &size))
        return false;

    std::string ret;
    if (is.rdbuf()->in_avail() >= size)
    {
        // for stringstream backed istream, we can get how many bytes in
        // remaining stream
        ret.resize(size);
        is.read(ret.data(), size);
        if (is.good())
        {
            value->swap(ret);
            return true;
        }
        return false;
    }

    constexpr std::size_t alloc_step = 1024 * 16;

    while (ret.size() < size)
    {
        const std::size_t have = ret.size();
        const std::size_t want = std::min<std::size_t>(size - have, alloc_step);
        ret.resize(have + want);
        is.read(ret.data() + have, static_cast<std::streamsize>(want));
        if (!is.good())
            return false;
    }

    value->swap(ret);
    return true;
}

template<typename T, std::size_t N>
inline void pack(std::ostream& os, const std::array<T, N>& value)
{
    for (const auto& item : value)
    {
        pack(os, item);
    }
}

template<typename T, std::size_t N>
[[nodiscard]] inline bool unpack(std::istream& is, std::array<T, N>* value)
{
    for (std::size_t i = 0; i < N; ++i)
    {
        if (!unpack(is, &(*value)[i]))
            return false;
    }
    return true;
}

template<typename T>
inline void pack(std::ostream& os, const std::vector<T>& value)
{
    assert(value.size() <= std::numeric_limits<std::uint32_t>::max());
    pack(os, static_cast<std::uint32_t>(value.size()));
    for (const auto& item : value)
    {
        pack(os, item);
    }
}

template<typename T>
[[nodiscard]] inline bool unpack(std::istream& is, std::vector<T>* value)
{
    std::uint32_t size;
    if (!unpack(is, &size))
        return false;

    // avoid memory exhaustion by corrupted data
    std::uint32_t pre_alloc_size = std::min<std::uint32_t>(size, 1024);
    std::vector<T> ret;
    ret.resize(pre_alloc_size);
    for (std::uint32_t i = 0; i < size; ++i)
    {
        if (i >= pre_alloc_size)
        {
            T item;
            if (!unpack(is, &item))
                return false;
            ret.push_back(std::move(item));
        }
        else
        {
            if (!unpack(is, &ret.at(i)))
                return false;
        }
    }
    value->swap(ret);
    return true;
}

template<typename T, typename Cmp>
inline void pack(std::ostream& os, const std::set<T, Cmp>& value)
{
    assert(value.size() <= std::numeric_limits<std::uint32_t>::max());
    pack(os, static_cast<std::uint32_t>(value.size()));
    for (const auto& item : value)
    {
        pack(os, item);
    }
}

template<typename T, typename Cmp>
[[nodiscard]] inline bool unpack(std::istream& is, std::set<T, Cmp>* value)
{
    std::uint32_t size;
    if (!unpack(is, &size))
        return false;

    value->clear();
    for (std::uint32_t i = 0; i < size; ++i)
    {
        T item;
        if (!unpack(is, &item))
            return false;
        value->insert(std::move(item));
    }
    return true;
}

template<typename Key, typename Value, typename Cmp>
inline void pack(std::ostream& os, const std::map<Key, Value, Cmp>& data)
{
    pack(os, static_cast<std::uint32_t>(data.size()));
    for (const auto& [key, value] : data)
    {
        pack(os, key);
        pack(os, value);
    }
}

template<typename Key, typename Value, typename Cmp>
[[nodiscard]] inline bool unpack(std::istream& is, std::map<Key, Value, Cmp>* value)
{
    std::uint32_t size;
    if (!unpack(is, &size))
        return false;
    value->clear();
    for (std::uint32_t i = 0; i < size; ++i)
    {
        Key key;
        Value v;
        if (!(unpack(is, &key) && unpack(is, &v)))
            return false;
        (*value)[key] = std::move(v);
    }
    return true;
}

template<typename... Types>
inline void pack(std::ostream& os, const std::variant<Types...>& val)
{
    assert(val.index() <= std::numeric_limits<std::uint32_t>::max());
    pack(os,static_cast<std::uint32_t>(val.index()));
    std::visit([&os](auto&& item) { pack(os, item); }, val);
}

template<typename... Types, std::size_t... Indices>
bool unpack_variant_by_index(
    std::istream& is,
    std::variant<Types...>* res,
    std::uint32_t index, std::index_sequence<Indices...>)
{
    bool matched = ([&](){
        if (index == Indices) {
            using Type = std::tuple_element_t<Indices, std::tuple<Types...>>;
            Type value;
            if (!unpack(is, &value))
                return false;
            *res = std::move(value);
            return true;
        }
        return false;
    }() || ...);
    return matched;
}

template<typename... Types>
[[nodiscard]] bool unpack(std::istream& is,std::variant<Types...>* val)
{
    std::uint32_t index = 0;
    if (!unpack(is, &index))
        return false;
    return unpack_variant_by_index(is, val, index, std::index_sequence_for<Types...>{});
}

template<typename Type>
inline void pack(std::ostream& os, const std::optional<Type>& val)
{
    if (val.has_value())
    {
        pack(os, true);
        pack(os, *val);
    }
    else
    {
        pack(os, false);
    }
}

template<typename Type>
[[nodiscard]] inline bool unpack(std::istream& is, std::optional<Type>* val)
{
    bool has_value;
    if (!unpack(is, &has_value))
        return false;
    if (has_value)
    {
        Type value;
        if (!unpack(is, &value))
            return false;
        *val = std::move(value);
    }
    else
    {
        *val = std::nullopt;
    }
    return true;
}

using NodeId = encryption::sha256_t; // NodeId = sha256(pubkey)
constexpr std::uint32_t MSG_MAGIC = 0x5a686f75;
constexpr std::size_t MAX_MSG_SIZE = 1024 * 1024;
constexpr std::size_t MESSAGE_HEADER_SIZE =
    sizeof(std::uint32_t) +   // magic
    sizeof(std::uint64_t) +   // send_time_in_ms
    sizeof(std::uint32_t);    // body_size
constexpr std::size_t SIGNATURE_SIZE = sizeof(encryption::signature_t);
constexpr std::size_t MAX_TRANSACTION_SIZE = 16 * 1024;

/// \brief a streambuf that appends into a fixed buffer owned by the caller
/// Everything in this header packs through std::ostream, and the stock stringbuf
/// owns the buffer it grows: getting at the bytes either copies them out
/// (str() const&) or takes the allocation away from the stream (std::move(str) &&),
/// so neither lets a hot caller keep its buffer between calls. This sink lets a
/// caller pack onto its own storage and hash a view over it. Appending only: a
/// write that does not fit is refused and sets badbit on the stream, which the
/// caller has to check before trusting size().
class BufferWriter final : public std::streambuf
{
public:
    BufferWriter(char* data, std::size_t capacity)
    {
        setp(data, data + capacity);
    }

    /// \brief how many bytes landed in the buffer, valid whatever the stream's state
    std::size_t size() const noexcept
    {
        return static_cast<std::size_t>(pptr() - pbase());
    }

protected:
    // the put area is the whole buffer, so being asked for room means it is full.
    // returning eof is what makes the ostream fail instead of running past the end.
    int overflow(int c) override
    {
        if (traits_type::eq_int_type(c, traits_type::eof()))
            return 0;
        return traits_type::eof();
    }
};
/**
 * Message layout
+---------------------------+
|       MessageHeader       |
|  +---------------------+  |
|  | magic (4 bytes)     |  |
|  | send_time (8 bytes) |  |
|  | body_size (4 bytes) |  |
|  +---------------------+  |
+---------------------------+
|        MessageBody        |
|  size = by body_size      |
|  (variable size)          |
+---------------------------+
|       Signature           |
|      (65 bytes)           |
+---------------------------+

 */
struct MessageHeader
{
    std::uint32_t magic = MSG_MAGIC;
    std::uint64_t send_time_in_ms = 0;
    std::uint32_t body_size = 0;
};

// body definitions
struct HelloMessage
{
    std::string network_id;
    NodeId from;
    std::string ip; // my service ip and port
    std::uint16_t port;
};

struct HeartbeatMessage
{
};

struct DisconnectMessage
{
    enum DisconnectReason : std::uint8_t {
        NONE = 0,
        NETWORK_ID_MISMATCH,
        CONNECTION_DUPLICATE,
        MESSAGE_INVALID,
        TOO_MANY_CONNECTIONS,
        NORMAL_SHUTDOWN
    } reason;
};

struct AddressRequestMessage
{
};

struct PeerAddress
{
    std::string ip;
    std::uint16_t port;

    PeerAddress() = default;
    PeerAddress(std::string ip, uint16_t port)
        : ip(std::move(ip)), port(port)
        {
        }
};

struct AddressMessage
{
    std::vector<PeerAddress> addresses;
};

struct AddWitness
{
    std::array<encryption::pubkey_t, 2> pubkeys;
};

struct RemoveWitness
{
    std::array<encryption::pubkey_t, 2> pubkeys;
};

struct ElectLeader
{
    encryption::pubkey_t pubkey;
};

// raft related messages
struct RaftOp
{
    std::variant<AddWitness, RemoveWitness, ElectLeader> op;
};

struct UserOp
{
    std::uint32_t nonce;
    std::uint64_t expire_index;
    std::string encoded;
};

using TransactionIdType = encryption::sha256_t;

struct TxInfo
{
    std::uint64_t index;
    // tx_id is the sha256 of transaction payload (with empty signature vector)
    TransactionIdType tx_id;

    bool operator == (const TxInfo& other) const
    {
        return index == other.index && tx_id == other.tx_id;
    }
};

struct TxInfoCmp
{
    bool operator()(const TxInfo& a, const TxInfo& b) const
    {
        if (a.index == b.index) return a.tx_id < b.tx_id;
        return a.index < b.index;
    }
};

struct HashTxInfo
{
    std::size_t operator()(const TxInfo& tx_info) const
    {
        return tx_info.index;
    }
};

using TxInfoSet = std::set<TxInfo, TxInfoCmp>;
using TxInfoHashSet = std::unordered_set<TxInfo, HashTxInfo>;
using SigSet = std::set<encryption::signature_t>;
// signatures of one transaction, each with the peers known to hold it. the set travels with the
// signature so that a receiver does not feed it back to a peer that got it from somebody else
using SigSeenMap = std::map<encryption::signature_t, std::set<NodeId>>;
using TxSigMap = std::map<message::TxInfo, SigSeenMap, message::TxInfoCmp>;

// transaction message contains a full transaction payload with some (maybe zero)
// signatures for this transaction
struct Transaction
{
    std::uint64_t index;
    using op_type = std::variant<RaftOp, UserOp>;
    std::vector<op_type> operations;
};

struct LeaderHeartbeat
{
    std::uint64_t index = 0;
    std::uint64_t timestamp = 0;
    std::uint64_t random = 0;
    // signature = sign_digest(sha256(pack(index) || pack(timestamp) || pack(random)))
    encryption::signature_t signature {};

    bool empty() const
    {
        return signature == encryption::signature_t();
    }

    bool operator== (const LeaderHeartbeat& other) const
    {
        return index == other.index && timestamp == other.timestamp &&
                random == other.random && signature == other.signature;
    }

    bool operator < (const LeaderHeartbeat& other) const
    {
        if (index != other.index) return index < other.index;
        if (timestamp != other.timestamp) return timestamp < other.timestamp;
        return random < other.random;
    }
};

// pack everything into one message
struct RaftMessage
{
    constexpr static std::uint64_t kInvalidIndex = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t smallest_segment_index = kInvalidIndex;
    std::uint64_t largest_segment_index = kInvalidIndex;
    std::uint64_t applied_index = kInvalidIndex;
    std::set<uint64_t> transactions_to_fetch;
    TxInfoSet transactions_to_advertise;
    std::optional<LeaderHeartbeat> leader_heartbeat;
};

struct TransactionWithSigs
{
    std::optional<Transaction> transaction;
    // passing signatures with nodes who already known this signature, to avoid re-feed signature
    SigSeenMap signatures;
};

struct TransactionMessage
{
    std::map<TxInfo, TransactionWithSigs, TxInfoCmp> transactions;
};

struct AcquireSegmentMessage
{
    std::uint64_t index;
};

struct FileDesc
{
    std::string file_name;
    bool is_directory;
    uint32_t crc32;
    std::uint64_t file_size;
};

struct SegmentMessage
{
    std::uint64_t index;
    std::vector<FileDesc> files;
};

struct SegmentFileDataDesc
{
    std::uint64_t index; // which segment index this file belongs to
    std::string file_name;
    std::uint64_t offset;
    std::uint64_t length;
};

struct SegmentFileDataDescCmp
{
    bool operator()(const SegmentFileDataDesc& a, const SegmentFileDataDesc& b) const
    {
        if (a.index != b.index) return a.index < b.index;
        if (a.file_name != b.file_name) return a.file_name < b.file_name;
        if (a.offset != b.offset) return a.offset < b.offset;
        return a.length < b.length;
    }
};

struct AcquireSegmentFileMessage
{
    std::vector<SegmentFileDataDesc> desc;
};

struct SegmentFileDataMessage
{
    uint32_t success;
    SegmentFileDataDesc desc;
    std::uint32_t crc32;
    std::string data;
};

struct SegmentErrorMessage
{
    enum ErrorType : std::uint8_t {
        INDEX_NOT_FOUND
    } type;
    std::uint64_t index;
};

using MessageBody = std::variant<
    HelloMessage,
    HeartbeatMessage,
    DisconnectMessage,
    AddressRequestMessage,
    AddressMessage,
    RaftMessage,
    TransactionMessage,
    AcquireSegmentMessage,
    SegmentMessage,
    AcquireSegmentFileMessage,
    SegmentFileDataMessage,
    SegmentErrorMessage
>;

struct Message
{
    struct MessageHeader header;
    MessageBody body;
};

// complex types
inline void pack(std::ostream& os, const message::MessageHeader& value)
{
    pack(os, value.magic);
    pack(os, value.body_size);
    pack(os, value.send_time_in_ms);
}

[[nodiscard]] inline bool unpack(std::istream& is, message::MessageHeader* value)
{
    bool good = unpack(is, &value->magic) &&
        unpack(is, &value->body_size) &&
        unpack(is, &value->send_time_in_ms);
    return good;
}

inline void pack(std::ostream& os, const message::HelloMessage& value)
{
    pack(os, value.network_id);
    pack(os, value.from);
    pack(os, value.ip);
    pack(os, value.port);
}

[[nodiscard]] inline bool unpack(std::istream& is, message::HelloMessage* value)
{
    bool good = unpack(is, &value->network_id) &&
        unpack(is, &value->from) &&
        unpack(is, &value->ip) &&
        unpack(is, &value->port);
    return good;
}

inline void pack(std::ostream&, const message::HeartbeatMessage&)
{
}

[[nodiscard]] inline bool unpack(std::istream&, message::HeartbeatMessage*)
{
    return true;
}

inline void pack(std::ostream& os, const message::DisconnectMessage& value)
{
    pack(os, static_cast<std::uint8_t>(value.reason));
}

[[nodiscard]] inline bool unpack(std::istream& is, message::DisconnectMessage* value)
{
    std::uint8_t reason;
    if (!unpack(is, &reason))
        return false;
    value->reason = static_cast<decltype(value->reason)>(reason);
    return true;
}

inline void pack(std::ostream&, const message::AddressRequestMessage&)
{
}

[[nodiscard]] inline bool unpack(std::istream&, message::AddressRequestMessage*)
{
    return true;
}

inline void pack(std::ostream& os, const message::PeerAddress& value)
{
    pack(os, value.ip);
    pack(os, value.port);
}

[[nodiscard]] inline bool unpack(std::istream& is, message::PeerAddress* value)
{
    return  unpack(is, &value->ip) &&
            unpack(is, &value->port);
}

inline void pack(std::ostream& os, const message::AddressMessage& value)
{
    pack(os, value.addresses);
}

[[nodiscard]] inline bool unpack(std::istream& is, message::AddressMessage* value)
{
    return unpack(is, &value->addresses);
}

// raft related messages
inline void pack(std::ostream& os, const AddWitness& op)
{
    pack(os, op.pubkeys);
}

[[nodiscard]] inline bool unpack(std::istream& is, AddWitness* op)
{
    return unpack(is, &op->pubkeys);
}

inline void pack(std::ostream& os, const RemoveWitness& op)
{
    pack(os, op.pubkeys);
}

[[nodiscard]] inline bool unpack(std::istream& is, RemoveWitness* op)
{
    return unpack(is, &op->pubkeys);
}

inline void pack(std::ostream& os, const ElectLeader& op)
{
    pack(os, op.pubkey);
}

[[nodiscard]] inline bool unpack(std::istream& is, ElectLeader* op)
{
    return unpack(is, &op->pubkey);
}

// the operation is a variant: its index says which one of the three bodies follows
inline void pack(std::ostream& os, const RaftOp& op)
{
    pack(os, op.op);
}

[[nodiscard]] inline bool unpack(std::istream& is, RaftOp* op)
{
    return unpack(is, &op->op);
}

inline void pack(std::ostream& os, const UserOp& op)
{
    pack(os, op.nonce);
    pack(os, op.expire_index);
    pack(os, op.encoded);
}

[[nodiscard]] inline bool unpack(std::istream& is, UserOp* op)
{
    return  unpack(is, &op->nonce) &&
            unpack(is, &op->expire_index) &&
            unpack(is, &op->encoded);
}

inline void pack(std::ostream& os, const TxInfo& msg)
{
    pack(os, msg.index);
    pack(os, msg.tx_id);
}
[[nodiscard]] inline bool unpack(std::istream& is, TxInfo* msg)
{
    return unpack(is, &msg->index) &&
           unpack(is, &msg->tx_id);
}

inline void pack(std::ostream& os, const Transaction& msg)
{
    pack(os, msg.index);
    pack(os, msg.operations);
}

[[nodiscard]] inline bool unpack(std::istream& is, Transaction* msg)
{
    return unpack(is, &msg->index) &&
           unpack(is, &msg->operations);
}

inline void pack(std::ostream& os, const LeaderHeartbeat& msg)
{
    pack(os, msg.index);
    pack(os, msg.timestamp);
    pack(os, msg.random);
    pack(os, msg.signature);
}

[[nodiscard]] inline bool unpack(std::istream& is, LeaderHeartbeat* msg)
{
    return unpack(is, &msg->index) &&
           unpack(is, &msg->timestamp) &&
           unpack(is, &msg->random) &&
           unpack(is, &msg->signature);
}

inline void pack(std::ostream& os, const TransactionWithSigs& msg)
{
    pack(os, msg.transaction);
    pack(os, msg.signatures);
}

[[nodiscard]] inline bool unpack(std::istream& is, TransactionWithSigs* msg)
{
    return unpack(is, &msg->transaction) &&
           unpack(is, &msg->signatures);
}

inline void pack(std::ostream& os, const TransactionMessage& msg)
{
    pack(os, msg.transactions);
}

[[nodiscard]] inline bool unpack(std::istream& is, TransactionMessage* msg)
{
    return unpack(is, &msg->transactions);
}

inline void pack(std::ostream& os, const RaftMessage& msg)
{
    pack(os, msg.smallest_segment_index);
    pack(os, msg.largest_segment_index);
    pack(os, msg.applied_index);
    pack(os, msg.transactions_to_fetch);
    pack(os, msg.transactions_to_advertise);
    pack(os, msg.leader_heartbeat);
}

[[nodiscard]] inline bool unpack(std::istream& is, RaftMessage* msg)
{
    return unpack(is, &msg->smallest_segment_index) &&
           unpack(is, &msg->largest_segment_index) &&
           unpack(is, &msg->applied_index) &&
           unpack(is, &msg->transactions_to_fetch) &&
           unpack(is, &msg->transactions_to_advertise) &&
           unpack(is, &msg->leader_heartbeat);
}

inline void pack(std::ostream& os, const FileDesc& desc)
{
    pack(os, desc.file_name);
    pack(os, desc.is_directory);
    pack(os, desc.crc32);
    pack(os, desc.file_size);
}

[[nodiscard]] inline bool unpack(std::istream& is, FileDesc* desc)
{
    return unpack(is, &desc->file_name) &&
           unpack(is, &desc->is_directory) &&
           unpack(is, &desc->crc32) &&
           unpack(is, &desc->file_size);
}

inline void pack(std::ostream& os, const SegmentFileDataDesc& msg)
{
    pack(os, msg.index);
    pack(os, msg.file_name);
    pack(os, msg.offset);
    pack(os, msg.length);
}

[[nodiscard]] inline bool unpack(std::istream& is, SegmentFileDataDesc* msg)
{
    return unpack(is, &msg->index) &&
           unpack(is, &msg->file_name) &&
           unpack(is, &msg->offset) &&
           unpack(is, &msg->length);
}

inline void pack(std::ostream& os, const AcquireSegmentMessage& msg)
{
    pack(os, msg.index);
}

[[nodiscard]] inline bool unpack(std::istream& is, AcquireSegmentMessage* msg)
{
    return unpack(is, &msg->index);
}

inline void pack(std::ostream& os, const AcquireSegmentFileMessage& msg)
{
    pack(os, msg.desc);
}

[[nodiscard]] inline bool unpack(std::istream& is, AcquireSegmentFileMessage* msg)
{
    return unpack(is, &msg->desc);
}

inline void pack(std::ostream& os, const SegmentFileDataMessage& msg)
{
    pack(os, msg.success);
    pack(os, msg.desc);
    pack(os, msg.crc32);
    pack(os, msg.data);
}

[[nodiscard]] inline bool unpack(std::istream& is, SegmentFileDataMessage* msg)
{
    return unpack(is, &msg->success) &&
            unpack(is, &msg->desc) &&
            unpack(is, &msg->crc32) &&
            unpack(is, &msg->data);
}

inline void pack(std::ostream& os, const SegmentErrorMessage& msg)
{
    pack(os, static_cast<std::uint8_t>(msg.type));
    pack(os, msg.index);
}

[[nodiscard]] inline bool unpack(std::istream& is, SegmentErrorMessage* msg)
{
    std::uint8_t type = 0;
    if (!unpack(is, &type) || !unpack(is, &msg->index))
        return false;
    msg->type = static_cast<SegmentErrorMessage::ErrorType>(type);
    return true;
}

inline void pack(std::ostream& os, const SegmentMessage& msg)
{
    pack(os, msg.index);
    pack(os, msg.files);
}

[[nodiscard]] inline bool unpack(std::istream& is, SegmentMessage* msg)
{
    return unpack(is, &msg->index) &&
           unpack(is, &msg->files);
}

class CountingStreamBuf final : public std::streambuf
{
public:
    std::size_t size() const
    {
        return _size;
    }

protected:
    std::streamsize xsputn(const char*, std::streamsize count) override
    {
        _size += static_cast<std::size_t>(count);
        return count;
    }

    int overflow(int ch) override
    {
        if (ch != traits_type::eof())
            ++_size;
        return ch;
    }

private:
    std::size_t _size = 0;
};

template<typename T>
std::size_t packed_size(const T& value)
{
    CountingStreamBuf buf;
    std::ostream os(&buf);
    pack(os, value);
    return buf.size();
}

} // namespace message

} // namespace yyraft
