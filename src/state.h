#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>
#include "message.h"
#include "encryption.h"
#include "include/yyraft.h"
#include "yyasio.h"

// defines internal state machine of raft group
namespace yyraft
{

namespace raft
{

/// \brief what the state machine reports to the status endpoint
/// Holds scalar fields and other status structs only: a report is a copy taken while the state stands
/// still, so it stays valid after the state machine has moved on
struct StateMachineStatus
{
    /// whether the state has been set up: everything below means nothing until it has
    bool initialized = false;

    /// the index of the last applied transaction
    std::uint64_t index = 0;

    /// the leader this state machine believes in, hexlified
    std::string leader;

    /// every witness, hexlified
    std::vector<std::string> witnesses;

    /// how many indices still carry nonces, one entry per index
    std::size_t nonces = 0;
};

class State
{
public:
    explicit State(UserNode* user_node)
        : _user_node(user_node)
    {}

    State(const State&) = delete;
    State& operator=(const State&) = delete;
    State(State&&) = default;
    State& operator=(State&&) = default;

    /// \brief apply a transaction to state machine
    ///        the caller must ensure tx.index == _index + 1
    ///        a user operation lands on the user machine on a worker thread, so this is a coroutine
    ///        and the caller hands in the scheduler that runs it; a fatal user apply aborts the
    ///        process through LOG_FATAL rather than letting a committed transaction be skipped.
    ///        rejected_nonces, when given, receives the nonces of operations the user machine
    ///        refused non-fatally (ApplyStatus::Rejected); those transactions still land.
    yyasio::Task<bool> apply(const message::Transaction& tx, yyasio::Scheduler* scheduler,
        std::set<std::uint32_t>* rejected_nonces = nullptr);

    std::uint64_t index() const { assert (is_initialized()); return _index; }

    /// \brief the user state machine this state applies to. a snapshot of the raft state is only
    ///        complete together with a snapshot of the user state, which is taken through it
    UserNode* user_node() const { return _user_node; }

    encryption::pubkey_t leader() const { assert (is_initialized()); return _leader; }

    const std::set<encryption::pubkey_t>* get_witnesses() const { assert (is_initialized()); return &_witnesses; }

    size_t quorum() const { assert (is_initialized()); return (_witnesses.size() / 2) + 1; }

    /// \brief fill <status> with what this state machine reports (see StateMachineStatus)
    void dump_status(StateMachineStatus* status) const;

    std::string pack() const
    {
        std::ostringstream os;
        message::pack(os, _index);
        message::pack(os, _leader);
        message::pack(os, _witnesses);
        message::pack(os, _nonces);
        return os.str();
    }

    bool unpack(const std::string& data)
    {
        assert (!is_initialized() && "can not override state which is already initialized");
        std::istringstream is(data);
        bool unpack_ok = message::unpack(is, &_index) &&
            message::unpack(is, &_leader) &&
            message::unpack(is, &_witnesses) &&
            message::unpack(is, &_nonces);
        if (!unpack_ok)
            return false;
        if (_witnesses.size() % 2 == 0)
        {
            return false;
        }
        if (!_witnesses.contains(_leader))
        {
            return false;
        }
        for (const auto& [key, value] : _nonces)
        {
            _pending_nonces.insert(value.begin(), value.end());
        }
        return true;
    }

    bool is_initialized() const
    {
        return _leader != encryption::pubkey_t {};
    }

    void reset()
    {
        _leader = encryption::pubkey_t {};
        _witnesses.clear();
        _index = std::numeric_limits<std::uint64_t>::max();
        _nonces.clear();
        _pending_nonces.clear();
    }

    // the witnesses are one ordered ring and the candidates rotate around it: the next leader is the
    // one after the leader this node believes in, wrapping at the end of the list
    encryption::pubkey_t get_next_leader()
    {
        assert (is_initialized());
        auto candidate = _witnesses.find(_leader);
        assert (candidate != _witnesses.end()); // leader should always be one of witness
        candidate++;
        if (candidate == _witnesses.end())
            candidate = _witnesses.begin();
        return *candidate;
    }

private:

    void apply_raft_op(const message::RaftOp& op);

    void remove_expired_nonce(std::uint64_t index);

private:
    encryption::pubkey_t _leader {}; // initialization: all-zero

    std::set<encryption::pubkey_t> _witnesses; // public key list of all witnesses
    std::uint64_t _index = std::numeric_limits<std::uint64_t>::max(); // index of latest applied transaction

    std::map<std::uint64_t, std::set<std::uint64_t>> _nonces; // nonce_expire_index -> nonce_set
    std::set<std::uint64_t> _pending_nonces;

    UserNode* _user_node;
};
}

} // namespace yyraft
