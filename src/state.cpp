#include "state.h"
#include "message.h"
#include "include/yyraft.h"
#include "log.h"
#include "tool.h"

static auto sLogger = yyraft::log::get_logger("raft");

namespace yyraft
{
namespace raft
{

void State::apply(const message::Transaction& tx)
{
    assert (is_initialized());
    assert (tx.index == _index + 1);
    for (const auto& op : tx.operations)
    {
        if (std::holds_alternative<message::RaftOp>(op))
        {
            apply_raft_op(std::get<message::RaftOp>(op));
        }
        else if(std::holds_alternative<message::UserOp>(op))
        {
            apply_user_op(std::get<message::UserOp>(op));
        }
    }

    remove_expired_nonce(_index);
    _index = tx.index;
}

void State::apply_raft_op(const message::RaftOp& op)
{
    // a witness change carries two keys and both of them or neither take effect: applying one of
    // a pair would leave the witness count even, which is the deadlock the pair rule exists to
    // prevent. Both keys are therefore checked before either one is applied.
    if (const auto* add = std::get_if<message::AddWitness>(&op.op))
    {
        // is_transaction_acceptable() refuses identical keys before the transaction is admitted,
        // so a duplicate reaching the state machine is a caller bug
        assert (add->pubkeys[0] != add->pubkeys[1]);

        for (const auto& pubkey : add->pubkeys)
        {
            if (_witnesses.contains(pubkey))
            {
                LOG_ERROR(sLogger)
                    ("Event", "AddWitnessRefused")
                    ("Reason", "WitnessAlreadyExists")
                    ("Pubkey", tool::hexlify(pubkey));
                return;
            }
        }

        for (const auto& pubkey : add->pubkeys)
        {
            _witnesses.insert(pubkey);
            LOG_INFO(sLogger)
                ("Event", "AddWitness")
                ("Pubkey", tool::hexlify(pubkey));
        }
        return;
    }

    if (const auto* remove = std::get_if<message::RemoveWitness>(&op.op))
    {
        // the same check is_transaction_acceptable() makes on admit time
        assert (remove->pubkeys[0] != remove->pubkeys[1]);

        for (const auto& pubkey : remove->pubkeys)
        {
            if (pubkey == _leader)
            {
                LOG_ERROR(sLogger)
                    ("Event", "RemoveWitnessRefused")
                    ("Reason", "LeaderCannotBeRemoved")
                    ("Pubkey", tool::hexlify(pubkey));
                return;
            }
            if (!_witnesses.contains(pubkey))
            {
                LOG_ERROR(sLogger)
                    ("Event", "RemoveWitnessRefused")
                    ("Reason", "WitnessNotFound")
                    ("Pubkey", tool::hexlify(pubkey));
                return;
            }
        }

        for (const auto& pubkey : remove->pubkeys)
        {
            _witnesses.erase(pubkey);
            LOG_INFO(sLogger)
                ("Event", "RemoveWitness")
                ("Pubkey", tool::hexlify(pubkey));
        }
        return;
    }

    // what is left is the vote, and a vote is for the witness that follows the leader
    const auto* elect = std::get_if<message::ElectLeader>(&op.op);
    assert (elect != nullptr);
    if (elect->pubkey == get_next_leader())
    {
        _leader = elect->pubkey;
        return;
    }

    LOG_ERROR(sLogger)
        ("Event", "ElectWrongLeader")
        ("Leader", tool::hexlify(_leader))
        ("Pubkey", tool::hexlify(elect->pubkey))
        ("ExpectLeader", tool::hexlify(get_next_leader()));
}

void State::apply_user_op(const message::UserOp& op)
{
    if (_pending_nonces.find(op.nonce) != _pending_nonces.end())
    {
        LOG_WARNING(sLogger)
            ("Event", "UserOpNonceExists")
            ("Nonce", op.nonce);
        return;
    }

    _user_node->apply(op.encoded);
    _pending_nonces.insert(op.nonce);
    _nonces[op.expire_index].insert(op.nonce);
}

void State::dump_status(StateMachineStatus* status) const
{
    // the indices and the witness list have no meaning until a snapshot or a genesis has been set
    // up: index() / leader() / get_witnesses() assert exactly that, so they are only asked here
    status->initialized = is_initialized();
    status->nonces = _nonces.size();
    if (!is_initialized())
        return;

    status->index = _index;
    status->leader = tool::hexlify(_leader);
    for (const auto& witness : _witnesses)
        status->witnesses.push_back(tool::hexlify(witness));
}

void State::remove_expired_nonce(std::uint64_t index)
{
    while (!_nonces.empty() && _nonces.begin()->first <= index)
    {
        for (const auto& nonce : _nonces.begin()->second)
            _pending_nonces.erase(nonce);
        _nonces.erase(_nonces.begin());
    }
}
}
}
