#include "state.h"
#include "message.h"
#include "include/yyraft.h"
#include "log.h"
#include "tool.h"

#include <memory>
#include <tuple>
#include <vector>

static auto sLogger = yyraft::log::get_logger("raft");

namespace yyraft
{
namespace raft
{

yyasio::Task<bool> State::apply(const message::Transaction& tx, yyasio::Scheduler* scheduler,
    std::set<std::uint32_t>* rejected_nonces)
{
    assert (is_initialized());
    assert (tx.index == _index + 1);

    // Collect the user operations to apply first, with no suspension in this loop. A co_await placed
    // inside a loop body corrupts the awaiter/frame teardown under GCC 11 coroutines, so the whole
    // transaction is applied in a single off-thread hop below. The payload is a shared_ptr held in a
    // locally-owned vector: a std::string placed directly in run_in_thread's awaiter has its inline
    // buffer pointer corrupted on teardown, and the vector keeps the payloads alive on the worker.
    std::vector<std::tuple<std::uint64_t, std::uint64_t, std::shared_ptr<const std::string>>> pending;
    for (const auto& op : tx.operations)
    {
        if (std::holds_alternative<message::RaftOp>(op))
        {
            apply_raft_op(std::get<message::RaftOp>(op));
        }
        else if(std::holds_alternative<message::UserOp>(op))
        {
            const auto& user_op = std::get<message::UserOp>(op);
            // a nonce already in flight was counted once: a repeated op is dropped rather than
            // applied a second time
            if (_pending_nonces.find(user_op.nonce) != _pending_nonces.end())
            {
                LOG_WARNING(sLogger)
                    ("Event", "UserOpNonceExists")
                    ("Nonce", user_op.nonce);
                continue;
            }
            pending.emplace_back(user_op.nonce, user_op.expire_index,
                std::make_shared<const std::string>(user_op.encoded));
        }
    }

    // the user machine may block on disk, so its apply runs on a worker thread rather than the
    // scheduler's own; it lands the operations in order, so the file a node writes matches the raft
    // commit order. the lambda only captures pointers (this and pending), which is the shape the
    // framework's run_in_thread handles safely.
    if (!pending.empty())
    {
        std::vector<std::uint32_t> rejected;
        auto [thread_ret, worker_answer] = co_await yyasio::run_in_thread<bool>(
            scheduler, [this, &pending, &rejected]() {
                for (const auto& entry : pending)
                {
                    const ApplyStatus status = _user_node->apply(*std::get<2>(entry));
                    if (status == ApplyStatus::Fatal)
                        return false;
                    if (status == ApplyStatus::Rejected)
                        rejected.push_back(static_cast<std::uint32_t>(std::get<0>(entry)));
                }
                return true;
            });
        // a committed transaction cannot be skipped: the user machine may already hold part of it
        // and every later transaction is defined against its result. A hand-off error or a fatal
        // user-node apply is fatal; the node restarts and rebuilds from snapshot plus journal.
        // A non-fatal rejection is part of the transaction's outcome: it mutates nothing, the
        // transaction still lands, and its waiter is answered with UserError.
        if (thread_ret != yyasio::YYASIO_OK || !worker_answer)
        {
            LOG_FATAL(sLogger)
                ("Event", "ApplyUserOpsFailed")
                ("Tx", tx.index)
                ("Ops", pending.size())
                ("ThreadError", tool::yyasio_error_name(thread_ret))
                ("Answer", worker_answer);
        }
        if (rejected_nonces != nullptr)
            rejected_nonces->insert(rejected.begin(), rejected.end());
        // record the nonces only after every operation has landed
        for (const auto& entry : pending)
        {
            _pending_nonces.insert(std::get<0>(entry));
            _nonces[std::get<1>(entry)].insert(std::get<0>(entry));
        }
    }

    remove_expired_nonce(_index);
    _index = tx.index;
    co_return true;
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
