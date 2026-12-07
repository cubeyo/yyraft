// Unit tests for yyraft::raft::TransactionCache and yyraft::raft::UnappliedTxManager
// (src/cache.h, src/unapplied.h, src/unapplied.cpp).
//
// The two halves answer different questions and need different harnesses:
//
//   * TransactionCache is pure bookkeeping -- no ring, no files, no journal -- so those cases run on
//     the test thread with nothing but the containers the class holds. Its jobs are to key a body by
//     (index, tx_id), so several bodies can compete for one index without collapsing into one, to
//     hold signatures that arrive before the body they belong to, and to keep only signatures that
//     actually recover a signer: add_signature() runs recover_pubkey(), so a byte string that is not
//     a signature never reaches an item.
//
//   * UnappliedTxManager is a directory of journal sets: one directory per run of transactions this
//     node has signed but not yet applied. append() extends the newest one, and a directory that
//     reaches the configured count rolls over into a new one named after the transaction that starts
//     it. load() reads back every journal that may still hold a vote -- from the last one based at or
//     below the applied index on -- and hands the records above that index to a cache, which the
//     caller signs again before it becomes the live one. truncate_journal() hands the journals that
//     hold nothing but applied records to the recycle handler. Those cases need a real io_uring ring
//     and a real directory, so they reuse the harness shape of journal_unittest.cpp: one scheduler
//     owned by one thread (the scheduler is SINGLE_ISSUER, so init, run and every coroutine
//     resumption stay on that thread), one driver coroutine per run, and every assertion on the test
//     thread. Each manager is created and destroyed inside its driver so its descriptors are closed
//     on the ring thread.
//
// Not covered on purpose:
//   * an append that fails on IO: producing that needs an injected IO error, which this harness
//     cannot do without a failing device -- journal_unittest covers the rollback at the journal's
//     own layer;
//   * what the recycle handler does with a directory once it has it (compression and retention),
//     which is recycle_unittest's job.

#define BOOST_TEST_MODULE UnappliedTest
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <future>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

#include "cache.h"
#include "config.h"
#include "encryption.h"
#include "error_code.h"
#include "journal.h"
#include "message.h"
#include "tool.h"
#include "unapplied.h"
#include "yyasio.h"

namespace fs = std::filesystem;

using yyraft::Config;
using yyraft::ErrCode;
using yyraft::RecycleBin;
using yyraft::RecycleHandler;
using yyraft::Result;
using yyraft::encryption::pubkey_t;
using yyraft::encryption::seckey_t;
using yyraft::encryption::signature_t;
using yyraft::message::SigSet;
using yyraft::message::NodeId;
using yyraft::message::Transaction;
using yyraft::message::TxInfo;
using yyraft::message::TxInfoSet;
using yyraft::message::TxSigMap;
using yyraft::raft::JournalHelper;
using yyraft::raft::TransactionCache;
using yyraft::raft::TxItemPtr;
using yyraft::raft::UnappliedTxManager;

namespace
{

// ------------------------------------------------------------------ transactions and signatures --

// Two bodies competing for one index have to be distinguishable: a TxInfo is the pair (index,
// sha256 of the packed body), so a constant body would collapse them into one entry.
Transaction make_tx(std::uint64_t index, std::uint64_t seed)
{
    Transaction tx;
    tx.index = index;
    yyraft::message::UserOp op;
    op.nonce = static_cast<std::uint32_t>(seed);
    op.expire_index = index + 100;
    op.encoded = "payload-" + std::to_string(seed) + std::string(seed % 5, 'x');
    tx.operations.emplace_back(op);
    return tx;
}

TxInfo info_of(const Transaction& tx)
{
    return TxInfo {tx.index, yyraft::tool::get_tx_id(tx)};
}

// Three keys, so one body can carry two signatures that are both valid and a third key can stand
// for one that never signed anything: secp256k1 signing is deterministic, so the same key over the
// same digest always yields the same byte string and a second signature has to come from a second key.
const seckey_t& test_key(std::size_t which)
{
    static const std::vector<seckey_t> keys = [] {
        std::vector<seckey_t> out;
        out.push_back(yyraft::encryption::generate_private_key());
        out.push_back(yyraft::encryption::generate_private_key());
        out.push_back(yyraft::encryption::generate_private_key());
        return out;
    }();
    return keys.at(which % keys.size());
}

pubkey_t pubkey_of(std::size_t which)
{
    pubkey_t pubkey {};
    BOOST_TEST_REQUIRE(yyraft::encryption::pubkey_from_seckey(test_key(which), &pubkey),
        "test bug: a drawn private key has no public half");
    return pubkey;
}

// what a peer would put on the wire for <tx>: a signature over the transaction id, which is what
// TxItem::add_signature() recovers the signer from
signature_t sign_with(std::size_t which, const Transaction& tx)
{
    return yyraft::encryption::sign_digest(test_key(which), yyraft::tool::get_tx_id(tx));
}

// r and s of zero are not a signature: parse_compact() refuses them, so add_signature() reports
// failure rather than parking a byte string that could never vouch for anything
signature_t not_a_signature()
{
    return signature_t {};
}

// every manager case keeps its records in one directory tree: a rotation is the business of the two
// cases that ask for it, not of the journal's own file rotation (journal_unittest covers that)
Config make_config(std::uint32_t tx_per_dir = 1024)
{
    Config config;
    config.raft.uncommitted_journal_tx_per_file = 1024;
    config.raft.uncommitted_journal_tx_per_dir = tx_per_dir;
    return config;
}

// the directory the manager is told to load, resolved against the case's data directory
constexpr const char* kJOURNAL_DIR = "journal_uc";

// ------------------------------------------------------------------------- cache-only cases --

// the cache holds one entry per body: the same body twice is one entry, while a second body at the
// same index is a second entry. Nothing here needs the ring.
BOOST_AUTO_TEST_SUITE(TransactionCacheTests)

BOOST_AUTO_TEST_CASE(test_a_body_is_keyed_by_index_and_payload)
{
    TransactionCache cache;
    const Transaction tx = make_tx(10, 1);
    const TxInfo info = info_of(tx);

    cache.add(tx);
    BOOST_REQUIRE_EQUAL(cache.size(), 1u);
    BOOST_CHECK_MESSAGE(cache.contains(info), "a cached body is not found by its own TxInfo");

    const TxItemPtr item = cache.get(info);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK_EQUAL(item->tx.index, 10u);
    BOOST_CHECK_MESSAGE(yyraft::tool::get_tx_id(item->tx) == info.tx_id,
        "the cached body is not the one that was added");
    BOOST_CHECK_MESSAGE(item->signatures.empty(), "a body arrived carrying signatures nobody gave it");

    // the same body a second time is the same entry
    cache.add(tx);
    BOOST_CHECK_EQUAL(cache.size(), 1u);
    BOOST_CHECK_EQUAL(cache.smallest_index(), 10u);
    BOOST_CHECK_EQUAL(cache.largest_index(), 10u);
}

BOOST_AUTO_TEST_CASE(test_one_index_holds_every_body_competing_for_it)
{
    TransactionCache cache;
    const Transaction first = make_tx(10, 1);
    const Transaction second = make_tx(10, 2);      // same index, different payload
    const Transaction next = make_tx(11, 3);

    cache.add(first);
    cache.add(second);
    cache.add(next);
    BOOST_REQUIRE_EQUAL(cache.size(), 3u);
    BOOST_CHECK_MESSAGE(info_of(first).tx_id != info_of(second).tx_id,
        "test bug: the two bodies have the same digest");

    const auto at_ten = cache.get(10);
    BOOST_REQUIRE_EQUAL(at_ten.size(), 2u);
    std::set<yyraft::message::TransactionIdType> ids;
    for (const auto& [tx_info, item] : at_ten)
    {
        BOOST_CHECK_EQUAL(tx_info.index, 10u);
        BOOST_CHECK_MESSAGE(item != nullptr, "the index lookup handed back a null body");
        ids.insert(tx_info.tx_id);
    }
    BOOST_CHECK_MESSAGE(ids.count(info_of(first).tx_id) && ids.count(info_of(second).tx_id),
        "the index lookup dropped one of the two bodies");

    BOOST_CHECK_EQUAL(cache.get(11).size(), 1u);
    BOOST_CHECK_MESSAGE(cache.get(12).empty(), "an index the cache does not hold answered with bodies");
    BOOST_CHECK_EQUAL(cache.largest_index(), 11u);
    // the index lookup is by index alone; the point lookup is by (index, digest)
    BOOST_CHECK_MESSAGE(cache.get(info_of(make_tx(10, 9))) == nullptr,
        "an uncached body at a cached index was found by its TxInfo");
}

// signatures travel on their own message and can overtake the body they belong to, so the cache
// parks them until the body lands -- and then moves them over rather than copying them
BOOST_AUTO_TEST_CASE(test_signatures_wait_for_the_body_they_belong_to)
{
    TransactionCache cache;
    const Transaction tx = make_tx(20, 1);
    const TxInfo info = info_of(tx);

    bool exists = true;
    const signature_t sig = sign_with(0, tx);
    cache.add_signature(info, sig, &exists);
    BOOST_CHECK_MESSAGE(!exists, "a signature for an uncached body reported the body as cached");
    BOOST_CHECK_MESSAGE(!cache.contains(info), "a lone signature put the body into the cache");
    BOOST_CHECK_MESSAGE(cache.get(info) == nullptr, "a lone signature answered with a body");

    cache.add(tx);
    const TxItemPtr item = cache.get(info);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK_EQUAL(item->signatures.size(), 1u);
    BOOST_CHECK_MESSAGE(item->signatures.count(sig) == 1,
        "the signature that arrived first did not reach the body");

    // the waiting set is dropped once it has been handed over, so the same body added again does
    // not bring a second copy back with it
    cache.add(tx);
    BOOST_CHECK_EQUAL(cache.get(info)->signatures.size(), 1u);
}

BOOST_AUTO_TEST_CASE(test_signatures_merge_and_only_valid_ones_are_kept)
{
    TransactionCache cache;
    const Transaction tx = make_tx(21, 1);
    const TxInfo info = info_of(tx);
    cache.add(tx);

    const signature_t sig0 = sign_with(0, tx);
    const signature_t sig1 = sign_with(1, tx);

    bool exists = false;
    const SigSet batch {sig0, sig1};
    cache.add_signatures(info, batch, &exists);
    BOOST_CHECK_MESSAGE(exists, "add_signatures() reported a cached body as missing");
    BOOST_CHECK_EQUAL(cache.get(info)->signatures.size(), 2u);

    // a signature is stored together with the key it recovers, which is what lets raft ask whether
    // a given node has signed
    const TxItemPtr item = cache.get(info);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK_MESSAGE(std::get<1>(item->signatures.at(sig0)) == pubkey_of(0),
        "the signature was not stored under the key it recovers");
    BOOST_CHECK_MESSAGE(item->is_signed_by(pubkey_of(0)) && item->is_signed_by(pubkey_of(1)),
        "a recovered signer is missing from the signer set");
    BOOST_CHECK_MESSAGE(!item->is_signed_by(pubkey_of(2)),
        "a key that never signed the body was reported as a signer");

    // the same signature twice is still one: a peer that repeats itself is not news
    cache.add_signature(info, sig0, &exists);
    BOOST_CHECK_MESSAGE(exists, "add_signature() reported a cached body as missing");
    BOOST_CHECK_EQUAL(cache.get(info)->signatures.size(), 2u);

    // bytes that do not recover a signer are refused rather than parked
    cache.add_signature(info, not_a_signature(), &exists);
    BOOST_CHECK_EQUAL(cache.get(info)->signatures.size(), 2u);

    // a batch for a body the cache does not hold is parked, not dropped
    const Transaction unknown = make_tx(22, 4);
    cache.add_signatures(info_of(unknown), SigSet {sign_with(0, unknown)}, &exists);
    BOOST_CHECK_MESSAGE(!exists, "a batch for an uncached body reported the body as cached");
    cache.add(unknown);
    BOOST_CHECK_EQUAL(cache.get(info_of(unknown))->signatures.size(), 1u);
}

// truncate(index) drops everything at or below the index -- both what is cached and what is still
// waiting for a body -- which is what an applied transaction costs
BOOST_AUTO_TEST_CASE(test_truncate_drops_everything_up_to_the_index)
{
    TransactionCache cache;
    const Transaction tx30 = make_tx(30, 1);
    const Transaction tx31 = make_tx(31, 2);
    // a second body at 31: the parked signature below belongs to a body the cache never held, so
    // add_signature() has something to park rather than hand over
    const Transaction tx31_other = make_tx(31, 4);
    const Transaction tx29 = make_tx(29, 3);
    cache.add(tx30);
    cache.add(tx31);

    // one signature waiting for a body below the cut, one for a body the cut keeps
    bool below_exists = true;
    bool at_exists = true;
    cache.add_signature(info_of(tx29), sign_with(0, tx29), &below_exists);
    cache.add_signature(info_of(tx31_other), sign_with(0, tx31_other), &at_exists);
    BOOST_CHECK_MESSAGE(!below_exists && !at_exists, "test bug: a waiting signature found a body");

    cache.truncate(30);
    BOOST_CHECK_EQUAL(cache.size(), 1u);
    BOOST_CHECK_MESSAGE(!cache.contains(info_of(tx30)), "truncate() kept the body at the cut");
    BOOST_CHECK_MESSAGE(cache.contains(info_of(tx31)), "truncate() dropped the index above the cut");

    // the waiting signature below the cut is gone with it ...
    cache.add(tx29);
    BOOST_CHECK_MESSAGE(cache.get(info_of(tx29))->signatures.empty(),
        "a signature below the cut survived it");

    // ... and the one above it is still there to be handed over
    cache.add(tx31_other);
    BOOST_CHECK_MESSAGE(
        cache.get(info_of(tx31_other))->signatures.count(sign_with(0, tx31_other)) == 1,
        "truncate() dropped a waiting signature above the cut");
}

// neither of these touches the journal, which is exactly the point: a node that is still catching up
// has no state to compare against, but it still has to pass on what it holds
BOOST_AUTO_TEST_CASE(test_advertise_skips_what_the_peer_knows_and_honours_the_quota)
{
    TransactionCache cache;
    const Transaction tx51 = make_tx(51, 1);
    const Transaction tx52 = make_tx(52, 2);
    const Transaction tx53 = make_tx(53, 3);
    cache.add(tx51);
    cache.add(tx52);
    cache.add(tx53);

    const TxInfoSet already {info_of(tx51)};     // this node told the peer about 51
    const TxInfoSet theirs {info_of(tx53)};      // the peer advertised 53 itself

    std::uint64_t cursor = 0;
    TxInfoSet all;
    cache.get_tx_to_advertise(&cursor, already, theirs, 0, &all, 100);
    BOOST_CHECK_MESSAGE(all == TxInfoSet {info_of(tx52)},
        "advertised " << all.size() << " transactions, expected only 52");

    // a quota of zero advertises nothing: the caller's batch is full before this call starts
    std::uint64_t zero_cursor = 0;
    TxInfoSet none;
    cache.get_tx_to_advertise(&zero_cursor, already, TxInfoSet {}, 0, &none, 0);
    BOOST_CHECK_MESSAGE(none.empty(), "a zero quota still advertised " << none.size());
    BOOST_CHECK_EQUAL(zero_cursor, 0u);

    // one slot buys the lowest index the peer has not been told about
    std::uint64_t one_cursor = 0;
    TxInfoSet one;
    cache.get_tx_to_advertise(&one_cursor, already, TxInfoSet {}, 0, &one, 1);
    BOOST_REQUIRE_EQUAL(one.size(), 1u);
    BOOST_CHECK_MESSAGE(one.count(info_of(tx52)) == 1, "the one slot did not buy the lowest index");

    // the out parameter is the caller's to provide: the entry point asserts it, so a null one is a
    // caller bug rather than a case this layer has to define
}

// the feed log is a log, and every peer keeps its own cursor into it: a signature is handed out
// once, and only to a peer that is missing it, so what was read is never read again
BOOST_AUTO_TEST_CASE(test_signatures_to_feed_offers_each_signature_once)
{
    TransactionCache cache;
    const Transaction tx81 = make_tx(81, 1);
    const Transaction tx82 = make_tx(82, 2);
    const Transaction tx83 = make_tx(83, 3);
    cache.add(tx81);
    cache.add(tx82);
    cache.add(tx83);

    const signature_t sig0 = sign_with(0, tx81);
    const signature_t sig1 = sign_with(1, tx81);
    const signature_t sig2 = sign_with(0, tx82);

    bool exists = false;
    cache.add_signatures(info_of(tx81), SigSet {sig0, sig1}, &exists);
    cache.add_signature(info_of(tx82), sig2, &exists);
    // tx83 carries no signature at all, so there is nothing to offer for it

    // this peer holds sig0 and sig1 already, one from us and one from somebody else: between them
    // they cover 81, so the log has nothing left to offer for it
    const NodeId peer_a {0xaa};
    const NodeId peer_b {0xbb};
    cache.mark_known(peer_a, info_of(tx81), SigSet {sig0});
    cache.mark_known(peer_a, info_of(tx81), SigSet {sig1});

    std::uint64_t cursor = 0;
    TxSigMap to_feed;
    cache.get_signatures_to_feed(peer_a, 0, &cursor, &to_feed, 1000);
    BOOST_CHECK_MESSAGE(to_feed.count(info_of(tx81)) == 0,
        "a body the peer already holds every signature of was fed again");
    BOOST_REQUIRE_MESSAGE(to_feed.count(info_of(tx82)) == 1,
        "the signature the peer is missing was not offered");
    BOOST_CHECK_MESSAGE(to_feed.at(info_of(tx82)).contains(sig2),
        "the offered signature set is not the one the peer lacks");
    BOOST_CHECK_MESSAGE(to_feed.count(info_of(tx83)) == 0,
        "a body with no signatures produced a feed entry");
    BOOST_CHECK_MESSAGE(cursor > 0, "the cursor did not move over the log it read");

    // what a peer holds is recorded per peer: the same log still holds both signatures for
    // another one, whatever the first peer was told
    std::uint64_t other_cursor = 0;
    TxSigMap for_other;
    cache.get_signatures_to_feed(peer_b, 0, &other_cursor, &for_other, 1000);
    BOOST_REQUIRE_MESSAGE(for_other.count(info_of(tx81)) == 1,
        "the signatures another peer is missing were not offered");
    BOOST_CHECK_MESSAGE(for_other.at(info_of(tx81)).size() == 2u,
        "a peer was told about fewer signatures than the log holds for it");

    // the cursor is the record of what was handed out: a second pass over the same log offers
    // nothing, however many times the broadcast loop comes round
    TxSigMap again;
    cache.get_signatures_to_feed(peer_a, 0, &cursor, &again, 1000);
    BOOST_CHECK_MESSAGE(again.empty(), "a second pass over an unchanged log fed " << again.size());

    // a signature merged after the cursor is the next thing the log hands out
    const signature_t sig3 = sign_with(1, tx82);
    cache.add_signature(info_of(tx82), sig3, &exists);
    TxSigMap later;
    cache.get_signatures_to_feed(peer_a, 0, &cursor, &later, 1000);
    BOOST_REQUIRE_MESSAGE(later.count(info_of(tx82)) == 1, "the new signature was not offered");
    BOOST_CHECK_MESSAGE(later.at(info_of(tx82)).contains(sig3) &&
        later.at(info_of(tx82)).size() == 1u,
        "the cursor handed out something other than the signature added after it");
}

// the quota is counted in signatures, not in bodies, and the cursor stops at the last one taken so
// the rest is still there for the next tick
BOOST_AUTO_TEST_CASE(test_signatures_to_feed_honours_the_quota)
{
    TransactionCache cache;
    const Transaction tx91 = make_tx(91, 1);
    cache.add(tx91);

    const signature_t sig0 = sign_with(0, tx91);
    const signature_t sig1 = sign_with(1, tx91);
    const signature_t sig2 = sign_with(2, tx91);
    bool exists = false;
    cache.add_signatures(info_of(tx91), SigSet {sig0, sig1, sig2}, &exists);

    const NodeId peer {0x91};
    std::uint64_t cursor = 0;

    TxSigMap first;
    cache.get_signatures_to_feed(peer, 0, &cursor, &first, 1);
    BOOST_REQUIRE_EQUAL(first.at(info_of(tx91)).size(), 1u);

    TxSigMap rest;
    cache.get_signatures_to_feed(peer, 0, &cursor, &rest, 100);
    BOOST_REQUIRE_EQUAL(rest.at(info_of(tx91)).size(), 2u);

    // one at a time, with no overlap: three signatures in the log cost three offers
    SigSet offered;
    for (const auto& entry : first.at(info_of(tx91)))
        offered.insert(entry.first);
    for (const auto& entry : rest.at(info_of(tx91)))
        offered.insert(entry.first);
    BOOST_CHECK_MESSAGE(offered == SigSet({sig0, sig1, sig2}), "the two passes overlapped");

    // the log is drained, and it says so rather than repeating itself
    TxSigMap drained;
    cache.get_signatures_to_feed(peer, 0, &cursor, &drained, 100);
    BOOST_CHECK_MESSAGE(drained.empty(), "a drained log fed " << drained.size());
}

BOOST_AUTO_TEST_CASE(test_dump_status_counts_the_cache)
{
    TransactionCache cache;
    cache.add(make_tx(60, 1));
    cache.add(make_tx(62, 2));
    const Transaction waiting = make_tx(63, 3);
    bool exists = false;
    cache.add_signature(info_of(waiting), sign_with(0, waiting), &exists);
    // a second index with a parked signature: the status counts bodies and keys, not signatures
    cache.add_signature(info_of(make_tx(64, 4)), not_a_signature(), &exists);

    yyraft::raft::TransactionCacheStatus status;
    cache.dump_status(&status);
    BOOST_CHECK_EQUAL(status.size, 2u);
    BOOST_CHECK_EQUAL(status.pending_signatures, 2u);
    BOOST_CHECK_EQUAL(status.smallest_index, 60u);
    BOOST_CHECK_EQUAL(status.largest_index, 62u);

    // an empty cache reports the max value at both ends rather than a window nobody holds
    TransactionCache empty;
    yyraft::raft::TransactionCacheStatus empty_status;
    empty.dump_status(&empty_status);
    BOOST_CHECK_EQUAL(empty_status.size, 0u);
    BOOST_CHECK_EQUAL(empty_status.pending_signatures, 0u);
    BOOST_CHECK_EQUAL(empty_status.smallest_index, std::numeric_limits<std::uint64_t>::max());
    BOOST_CHECK_EQUAL(empty_status.largest_index, std::numeric_limits<std::uint64_t>::max());
}

// the two name rules the manager's directory tree is built on, neither of which needs a ring
BOOST_AUTO_TEST_CASE(test_the_directory_name_carries_the_index)
{
    const std::string name = UnappliedTxManager::unapplied_journal_dir_name(7);
    BOOST_CHECK_EQUAL(name, "unapplied_00000000000000000007");

    std::uint64_t index = 0;
    BOOST_REQUIRE_MESSAGE(UnappliedTxManager::is_unapplied_journal_dir_name(name, &index),
        name << " is not read back as a directory name");
    BOOST_CHECK_EQUAL(index, 7u);

    // a short spelling, a journal file name and a staging name all carry no index
    BOOST_CHECK(!UnappliedTxManager::is_unapplied_journal_dir_name("unapplied_7", &index));
    BOOST_CHECK(!UnappliedTxManager::is_unapplied_journal_dir_name(
        JournalHelper::journal_file_name(7), &index));
    BOOST_CHECK(!UnappliedTxManager::is_unapplied_journal_dir_name(name + ".tmp", &index));
}

BOOST_AUTO_TEST_SUITE_END()

// ------------------------------------------------------------ ring thread (journal is real) --

// Owns one scheduler and the thread that runs it, and blocks in run() until the driver coroutine is
// done. The coroutine has to end with scheduler->stop(); a deadline turns a wedged await into a
// reported failure instead of a hung test run.
class RingRunner
{
public:
    RingRunner() = default;
    RingRunner(const RingRunner&) = delete;
    RingRunner& operator=(const RingRunner&) = delete;

    ~RingRunner()
    {
        join();
    }

    template <typename Fn>
    void run(Fn fn, int timeout_sec = 60)
    {
        // The coroutine frame keeps a pointer to the closure, so the closure has to
        // outlive the loop: pin it in a shared_ptr owned by the thread lambda.
        auto fn_keep = std::make_shared<Fn>(std::move(fn));
        auto started = std::make_shared<std::promise<void>>();
        _finished = std::make_shared<std::promise<void>>();

        _thread = std::thread([this, fn_keep, started, finished = _finished] {
            _init_error = _sched->init(64);
            if (_init_error == yyasio::YYASIO_OK)
            {
                // run_in_thread's worker pool, built on the ring thread before any coroutine starts
                _sched->create_thread_pool(5);
                auto task = (*fn_keep)(_sched.get());
                task.detach();
            }
            started->set_value();
            if (_init_error == yyasio::YYASIO_OK)
                _sched->run();
            finished->set_value();
        });

        started->get_future().wait();
        BOOST_REQUIRE_MESSAGE(_init_error == yyasio::YYASIO_OK,
            "scheduler init failed on the ring thread, cannot run the test");

        auto status = _finished->get_future().wait_for(std::chrono::seconds(timeout_sec));
        if (status != std::future_status::ready)
        {
            BOOST_ERROR("driver coroutine did not finish within " << timeout_sec
                << "s: the io_uring request it is waiting for never completed");
            _sched->stop();
        }
        join();
    }

private:
    void join()
    {
        if (_thread.joinable())
            _thread.join();
    }

    std::shared_ptr<yyasio::Scheduler> _sched = std::make_shared<yyasio::Scheduler>();
    std::shared_ptr<std::promise<void>> _finished;
    std::thread _thread;
    yyasio::ErrorCode _init_error = yyasio::YYASIO_OK;
};

// Runs `fn` (a coroutine taking the scheduler) on a ring thread of its own, and waits.
template <typename Fn>
void run_on_ring(Fn fn, int timeout_sec = 60)
{
    RingRunner runner;
    runner.run([fn](yyasio::Scheduler* s) mutable -> yyasio::Task<void> {
        co_await fn(s);
        s->stop();
        co_return;
    }, timeout_sec);
}

// ------------------------------------------------------------------------ scratch fixtures --

// Next to the test binary rather than in /tmp, so the suite stays runnable in sandboxes that keep
// /tmp read-only.
const fs::path& ut_root()
{
    static const fs::path root = [] {
        const char* override_dir = ::getenv("YYRAFT_UT_TMPDIR");
        fs::path p = override_dir && override_dir[0] != '\0'
            ? fs::path(override_dir)
            : fs::current_path() / "unapplied_ut_tmp";
        std::error_code ec;
        fs::create_directories(p, ec);
        return p;
    }();
    return root;
}

// One directory per case. <case>/data is the working directory the node opens, and
// <case>/data/journal_uc is the tree the manager is pointed at: raft.cpp makes that one before it
// calls load(), so the case does the same rather than making the manager create its own parent.
class CaseDir
{
public:
    explicit CaseDir(const std::string& name)
        : _root(ut_root() / name)
    {
        std::error_code ec;
        fs::remove_all(_root, ec);
        ec.clear();
        fs::create_directories(journal(), ec);
        BOOST_REQUIRE_MESSAGE(!ec, "create " << journal() << " failed: " << ec.message());
    }

    ~CaseDir()
    {
        std::error_code ec;
        fs::remove_all(_root, ec);
    }

    CaseDir(const CaseDir&) = delete;
    CaseDir& operator=(const CaseDir&) = delete;

    fs::path root() const { return _root; }
    fs::path data() const { return _root / "data"; }

    // the directory the manager itself holds: one per run of transactions
    fs::path journal() const { return data() / kJOURNAL_DIR; }
    fs::path unapplied_dir(std::uint64_t index) const
    {
        return journal() / UnappliedTxManager::unapplied_journal_dir_name(index);
    }

private:
    fs::path _root;
};

// The descriptor a directory is passed to the manager as: opened here, on the test thread, and only
// ever used as the dirfd of an io_uring operation (same reasoning as journal_unittest.cpp).
class DirFd
{
public:
    explicit DirFd(const fs::path& dir)
        : _fd(::open(dir.c_str(), O_RDONLY | O_DIRECTORY))
    {
        BOOST_REQUIRE_MESSAGE(_fd >= 0, "open " << dir << " failed: " << ::strerror(errno));
    }

    ~DirFd()
    {
        if (_fd >= 0)
            ::close(_fd);
    }

    DirFd(const DirFd&) = delete;
    DirFd& operator=(const DirFd&) = delete;

    int get() const { return _fd; }

private:
    int _fd = -1;
};

std::vector<std::string> list_entries(const fs::path& dir)
{
    std::vector<std::string> names;
    std::error_code ec;
    if (!fs::is_directory(dir, ec))
        return names;
    for (fs::directory_iterator it(dir, ec), end; it != end; it.increment(ec))
    {
        BOOST_TEST_REQUIRE(!ec, "listing " << dir << ": " << ec.message());
        names.push_back(it->path().filename().string());
    }
    std::sort(names.begin(), names.end());
    return names;
}

// how many descriptors this process holds open right now, for the unload check
std::size_t open_fd_count()
{
    std::error_code ec;
    std::size_t count = 0;
    for (fs::directory_iterator it("/proc/self/fd", ec), end; it != end; it.increment(ec))
    {
        if (ec)
            break;
        ++count;
    }
    return count;
}

// --------------------------------------------------------------- manager over real journals --

BOOST_AUTO_TEST_SUITE(UnappliedTxManagerTests)

// A first start has no run directory yet, and that is the ordinary case rather than a failure:
// load() makes the first one. What comes back is a log that has not started -- no index of its own to
// offer and no record to hold.
BOOST_AUTO_TEST_CASE(test_a_first_start_makes_the_run_directory)
{
    CaseDir dirs("first_start");
    const Config config = make_config();
    DirFd parent(dirs.data());

    const std::size_t runs_before = list_entries(dirs.journal()).size();
    bool loaded = false;
    bool is_loaded = false;
    bool last_is_empty = false;
    std::size_t tx_count = 1;
    std::size_t cached_count = 1;
    std::vector<std::string> dir_names;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TransactionCache cache;
        UnappliedTxManager manager(s, config, nullptr);
        loaded = (co_await manager.load(parent.get(), kJOURNAL_DIR, 0, &cache)).ok();
        if (!loaded)
            co_return;

        is_loaded = manager.is_loaded();
        // nothing has been signed yet, so there is no index to continue at
        last_is_empty = !manager.last_index().has_value();
        tx_count = manager.size();
        // nothing was on disk either, so there is no vote to restore
        cached_count = cache.size();
        dir_names = list_entries(dirs.journal());
        co_await manager.unload();
        co_return;
    });

    BOOST_CHECK_EQUAL(runs_before, 0u);
    BOOST_REQUIRE_MESSAGE(loaded, "a first start over an empty tree did not load");
    BOOST_CHECK_MESSAGE(is_loaded, "the manager does not report itself as loaded");
    BOOST_CHECK_MESSAGE(last_is_empty, "an empty log answered with an index of its own");
    BOOST_CHECK_EQUAL(tx_count, 0u);
    BOOST_CHECK_EQUAL(cached_count, 0u);
    // one run directory, named after the index the caller loaded with
    BOOST_REQUIRE_EQUAL(dir_names.size(), 1u);
    BOOST_CHECK_EQUAL(dir_names[0], UnappliedTxManager::unapplied_journal_dir_name(0));
    // and it holds no journal file yet: the first append is what starts one
    BOOST_CHECK(list_entries(dirs.unapplied_dir(0)).empty());
}

// what append() records is on disk under the index it carries: the manager is not a memory buffer
// with a journal behind it, the journal is the whole state
BOOST_AUTO_TEST_CASE(test_append_records_the_transaction_in_the_directory)
{
    CaseDir dirs("append");
    const Config config = make_config();
    DirFd parent(dirs.data());

    bool loaded = false;
    bool first_appended = false;
    bool second_appended = false;
    std::optional<std::uint64_t> last_after_first;
    std::optional<std::uint64_t> last_after_second;
    std::size_t count_after_second = 0;
    std::vector<std::string> files;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TransactionCache cache;
        UnappliedTxManager manager(s, config, nullptr);
        loaded = (co_await manager.load(parent.get(), kJOURNAL_DIR, 30, &cache)).ok();
        if (!loaded)
            co_return;

        // the log continues above the index the caller loaded with
        first_appended = (co_await manager.append(make_tx(31, 1))).ok();
        last_after_first = manager.last_index();
        second_appended = (co_await manager.append(make_tx(32, 2))).ok();
        last_after_second = manager.last_index();
        count_after_second = manager.size();
        files = list_entries(dirs.unapplied_dir(30));
        co_await manager.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh directory did not load");
    BOOST_REQUIRE_MESSAGE(first_appended, "the first append into a fresh directory failed");
    BOOST_REQUIRE_EQUAL(last_after_first.has_value(), true);
    BOOST_CHECK_EQUAL(*last_after_first, 31u);
    BOOST_REQUIRE_MESSAGE(second_appended, "the second append failed");
    BOOST_REQUIRE_EQUAL(last_after_second.has_value(), true);
    BOOST_CHECK_EQUAL(*last_after_second, 32u);
    BOOST_CHECK_EQUAL(count_after_second, 2u);
    // one file, named after the index its first record carries
    BOOST_REQUIRE_EQUAL(files.size(), 1u);
    BOOST_CHECK_EQUAL(files[0], JournalHelper::journal_file_name(31));
}

// the log takes records in strictly increasing index order. A gap is a legal log (the set the
// manager builds is not the consecutive one a segment's journal is), but an index at or below the
// last record is refused -- and a refused append leaves the log exactly where it was
BOOST_AUTO_TEST_CASE(test_a_gap_is_recorded_and_a_stale_index_is_refused)
{
    CaseDir dirs("append_order");
    const Config config = make_config();
    DirFd parent(dirs.data());

    bool loaded = false;
    bool first_appended = false;
    bool gap_appended = false;
    std::size_t count_after_gap = 0;
    ErrCode stale = ErrCode::Success;
    std::size_t count_after_refusal = 0;
    std::optional<std::uint64_t> last_after_refusal;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TransactionCache cache;
        UnappliedTxManager manager(s, config, nullptr);
        loaded = (co_await manager.load(parent.get(), kJOURNAL_DIR, 40, &cache)).ok();
        if (!loaded)
            co_return;

        first_appended = (co_await manager.append(make_tx(41, 1))).ok();
        gap_appended = (co_await manager.append(make_tx(43, 3))).ok();
        count_after_gap = manager.size();

        // 42 is below the last record: the table is sorted by index and cannot take it back
        const Result<void> stale_result = co_await manager.append(make_tx(42, 2));
        stale = stale_result.ok() ? ErrCode::Success : stale_result.code();
        count_after_refusal = manager.size();
        last_after_refusal = manager.last_index();
        co_await manager.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh directory did not load");
    BOOST_REQUIRE_MESSAGE(first_appended, "the first append failed");
    BOOST_CHECK_MESSAGE(gap_appended, "a record that skips an index was refused");
    BOOST_CHECK_EQUAL(count_after_gap, 2u);
    BOOST_CHECK_MESSAGE(stale == ErrCode::Invalid,
        "an index below the last record answered " << static_cast<int>(stale));
    BOOST_CHECK_EQUAL(count_after_refusal, 2u);
    BOOST_REQUIRE_EQUAL(last_after_refusal.has_value(), true);
    BOOST_CHECK_EQUAL(*last_after_refusal, 43u);
}

// a restart reads the directory back rather than trusting anything in memory: the log it finds is
// the log it continues, whatever the caller's applied index says
BOOST_AUTO_TEST_CASE(test_a_restart_sees_the_records_it_left_behind)
{
    CaseDir dirs("restart");
    const Config config = make_config();
    DirFd parent(dirs.data());
    DirFd reload(dirs.data());

    bool loaded_once = false;
    bool appended = false;
    bool loaded_again = false;
    std::optional<std::uint64_t> last_after_restart;
    std::size_t count_after_restart = 0;
    std::vector<std::uint64_t> cached_after_restart;
    bool continued = false;
    std::vector<std::string> files;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        {
            TransactionCache cache;
            UnappliedTxManager writer(s, config, nullptr);
            loaded_once = (co_await writer.load(parent.get(), kJOURNAL_DIR, 70, &cache)).ok();
            if (!loaded_once)
                co_return;
            appended = (co_await writer.append(make_tx(71, 1))).ok()
                && (co_await writer.append(make_tx(72, 2))).ok();
            co_await writer.unload();
        }

        {
            TransactionCache cache;
            UnappliedTxManager reader(s, config, nullptr);
            loaded_again = (co_await reader.load(reload.get(), kJOURNAL_DIR, 70, &cache)).ok();
            if (!loaded_again)
                co_return;
            last_after_restart = reader.last_index();
            count_after_restart = reader.size();
            // what the log holds above the applied index is handed over as the votes it stands for
            for (const auto& [tx_info, item] : cache.cache())
                cached_after_restart.push_back(tx_info.index);
            continued = (co_await reader.append(make_tx(73, 3))).ok();
            files = list_entries(dirs.unapplied_dir(70));
            co_await reader.unload();
        }
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded_once, "the writing manager did not load");
    BOOST_REQUIRE_MESSAGE(appended, "appending 71 and 72 failed");
    BOOST_REQUIRE_MESSAGE(loaded_again, "the restart did not load over the directory it found");
    BOOST_REQUIRE_EQUAL(last_after_restart.has_value(), true);
    BOOST_CHECK_EQUAL(*last_after_restart, 72u);
    BOOST_CHECK_EQUAL(count_after_restart, 2u);
    BOOST_REQUIRE_EQUAL(cached_after_restart.size(), 2u);
    BOOST_CHECK_EQUAL(cached_after_restart[0], 71u);
    BOOST_CHECK_EQUAL(cached_after_restart[1], 72u);
    BOOST_CHECK_MESSAGE(continued, "the restarted manager could not continue the log");
    BOOST_REQUIRE_EQUAL(files.size(), 1u);
    BOOST_CHECK_EQUAL(files[0], JournalHelper::journal_file_name(71));
}

// a directory that reaches the configured count is not extended further: the next record starts a
// new directory, named after the index that run continues from (the one just below its first record,
// the same way the directory a first load() makes is named), and the old one is left as it was
BOOST_AUTO_TEST_CASE(test_a_full_directory_rolls_over_into_a_new_one)
{
    CaseDir dirs("roll_over");
    const Config config = make_config(2);   // two transactions per directory
    DirFd parent(dirs.data());

    bool loaded = false;
    bool appended = false;
    std::optional<std::uint64_t> last_after_third;
    std::size_t count_after_third = 0;
    std::vector<std::string> dir_names;
    std::vector<std::string> first_dir_files;
    std::vector<std::string> second_dir_files;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TransactionCache cache;
        UnappliedTxManager manager(s, config, nullptr);
        loaded = (co_await manager.load(parent.get(), kJOURNAL_DIR, 50, &cache)).ok();
        if (!loaded)
            co_return;

        appended = (co_await manager.append(make_tx(51, 1))).ok()
            && (co_await manager.append(make_tx(52, 2))).ok()
            && (co_await manager.append(make_tx(53, 3))).ok();
        last_after_third = manager.last_index();
        count_after_third = manager.size();
        dir_names = list_entries(dirs.journal());
        first_dir_files = list_entries(dirs.unapplied_dir(50));
        // the rolled over run continues from 52: the directory is named after it and holds 53
        second_dir_files = list_entries(dirs.unapplied_dir(52));
        co_await manager.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh directory did not load");
    BOOST_REQUIRE_MESSAGE(appended, "appending across a roll over failed");
    BOOST_REQUIRE_EQUAL(last_after_third.has_value(), true);
    BOOST_CHECK_EQUAL(*last_after_third, 53u);
    // the current directory holds the record that started it and nothing else
    BOOST_CHECK_EQUAL(count_after_third, 1u);
    BOOST_REQUIRE_EQUAL(dir_names.size(), 2u);
    BOOST_CHECK_EQUAL(dir_names[0], UnappliedTxManager::unapplied_journal_dir_name(50));
    BOOST_CHECK_EQUAL(dir_names[1], UnappliedTxManager::unapplied_journal_dir_name(52));
    BOOST_REQUIRE_EQUAL(first_dir_files.size(), 1u);
    BOOST_CHECK_EQUAL(first_dir_files[0], JournalHelper::journal_file_name(51));
    BOOST_REQUIRE_EQUAL(second_dir_files.size(), 1u);
    BOOST_CHECK_EQUAL(second_dir_files[0], JournalHelper::journal_file_name(53));
}

// a run of records goes in as one batch, and what comes back is how many the journal took. A restart
// reads the same run back in order: the log holds the records, not the votes, so a reload hands them
// over with nothing signed
BOOST_AUTO_TEST_CASE(test_append_batch_records_the_run_in_one_directory)
{
    CaseDir dirs("append_batch");
    const Config config = make_config();
    DirFd parent(dirs.data());
    DirFd reload(dirs.data());

    bool loaded = false;
    std::optional<std::size_t> persisted;
    std::optional<std::uint64_t> last_after_batch;
    std::size_t count_after_batch = 0;
    std::vector<std::string> files;

    bool loaded_again = false;
    std::size_t count_after_restart = 0;
    std::vector<std::uint64_t> cached_after_restart;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        {
            TransactionCache cache;
            UnappliedTxManager writer(s, config, nullptr);
            loaded = (co_await writer.load(parent.get(), kJOURNAL_DIR, 100, &cache)).ok();
            if (!loaded)
                co_return;

            std::vector<Transaction> run;
            for (std::uint64_t i = 0; i < 5; i++)
                run.push_back(make_tx(101 + i, i + 1));

            auto appended = co_await writer.append_batch(run);
            if (appended.ok())
                persisted = *appended;
            last_after_batch = writer.last_index();
            count_after_batch = writer.size();
            files = list_entries(dirs.unapplied_dir(100));
            co_await writer.unload();
        }

        {
            TransactionCache cache;
            UnappliedTxManager reader(s, config, nullptr);
            loaded_again = (co_await reader.load(reload.get(), kJOURNAL_DIR, 100, &cache)).ok();
            if (!loaded_again)
                co_return;
            count_after_restart = reader.size();
            for (const auto& [tx_info, item] : cache.cache())
                cached_after_restart.push_back(tx_info.index);
            co_await reader.unload();
        }
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh directory did not load");
    BOOST_REQUIRE_MESSAGE(persisted.has_value(), "the batch was refused");
    BOOST_CHECK_EQUAL(*persisted, 5u);
    BOOST_REQUIRE_EQUAL(last_after_batch.has_value(), true);
    BOOST_CHECK_EQUAL(*last_after_batch, 105u);
    BOOST_CHECK_EQUAL(count_after_batch, 5u);
    // one file for the whole run, started by its first record
    BOOST_REQUIRE_EQUAL(files.size(), 1u);
    BOOST_CHECK_EQUAL(files[0], JournalHelper::journal_file_name(101));
    BOOST_REQUIRE_MESSAGE(loaded_again, "the restart did not load over the directory it found");
    BOOST_CHECK_EQUAL(count_after_restart, 5u);
    BOOST_REQUIRE_EQUAL(cached_after_restart.size(), 5u);
    for (std::size_t i = 0; i < 5; i++)
        BOOST_CHECK_EQUAL(cached_after_restart[i], 101u + i);
}

// a run longer than what the directory still takes is cut there, not split: the caller is told how
// many records went in and signs only those, and the rest starts the next directory just as the
// third single record did in the rollover case
BOOST_AUTO_TEST_CASE(test_append_batch_cuts_at_the_directory_boundary)
{
    CaseDir dirs("append_batch_boundary");
    const Config config = make_config(4);   // four transactions per directory
    DirFd parent(dirs.data());

    bool loaded = false;
    bool first_appended = false;
    std::size_t capacity_after_first = 0;
    std::optional<std::size_t> cut_persisted;
    std::optional<std::size_t> rest_persisted;
    std::optional<std::uint64_t> last_after_rest;
    std::size_t count_after_rest = 0;
    std::vector<std::string> dir_names;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TransactionCache cache;
        UnappliedTxManager manager(s, config, nullptr);
        loaded = (co_await manager.load(parent.get(), kJOURNAL_DIR, 100, &cache)).ok();
        if (!loaded)
            co_return;

        std::vector<Transaction> first {make_tx(101, 1), make_tx(102, 2)};
        first_appended = (co_await manager.append_batch(first)).ok();
        capacity_after_first = manager.dir_remaining_capacity();

        std::vector<Transaction> run;
        for (std::uint64_t i = 0; i < 5; i++)
            run.push_back(make_tx(103 + i, i + 3));
        auto cut = co_await manager.append_batch(run);
        if (cut.ok())
            cut_persisted = *cut;

        std::vector<Transaction> rest {make_tx(105, 8), make_tx(106, 9), make_tx(107, 10)};
        auto rest_appended = co_await manager.append_batch(rest);
        if (rest_appended.ok())
            rest_persisted = *rest_appended;

        last_after_rest = manager.last_index();
        count_after_rest = manager.size();
        dir_names = list_entries(dirs.journal());
        co_await manager.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh directory did not load");
    BOOST_REQUIRE_MESSAGE(first_appended, "the first batch into a fresh directory failed");
    // two of the four are taken, so the next run can only have the other two
    BOOST_CHECK_EQUAL(capacity_after_first, 2u);
    BOOST_REQUIRE_MESSAGE(cut_persisted.has_value(), "the cut batch was refused");
    BOOST_CHECK_EQUAL(*cut_persisted, 2u);
    BOOST_REQUIRE_MESSAGE(rest_persisted.has_value(), "the rest of the run was refused");
    BOOST_CHECK_EQUAL(*rest_persisted, 3u);
    BOOST_REQUIRE_EQUAL(last_after_rest.has_value(), true);
    BOOST_CHECK_EQUAL(*last_after_rest, 107u);
    // the new directory holds the run that continued from 104
    BOOST_CHECK_EQUAL(count_after_rest, 3u);
    BOOST_REQUIRE_EQUAL(dir_names.size(), 2u);
    BOOST_CHECK_EQUAL(dir_names[0], UnappliedTxManager::unapplied_journal_dir_name(100));
    BOOST_CHECK_EQUAL(dir_names[1], UnappliedTxManager::unapplied_journal_dir_name(104));
}

// a run that does not follow the log is refused whole: nothing of it lands and the record the log
// already holds stays the last one, the way a stale single append leaves it
BOOST_AUTO_TEST_CASE(test_append_batch_refuses_a_run_that_does_not_follow)
{
    CaseDir dirs("append_batch_refused");
    const Config config = make_config();
    DirFd parent(dirs.data());

    bool loaded = false;
    bool appended = false;
    bool refused = false;
    std::size_t count_after_refusal = 0;
    std::optional<std::uint64_t> last_after_refusal;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TransactionCache cache;
        UnappliedTxManager manager(s, config, nullptr);
        loaded = (co_await manager.load(parent.get(), kJOURNAL_DIR, 200, &cache)).ok();
        if (!loaded)
            co_return;

        appended = (co_await manager.append(make_tx(201, 1))).ok();

        // 201 already is the last record, so a run starting there is stale
        std::vector<Transaction> stale {make_tx(201, 2), make_tx(202, 2)};
        refused = !(co_await manager.append_batch(stale)).ok();

        count_after_refusal = manager.size();
        last_after_refusal = manager.last_index();
        co_await manager.unload();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh directory did not load");
    BOOST_REQUIRE_MESSAGE(appended, "the first append failed");
    BOOST_REQUIRE_MESSAGE(refused, "a stale run was accepted");
    BOOST_CHECK_EQUAL(count_after_refusal, 1u);
    BOOST_REQUIRE_EQUAL(last_after_refusal.has_value(), true);
    BOOST_CHECK_EQUAL(*last_after_refusal, 201u);
}

// a restart reads every journal that may still hold a vote, not just the newest one: the run the
// applied index falls in may hold records above it, and only those above the applied index are handed
// over -- the records at or below it are settled and worth nothing
BOOST_AUTO_TEST_CASE(test_load_reads_every_journal_that_may_still_hold_a_vote)
{
    CaseDir dirs("multi_dir_load");
    const Config config = make_config(2);   // two transactions per directory
    DirFd parent(dirs.data());
    DirFd reload(dirs.data());

    bool loaded = false;
    bool written = false;
    std::size_t dir_count = 0;
    std::optional<std::uint64_t> last;
    std::vector<std::uint64_t> cached;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        {
            // 51 and 52 land in the directory named 50, 53 and 54 in the one named 52, and 55 and 56
            // in the one named 54
            TransactionCache cache;
            UnappliedTxManager writer(s, config, nullptr);
            loaded = (co_await writer.load(parent.get(), kJOURNAL_DIR, 50, &cache)).ok();
            if (!loaded)
                co_return;
            written = (co_await writer.append(make_tx(51, 1))).ok()
                && (co_await writer.append(make_tx(52, 2))).ok()
                && (co_await writer.append(make_tx(53, 3))).ok()
                && (co_await writer.append(make_tx(54, 4))).ok()
                && (co_await writer.append(make_tx(55, 5))).ok()
                && (co_await writer.append(make_tx(56, 6))).ok();
            dir_count = list_entries(dirs.journal()).size();
            co_await writer.unload();
        }
        if (!written)
            co_return;

        {
            // 53 is applied: the directory named 52 may still hold 54, and the one named 54 holds 55
            // and 56. The one named 50 holds nothing but applied records, so it is not read at all
            TransactionCache cache;
            UnappliedTxManager reader(s, config, nullptr);
            loaded = (co_await reader.load(reload.get(), kJOURNAL_DIR, 53, &cache)).ok();
            if (!loaded)
                co_return;
            last = reader.last_index();
            for (const auto& [tx_info, item] : cache.cache())
                cached.push_back(tx_info.index);
            co_await reader.unload();
        }
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "the directory tree did not load");
    BOOST_REQUIRE_MESSAGE(written, "appending 51 to 56 failed");
    BOOST_REQUIRE_EQUAL(dir_count, 3u);
    BOOST_REQUIRE_EQUAL(last.has_value(), true);
    BOOST_CHECK_EQUAL(*last, 56u);
    BOOST_REQUIRE_EQUAL(cached.size(), 3u);
    BOOST_CHECK_EQUAL(cached[0], 54u);
    BOOST_CHECK_EQUAL(cached[1], 55u);
    BOOST_CHECK_EQUAL(cached[2], 56u);
}

// truncate_journal() hands the journals that hold nothing but applied records to the recycle handler.
// The one the applied index falls in is kept -- it is the only one that can still hold a record above
// that index -- and so is every journal newer than it
BOOST_AUTO_TEST_CASE(test_truncate_journal_keeps_the_journal_the_applied_index_falls_in)
{
    CaseDir dirs("truncate_journal");
    const Config config = make_config(2);
    DirFd parent(dirs.data());

    bool written = false;
    std::vector<std::string> after_first;
    std::vector<std::string> after_second;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        RecycleBin bin(s, (dirs.root() / "recycle").string());
        RecycleHandler* handler = bin.register_handler("UncommittedJournal", 5);

        TransactionCache cache;
        UnappliedTxManager manager(s, config, handler);
        bool loaded = (co_await manager.load(parent.get(), kJOURNAL_DIR, 50, &cache)).ok();
        if (!loaded)
            co_return;
        written = (co_await manager.append(make_tx(51, 1))).ok()
            && (co_await manager.append(make_tx(52, 2))).ok()
            && (co_await manager.append(make_tx(53, 3))).ok()
            && (co_await manager.append(make_tx(54, 4))).ok()
            && (co_await manager.append(make_tx(55, 5))).ok()
            && (co_await manager.append(make_tx(56, 6))).ok();
        if (!written)
            co_return;

        // 53 falls in the directory named 52, so the one named 50 is all the chain has moved past
        co_await manager.truncate_journal(53);
        after_first = list_entries(dirs.journal());

        // 60 is past every record: only the newest directory is left
        co_await manager.truncate_journal(60);
        after_second = list_entries(dirs.journal());

        co_await manager.unload();
        co_await bin.stop();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(written, "appending 51 to 56 failed");
    BOOST_REQUIRE_EQUAL(after_first.size(), 2u);
    BOOST_CHECK_EQUAL(after_first[0], UnappliedTxManager::unapplied_journal_dir_name(52));
    BOOST_CHECK_EQUAL(after_first[1], UnappliedTxManager::unapplied_journal_dir_name(54));
    BOOST_REQUIRE_EQUAL(after_second.size(), 1u);
    BOOST_CHECK_EQUAL(after_second[0], UnappliedTxManager::unapplied_journal_dir_name(54));
}

// unload() gives the directory descriptor and every journal descriptor back, and the manager reports
// itself as no longer loaded -- the step a node takes before it hands the tree to another owner
BOOST_AUTO_TEST_CASE(test_unload_gives_its_descriptors_back)
{
    CaseDir dirs("unload");
    const Config config = make_config();
    DirFd parent(dirs.data());

    std::size_t before = 0;
    std::size_t while_loaded = 0;
    std::size_t after_unload = 0;
    bool loaded = false;
    bool appended = false;
    bool still_loaded = true;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TransactionCache cache;
        before = open_fd_count();
        UnappliedTxManager manager(s, config, nullptr);
        loaded = (co_await manager.load(parent.get(), kJOURNAL_DIR, 60, &cache)).ok();
        if (!loaded)
            co_return;
        appended = (co_await manager.append(make_tx(61, 1))).ok();
        while_loaded = open_fd_count();
        co_await manager.unload();
        still_loaded = manager.is_loaded();
        after_unload = open_fd_count();
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh directory did not load");
    BOOST_CHECK_MESSAGE(appended, "the append failed");
    BOOST_CHECK_GT(while_loaded, before);
    BOOST_CHECK_MESSAGE(!still_loaded, "the manager still reports itself as loaded after unload()");
    BOOST_CHECK_MESSAGE(after_unload <= before,
        "unload() left " << (after_unload - before) << " descriptors behind");
}

// the status endpoint reads the journal window: what the directory holds, not what the caller asked
// for, and an unloaded manager reports an empty structure rather than a stale window
BOOST_AUTO_TEST_CASE(test_dump_status_reports_the_journal_window)
{
    CaseDir dirs("status");
    const Config config = make_config();
    DirFd parent(dirs.data());

    bool loaded = false;
    bool appended = false;
    bool status_loaded = false;
    std::uint64_t first = 0;
    std::uint64_t last = 0;
    std::size_t files = 0;
    std::uint32_t capacity = 0;
    yyraft::raft::UnappliedStatus unloaded_status;

    run_on_ring([&](yyasio::Scheduler* s) -> yyasio::Task<void> {
        TransactionCache cache;
        UnappliedTxManager manager(s, config, nullptr);
        loaded = (co_await manager.load(parent.get(), kJOURNAL_DIR, 20, &cache)).ok();
        if (!loaded)
            co_return;
        appended = (co_await manager.append(make_tx(21, 1))).ok()
            && (co_await manager.append(make_tx(22, 2))).ok();

        yyraft::raft::UnappliedStatus status;
        manager.dump_status(&status);
        status_loaded = status.journal.loaded;
        first = status.journal.first_index;
        last = status.journal.last_index;
        files = status.journal.files.size();
        if (files == 1)
            capacity = status.journal.files[0].header.tx_capacity;

        co_await manager.unload();
        // a manager that gave its journal up reports nothing, not the window it used to hold
        manager.dump_status(&unloaded_status);
        co_return;
    });

    BOOST_REQUIRE_MESSAGE(loaded, "a fresh directory did not load");
    BOOST_REQUIRE_MESSAGE(appended, "appending 21 and 22 failed");
    BOOST_CHECK_MESSAGE(status_loaded, "a loaded manager reports its journal as unloaded");
    BOOST_CHECK_EQUAL(first, 21u);
    BOOST_CHECK_EQUAL(last, 22u);
    BOOST_REQUIRE_EQUAL(files, 1u);
    BOOST_CHECK_EQUAL(capacity, 1024u);
    BOOST_CHECK_MESSAGE(!unloaded_status.journal.loaded,
        "an unloaded manager still reports its journal as loaded");
    BOOST_CHECK(unloaded_status.journal.files.empty());
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace
