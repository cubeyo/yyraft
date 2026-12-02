# yyraft

A distributed consensus library written in C++20, borrowing the core ideas of
Raft while replacing its commit rule. ([中文](README_cn.md))

* **Difference from Raft.** Raft depends on a stable link between the leader and
  a majority of nodes, so a flaky leader can stall the whole cluster. Here peers
  communicate over a P2P network: the leader is only the entry point that assigns
  ordering, and whether a transaction is committed is decided by every witness on
  its own, by counting the signatures it observes on the network.
* **Identity.** Following common practice in blockchain systems, peers authenticate
  each other and sign transactions with secp256k1 ECDSA. Verification recovers the
  public key straight from the signature, so a message never carries the signer's
  identity alongside it. If a node goes down and comes back on another address, it
  rejoins under the same identity as long as it keeps its private key.
* **Network assumptions.** The leader does not have to reach every node, and the
  network does not have to be fully connected. It is enough that each node reaches
  some others, and that the network as a whole is not partitioned.

## Glossary

* **Ledger** — the state machine the nodes maintain together, split into an internal
  ledger (the witness public-key list and the leader's key) and an external ledger
  (the application's own data, maintained by the user of the library).
* **Operation** — the smallest change to the ledger. Either an internal one (add or
  remove witnesses, elect a new leader) or a user-defined one, which is handed to
  the application's own interface to act on the external ledger.
* **Transaction** — a set of operations that occupies one globally increasing index.
  Nodes must agree on the order of transactions, and that order drives the state
  machine. An ordinary transaction is signed and broadcast by the leader first. An
  election transaction is the exception: the witness that noticed the leader going
  silent signs and broadcasts it, so the initiator is not the leader (principles 5
  and 6).
* **Witness** — a node with a vote on the validity of transactions.
* **Signature / vote** — a witness that accepts a transaction signs it and broadcasts
  the signature. Any node that sees that broadcast counts it as a yes from that
  witness.
* **Pending transaction** — one this node has signed, but for which it has not yet
  collected a majority of witness signatures locally.
* **Committed transaction** — one for which a node has collected a majority of
  witness signatures. It then treats the transaction as final: irreversible, part of
  the permanent ledger.
* **Committed in fact** — a transaction for which a majority of signatures exists on
  the network objectively, whether or not any node has observed it. This is a global
  property; a single node can only infer it by listening to signature traffic.
* **Tally** — a transaction's vote count: the number of distinct witnesses whose
  public key can be recovered from a signature on it *and* belongs to the witness set
  of the ledger snapshot that index falls in (see principle 2). Signatures are
  deduplicated by public key, and signatures from non-witnesses are discarded.

## Algorithm

The goal is for every node to agree on the transaction sequence, so that the ledgers
they maintain hold the same state.

* A witness announces its approval by signing a transaction asymmetrically and
  broadcasting the signature.
* Transaction indexes increase monotonically and leave no holes: an election
  transaction consumes an index too. Once an index is settled (principle 1), no other
  transaction will ever use it.
* With N witnesses, a quorum is Q = ⌊N/2⌋ + 1. Since N is always odd (principle 2),
  Q also equals (N + 1) / 2.
* The ledger holds every witness's public key, so any node can verify from its own
  ledger whether a given witness voted on a transaction. Adding and removing
  witnesses is itself an operation that goes through the same sign-and-broadcast
  process, and changes must come in pairs so that N stays odd (principle 2).

## Consistency principles

These keep the ledger from forking.

* **Principle 1 — one transaction per index.** An index is *settled* for a node when
  the node signed the transaction at it, executed it (including direct execution
  under principle 4), or explicitly voided it. Once an index is settled, every
  signature request and signature message for a different transaction at that index
  is refused and ignored. A node persists a transaction before broadcasting its
  signature, so that it still remembers what it settled across a restart.
* **Principle 2 — a factual majority is final.** Once (in fact) a majority of
  witnesses have signed a transaction at some index, that transaction is guaranteed
  to reach the final state machine and cannot be rolled back ("committed in fact").
  A node cannot observe global state in real time, so it decides for itself whether
  signatures are past the majority, purely by listening to other witnesses.
  * The denominator N is taken from the ledger snapshot at that index — the witness
    set as of the previous committed transaction — not from the set the node happens
    to hold now, and not from the witnesses currently alive. A lagging node must
    catch up to that snapshot before it may judge a majority; otherwise two nodes
    would use different N for the same transaction, two majories would no longer
    intersect, and the ledger would fork.
  * Consequence: a transaction that changes the witness set is judged against the set
    *before* the change. A newly added witness does not vote on its own admission.
  * N must stay odd, because an even N admits an all-participating tie that never
    resolves (see the liveness section). The rule that keeps N odd is that a witness
    change must contain an even number of additions and removals together; electing a
    leader is not constrained this way. N = 1 is the smallest allowed value.
* **Principle 3 — strict order.** A node executes transactions in index order and may
  not start the next one before its local ledger has reached the state left by the
  previous one.
* **Principle 4 — execute what is decided, discard its rival.** When a node sees a
  signed majority for the transaction at its next expected index, it executes that
  transaction immediately and deletes every local candidate at the same index,
  whether or not it had signed them. The index of a deleted transaction counts as
  settled (principle 1), so later signatures for it are ignored and the state machine
  is never advanced from it.

## Keeping the cluster live

P2P delivery is not guaranteed to reach everyone in time, so a fallback keeps the
cluster progressing when a message is missed.

* Every node exchanges heartbeats with the peers it is connected to. A heartbeat says:
  1. the highest committed index this node holds, and 2. the highest pending index.
* A node that receives a heartbeat then: 1. compares committed indexes — if it is
  behind it requests the committed transactions and their signatures and advances its
  ledger, if it is ahead it pushes them out; 2. compares pending indexes — if the peer
  holds a transaction this node lacks (by index), it requests it and signs it only
  once the preconditions for voting are met (see next section) and the transaction
  validates. It does not follow the peer's signature blindly.

## The leader and its election

* Unlike Raft, the leader has exactly one job here: to be the entry point that signs a
  transaction first. The leader does not commit anything; each node decides commit
  status for itself from the signature traffic on the P2P network. Which node is
  leader is itself part of the ledger, and electing one is an operation — so as soon
  as the transaction holding it is committed, every node's leader changes with it.
* To prove it is alive, the leader broadcasts heartbeats continuously.
* **Precondition for voting.** Verifying signatures does not require the leader to be
  in the pool: a transaction with Q witness signatures has a majority. But a witness
  signs an ordinary transaction only after seeing the leader's signature on it. While
  the leader lives, ordering is the leader's job and witnesses do not propose ordinary
  transactions themselves. Election transactions are the exception, signed first by
  the witness that starts them (principles 5 and 6).
* **Principle 5.** A node that has lost the leader's heartbeat past the election
  timeout starts an election only if it holds no pending transaction. With a pending
  transaction it must not.
* **Principle 6.** When it starts an election, the node elects as leader the witness
  that follows the current one in the order of the witness public keys in the ledger
  snapshot (principle 2). So concurrently initiated elections all nominate the same
  leader: there is only one possible election transaction content at an index.

## Safety argument

Let X be the highest index committed in fact, N the number of witnesses in the ledger
snapshot at X, and Q = ⌊N/2⌋ + 1 (same notation as above). N is odd, so N − Q = ⌊N/2⌋
and 2Q − N = 1. "Voted" below means the witness has signed; "settled" keeps the meaning
of principle 1 (signed or executed). Set sizes are written |set-1| and so on.

From the assumption:

1. At least Q witnesses voted on transaction X — that is what "committed in fact"
   means. Call the witnesses that settled X `set-A`, so |set-A| >= Q.
2. At most N − Q voted on X+1, otherwise X+1 would already be committed in fact.
   Call them `set-1`. Note these voted without completing a majority, so they are
   still pending, not committed.
3. At most N − Q have not settled X at all. Call them `set-3`.

By principle 3, voting for X+1 requires settling X first, so `set-1` ⊆ `set-A`. There
is therefore at least one witness that settled X and did not vote on X+1: `set-2`, with
|set-2| >= Q − (N − Q) = 2Q − N = 1.

Sizes: |set-1| <= N − Q, |set-2| >= 1, |set-3| <= N − Q; the three sets are disjoint
and cover all witnesses. Nodes in `set-1` cannot start an election (pending transaction,
principle 5). `set-2` can, at index X + 1. `set-3` can, at an index <= X.

**Safety (no fork).** First a lemma: every witness in `set-A` has settled exactly one
transaction at every index in 1..X (principles 1 and 3). So an election transaction
below X proposed by `set-3` can gather votes only inside `set-3`, i.e. at most
N − Q < Q, and can never be committed in fact — even if it was broadcast and later
voided locally. The argument rests on "settled" rather than "signed": under principle 4
a node may execute an index without signing it, and only counting execution as settling
gives the conclusion that it will not vote for a rival at any index in 1..X.

At most two candidates can exist at index X+1: the ordinary transaction the leader
proposed before it disconnected, and the election transaction from `set-2`. By principle
6 all concurrently initiated elections are identical, so they are one transaction, not
a third candidate. By principle 1 a witness can vote for only one of them, the two vote
pools are disjoint, and therefore at most one reaches a majority. That is the guarantee
against forking.

`set-3` gradually learns transaction X over the P2P network. Since X already holds a
majority of signatures, principle 4 makes those nodes void their low-index election
transaction at once and pull transactions starting at X+1 from peers. They will meet
either (a) the election transaction from `set-2` or (b) the pending transaction at
`set-1`, and sign whichever they see first (principle 1). Either choice is compatible
with "at most one can reach a majority".

**Liveness (does it progress)?**

* If all witnesses vote: with odd N, any split (a, N − a) has max(a, N − a) >= Q, so one
  side has a majority and index X+1 always settles. This is why principle 2 requires odd N.
* With even N a symmetric N/2 : N/2 tie is possible: neither side reaches Q = N/2 + 1,
  and since every node then has a pending transaction, principle 5 forbids all of them
  from starting an election. The cluster deadlocks with everyone alive.
* Oddness removes ties; it does not add fault tolerance. If any witness is unreachable,
  the votes available fall short of N and neither side may reach Q, so progress then
  depends on the missing witness rejoining.

## Preconditions and trust assumptions

* **Malicious nodes are not defended against.** As in Raft, safety rests on every
  witness honestly following principle 1 (one settled transaction per index). The
  protocol neither detects nor punishes violations, and has no appeal or penalty path
  for an invalid transaction.
* **But forking requires at least one witness to double-sign an index.** For two
  different transactions at one index to both reach a majority, their vote sets A and B
  satisfy |A| >= Q and |B| >= Q, so |A ∩ B| >= |A| + |B| − N >= 2Q − N = 1 with odd N:
  some witness voted for both. Hence a single honest witness prevents a fork at that
  index, and one malicious node — a malicious leader included — cannot fork the ledger
  by itself; it can only make its own view differ from the others'. This reasoning also
  depends on tallying votes per deduplicated witness and on taking the majority against
  the snapshot for that index (principle 2).
* **Requirements on the external ledger.** The consensus guarantee covers only the
  transaction sequence, so the application's external ledger must be deterministic
  (same prefix state plus same sequence gives the same result) and idempotent under
  replay of an already committed transaction. Otherwise nodes can agree on the sequence
  and still end up with different external state.
* **What the network assumption really means.** Full connectivity is not needed, only
  that each node reaches some others. "Not partitioned" means there is no cut with
  fewer than Q witnesses on one side; otherwise neither side can gather a majority,
  nothing advances, and the cluster resumes only when connectivity is restored.

## Build

Requires a C++20 compiler and liburing. Boost is needed only for the unit tests;
secp256k1 and nlohmann/json are vendored under `src/thirdparty/`.

```bash
cmake -S . -B build
cmake --build build -j          # libyyraft.a, demo/simple_node, tools/make_genesis
```

To build and run the tests:

```bash
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build -j
ctest --test-dir build
```

## Trying it out

`demo/run_simple_cluster.py` manages a local cluster of `demo/simple_node` processes
interactively: it provisions one directory per node (named by its node id), creates a
genesis segment, starts and stops nodes, submits operations, and reports state.

```bash
python3 demo/run_simple_cluster.py 5
```

From its menu: create the genesis (4), start the cluster (5), watch node status (1),
submit an operation (8) or a concurrent flood of them (9), check that every node holds
identical transactions over an index range (12), and print the P2P connection topology
(13).

## Repository layout

    src/include/yyraft.h   public header of the library
    src/*.h src/*.cpp      consensus, p2p, journal, segment, snapshot, io, logging
    src/thirdparty/yyasio/yyasio.h
                           the coroutine scheduler and io_uring wrapper this runs on
    demo/                  simple_node reference app and the cluster manager script
    tools/make_genesis     genesis segment generator
    test/                  Boost.Test unit tests

## License

MIT — see [LICENSE](LICENSE). Vendored third-party sources keep their own licenses
under `src/thirdparty/`.
