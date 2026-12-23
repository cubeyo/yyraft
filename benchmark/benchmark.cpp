// One raft node per process, launched by run_benchmark.py exactly as demo/simple_node is launched
// by run_simple_cluster.py. The startup is the same; what this binary adds is one endpoint,
// POST /stress, which puts a batch of user operations on the local node's raft log through
// Node::process_user_op -- in process, no HTTP in the measured path -- with <concurrency>
// coroutines in flight, and answers with what each of them did.
//
// Each producer waits for its operation to be applied, not merely to enter a transaction, so the
// run is closed loop: at most <concurrency> operations are in flight and the latency it reports is
// the whole submit -> applied path. What that costs is an open loop number -- the rate at which
// operations could be admitted if nothing waited -- which is no longer measured here.
//
// Everything a run needs to be judged is in that answer: landed and failed counts, end-to-end
// latency percentiles, the applied counters before and after, and the gossip counters. There is
// deliberately no other endpoint: the caller that finds the leader, waits for the topology to
// converge and watches the operations land asks this same endpoint with total = 0, which runs
// nothing and reports the node's state.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include <boost/program_options.hpp>

#include "config.h"
#include "error_code.h"
#include "http.h"
#include "log.h"
#include "raft.h"
#include "include/yyraft.h"

namespace po = boost::program_options;

namespace
{

auto sLogger = yyraft::log::get_logger("benchmark");

/// byte count of the payload one user operation carries
constexpr std::size_t kOpContentBytes = 20;
/// how many producer coroutines a single /stress is allowed to start
constexpr std::uint64_t kMaxConcurrency = 4096;
/// a nonce is a 32 bit field on the wire, so a run has to refuse to number past this
constexpr std::uint64_t kMaxNonce = std::numeric_limits<std::uint32_t>::max();
/// latency samples are kept for the percentiles; past this many the extras are counted but not stored
constexpr std::size_t kMaxLatencySamples = 1u << 20;

/// \brief where this process starts numbering its nonces
/// The state machine remembers the nonces it has applied and drops a repeat, and a benchmark node is
/// routinely restarted on the data directory of an earlier run (run_benchmark.py --keep). Restarting
/// the numbering at 1 would make every operation of the new run a duplicate: it is admitted into a
/// transaction and then silently dropped when applied, so the run would never complete. Drawing the
/// start at random keeps a restart clear of the old numbers; the space is 32 bit and a run takes a
/// few thousand, so a collision between two runs is not something to design around.
std::uint64_t random_nonce_start()
{
    std::random_device device;
    const std::uint64_t drawn = (static_cast<std::uint64_t>(device()) << 16) ^ device();
    // stay below half the space: a run numbers upward from here and needs room for its own operations
    return 2 + drawn % (kMaxNonce / 2);
}

std::string err_code_name(yyraft::ErrCode code)
{
    switch (code)
    {
    case yyraft::ErrCode::Success: return "success";
    case yyraft::ErrCode::AlreadyExist: return "already_exist";
    case yyraft::ErrCode::IOError: return "io_error";
    case yyraft::ErrCode::NotFound: return "not_found";
    case yyraft::ErrCode::DataCorrupt: return "data_corrupt";
    case yyraft::ErrCode::Invalid: return "invalid";
    case yyraft::ErrCode::NotLeader: return "not_leader";
    case yyraft::ErrCode::UserError: return "user_error";
    case yyraft::ErrCode::Busy: return "busy";
    case yyraft::ErrCode::NotRunning: return "not_running";
    case yyraft::ErrCode::Timeout: return "timeout";
    case yyraft::ErrCode::NotApplied: return "not_applied";
    case yyraft::ErrCode::Failed: return "failed";
    }
    return "unknown";
}

/// \brief the user state machine of a benchmark node
/// It stores nothing: a run measures how many operations raft can take and commit, not what
/// applying them costs. apply() only counts what landed, and that count is the "every operation
/// completed" signal the report is built on -- State::apply calls it once per applied user op.
class CountingUserNode : public yyraft::UserNode
{
public:
    yyraft::ApplyStatus apply(const std::string&) override
    {
        // State::apply hands the whole transaction to a worker thread, so this runs off the
        // scheduler thread and has to be atomic
        _applied_ops.fetch_add(1, std::memory_order_relaxed);
        return yyraft::ApplyStatus::Applied;
    }

    bool take_snapshot(const std::string&) override { return true; }
    bool load_snapshot(const std::string&) override { return true; }

    std::uint64_t applied_ops() const { return _applied_ops.load(std::memory_order_relaxed); }

private:
    std::atomic<std::uint64_t> _applied_ops { 0 };
};

/// \brief the payload of the operation with sequence number <seq>
/// The content is opaque to the node, and only its byte count shows up in the transaction, so a
/// deterministic 20 byte string is enough: drawing it at random would put a cost on the sending
/// side that has nothing to do with what is being measured
std::string op_content(std::uint64_t seq)
{
    std::string content(kOpContentBytes, 'b');
    char digits[24];
    const int len = std::snprintf(digits, sizeof digits, "%llu", static_cast<unsigned long long>(seq));
    for (int i = 0; i < len && static_cast<std::size_t>(i) < kOpContentBytes; ++i)
        content[static_cast<std::size_t>(i)] = digits[i];
    return content;
}

struct LatencySummary
{
    double min_us = 0;
    double p50_us = 0;
    double p90_us = 0;
    double p99_us = 0;
    double max_us = 0;
    double avg_us = 0;
};

/// \brief end-to-end latency percentiles (submit -> applied), nearest rank
/// The sample set is empty when every submission was refused, which answers zeros rather than
/// pretending to a latency that was never measured
LatencySummary summarize(std::vector<std::uint64_t> samples)
{
    LatencySummary summary;
    if (samples.empty())
        return summary;

    std::sort(samples.begin(), samples.end());
    const std::size_t n = samples.size();
    const auto at = [&samples, n](double percentile) -> double {
        // nearest rank: ceil(p/100 * n), 1 based, clamped into [1, n]
        const auto rank = static_cast<std::size_t>(std::ceil(percentile / 100.0 * static_cast<double>(n)));
        const std::size_t index = std::clamp<std::size_t>(rank, 1, n) - 1;
        return static_cast<double>(samples[index]) / 1000.0;
    };

    double total_ns = 0;
    for (const auto value : samples)
        total_ns += static_cast<double>(value);

    summary.min_us = static_cast<double>(samples.front()) / 1000.0;
    summary.p50_us = at(50.0);
    summary.p90_us = at(90.0);
    summary.p99_us = at(99.0);
    summary.max_us = static_cast<double>(samples.back()) / 1000.0;
    summary.avg_us = total_ns / static_cast<double>(n) / 1000.0;
    return summary;
}

nlohmann::json counters_to_json(const yyraft::raft::RaftStatus::Counters& counters)
{
    nlohmann::json one;
    one["tx_msgs_sent"] = counters.tx_msgs_sent;
    one["tx_payloads_sent"] = counters.tx_payloads_sent;
    one["raft_msgs_sent"] = counters.raft_msgs_sent;
    one["tx_msgs_received"] = counters.tx_msgs_received;
    one["sigs_received"] = counters.sigs_received;
    one["feed_rounds"] = counters.feed_rounds;
    one["apply_rounds"] = counters.apply_rounds;
    one["apply_skips"] = counters.apply_skips;
    one["committed"] = counters.committed;
    return one;
}

/// \brief what one node reports about itself at one instant
/// This is both the whole answer to a total = 0 request and the "before"/"after" halves of a run,
/// so a caller never has to read two different shapes. <applied_ops> is handed in rather than read
/// from the user node here: the two halves of a run are taken at different moments and the value
/// has to belong to the moment its snapshot does
nlohmann::json snapshot_to_json(const yyraft::raft::RaftStatus& status, std::uint64_t applied_ops)
{
    nlohmann::json data;
    data["node_id"] = status.node_id;
    data["pubkey"] = status.pubkey;
    data["initialized"] = status.state.initialized;
    data["leader"] = status.state.leader;
    data["is_leader"] = status.state.initialized && status.state.leader == status.pubkey;
    // the index the state machine has applied, and the operations it has run through the user
    // machine: the second one is the count a caller waits on to know a batch has landed
    data["applied_index"] = status.state.index;
    data["applied_ops"] = applied_ops;
    data["peer_count"] = status.peers.size();
    data["cache_size"] = status.cache.size;
    data["nonce_indices"] = status.state.nonces;
    data["counters"] = counters_to_json(status.counters);
    return data;
}

/// \brief the state of one /stress run
/// It lives on the handler's frame. The handler stays suspended until the last producer reports,
/// so the detached producers always point at something alive -- and because every one of them runs
/// on the scheduler thread, the fields they update need no locks
struct StressRun
{
    explicit StressRun(yyasio::Scheduler* scheduler)
        : done(scheduler) {}

    yyraft::raft::Node* node = nullptr;

    std::uint64_t total = 0;
    std::uint64_t concurrency = 1;
    std::uint32_t nonce_base = 0;
    std::uint64_t expire_index = 0;

    /// operations that were submitted and applied; each one waited for its transaction to land
    std::size_t landed = 0;
    std::size_t failed = 0;
    /// ErrCode name -> how many operations it refused
    std::map<std::string, std::size_t> failures;
    std::vector<std::uint64_t> latency_ns;
    /// operations that landed but whose latency was not kept (see kMaxLatencySamples)
    std::size_t latency_dropped = 0;

    /// the next sequence number to hand out; every producer claims one per operation it sends
    std::uint64_t claimed = 0;
    /// producers that have left; the last one sets the latch
    std::uint64_t workers_done = 0;

    std::chrono::steady_clock::time_point started;
    std::chrono::steady_clock::time_point finished;

    /// the latch the handler waits on; the last producer is the only setter
    yyasio::Event<int> done;

    /// an answer that is not ok is either a refusal (Invalid, Busy, ...), a wait that timed out,
    /// or a transaction that landed with a different id: the benchmark counts them the same way,
    /// by the ErrCode name, because what it wants is the rate of operations that really applied
    void record(const yyraft::raft::Node::ProcessOpResult& result, std::uint64_t took_ns)
    {
        if (!result.ok())
        {
            ++failed;
            failures[err_code_name(result.code())] += 1;
            return;
        }

        ++landed;
        if (latency_ns.size() < kMaxLatencySamples)
            latency_ns.push_back(took_ns);
        else
            ++latency_dropped;
    }
};

/// \brief one producer coroutine: claim the next operation, submit it, wait for it to be applied,
/// record the answer
/// The loop ends once the run has handed out every operation; the claim past the total is what
/// makes the producers stop without a shared stop flag. Waiting here rather than in the handler is
/// what keeps <concurrency> operations, and only that many, in flight
yyasio::Task<void> stress_producer(StressRun* run)
{
    while (true)
    {
        const std::uint64_t seq = run->claimed++;
        if (seq >= run->total)
            break;

        const auto started = std::chrono::steady_clock::now();
        auto landed = co_await run->node->process_user_op(
            static_cast<std::uint32_t>(run->nonce_base + seq),
            op_content(seq),
            run->expire_index);
        const auto took = std::chrono::steady_clock::now() - started;
        run->record(landed, static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(took).count()));
    }

    if (++run->workers_done == run->concurrency)
        run->done.set(1);
}

/// \brief POST /stress: {total, concurrency?} in, the run's report out
/// total = 0 is the report without a run, which is what a caller uses to find the leader, to wait
/// for the peers to connect and to watch the operations commit.
/// The server copies a handler per request, so the flag that refuses a second concurrent run and
/// the nonce cursor live in a Shared the copies share, not in the copy itself.
class StressHandler
{
public:
    StressHandler(yyraft::raft::Node* node, yyasio::Scheduler* scheduler,
        const CountingUserNode* user_node)
        : _node(node)
        , _scheduler(scheduler)
        , _user_node(user_node)
        , _shared(std::make_shared<Shared>())
    {}

    yyasio::Task<void> operator()(const nlohmann::json& request, nlohmann::json& response) const;

private:
    struct Shared
    {
        bool running = false;
        /// the next nonce a run would hand out. the state machine drops a repeated nonce -- including
        /// the ones an earlier run on this data directory left behind -- so every operation of every
        /// run has to carry its own
        std::uint64_t next_nonce = random_nonce_start();
    };

    yyraft::raft::Node* const _node;
    yyasio::Scheduler* const _scheduler;
    const CountingUserNode* const _user_node;
    std::shared_ptr<Shared> const _shared;
};

yyasio::Task<void> StressHandler::operator()(const nlohmann::json& request,
    nlohmann::json& response) const
{
    // total is required and may be 0; concurrency defaults to one operation in flight
    if (!request.is_object()
        || !request.contains("total") || !request["total"].is_number_unsigned()
        || (request.contains("concurrency") && !request["concurrency"].is_number_unsigned()))
    {
        response["status"] = "error";
        response["message"] = "total (unsigned) is required, concurrency (unsigned) is optional";
        co_return;
    }

    const std::uint64_t total = request["total"].get<std::uint64_t>();
    std::uint64_t concurrency = request.contains("concurrency")
        ? request["concurrency"].get<std::uint64_t>() : 1;
    concurrency = std::clamp<std::uint64_t>(concurrency, 1, kMaxConcurrency);

    yyraft::raft::RaftStatus status;
    _node->dump_status(&status);
    const std::uint64_t applied_ops_before = _user_node->applied_ops();

    response["status"] = "ok";
    response["data"] = snapshot_to_json(status, applied_ops_before);

    if (total == 0)
        co_return; // the report alone: nothing is submitted

    if (!status.state.initialized)
    {
        response["status"] = "not_ready";
        response["message"] = "the state machine has no genesis yet";
        co_return;
    }

    if (status.state.leader != status.pubkey)
    {
        response["status"] = "not_leader";
        response["message"] = "operations are only accepted by the leader";
        co_return;
    }

    if (_shared->running)
    {
        response["status"] = "busy";
        response["message"] = "another /stress run is still in flight";
        co_return;
    }

    if (total > kMaxNonce - _shared->next_nonce)
    {
        response["status"] = "error";
        response["message"] = "this node has handed out every 32 bit nonce";
        co_return;
    }

    StressRun run(_scheduler);
    run.node = _node;
    run.total = total;
    run.concurrency = std::min(concurrency, total);
    run.nonce_base = static_cast<std::uint32_t>(_shared->next_nonce);
    _shared->next_nonce += total;
    // the window has to cover the whole run plus whatever the node has not committed yet:
    // remove_expired_nonce drops the nonces of an index once it is applied, and a nonce dropped too
    // early would let a repeat of the same operation be applied twice
    run.expire_index = status.state.index + total + 1000;
    run.latency_ns.reserve(static_cast<std::size_t>(std::min<std::uint64_t>(total, kMaxLatencySamples)));

    LOG_INFO(sLogger)
        ("Event", "StressStart")
        ("Total", total)
        ("Concurrency", run.concurrency)
        ("NonceBase", run.nonce_base)
        ("ExpireIndex", run.expire_index);

    _shared->running = true;
    run.started = std::chrono::steady_clock::now();
    for (std::uint64_t i = 0; i < run.concurrency; i++)
        stress_producer(&run).detach();
    co_await run.done.wait();
    run.finished = std::chrono::steady_clock::now();
    _shared->running = false;

    const double elapsed = std::chrono::duration<double>(run.finished - run.started).count();
    const LatencySummary latency = summarize(std::move(run.latency_ns));

    // the node's own view once every producer has left. Every producer left only after its own
    // operation applied, so the leader half of the commit is already done here; a follower can
    // still be a round behind, which is what the caller's own wait is for. The counters beside it
    // are the gossip side of the run, not a second view of the same numbers
    yyraft::raft::RaftStatus after;
    _node->dump_status(&after);

    nlohmann::json data = snapshot_to_json(after, _user_node->applied_ops());
    data["before"] = snapshot_to_json(status, applied_ops_before);
    data["total"] = total;
    data["concurrency"] = run.concurrency;
    data["landed"] = run.landed;
    data["failed"] = run.failed;

    nlohmann::json failures = nlohmann::json::object();
    for (const auto& [reason, count] : run.failures)
        failures[reason] = count;
    data["failures"] = failures;

    data["nonce_base"] = run.nonce_base;
    data["expire_index"] = run.expire_index;
    data["elapsed_seconds"] = elapsed;
    data["landed_ops_per_second"] = elapsed > 0
        ? static_cast<double>(run.landed) / elapsed : 0.0;

    nlohmann::json lat;
    lat["min_us"] = latency.min_us;
    lat["p50_us"] = latency.p50_us;
    lat["p90_us"] = latency.p90_us;
    lat["p99_us"] = latency.p99_us;
    lat["max_us"] = latency.max_us;
    lat["avg_us"] = latency.avg_us;
    lat["samples"] = run.landed - run.latency_dropped;
    data["latency_us"] = lat;

    response["data"] = data;

    LOG_INFO(sLogger)
        ("Event", "StressDone")
        ("Landed", run.landed)
        ("Failed", run.failed)
        ("ElapsedSeconds", elapsed)
        ("LandedOpsPerSecond", data["landed_ops_per_second"]);

    co_return;
}

struct RunClosure
{
    RunClosure(yyraft::raft::Node* raft_node, yyraft::p2p::Node* p2p_node,
        yyraft::http::SimpleHttpServer* http_server)
        : _raft_node(raft_node)
        , _p2p_node(p2p_node)
        , _http_server(http_server)
    {}

    yyasio::Task<void> run()
    {
        co_await _raft_node->run();
        _p2p_node->run();
        _http_server->run();
    }

    yyraft::raft::Node* _raft_node;
    yyraft::p2p::Node* _p2p_node;
    yyraft::http::SimpleHttpServer* _http_server;
};

} // namespace

int main(int argc, char* argv[])
{
    po::options_description desc("Options");
    desc.add_options()
        ("help,h", "print help message")
        ("port", po::value<int>()->required(), "listen port")
        ("seckey-file", po::value<std::string>()->required(),
         "raw 32 byte secp256k1 private key file (openssl rand -out key.bin 32)")
        ("http-sock-file", po::value<std::string>(), "unix socket file for HTTP server")
        ("initial-peer", po::value<std::vector<std::string>>(), "initial peer in ip:port format (can be specified multiple times)")
        ("peer-db-file", po::value<std::string>(), "file for peer database");

    po::variables_map vm;
    try
    {
        po::store(po::parse_command_line(argc, argv, desc), vm);

        if (vm.count("help"))
        {
            std::cout << desc << "\n";
            return 0;
        }

        po::notify(vm);
    }
    catch (const po::error& e)
    {
        std::cerr << "Error: " << e.what() << "\n\n";
        std::cerr << desc << "\n";
        return 1;
    }

    yyraft::Config config;
    const int port = vm["port"].as<int>();
    if (port <= 0)
    {
        std::cerr << "Invalid port: " << port << "\n";
        return 1;
    }
    config.p2p.listen_port = port;

    const std::string seckey_file = vm["seckey-file"].as<std::string>();
    config.p2p.seckey_file = seckey_file;

    if (vm.count("http-sock-file"))
        config.http.sock_file = vm["http-sock-file"].as<std::string>();

    if (vm.count("peer-db-file"))
        config.p2p.peer_db_file = vm["peer-db-file"].as<std::string>();

    auto secret_key = yyraft::encryption::load_private_key(seckey_file);
    if (!secret_key)
    {
        std::cerr << "Failed to load private key: " << seckey_file << "\n";
        return 1;
    }

    yyasio::Scheduler scheduler;
    if (auto err = scheduler.init(512); err != yyasio::YYASIO_OK)
    {
        std::cerr << "Scheduler init failed: " << static_cast<int>(err) << "\n";
        return 1;
    }
    // the user machine is applied on this pool rather than on a thread per call; it is created
    // here because the scheduler wants it built on the thread that will run the ring
    scheduler.create_thread_pool(5);

    CountingUserNode user_node;
    yyraft::raft::Node raft_node(&scheduler, &user_node, &secret_key.value(), config);
    yyraft::p2p::Node p2p_node(config, &raft_node, &scheduler);
    yyraft::http::SimpleHttpServer http_server(config, &scheduler);
    http_server.register_json_handler("POST", "/stress",
        StressHandler(&raft_node, &scheduler, &user_node));

    // the closure stays on the stack for as long as main runs: the detached coroutine holds a
    // pointer to it, so a temporary would be read after its scope had ended
    RunClosure closure(&raft_node, &p2p_node, &http_server);
    closure.run().detach();

    if (vm.count("initial-peer"))
    {
        for (const auto& peer : vm["initial-peer"].as<std::vector<std::string>>())
        {
            const auto colon_pos = peer.rfind(':');
            if (colon_pos == std::string::npos)
            {
                std::cerr << "Invalid peer format: " << peer << " (expected ip:port)\n";
                return 1;
            }
            const std::string ip = peer.substr(0, colon_pos);
            const int peer_port = std::stoi(peer.substr(colon_pos + 1));
            p2p_node.connect_to_peer(ip, peer_port);
        }
    }

    LOG_INFO(sLogger)
        ("Event", "BenchmarkNodeUp")
        ("Port", port)
        ("HttpSockFile", config.http.sock_file);

    scheduler.run();

    return 0;
}
