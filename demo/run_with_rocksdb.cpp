#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <boost/program_options.hpp>
#include <rocksdb/db.h>
#include <rocksdb/options.h>
#include <rocksdb/utilities/checkpoint.h>

#include "raft.h"
#include "http.h"
#include "config.h"
#include "include/yyraft.h"

namespace po = boost::program_options;

// Every node stores its state machine in ./user/rocksdb (relative to its cwd, which the cluster
// launcher sets to the node's own directory). User operations use the format
// "update|key|value" or "delete|key|value"; RocksDB writes use default write options and rely on
// the raft segment snapshot/journal for durability rather than syncing every operation.
//
// take_snapshot writes a RocksDB checkpoint under <snapshot_dir>/rocksdb, and load_snapshot
// replaces ./user/rocksdb with that checkpoint before reopening it. A missing checkpoint is treated
// as a genesis snapshot with an empty state machine. State::apply calls this class on yyasio worker
// threads, while snapshot calls also arrive there, so a mutex serializes all three operations.
class RocksUserNode : public yyraft::UserNode
{
public:
    static constexpr const char* kDbDir = "user/rocksdb";
    static constexpr const char* kSnapshotDbName = "rocksdb";

    RocksUserNode() : _db_dir(kDbDir)
    {
        _ok = open_db();
    }

    ~RocksUserNode()
    {
        close_db();
    }

    bool ok() const
    {
        return _ok;
    }

    yyraft::ApplyStatus apply(const std::string& encoded_op) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (!_db)
        {
            std::cerr << "RocksUserNode apply: database is not open\n";
            return yyraft::ApplyStatus::Fatal;
        }

        const std::size_t first = encoded_op.find('|');
        const std::size_t second = first == std::string::npos
            ? std::string::npos
            : encoded_op.find('|', first + 1);
        if (first == std::string::npos || second == std::string::npos)
        {
            std::cerr << "RocksUserNode apply: malformed operation: " << encoded_op << "\n";
            return yyraft::ApplyStatus::Fatal;
        }

        const std::string op = encoded_op.substr(0, first);
        const std::string key = encoded_op.substr(first + 1, second - first - 1);
        const std::string value = encoded_op.substr(second + 1);
        if (key.empty() || (op != "update" && op != "delete"))
        {
            std::cerr << "RocksUserNode apply: unsupported operation: " << encoded_op << "\n";
            return yyraft::ApplyStatus::Fatal;
        }

        rocksdb::WriteOptions write_options;
        const rocksdb::Status st = op == "update"
            ? _db->Put(write_options, key, value)
            : _db->Delete(write_options, key);
        if (!st.ok())
        {
            std::cerr << "RocksUserNode apply: RocksDB " << op << " failed: "
                      << st.ToString() << "\n";
            return yyraft::ApplyStatus::Fatal;
        }
        return yyraft::ApplyStatus::Applied;
    }

    bool take_snapshot(const std::string& snapshot_dir) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (!_db)
        {
            std::cerr << "RocksUserNode take_snapshot: database is not open\n";
            return false;
        }

        const std::string checkpoint_dir =
            snapshot_dir + "/" + kSnapshotDbName;
        rocksdb::Checkpoint* raw = nullptr;
        rocksdb::Status st = rocksdb::Checkpoint::Create(_db.get(), &raw);
        if (!st.ok())
        {
            std::cerr << "RocksUserNode take_snapshot: Checkpoint::Create failed: "
                      << st.ToString() << "\n";
            return false;
        }
        std::unique_ptr<rocksdb::Checkpoint> checkpoint(raw);
        // log_size_for_flush == 0 flushes all column families so the checkpoint files are complete
        st = checkpoint->CreateCheckpoint(checkpoint_dir, 0);
        if (!st.ok())
        {
            std::cerr << "RocksUserNode take_snapshot: CreateCheckpoint to "
                      << checkpoint_dir << " failed: " << st.ToString() << "\n";
            return false;
        }
        return true;
    }

    bool load_snapshot(const std::string& snapshot_dir) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        const std::filesystem::path snapshot_db =
            std::filesystem::path(snapshot_dir) / kSnapshotDbName;

        std::error_code ec;
        const bool has_checkpoint = std::filesystem::exists(snapshot_db, ec);
        if (ec)
        {
            std::cerr << "RocksUserNode load_snapshot: stat " << snapshot_db
                      << ": " << ec.message() << "\n";
            return false;
        }
        if (has_checkpoint &&
            !std::filesystem::is_regular_file(snapshot_db / "CURRENT", ec))
        {
            std::cerr << "RocksUserNode load_snapshot: missing checkpoint CURRENT under "
                      << snapshot_db;
            if (ec)
                std::cerr << ": " << ec.message();
            std::cerr << "\n";
            return false;
        }
        ec.clear();

        close_db();
        const std::filesystem::path db_dir(_db_dir);
        std::filesystem::path old_dir = db_dir;
        old_dir += ".old";
        std::filesystem::remove_all(old_dir, ec);
        ec.clear();

        if (!has_checkpoint)
        {
            // a genesis snapshot has no user data: reset the working database to empty
            std::filesystem::remove_all(db_dir, ec);
            if (ec)
            {
                std::cerr << "RocksUserNode load_snapshot: reset " << db_dir
                          << ": " << ec.message() << "\n";
                open_db();
                return false;
            }
            return open_db();
        }

        const bool working_exists = std::filesystem::exists(db_dir, ec);
        if (ec)
        {
            std::cerr << "RocksUserNode load_snapshot: stat " << db_dir
                      << ": " << ec.message() << "\n";
            open_db();
            return false;
        }

        bool moved_old = false;
        if (working_exists)
        {
            std::filesystem::rename(db_dir, old_dir, ec);
            if (ec)
            {
                std::cerr << "RocksUserNode load_snapshot: rename " << db_dir
                          << " to " << old_dir << ": " << ec.message() << "\n";
                open_db();
                return false;
            }
            moved_old = true;
        }

        std::filesystem::create_directories(db_dir.parent_path(), ec);
        if (ec)
        {
            std::cerr << "RocksUserNode load_snapshot: create " << db_dir.parent_path()
                      << ": " << ec.message() << "\n";
            if (moved_old)
            {
                std::error_code restore_ec;
                std::filesystem::rename(old_dir, db_dir, restore_ec);
            }
            open_db();
            return false;
        }

        std::filesystem::copy(snapshot_db, db_dir,
                              std::filesystem::copy_options::recursive, ec);
        if (ec)
        {
            std::cerr << "RocksUserNode load_snapshot: copy " << snapshot_db
                      << " to " << db_dir << ": " << ec.message() << "\n";
            std::error_code cleanup_ec;
            std::filesystem::remove_all(db_dir, cleanup_ec);
            if (moved_old)
            {
                std::error_code restore_ec;
                std::filesystem::rename(old_dir, db_dir, restore_ec);
            }
            open_db();
            return false;
        }

        if (moved_old)
        {
            std::error_code cleanup_ec;
            std::filesystem::remove_all(old_dir, cleanup_ec);
        }
        return open_db();
    }

private:
    bool open_db()
    {
        std::error_code ec;
        std::filesystem::create_directories(_db_dir, ec);
        if (ec)
        {
            std::cerr << "RocksUserNode: create " << _db_dir << ": "
                      << ec.message() << "\n";
            return false;
        }

        rocksdb::Options options;
        options.create_if_missing = true;
        std::unique_ptr<rocksdb::DB> raw;
        const rocksdb::Status st = rocksdb::DB::Open(options, _db_dir, &raw);
        if (!st.ok())
        {
            std::cerr << "RocksUserNode: open RocksDB at " << _db_dir << ": "
                      << st.ToString() << "\n";
            return false;
        }
        _db = std::move(raw);
        _ok = true;
        return true;
    }

    void close_db()
    {
        _db.reset();
        _ok = false;
    }

    std::mutex _mutex;
    std::string _db_dir;
    std::unique_ptr<rocksdb::DB> _db;
    bool _ok = false;
};

struct RunClosure
{
    RunClosure(yyraft::raft::Node* raft_node, yyraft::p2p::Node* p2p_node, yyraft::http::SimpleHttpServer* http_server)
    : _raft_node(raft_node)
    , _p2p_node(p2p_node)
    , _http_server(http_server)
    {
    }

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

// An operator's stop, as opposed to the SIGTERM a launcher sends. The reply goes out first, then
// the node winds down in the order that leaves nothing running behind it: p2p first, so no new
// message reaches raft from here on; raft next, which closes the descriptors it owns and answers
// the waits still parked on its submit and apply queues; the http server after that, since it is
// the channel this reply travelled on and it counts its own connections; the scheduler last.
struct StopNodeHandler
{
    StopNodeHandler(yyraft::raft::Node* raft_node, yyraft::p2p::Node* p2p_node,
                    yyraft::http::SimpleHttpServer* http_server, yyasio::Scheduler* scheduler)
    : _raft_node(raft_node)
    , _p2p_node(p2p_node)
    , _http_server(http_server)
    , _scheduler(scheduler)
    {
    }

    yyasio::Task<void> operator()(const nlohmann::json&, nlohmann::json& response) const
    {
        // the four handles travel by value: the server copies this handler into the connection
        // that carried the request and frees that copy when the connection ends, so a chain that
        // held on to `this` would read freed memory the moment the reply went out
        stop_chain(_raft_node, _p2p_node, _http_server, _scheduler).detach();
        response["status"] = "ok";
        co_return;
    }

private:
    static constexpr long kPeerStopBudgetMs = 30000;
    static constexpr long kHttpStopBudgetMs = 5000;
    static constexpr long kPollIntervalMs = 100;

    static yyasio::Task<void> sleep_ms(yyasio::Scheduler* scheduler, long ms)
    {
        co_await yyasio::sleep(scheduler, std::chrono::milliseconds(ms));
        co_return;
    }

    static yyasio::Task<void> stop_chain(yyraft::raft::Node* raft_node, yyraft::p2p::Node* p2p_node,
                                         yyraft::http::SimpleHttpServer* http_server,
                                         yyasio::Scheduler* scheduler)
    {
        co_await sleep_ms(scheduler, kPollIntervalMs);

        p2p_node->shutdown();
        for (long waited = 0;
             waited < kPeerStopBudgetMs && p2p_node->_status != yyraft::p2p::Node::STOPPED;
             waited += kPollIntervalMs)
        {
            co_await sleep_ms(scheduler, kPollIntervalMs);
        }
        co_await raft_node->stop();

        http_server->stop();
        for (long waited = 0;
             waited < kHttpStopBudgetMs && !http_server->stopped();
             waited += kPollIntervalMs)
        {
            co_await sleep_ms(scheduler, kPollIntervalMs);
        }

        scheduler->stop();
        co_return;
    }

    yyraft::raft::Node* _raft_node;
    yyraft::p2p::Node* _p2p_node;
    yyraft::http::SimpleHttpServer* _http_server;
    yyasio::Scheduler* _scheduler;
};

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
    int port = vm["port"].as<int>();
    if (port <= 0)
    {
        std::cerr << "Invalid port: " << port << "\n";
        return 1;
    }
    config.p2p.listen_port = port;

    std::string seckey_file = vm["seckey-file"].as<std::string>();
    config.p2p.seckey_file = seckey_file;

    if (vm.count("http-sock-file"))
    {
        config.http.sock_file = vm["http-sock-file"].as<std::string>();
    }

    if (vm.count("peer-db-file"))
    {
        config.p2p.peer_db_file = vm["peer-db-file"].as<std::string>();
    }

    auto secret_key = yyraft::encryption::load_private_key(seckey_file);
    if (!secret_key)
    {
        std::cerr << "Failed to load private key: " << seckey_file << "\n";
        return 1;
    }

    yyasio::Scheduler scheduler;
    if (auto err = scheduler.init(256); err != yyasio::YYASIO_OK)
    {
        std::cerr << "Scheduler init failed: " << static_cast<int>(err) << "\n";
        return 1;
    }
    scheduler.create_thread_pool(5);

    RocksUserNode rocks_user_node;
    if (!rocks_user_node.ok())
    {
        std::cerr << "Failed to open RocksDB state machine under " << RocksUserNode::kDbDir << "\n";
        return 1;
    }

    yyraft::raft::Node raft_node(&scheduler, &rocks_user_node, &secret_key.value(), config);
    yyraft::p2p::Node p2p_node(config, &raft_node, &scheduler);
    yyraft::http::SimpleHttpServer http_server(config, &scheduler);
    http_server.register_json_handler("GET", "/p2p/status", yyraft::http::handlers::P2PStatusHandler(&p2p_node));
    http_server.register_json_handler("GET", "/raft/status", yyraft::http::handlers::RaftStatusHandler(&raft_node));
    http_server.register_json_handler("POST", "/raft/submit", yyraft::http::handlers::SubmitOpHandler(&raft_node));
    http_server.register_json_handler("POST", "/raft/switch_leader", yyraft::http::handlers::SwitchLeaderHandler(&raft_node));
    http_server.register_json_handler("POST", "/raft/get_tx", yyraft::http::handlers::GetTxHandler(&raft_node));
    http_server.register_json_handler("POST", "/shutdown", yyraft::http::handlers::ShutdownHandler(&p2p_node));
    http_server.register_json_handler("POST", "/stop", StopNodeHandler(&raft_node, &p2p_node, &http_server, &scheduler));

    // the closure stays on the stack for as long as main runs: the detached coroutine holds a
    // pointer to it, so a temporary would be read after its scope had ended
    RunClosure closure(&raft_node, &p2p_node, &http_server);
    closure.run().detach();

    if (vm.count("initial-peer"))
    {
        for (const auto& peer : vm["initial-peer"].as<std::vector<std::string>>())
        {
            auto colon_pos = peer.rfind(':');
            if (colon_pos == std::string::npos)
            {
                std::cerr << "Invalid peer format: " << peer << " (expected ip:port)\n";
                return 1;
            }
            std::string ip = peer.substr(0, colon_pos);
            int peer_port = std::stoi(peer.substr(colon_pos + 1));
            p2p_node.connect_to_peer(ip, peer_port);
        }
    }

    scheduler.run();

    return 0;
}
