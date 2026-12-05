#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <string>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

#include <boost/program_options.hpp>

#include "raft.h"
#include "http.h"
#include "config.h"
#include "include/yyraft.h"

namespace po = boost::program_options;

// every node writes its applied user operations into ./user/data (relative to its cwd, which the
// cluster launcher sets to the node's own directory). the file is append-only: each apply lands one
// line plus a \n written without fsync (durability does not matter for a demo). take_snapshot copies the file into the segment's user
// snapshot directory under the same name ("data"), load_snapshot replaces ./user/data with what
// sits there (missing source is treated as empty, which is how a genesis segment looks).
//
// the file writes run on yyasio's worker pool: State::apply dispatches the call to
// UserNode::apply through yyasio::run_in_thread, so this class does its file writes inline. a mutex
// still serialises apply / take_snapshot / load_snapshot because those three can end up on
// different pool threads and share ./user/data.
class DummyUserNode : public yyraft::UserNode
{
public:
    static constexpr const char* kUserDir = "user";
    static constexpr const char* kUserFile = "user/data";
    static constexpr const char* kSnapshotFileName = "data";

    DummyUserNode()
    {
        std::error_code ec;
        std::filesystem::create_directories(kUserDir, ec);
        if (ec)
        {
            std::cerr << "DummyUserNode: mkdir " << kUserDir << ": " << ec.message() << "\n";
        }
        // make sure ./user/data exists so a subsequent read side (inventory, compare) sees a file
        int fd = ::open(kUserFile, O_RDWR | O_CREAT, 0644);
        if (fd < 0)
        {
            std::cerr << "DummyUserNode: open " << kUserFile << ": " << std::strerror(errno) << "\n";
        }
        else
        {
            ::close(fd);
        }
    }

    bool apply(const std::string& encoded_op) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        const int fd = ::open(kUserFile, O_WRONLY | O_APPEND | O_CREAT, 0644);
        if (fd < 0)
        {
            std::cerr << "DummyUserNode apply: open " << kUserFile
                      << ": " << std::strerror(errno) << "\n";
            return false;
        }

        std::string payload = encoded_op;
        payload.push_back('\n');
        if (!write_all(fd, payload))
        {
            std::cerr << "DummyUserNode apply: write " << kUserFile
                      << ": " << std::strerror(errno) << "\n";
            ::close(fd);
            return false;
        }
        ::close(fd);
        return true;
    }

    bool take_snapshot(const std::string& snapshot_dir) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        const std::string dst = snapshot_dir + "/" + kSnapshotFileName;
        if (!copy_file_to(kUserFile, dst))
        {
            std::cerr << "DummyUserNode take_snapshot: " << kUserFile << " -> " << dst
                      << ": " << std::strerror(errno) << "\n";
            return false;
        }
        return true;
    }

    bool load_snapshot(const std::string& snapshot_dir) override
    {
        std::lock_guard<std::mutex> lock(_mutex);
        const std::string src = snapshot_dir + "/" + kSnapshotFileName;
        const int src_fd = ::open(src.c_str(), O_RDONLY);
        if (src_fd < 0)
        {
            if (errno == ENOENT)
            {
                // a genesis-style snapshot has no user file at all: reset ./user/data to empty
                const int dst_fd = ::open(kUserFile, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (dst_fd < 0)
                {
                    std::cerr << "DummyUserNode load_snapshot: truncate " << kUserFile
                              << ": " << std::strerror(errno) << "\n";
                    return false;
                }
                ::close(dst_fd);
                return true;
            }
            std::cerr << "DummyUserNode load_snapshot: open " << src
                      << ": " << std::strerror(errno) << "\n";
            return false;
        }

        std::string data;
        if (!read_all(src_fd, &data))
        {
            std::cerr << "DummyUserNode load_snapshot: read " << src
                      << ": " << std::strerror(errno) << "\n";
            ::close(src_fd);
            return false;
        }
        ::close(src_fd);

        const int dst_fd = ::open(kUserFile, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (dst_fd < 0)
        {
            std::cerr << "DummyUserNode load_snapshot: open " << kUserFile
                      << ": " << std::strerror(errno) << "\n";
            return false;
        }
        if (!write_all(dst_fd, data))
        {
            std::cerr << "DummyUserNode load_snapshot: write " << kUserFile
                      << ": " << std::strerror(errno) << "\n";
            ::close(dst_fd);
            return false;
        }
        ::close(dst_fd);
        return true;
    }

private:
    static bool write_all(int fd, const std::string& data)
    {
        std::size_t off = 0;
        while (off < data.size())
        {
            const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
            if (n < 0)
            {
                if (errno == EINTR)
                    continue;
                return false;
            }
            if (n == 0)
            {
                errno = ENOSPC;
                return false;
            }
            off += static_cast<std::size_t>(n);
        }
        return true;
    }

    static bool read_all(int fd, std::string* out)
    {
        out->clear();
        char buf[4096];
        while (true)
        {
            const ssize_t n = ::read(fd, buf, sizeof(buf));
            if (n < 0)
            {
                if (errno == EINTR)
                    continue;
                return false;
            }
            if (n == 0)
                return true;
            out->append(buf, static_cast<std::size_t>(n));
        }
    }

    static bool copy_file_to(const std::string& src, const std::string& dst)
    {
        const int src_fd = ::open(src.c_str(), O_RDONLY);
        if (src_fd < 0)
            return false;
        std::string data;
        if (!read_all(src_fd, &data))
        {
            const int saved = errno;
            ::close(src_fd);
            errno = saved;
            return false;
        }
        ::close(src_fd);

        const int dst_fd = ::open(dst.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (dst_fd < 0)
            return false;
        if (!write_all(dst_fd, data))
        {
            const int saved = errno;
            ::close(dst_fd);
            errno = saved;
            return false;
        }
        ::close(dst_fd);
        return true;
    }

    std::mutex _mutex;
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
    bool _is_initial_leader;
    yyraft::p2p::Node* _p2p_node;
    yyraft::http::SimpleHttpServer* _http_server;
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

    // this demo drives the p2p layer only: p2p::Node just stores the raft pointer, and
    // nothing here feeds raft messages, so there is no raft::Node to hand over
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
    // run_in_thread hands its work to this pool rather than spawning a thread per call. it is
    // created here because the scheduler wants it built on the thread that will run the ring
    scheduler.create_thread_pool(5);

    DummyUserNode dummy_user_node;
    yyraft::raft::Node raft_node(&scheduler, &dummy_user_node, &secret_key.value(), config);
    yyraft::p2p::Node p2p_node(config, &raft_node, &scheduler);
    yyraft::http::SimpleHttpServer http_server(config, &scheduler);
    http_server.register_json_handler("GET", "/p2p/status", yyraft::http::handlers::P2PStatusHandler(&p2p_node));
    http_server.register_json_handler("GET", "/raft/status", yyraft::http::handlers::RaftStatusHandler(&raft_node));
    http_server.register_json_handler("POST", "/raft/submit", yyraft::http::handlers::SubmitOpHandler(&raft_node));
    http_server.register_json_handler("POST", "/raft/switch_leader", yyraft::http::handlers::SwitchLeaderHandler(&raft_node));
    http_server.register_json_handler("POST", "/raft/get_tx", yyraft::http::handlers::GetTxHandler(&raft_node));
    http_server.register_json_handler("POST", "/shutdown", yyraft::http::handlers::ShutdownHandler(&p2p_node));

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
