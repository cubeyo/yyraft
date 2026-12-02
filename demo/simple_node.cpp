#include <iostream>
#include <string>

#include <boost/program_options.hpp>

#include "raft.h"
#include "http.h"
#include "config.h"
#include "include/yyraft.h"

namespace po = boost::program_options;

class DummyUserNode : public yyraft::UserNode
{
public:
    bool apply(const std::string&) override
    {
        return true;
    }

    bool load_snapshot(const std::string&) override
    {
        return true;
    }

    bool take_snapshot(const std::string&) override
    {
        return true;
    }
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
