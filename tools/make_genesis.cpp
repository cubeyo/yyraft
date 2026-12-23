// Writes the index-0 segment a node boots from. The raft state machine has no bootstrap entry
// point of its own, so the state is packed by hand in the order State::unpack reads it and handed
// to SegmentHelper::create_segment -- the same path test/raft_unittest.cpp takes.
//
// Every node of a group has to be given a byte-identical genesis: same leader, same witness set,
// empty nonces. Nodes that disagree on the state before the first transaction can never converge.
#include <array>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <fcntl.h>

#include <boost/program_options.hpp>

#include "include/yyraft.h"
#include "io.h"
#include "segment.h"
#include "state.h"
#include "tool.h"
#include "yyasio.h"

namespace po = boost::program_options;

namespace
{

// Nothing in this tool applies an operation or snapshots the user state: create_segment only needs
// a non-null UserNode because the user half of the segment snapshot is taken through it.
class EmptyUserNode : public yyraft::UserNode
{
public:
    yyraft::ApplyStatus apply(const std::string&) override
    {
        return yyraft::ApplyStatus::Applied;
    }
    bool load_snapshot(const std::string&) override { return true; }
    bool take_snapshot(const std::string&) override { return true; }
};

int hex_digit(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

// 66 hex characters, most significant byte first -- the same order tool::hexlify prints, so a
// pubkey can be copied out of /raft/status straight into this tool
bool parse_pubkey(const std::string& hex, yyraft::encryption::pubkey_t* out)
{
    if (hex.size() != out->size() * 2)
        return false;

    for (std::size_t i = 0; i < out->size(); ++i)
    {
        const int hi = hex_digit(hex[i * 2]);
        const int lo = hex_digit(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return false;
        (*out)[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return true;
}

// one --witness can carry a comma separated list, and the option can be repeated
std::vector<std::string> expand(const std::vector<std::string>& values)
{
    std::vector<std::string> out;
    for (const auto& value : values)
    {
        std::size_t begin = 0;
        while (begin <= value.size())
        {
            const std::size_t comma = value.find(',', begin);
            const std::size_t end = comma == std::string::npos ? value.size() : comma;
            std::string item = value.substr(begin, end - begin);
            if (!item.empty())
                out.push_back(std::move(item));
            if (comma == std::string::npos)
                break;
            begin = comma + 1;
        }
    }
    return out;
}

int fail(const std::string& message)
{
    std::cerr << "make_genesis: " << message << "\n";
    return 1;
}

struct Job
{
    std::string data_dir;
    yyraft::raft::State* state = nullptr;
    bool created = false;
    std::string failure;
};

yyasio::Task<void> write_segment(yyasio::Scheduler* scheduler, std::shared_ptr<Job> job)
{
    const int data_fd = co_await yyasio::openat(
        scheduler, AT_FDCWD, job->data_dir.c_str(), O_RDONLY | O_DIRECTORY);
    if (data_fd < 0)
    {
        job->failure = "open " + job->data_dir + ": " + strerror(-data_fd);
        scheduler->stop();
        co_return;
    }

    const int segment_fd = co_await yyasio::openat(
        scheduler, data_fd, "segment", O_RDONLY | O_DIRECTORY);
    if (segment_fd < 0)
    {
        job->failure = "open " + job->data_dir + "/segment: " + strerror(-segment_fd);
        co_await yyraft::io::close(scheduler, data_fd);
        scheduler->stop();
        co_return;
    }

    yyraft::raft::SegmentHelper helper(scheduler, segment_fd);
    const yyraft::Result<void> made = co_await helper.create_segment(*job->state);
    job->created = made.ok();
    if (!made.ok())
        job->failure = std::string("create_segment: ") + strerror(-made.err());

    co_await yyraft::io::close(scheduler, segment_fd);
    co_await yyraft::io::close(scheduler, data_fd);
    scheduler->stop();
    co_return;
}

} // namespace

int main(int argc, char* argv[])
{
    po::options_description desc("Options");
    desc.add_options()
        ("help,h", "print help message")
        ("data-dir", po::value<std::string>()->default_value("data"),
         "node data directory; the segment is written below its segment/ subdirectory")
        ("leader", po::value<std::string>()->required(),
         "pubkey of the initial leader, 66 hex characters")
        ("witness", po::value<std::vector<std::string>>()->required(),
         "witness pubkeys in 66 hex characters, repeatable or comma separated; the group has to be odd");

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
        std::cerr << "Error: " << e.what() << "\n\n" << desc << "\n";
        return 1;
    }

    yyraft::encryption::pubkey_t leader {};
    if (!parse_pubkey(vm["leader"].as<std::string>(), &leader))
        return fail("--leader is not 66 hex characters");

    std::set<yyraft::encryption::pubkey_t> witnesses;
    for (const auto& hex : expand(vm["witness"].as<std::vector<std::string>>()))
    {
        yyraft::encryption::pubkey_t witness {};
        if (!parse_pubkey(hex, &witness))
            return fail("--witness " + hex + " is not 66 hex characters");
        witnesses.insert(witness);
    }

    if (witnesses.size() % 2 == 0)
        return fail("the witness group has " + std::to_string(witnesses.size()) +
            " members: a group has to be odd");
    if (!witnesses.contains(leader))
        return fail("the leader is not one of the witnesses");

    // the state before the first transaction: index 0, so the journal of this segment starts at 1
    std::ostringstream genesis;
    yyraft::message::pack(genesis, std::uint64_t { 0 });
    yyraft::message::pack(genesis, leader);
    yyraft::message::pack(genesis, witnesses);
    yyraft::message::pack(genesis, std::map<std::uint64_t, std::set<std::uint64_t>> { });

    EmptyUserNode user_node;
    yyraft::raft::State state(&user_node);
    if (!state.unpack(genesis.str()))
        return fail("the packed genesis does not unpack");
    if (state.index() != 0)
        return fail("the packed genesis is not at index 0");

    const std::string data_dir = vm["data-dir"].as<std::string>();
    const std::string segment_dir = data_dir + "/segment";
    std::error_code ec;
    std::filesystem::create_directories(segment_dir, ec);
    if (ec)
        return fail("create " + segment_dir + ": " + ec.message());

    const std::string existing =
        segment_dir + "/" + yyraft::raft::SegmentHelper::segment_dir_name(0);
    if (std::filesystem::exists(existing))
        return fail(existing + " already exists: remove it first to write a new genesis");

    yyasio::Scheduler scheduler;
    if (scheduler.init(64) != yyasio::YYASIO_OK)
        return fail("scheduler init failed");

    auto job = std::make_shared<Job>();
    job->data_dir = data_dir;
    job->state = &state;

    // the coroutine frame holds the closure, so the lambda itself carries the job by value and the
    // pointee outlives the loop
    auto task = [job](yyasio::Scheduler* s) -> yyasio::Task<void> {
        co_await write_segment(s, job);
        co_return;
    };
    task(&scheduler).detach();
    scheduler.run();

    if (!job->created)
        return fail(job->failure);

    std::cout << "genesis written: " << existing << "\n"
              << "  leader    " << yyraft::tool::hexlify(leader) << "\n"
              << "  witnesses " << witnesses.size() << "\n";
    return 0;
}
