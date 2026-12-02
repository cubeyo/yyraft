#pragma once

#include "config.h"
#include "yyasio.h"
#include "p2p.h"

namespace yyraft
{

class Node
{
public:
    explicit Node(int listen_port, const std::string& seckey_file, yyasio::Scheduler* scheduler);
    void run();

private:
    p2p::Node _p2p_node;
};

} // namespace yyraft
