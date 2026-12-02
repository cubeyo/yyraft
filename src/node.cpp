#include "node.h"

namespace yyraft
{

void Node::run()
{
    _p2p_node.run();
}

}
