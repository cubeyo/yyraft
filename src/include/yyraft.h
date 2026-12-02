#pragma once

#include <string>

namespace yyraft
{

class UserNode
{
public:
    virtual bool apply(const std::string& encoded_op) = 0;
    virtual bool take_snapshot(const std::string& snapshot_dir) = 0;
    virtual bool load_snapshot(const std::string& snapshot_dir) = 0;
};

}