#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>

struct Entry
{
    uint64_t ts;
    std::string ip;
    bool isErr;
    std::string target;
};

struct Stats
{
    uint64_t total = 0;
    uint64_t errors = 0;
    std::unordered_map<std::string, uint64_t> target_count;
    double sum_c_log2_c = 0.0;
    double score = 0;
};

enum class activity_type
{
    normal,
    uncertain,
    bruteForce,
    scan
};

struct RankRow
{
    std::string ip;
    activity_type type;
    double score;
    uint64_t total;
};
