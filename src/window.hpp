#pragma once

#include <cstdint>
#include <deque>
#include <string>
#include <unordered_map>

#include "types.hpp"

class SlidingWindow
{
public:
    explicit SlidingWindow(uint64_t window_size);

    void add(const Entry &event);
    const std::unordered_map<std::string, Stats> &counts() const;

private:
    uint64_t window_size_;
    std::deque<Entry> queue_;
    std::unordered_map<std::string, Stats> counts_;
};
