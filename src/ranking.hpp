#pragma once

#include <cstddef>
#include <string>
#include <unordered_map>

#include "types.hpp"

void printRanking(const std::unordered_map<std::string, Stats> &counts, std::size_t top_n = 10);
