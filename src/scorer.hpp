#pragma once

#include <cstdint>

#include "types.hpp"

double c_log2_c(const uint64_t c);
double entropy(const Stats& counts);
double computeScore(const Stats& counts);
activity_type determineActivity(const Stats& counts);
