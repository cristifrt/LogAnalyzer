#include "scorer.hpp"

#include <algorithm>
#include <cmath>

double c_log2_c(const uint64_t c)
{
    return c == 0 ? 0.0 : c * std::log2(c);
}

double entropy(const Stats &counts)
{
    if (counts.total <= 1)
        return 0.0;
    return std::max(0.0, std::log2(counts.total) - counts.sum_c_log2_c / counts.total);
}

double computeScore(const Stats &counts)
{
    if (counts.total == 0 || counts.errors == 0)
        return 0.0;
    double errors = static_cast<double>(counts.errors);
    double total = static_cast<double>(counts.total);
    double base = (errors * errors) / total;
    double h_norm = (counts.total <= 1)
                        ? 0.0
                        : entropy(counts) / std::log2(total);
    return base * (2 * h_norm - 1);
}

activity_type determineActivity(const Stats &counts)
{
    if (std::abs(counts.score) < 1)
        return activity_type::normal;
    if (std::abs(counts.score) < 2)
        return activity_type::uncertain;
    return counts.score < 0 ? activity_type::bruteForce : activity_type::scan;
}
