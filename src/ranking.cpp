#include "ranking.hpp"

#include <algorithm>
#include <iostream>
#include <vector>

#include "scorer.hpp"

void printRanking(const std::unordered_map<std::string, Stats> &counts, std::size_t top_n)
{
    std::vector<RankRow> rows;

    for (const auto &[ip, st] : counts)
    {
        rows.push_back(RankRow{ip, determineActivity(st), st.score, st.total});
    }

    std::sort(rows.begin(), rows.end(), [](const RankRow &a, const RankRow &b)
              {
        if (a.score != b.score)
            return a.score > b.score;
        if (a.total != b.total)
            return a.total > b.total;
        return a.ip < b.ip; });

    std::cout << "--- LEADERBOARD ---\n";
    std::cout << "0 = normal, 1 = uncertain, 2 = brute-force, 3 = scan\n";
    const std::size_t limit = std::min(top_n, rows.size());
    for (std::size_t i = 0; i < limit; ++i)
    {
        std::cout << (i + 1) << ". " << rows[i].ip << '\t'
                  << static_cast<int>(rows[i].type)
                  << "\tscore=" << rows[i].score
                  << "\ttotal=" << rows[i].total << '\n';
    }
}
