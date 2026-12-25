#pragma once

#include <cstddef>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "types.hpp"

class Ranking {
 public:
  Ranking() = default;
  Ranking(const Ranking&) = delete;
  Ranking& operator=(const Ranking&) = delete;

  void update(const std::string& ip, const Stats& stats);
  void erase(const std::string& ip);
  std::vector<RankRow> topRows(std::size_t top_n) const;

 private:
  struct RankOrder {
    bool operator()(const RankRow& a, const RankRow& b) const;
  };

  using RankSet = std::set<RankRow, RankOrder>;

  RankSet rows_;
  std::unordered_map<std::string, RankSet::iterator> rows_by_ip_;
};

void printRanking(const Ranking& ranking, std::size_t top_n = 10);
