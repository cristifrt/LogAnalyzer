#include "ranking.hpp"

#include <algorithm>
#include <cmath>
#include <iostream>

#include "scorer.hpp"

bool Ranking::RankOrder::operator()(const RankRow& a,
                                    const RankRow& b) const {
  if (std::abs(a.score) != std::abs(b.score))
    return std::abs(a.score) > std::abs(b.score);
  if (a.total != b.total) return a.total > b.total;
  return a.ip < b.ip;
}

void Ranking::update(const std::string& ip, const Stats& stats) {
  erase(ip);
  auto row = rows_.insert(
      RankRow{ip, determineActivity(stats), stats.score, stats.total});
  rows_by_ip_.emplace(ip, row.first);
}

void Ranking::erase(const std::string& ip) {
  auto it = rows_by_ip_.find(ip);
  if (it == rows_by_ip_.end()) return;

  rows_.erase(it->second);
  rows_by_ip_.erase(it);
}

std::vector<RankRow> Ranking::topRows(std::size_t top_n) const {
  std::vector<RankRow> rows;
  rows.reserve(std::min(top_n, rows_.size()));
  for (auto it = rows_.begin(); it != rows_.end() && rows.size() < top_n;
       ++it) {
    rows.push_back(*it);
  }
  return rows;
}

void printRanking(const Ranking& ranking, std::size_t top_n) {
  std::vector<RankRow> rows = ranking.topRows(top_n);
  std::cout << "--- LEADERBOARD ---\n";
  std::cout << "0 = normal, 1 = uncertain, 2 = brute-force, 3 = scan\n";
  for (std::size_t i = 0; i < rows.size(); ++i) {
    std::cout << (i + 1) << ". " << rows[i].ip << '\t'
              << static_cast<int>(rows[i].type) << "\tscore=" << rows[i].score
              << "\ttotal=" << rows[i].total << '\n';
  }
}
