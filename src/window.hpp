#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>

#include "ranking.hpp"

class SlidingWindow {
 public:
  explicit SlidingWindow(uint64_t window_size);

  const Ranking& add(const Entry& event);

 private:
  uint64_t window_size_;
  uint64_t watermark_ts_;
  bool has_watermark_;
  std::multimap<uint64_t, Entry> events_by_ts_;
  std::unordered_map<std::string, Stats> counts_;
  Ranking ranking_;
};
