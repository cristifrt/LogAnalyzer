#include "window.hpp"

#include "scorer.hpp"

SlidingWindow::SlidingWindow(uint64_t window_size)
    : window_size_(window_size), watermark_ts_(0), has_watermark_(false) {}

const Ranking& SlidingWindow::add(const Entry& event) {
  if (!has_watermark_ || event.ts > watermark_ts_) {
    watermark_ts_ = event.ts;
    has_watermark_ = true;
  }

  const bool has_cutoff = watermark_ts_ >= window_size_;
  const uint64_t cutoff = has_cutoff ? watermark_ts_ - window_size_ : 0;
  while (has_cutoff && !events_by_ts_.empty() &&
         events_by_ts_.begin()->first < cutoff) {
    auto oldest = events_by_ts_.begin();
    const Entry& old_event = oldest->second;
    const std::string& old_ip = old_event.ip;
    uint64_t& old_c = counts_[old_ip].target_count[old_event.target];
    counts_[old_ip].sum_c_log2_c -= c_log2_c(old_c);
    old_c -= 1;
    counts_[old_ip].sum_c_log2_c += c_log2_c(old_c);

    if (old_c == 0) counts_[old_ip].target_count.erase(old_event.target);

    if (old_event.isErr) counts_[old_ip].errors--;
    if (--counts_[old_ip].total == 0) {
      ranking_.erase(old_ip);
      counts_.erase(old_ip);
    } else {
      counts_[old_ip].score = computeScore(counts_[old_ip]);
      ranking_.update(old_ip, counts_[old_ip]);
    }
    events_by_ts_.erase(oldest);
  }

  if (has_cutoff && event.ts < cutoff) return ranking_;

  events_by_ts_.emplace(event.ts, event);
  counts_[event.ip].total++;
  counts_[event.ip].errors += event.isErr;
  uint64_t& c = counts_[event.ip].target_count[event.target];
  counts_[event.ip].sum_c_log2_c -= c_log2_c(c);
  c += 1;
  counts_[event.ip].sum_c_log2_c += c_log2_c(c);

  counts_[event.ip].score = computeScore(counts_[event.ip]);
  ranking_.update(event.ip, counts_[event.ip]);
  return ranking_;
}
