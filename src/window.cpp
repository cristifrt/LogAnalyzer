#include "window.hpp"

#include "scorer.hpp"

SlidingWindow::SlidingWindow(uint64_t window_size)
    : window_size_(window_size)
{
}

void SlidingWindow::add(const Entry &event)
{
    queue_.push_back(event);
    counts_[event.ip].total++;
    counts_[event.ip].errors += event.isErr;
    uint64_t &c = counts_[event.ip].target_count[event.target];
    counts_[event.ip].sum_c_log2_c -= c_log2_c(c);
    c += 1;
    counts_[event.ip].sum_c_log2_c += c_log2_c(c);

    counts_[event.ip].score = computeScore(counts_[event.ip]);

    while (!queue_.empty() && event.ts > queue_.front().ts && event.ts - queue_.front().ts > window_size_)
    {
        const std::string &old_ip = queue_.front().ip;

        uint64_t &old_c = counts_[old_ip].target_count[queue_.front().target];
        counts_[old_ip].sum_c_log2_c -= c_log2_c(old_c);
        old_c -= 1;
        counts_[old_ip].sum_c_log2_c += c_log2_c(old_c);

        if (old_c == 0)
            counts_[old_ip].target_count.erase(queue_.front().target);

        if (queue_.front().isErr)
            counts_[old_ip].errors--;
        if (--counts_[old_ip].total == 0)
        {
            counts_.erase(old_ip);
        }
        else
        {
            counts_[old_ip].score = computeScore(counts_[old_ip]);
        }
        queue_.pop_front();
    }
}

const std::unordered_map<std::string, Stats> &SlidingWindow::counts() const
{
    return counts_;
}
