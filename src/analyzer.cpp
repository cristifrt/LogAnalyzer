#include <iostream>
#include <algorithm>
#include <cstdint>
#include <cmath>
#include <string>
#include <deque>
#include <unordered_map>
#include <cctype>
#include <ctime>
#include <vector>

using namespace std;

struct Entry
{
    uint64_t ts;
    string ip;
    bool isErr;
    string target;
};

struct Stats
{
    uint64_t total = 0;
    uint64_t errors = 0;
    unordered_map<string, uint64_t> target_count;
    double sum_c_log2_c = 0.0;
    double score = 0;
};

enum class activity_type
{
    normal,
    uncertain,
    bruteForce,
    scan
};

struct RankRow
{
    string ip;
    activity_type type;
    double score;
    uint64_t total;
};

bool isError(const string &event)
{
    if (event == "ssh_fail" || event == "invalid_user")
        return true;
    return event.length() == 3 &&
           (event[0] == '4' || event[0] == '5') &&
           isdigit(static_cast<unsigned char>(event[1])) &&
           isdigit(static_cast<unsigned char>(event[2]));
}

bool sshTimeParser(const string &raw_ts, uint64_t &out_ts)
{
    string full = "2027 " + raw_ts;
    tm tm{};
    const char *end = strptime(full.c_str(), "%Y %b %d %H:%M:%S", &tm);
    if (end == nullptr || *end != '\0')
        return false;
    time_t epoch = timegm(&tm);
    if (epoch < 0)
        return false;
    out_ts = static_cast<uint64_t>(epoch);
    return true;
}

bool httpTimeParser(const string &raw_ts, uint64_t &out_ts)
{
    if (raw_ts.size() != 26 || raw_ts[20] != ' ')
        return false;

    string dt_part = raw_ts.substr(0, 20);
    string tz_part = raw_ts.substr(21, 5);

    std::tm tm{};
    const char *end = strptime(dt_part.c_str(), "%d/%b/%Y:%H:%M:%S", &tm);
    if (end == nullptr || *end != '\0')
        return false;

    char sign = tz_part[0];
    if ((sign != '+' && sign != '-') ||
        !isdigit(static_cast<unsigned char>(tz_part[1])) ||
        !isdigit(static_cast<unsigned char>(tz_part[2])) ||
        !isdigit(static_cast<unsigned char>(tz_part[3])) ||
        !isdigit(static_cast<unsigned char>(tz_part[4])))
    {
        return false;
    }

    int tz_hours = (tz_part[1] - '0') * 10 + (tz_part[2] - '0');
    int tz_mins = (tz_part[3] - '0') * 10 + (tz_part[4] - '0');
    if (tz_hours > 23 || tz_mins > 59)
        return false;

    int64_t offset_sec = (tz_hours * 3600 + tz_mins * 60) * (sign == '+' ? 1 : -1);
    time_t local_as_utc = timegm(&tm);
    int64_t utc_epoch = static_cast<int64_t>(local_as_utc) - offset_sec;
    if (utc_epoch < 0)
        return false;

    out_ts = static_cast<uint64_t>(utc_epoch);
    return true;
}

bool sshParser(const string &input, Entry &event)
{
    if (input.size() < 15 || input.find("sshd[") == string::npos)
        return false;
    if (!sshTimeParser(input.substr(0, 15), event.ts))
        return false;
    if (input.find("Failed password") != string::npos)
        event.isErr = true;
    else if (input.find("Accepted ") != string::npos)
        event.isErr = false;
    else
        return false;

    size_t from_pos = input.find(" from ");
    if (from_pos == string::npos)
        return false;

    size_t ip_start = from_pos + 6;
    size_t ip_end = input.find(' ', ip_start);
    event.ip = (ip_end == string::npos) ? input.substr(ip_start) : input.substr(ip_start, ip_end - ip_start);
    if (event.ip.empty())
        return false;

    size_t for_pos = input.find(" for ");
    if (for_pos == string::npos)
        return false;

    size_t target_start = for_pos + 5;
    if (input.compare(target_start, 13, "invalid user ") == 0)
        target_start += 13;
    size_t target_end = input.find(' ', target_start);
    event.target = (target_end == string::npos) ? input.substr(target_start) : input.substr(target_start, target_end - target_start);

    return !event.target.empty();
}

bool httpParser(const string &input, Entry &event)
{
    size_t sp = input.find(' ');
    if (sp == string::npos || sp == 0)
        return false;

    event.ip = input.substr(0, sp);

    size_t lb = input.find('[');
    size_t rb = (lb == string::npos) ? string::npos : input.find(']', lb + 1);
    if (rb == string::npos)
        return false;

    if (!httpTimeParser(input.substr(lb + 1, rb - lb - 1), event.ts))
        return false;

    size_t q1 = input.find(" \"", rb);
    size_t q2 = (q1 == string::npos) ? string::npos : input.find('"', q1 + 2);
    if (q2 == string::npos || q2 + 4 >= input.size() || input[q2 + 1] != ' ')
        return false;

    string status = input.substr(q2 + 2, 3);
    if (!isdigit(static_cast<unsigned char>(status[0])) ||
        !isdigit(static_cast<unsigned char>(status[1])) ||
        !isdigit(static_cast<unsigned char>(status[2])))
    {
        return false;
    }

    event.isErr = isError(status);

    string request = input.substr(q1 + 2, q2 - q1 - 2);
    size_t sp1 = request.find(' ');
    size_t sp2 = (sp1 == string::npos) ? string::npos : request.find(' ', sp1 + 1);
    if (sp2 == string::npos)
        return false;

    event.target = request.substr(sp1 + 1, sp2 - sp1 - 1);
    return !event.target.empty();
}

bool tsvParser(const string &input, Entry &event)
{
    size_t t1 = input.find('\t');
    size_t t2 = (t1 == string::npos) ? string::npos : input.find('\t', t1 + 1);
    size_t t3 = (t2 == string::npos) ? string::npos : input.find('\t', t2 + 1);
    if (t3 == string::npos || input.find('\t', t3 + 1) != string::npos)
        return false;

    string ts_str = input.substr(0, t1);

    if (ts_str.empty() || !std::isdigit(static_cast<unsigned char>(ts_str[0])))
        return false;

    try
    {
        size_t parsed = 0;
        event.ts = stoull(ts_str, &parsed);
        if (parsed != ts_str.size())
            return false;
    }
    catch (const exception &)
    {
        return false;
    }

    event.ip = input.substr(t1 + 1, t2 - t1 - 1);
    if (event.ip.empty())
    {
        return false;
    }

    string event_str = input.substr(t2 + 1, t3 - t2 - 1);
    event.isErr = isError(event_str);

    string target = input.substr(t3 + 1);
    if (target.empty())
        return false;
    event.target = target;
    return true;
}

bool generalParser(const string &input, Entry &event)
{
    if (input.find('\t') != string::npos)
        return tsvParser(input, event);
    size_t sp = input.find(' ');
    if (sp == 3 && input.find("sshd[") != string::npos)
        return sshParser(input, event);
    else
        return httpParser(input, event);
}

double c_log2_c(const uint64_t c)
{
    return c == 0 ? 0.0 : c * log2(c);
}

double entropy(const Stats &counts)
{
    if (counts.total <= 1)
        return 0.0;
    return max(0.0, log2(counts.total) - counts.sum_c_log2_c / counts.total);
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
                        : entropy(counts) / log2(total);
    return base * (2 * h_norm - 1);
}

activity_type determineActivity(const Stats &counts)
{
    if (abs(counts.score) < 1)
        return activity_type::normal;
    if (abs(counts.score) < 2)
        return activity_type::uncertain;
    return counts.score < 0 ? activity_type::bruteForce : activity_type::scan;
}

void printRanking(const unordered_map<string, Stats> &counts, size_t top_n = 10)
{
    vector<RankRow> rows;

    for (auto &[ip, st] : counts)
    {
        rows.push_back(RankRow{ip, determineActivity(st), st.score, st.total});
    }

    sort(rows.begin(), rows.end(), [](const RankRow &a, const RankRow &b)
         {
        if (a.score != b.score)
            return a.score > b.score;
        if (a.total != b.total)
            return a.total > b.total;
        return a.ip < b.ip; });

    cout << "--- LEADERBOARD ---\n";
    cout << "0 = normal, 1 = uncertain, 2 = brute-force, 3 = scan\n";
    const size_t limit = min(top_n, rows.size());
    for (size_t i = 0; i < limit; ++i)
    {
        cout << (i + 1) << ". " << rows[i].ip << '\t'
             << static_cast<int>(rows[i].type)
             << "\tscore=" << rows[i].score
             << "\ttotal=" << rows[i].total << '\n';
    }
}

int main()
{
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    string line;
    size_t invalid = 0;
    const uint64_t window_size = 60;
    deque<Entry> q;
    unordered_map<string, Stats> counts;
    while (getline(cin, line))
    {
        Entry event{};
        if (!generalParser(line, event))
        {
            invalid++;
            continue;
        }

        q.push_back(event);
        counts[event.ip].total++;
        counts[event.ip].errors += event.isErr;
        uint64_t &c = counts[event.ip].target_count[event.target];
        counts[event.ip].sum_c_log2_c -= c_log2_c(c);
        c += 1;
        counts[event.ip].sum_c_log2_c += c_log2_c(c);

        counts[event.ip].score = computeScore(counts[event.ip]);

        while (!q.empty() && event.ts > q.front().ts && event.ts - q.front().ts > window_size)
        {
            const string &old_ip = q.front().ip;

            uint64_t &old_c = counts[old_ip].target_count[q.front().target];
            counts[old_ip].sum_c_log2_c -= c_log2_c(old_c);
            old_c -= 1;
            counts[old_ip].sum_c_log2_c += c_log2_c(old_c);

            if (old_c == 0)
                counts[old_ip].target_count.erase(q.front().target);

            if (q.front().isErr)
                counts[old_ip].errors--;
            if (--counts[old_ip].total == 0)
            {
                counts.erase(old_ip);
            }
            else
            {
                counts[old_ip].score = computeScore(counts[old_ip]);
            }
            q.pop_front();
        }

        printRanking(counts);
        cout.flush();
    }

    std::cerr << "invalid_lines=" << invalid << '\n';

    return 0;
}