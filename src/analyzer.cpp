#include <iostream>
#include <cstdint>
#include <string>
#include <deque>
#include <unordered_map>
#include <cctype>

using namespace std;

struct Entry
{
    uint64_t ts;
    string ip;
    bool isErr;
};

struct Stats
{
    uint64_t total = 0;
    uint64_t erori = 0;
};

bool isError(string event)
{
    if (event == "ssh_fail" || event == "invalid_user")
        return true;
    return event.length() == 3 &&
           (event[0] == '4' || event[0] == '5') &&
           isdigit(static_cast<unsigned char>(event[1])) &&
           isdigit(static_cast<unsigned char>(event[2]));
}

int main()
{
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    string line;
    size_t invalid = 0;
    deque<Entry> q;
    unordered_map<string, Stats> counts;
    while (getline(cin, line))
    {
        size_t t1 = line.find('\t');
        size_t t2 = (t1 == string::npos) ? string::npos : line.find('\t', t1 + 1);
        size_t t3 = (t2 == string::npos) ? string::npos : line.find('\t', t2 + 1);
        if (t3 == string::npos || line.find('\t', t3 + 1) != string::npos)
        {
            invalid++;
            continue;
        }

        string ts_str = line.substr(0, t1);
        uint64_t ts = 0;

        if (ts_str.empty() || !std::isdigit(static_cast<unsigned char>(ts_str[0])))
        {
            invalid++;
            continue;
        }

        try
        {
            size_t parsed = 0;
            ts = stoull(ts_str, &parsed);
            if (parsed != ts_str.size())
            {
                invalid++;
                continue;
            }
        }
        catch (const exception &)
        {
            invalid++;
            continue;
        }

        string ip = line.substr(t1 + 1, t2 - t1 - 1);
        string event = line.substr(t2 + 1, t3 - t2 - 1);
        string target = line.substr(t3 + 1);

        if (ip.empty())
        {
            invalid++;
            continue;
        }

        bool event_type = isError(event);

        q.push_back({ts, ip, event_type});
        counts[ip].total++;
        counts[ip].erori += event_type;

        while (!q.empty() && q.front().ts + 60 < ts)
        {
            const string &old_ip = q.front().ip;
            if (q.front().isErr)
                counts[old_ip].erori--;
            if (--counts[old_ip].total == 0)
            {
                counts.erase(old_ip);
            }
            q.pop_front();
        }

        cout << ts << '\t' << ip
             << "\tcount_total=" << counts[ip].total
             << "\tcount_errors=" << counts[ip].erori
             << "\tactive_ips=" << counts.size()
             << "\twindow=" << q.size() << '\n';
    }

    std::cerr << "invalid_lines=" << invalid << '\n';

    return 0;
}