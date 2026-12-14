#include <iostream>
#include <cstdint>
#include <string>
#include <deque>
#include <unordered_map>

using namespace std;

struct Entry
{
    uint64_t ts;
    string ip;
};

int main()
{
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    string line;
    size_t malformed = 0;
    deque<Entry> q;
    unordered_map<string, size_t> counts;
    while (getline(cin, line))
    {
        size_t t1 = line.find('\t');
        size_t t2 = (t1 == string::npos) ? string::npos : line.find('\t', t1 + 1);
        size_t t3 = (t2 == string::npos) ? string::npos : line.find('\t', t2 + 1);
        if (t3 == string::npos || line.find('\t', t3 + 1) != string::npos)
        {
            malformed++;
            continue;
        }

        string ts_str = line.substr(0, t1);
        uint64_t ts = 0;
        try
        {
            size_t parsed = 0;
            ts = stoull(ts_str, &parsed);
            if (ts_str.empty() || parsed != ts_str.size() || ts_str[0] == '-')
            {
                malformed++;
                continue;
            }
        }
        catch (const exception &)
        {
            malformed++;
            continue;
        }

        string ip = line.substr(t1 + 1, t2 - t1 - 1);
        string event = line.substr(t2 + 1, t3 - t2 - 1);
        string target = line.substr(t3 + 1);

        q.push_back({ts, ip});
        counts[ip]++;

        while (!q.empty() && q.front().ts + 60 < ts)
        {
            const string &old_ip = q.front().ip;
            if (--counts[old_ip] == 0)
            {
                counts.erase(old_ip);
            }
            q.pop_front();
        }

        cout << ts << '\t' << ip
             << "\tcount=" << counts[ip]
             << "\tactive_ips=" << counts.size()
             << "\twindow=" << q.size() << '\n';
    }

    std::cerr << "malformed_lines=" << malformed << '\n';

    return 0;
}