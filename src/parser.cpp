#include "parser.hpp"

#include <cctype>
#include <cstddef>
#include <ctime>
#include <exception>

bool isError(const std::string &event)
{
    if (event == "ssh_fail" || event == "invalid_user")
        return true;
    return event.length() == 3 &&
           (event[0] == '4' || event[0] == '5') &&
           std::isdigit(static_cast<unsigned char>(event[1])) &&
           std::isdigit(static_cast<unsigned char>(event[2]));
}

bool sshTimeParser(const std::string &raw_ts, uint64_t &out_ts)
{
    std::string full = "2027 " + raw_ts;
    std::tm tm{};
    const char *end = strptime(full.c_str(), "%Y %b %d %H:%M:%S", &tm);
    if (end == nullptr || *end != '\0')
        return false;
    time_t epoch = timegm(&tm);
    if (epoch < 0)
        return false;
    out_ts = static_cast<uint64_t>(epoch);
    return true;
}

bool httpTimeParser(const std::string &raw_ts, uint64_t &out_ts)
{
    if (raw_ts.size() != 26 || raw_ts[20] != ' ')
        return false;

    std::string dt_part = raw_ts.substr(0, 20);
    std::string tz_part = raw_ts.substr(21, 5);

    std::tm tm{};
    const char *end = strptime(dt_part.c_str(), "%d/%b/%Y:%H:%M:%S", &tm);
    if (end == nullptr || *end != '\0')
        return false;

    char sign = tz_part[0];
    if ((sign != '+' && sign != '-') ||
        !std::isdigit(static_cast<unsigned char>(tz_part[1])) ||
        !std::isdigit(static_cast<unsigned char>(tz_part[2])) ||
        !std::isdigit(static_cast<unsigned char>(tz_part[3])) ||
        !std::isdigit(static_cast<unsigned char>(tz_part[4])))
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

bool sshParser(const std::string &input, Entry &event)
{
    if (input.size() < 15 || input.find("sshd[") == std::string::npos)
        return false;
    if (!sshTimeParser(input.substr(0, 15), event.ts))
        return false;
    if (input.find("Failed password") != std::string::npos)
        event.isErr = true;
    else if (input.find("Accepted ") != std::string::npos)
        event.isErr = false;
    else
        return false;

    std::size_t from_pos = input.find(" from ");
    if (from_pos == std::string::npos)
        return false;

    std::size_t ip_start = from_pos + 6;
    std::size_t ip_end = input.find(' ', ip_start);
    event.ip = (ip_end == std::string::npos) ? input.substr(ip_start) : input.substr(ip_start, ip_end - ip_start);
    if (event.ip.empty())
        return false;

    std::size_t for_pos = input.find(" for ");
    if (for_pos == std::string::npos)
        return false;

    std::size_t target_start = for_pos + 5;
    if (input.compare(target_start, 13, "invalid user ") == 0)
        target_start += 13;
    std::size_t target_end = input.find(' ', target_start);
    event.target = (target_end == std::string::npos) ? input.substr(target_start) : input.substr(target_start, target_end - target_start);

    return !event.target.empty();
}

bool httpParser(const std::string &input, Entry &event)
{
    std::size_t sp = input.find(' ');
    if (sp == std::string::npos || sp == 0)
        return false;

    event.ip = input.substr(0, sp);

    std::size_t lb = input.find('[');
    std::size_t rb = (lb == std::string::npos) ? std::string::npos : input.find(']', lb + 1);
    if (rb == std::string::npos)
        return false;

    if (!httpTimeParser(input.substr(lb + 1, rb - lb - 1), event.ts))
        return false;

    std::size_t q1 = input.find(" \"", rb);
    std::size_t q2 = (q1 == std::string::npos) ? std::string::npos : input.find('"', q1 + 2);
    if (q2 == std::string::npos || q2 + 4 >= input.size() || input[q2 + 1] != ' ')
        return false;

    std::string status = input.substr(q2 + 2, 3);
    if (!std::isdigit(static_cast<unsigned char>(status[0])) ||
        !std::isdigit(static_cast<unsigned char>(status[1])) ||
        !std::isdigit(static_cast<unsigned char>(status[2])))
    {
        return false;
    }

    event.isErr = isError(status);

    std::string request = input.substr(q1 + 2, q2 - q1 - 2);
    std::size_t sp1 = request.find(' ');
    std::size_t sp2 = (sp1 == std::string::npos) ? std::string::npos : request.find(' ', sp1 + 1);
    if (sp2 == std::string::npos)
        return false;

    event.target = request.substr(sp1 + 1, sp2 - sp1 - 1);
    return !event.target.empty();
}

bool tsvParser(const std::string &input, Entry &event)
{
    std::size_t t1 = input.find('\t');
    std::size_t t2 = (t1 == std::string::npos) ? std::string::npos : input.find('\t', t1 + 1);
    std::size_t t3 = (t2 == std::string::npos) ? std::string::npos : input.find('\t', t2 + 1);
    if (t3 == std::string::npos || input.find('\t', t3 + 1) != std::string::npos)
        return false;

    std::string ts_str = input.substr(0, t1);

    if (ts_str.empty() || !std::isdigit(static_cast<unsigned char>(ts_str[0])))
        return false;

    try
    {
        std::size_t parsed = 0;
        event.ts = std::stoull(ts_str, &parsed);
        if (parsed != ts_str.size())
            return false;
    }
    catch (const std::exception &)
    {
        return false;
    }

    event.ip = input.substr(t1 + 1, t2 - t1 - 1);
    if (event.ip.empty())
    {
        return false;
    }

    std::string event_str = input.substr(t2 + 1, t3 - t2 - 1);
    event.isErr = isError(event_str);

    std::string target = input.substr(t3 + 1);
    if (target.empty())
        return false;
    event.target = target;
    return true;
}

bool generalParser(const std::string &input, Entry &event)
{
    if (input.find('\t') != std::string::npos)
        return tsvParser(input, event);
    std::size_t sp = input.find(' ');
    if (sp == 3 && input.find("sshd[") != std::string::npos)
        return sshParser(input, event);
    else
        return httpParser(input, event);
}
