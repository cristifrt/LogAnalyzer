#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>

#include "parser.hpp"
#include "ranking.hpp"
#include "types.hpp"
#include "window.hpp"

using namespace std;

int main()
{
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    string line;
    size_t invalid = 0;
    const uint64_t window_size = 60;
    SlidingWindow window(window_size);

    while (getline(cin, line))
    {
        Entry event{};
        if (!generalParser(line, event))
        {
            invalid++;
            continue;
        }

        window.add(event);
        printRanking(window.counts());
        cout.flush();
    }

    cerr << "invalid_lines=" << invalid << '\n';

    return 0;
}
