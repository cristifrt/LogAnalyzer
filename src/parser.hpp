#pragma once

#include <cstdint>
#include <string>

#include "types.hpp"

bool isError(const std::string& event);
bool sshTimeParser(const std::string& raw_ts, uint64_t& out_ts);
bool httpTimeParser(const std::string& raw_ts, uint64_t& out_ts);
bool sshParser(const std::string& input, Entry& event);
bool httpParser(const std::string& input, Entry& event);
bool tsvParser(const std::string& input, Entry& event);
bool generalParser(const std::string& input, Entry& event);
