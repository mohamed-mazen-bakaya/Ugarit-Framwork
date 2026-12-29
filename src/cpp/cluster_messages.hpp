#pragma once

// Messages between servers of a cluster

#include "ugarit/framework/network.hpp"

#include "ugarit/framework/bytes.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::cluster {

enum class Kind : std::uint8_t { Hello = 1, Vote, Beat, Entries, CopyBegin, CopyPart, CopyEnd, TakeOver, Command, Ping, Read, Clean, Run, Fetch };

// Sends a message and waits for the answer.
[[nodiscard]] Status call(net::Connection &connection, Kind kind, std::string_view body, std::chrono::milliseconds limit, std::string &answer);

using bytes::Reader;
using bytes::Writer;

} // namespace ugarit::framework::cluster
