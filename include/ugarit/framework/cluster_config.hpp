#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

namespace ugarit::framework {

// Several servers with the same data. One is the main server, which takes all changes, and
// the others follow it. When it is lost, a majority of the others elects another one.
struct ClusterConfig {
    std::string name;           // Of this server
    std::string listen;         // host:port for the other servers
    std::string address;        // Where the others reach it
    std::string client_address; // Where clients reach it
    std::string key_file;       // The same key on all servers
    std::chrono::milliseconds election_time{1500};
    // Log that stays for servers that were away. After more than that they get a copy of all data.
    std::uint64_t keep_log_bytes = 256ULL * 1024ULL * 1024ULL;
    std::size_t memory_log_bytes = 64ULL * 1024ULL * 1024ULL;
    std::chrono::milliseconds check_interval{std::chrono::hours{24}}; // Of comparing the data. 0 = only on command
    // Queries also run on servers with less to do, from this many statements at a time on. 1: always, and
    // servers with the same work take turns. 0: from the number of processors on
    bool share_queries = true;
    std::size_t share_from = 0;
    std::function<bool(const std::string &name)> reaches;             // For tests that cut connections
};

// A row of the list of servers
struct ClusterServer {
    std::string name;
    std::string role; // main, standby or unknown
    std::string state;
    std::string address;
    std::string client_address;
    bool votes = false;
    std::uint64_t applied_index = 0;
    std::int64_t delay_ms = -1; // How far behind the main server. -1: not known
    std::int64_t running = -1;  // Statements that it works on. -1: not known
};

} // namespace ugarit::framework
