#ifndef UGARIT_FRAMEWORK_HOST_LOAD_HPP
#define UGARIT_FRAMEWORK_HOST_LOAD_HPP

// How busy the computer is, with all of its programs

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>

namespace ugarit::framework {

struct HostLoad {
    std::optional<unsigned> cpu_percent;                // Of all processors. Nothing where the system does not say it
    std::uint64_t memory_bytes = 0, memory_free_bytes = 0; // 0: not known. Free is what programs can still get.
    std::uint64_t disk_bytes = 0, disk_free_bytes = 0;  // Of the disk with the folder
};

// Of all files in a folder and the folders below it
[[nodiscard]] std::uint64_t folder_bytes(const std::string &folder);

// For one thread at a time
class HostWatch {
public:
    HostWatch() { (void)now({}); }
    // The load of the processors is the one since the last call. When that was long ago, this waits a tenth of a second.
    [[nodiscard]] HostLoad now(const std::string &folder);

private:
    std::uint64_t busy_ = 0, total_ = 0; // Time of the processors
    std::chrono::steady_clock::time_point last_{};
};

} // namespace ugarit::framework

#endif // UGARIT_FRAMEWORK_HOST_LOAD_HPP
