#include "ugarit/framework/host_load.hpp"

#include "ugarit/framework/filesystem.hpp"

#include <algorithm>
#include <filesystem>
#include <system_error>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#elif defined(__linux__)
#include <fstream>
#include <sstream>
#endif

namespace ugarit::framework {

namespace {

bool processor_times(std::uint64_t &busy, std::uint64_t &total) {
#ifdef _WIN32
    FILETIME idle{}, kernel{}, user{};
    if (!GetSystemTimes(&idle, &kernel, &user)) return false;
    const auto number = [](const FILETIME &time) { return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32U) | time.dwLowDateTime; };
    total = number(kernel) + number(user); // The time of the kernel includes the idle time.
    busy = total - std::min(total, number(idle));
    return true;
#elif defined(__linux__)
    std::ifstream file("/proc/stat");
    std::string name;
    std::uint64_t user = 0, nice = 0, system = 0, idle = 0, disk = 0, irq = 0, soft = 0, steal = 0;
    if (!(file >> name >> user >> nice >> system >> idle >> disk >> irq >> soft >> steal) || name != "cpu") return false;
    busy = user + nice + system + irq + soft + steal;
    total = busy + idle + disk;
    return true;
#else
    (void)busy;
    (void)total;
    return false;
#endif
}

void memory(HostLoad &out) {
#ifdef _WIN32
    MEMORYSTATUSEX state{};
    state.dwLength = sizeof(state);
    if (!GlobalMemoryStatusEx(&state)) return;
    out.memory_bytes = state.ullTotalPhys;
    out.memory_free_bytes = state.ullAvailPhys;
#elif defined(__linux__)
    std::ifstream file("/proc/meminfo");
    std::uint64_t all = 0, available = 0;
    for (std::string line; std::getline(file, line);) {
        std::istringstream text(line);
        std::string name;
        std::uint64_t kilobytes = 0;
        if (!(text >> name >> kilobytes)) continue;
        if (name == "MemTotal:") all = kilobytes * 1024U;
        else if (name == "MemAvailable:") available = kilobytes * 1024U;
    }
    if (all == 0U || available == 0U) return;
    out.memory_bytes = all;
    out.memory_free_bytes = available;
#else
    (void)out;
#endif
}

} // namespace

std::uint64_t folder_bytes(const std::string &folder) {
    std::uint64_t bytes = 0;
    std::error_code ignored;
    for (std::filesystem::recursive_directory_iterator it(path_of(folder), ignored), end; !ignored && it != end; it.increment(ignored)) {
        std::error_code gone; // A file can go at any time.
        if (!it->is_regular_file(gone) || gone) continue;
        if (const auto size = it->file_size(gone); !gone) bytes += size;
    }
    return bytes;
}

HostLoad HostWatch::now(const std::string &folder) {
    using namespace std::chrono_literals;
    HostLoad out;
    std::uint64_t busy = 0, total = 0;
    if (last_ != std::chrono::steady_clock::time_point{} && std::chrono::steady_clock::now() - last_ > 15s && processor_times(busy_, total_)) {
        std::this_thread::sleep_for(100ms);
    }
    if (processor_times(busy, total)) {
        if (total_ != 0U && total > total_ && busy >= busy_) {
            out.cpu_percent = std::min(100U, static_cast<unsigned>(static_cast<double>(busy - busy_) / static_cast<double>(total - total_) * 100.0 + 0.5));
        }
        busy_ = busy;
        total_ = total;
    }
    last_ = std::chrono::steady_clock::now();
    memory(out);
    if (!folder.empty()) {
        std::error_code ignored;
        const auto space = std::filesystem::space(path_of(folder), ignored);
        if (!ignored) {
            out.disk_bytes = space.capacity;
            out.disk_free_bytes = space.available;
        }
    }
    return out;
}

} // namespace ugarit::framework
