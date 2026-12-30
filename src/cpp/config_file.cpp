#include "ugarit/framework/config_file.hpp"

#include "ugarit/framework/filesystem.hpp"

#include <fstream>
#include <limits>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace ugarit::framework {
namespace {

Status failed(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(message)); }

} // namespace

std::uint64_t installed_memory() {
#ifdef _WIN32
    MEMORYSTATUSEX memory{};
    memory.dwLength = sizeof(memory);
    return GlobalMemoryStatusEx(&memory) ? memory.ullTotalPhys : 0U;
#else
    const auto pages = sysconf(_SC_PHYS_PAGES), page = sysconf(_SC_PAGESIZE);
    return pages > 0 && page > 0 ? static_cast<std::uint64_t>(pages) * static_cast<std::uint64_t>(page) : 0U;
#endif
}

bool parse_u32(std::string_view s, std::uint32_t &out) {
    if (s.empty()) return false;
    std::uint64_t v = 0;
    for (char ch : s) {
        if (ch < '0' || ch > '9') return false;
        v = v * 10ULL + static_cast<std::uint64_t>(ch - '0');
        if (v > UINT32_MAX) return false;
    }
    out = static_cast<std::uint32_t>(v);
    return true;
}

std::string_view trimmed(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
        sv.remove_suffix(1);
    }
    return sv;
}

Status read_config_file(const std::string &path, std::vector<Setting> &out) {
    out.clear();
    std::ifstream in(path_of(path), std::ios::binary | std::ios::ate);
    if (!in) {
        return failed("cannot open config file: " + path);
    }
    const auto sz = in.tellg();
    if (sz < 0 || sz > 65536) {
        return failed("config file size out of range: " + path);
    }
    std::string content(static_cast<std::size_t>(sz), '\0');
    in.seekg(0);
    if (sz > 0 && !in.read(content.data(), sz)) {
        return failed("failed reading config file: " + path);
    }
    if (content.size() >= 3U &&
        static_cast<unsigned char>(content[0]) == 0xEFU &&
        static_cast<unsigned char>(content[1]) == 0xBBU &&
        static_cast<unsigned char>(content[2]) == 0xBFU) {
        content.erase(0, 3U);
    }

    std::size_t pos = 0;
    std::size_t line_no = 0;
    while (pos < content.size()) {
        std::size_t nl = content.find('\n', pos);
        if (nl == std::string::npos) nl = content.size();
        ++line_no;
        const std::string_view line = trimmed(std::string_view(content).substr(pos, nl - pos));
        pos = nl + 1U;
        if (line.empty() || line.front() == '#') continue;
        const std::size_t eq = line.find('=');
        if (eq == std::string_view::npos) {
            return failed("invalid config line " + std::to_string(line_no) + " in " + path);
        }
        const std::string_view key = trimmed(line.substr(0, eq));
        std::string_view val = trimmed(line.substr(eq + 1U));
        if (val.size() >= 2U && ((val.front() == '"' && val.back() == '"') ||
                                 (val.front() == '\'' && val.back() == '\''))) {
            val = val.substr(1, val.size() - 2U);
        }
        out.push_back({std::string(key), std::string(val), line_no});
    }
    return Status::Ok();
}

} // namespace ugarit::framework
