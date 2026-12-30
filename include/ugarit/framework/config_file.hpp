#pragma once

// Files with one setting in each line, such as: port = 8443. A # begins a comment line.

#include "ugarit/framework/status.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework {

struct Setting {
    std::string key, value; // The value without the quotes around it
    std::size_t line = 0;
};

// Of at most 64 KiB
[[nodiscard]] Status read_config_file(const std::string &path, std::vector<Setting> &out);

[[nodiscard]] std::string_view trimmed(std::string_view text) noexcept;
[[nodiscard]] bool parse_u32(std::string_view text, std::uint32_t &out);
// In bytes. 0 when it is not known
[[nodiscard]] std::uint64_t installed_memory();

} // namespace ugarit::framework
