#pragma once

// Named settings, such as those of a connection to another server

#include <algorithm>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ugarit::framework {

using Options = std::vector<std::pair<std::string, std::string>>;

[[nodiscard]] inline const std::string *find_option(const Options &options, std::string_view name) {
    const auto option = std::ranges::find(options, name, &Options::value_type::first);
    return option == options.end() ? nullptr : &option->second;
}
[[nodiscard]] inline std::string option_text(const Options &options, std::string_view name) {
    const auto *value = find_option(options, name);
    return value == nullptr ? std::string{} : *value;
}
[[nodiscard]] inline bool is_on(std::string_view value) { return value == "on" || value == "true" || value == "yes" || value == "1"; }

} // namespace ugarit::framework
