#pragma once

// Lengths of the passwords of users

#include <cstddef>
#include <string_view>

namespace ugarit::framework {

inline constexpr std::size_t min_password_bytes = 8;
inline constexpr std::size_t max_password_bytes = 1024;

[[nodiscard]] constexpr bool password_length_allowed(std::string_view password) noexcept {
    return password.size() >= min_password_bytes && password.size() <= max_password_bytes;
}

} // namespace ugarit::framework
