#pragma once

// Calculations with exact decimal numbers. Every function says false where the
// result needs more than 128 bits, and never rounds unless its name says so.

#include "ugarit/framework/decimal.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace ugarit::framework::decimal {

struct Exact {
    i128 units = 0; // The number without its point
    std::uint8_t scale = 0; // Digits after the point

    [[nodiscard]] std::string text() const { return format_decimal(units, scale); }
};

inline constexpr std::uint8_t max_scale = 18U;

// Such as 12, -0.50 or +.5. None for anything else, and for more digits than fit.
[[nodiscard]] inline std::optional<Exact> parse_exact(std::string_view text) {
    while (!text.empty() && text.front() == ' ') text.remove_prefix(1);
    while (!text.empty() && text.back() == ' ') text.remove_suffix(1);
    const bool negative = text.starts_with('-');
    if (negative || text.starts_with('+')) text.remove_prefix(1);
    Exact out;
    bool point = false, digits = false;
    for (const char c : text) {
        if (c == '.' && !point) {
            point = true;
            continue;
        }
        if (c < '0' || c > '9' || (point && out.scale == max_scale)) return std::nullopt;
        if (__builtin_mul_overflow(out.units, i128{10}, &out.units) || __builtin_add_overflow(out.units, i128{c - '0'}, &out.units)) return std::nullopt;
        out.scale = static_cast<std::uint8_t>(out.scale + (point ? 1U : 0U));
        digits = true;
    }
    if (!digits) return std::nullopt;
    if (negative) out.units = -out.units;
    return out;
}

// A DOUBLE as the shortest decimal number that stands for it, so 0.1 is exactly 0.1.
[[nodiscard]] inline std::optional<Exact> exact_of(const Value &value) {
    if (const auto *whole = std::get_if<std::int64_t>(&value)) return Exact{*whole, 0U};
    if (const auto *text = std::get_if<std::string>(&value)) return parse_exact(*text);
    if (const auto *number = std::get_if<double>(&value)) {
        std::array<char, 400> buffer{};
        const auto [end, failed] = std::to_chars(buffer.data(), buffer.data() + buffer.size(), *number, std::chars_format::fixed);
        if (failed == std::errc{}) return parse_exact({buffer.data(), static_cast<std::size_t>(end - buffer.data())});
    }
    return std::nullopt;
}

[[nodiscard]] inline bool widen(Exact &number, std::uint8_t scale) {
    if (scale <= number.scale) return true;
    if (__builtin_mul_overflow(number.units, pow10_i128(static_cast<std::uint8_t>(scale - number.scale)), &number.units)) return false;
    number.scale = scale;
    return true;
}

// Halves are rounded away from zero.
inline void round_to(Exact &number, std::uint8_t scale) {
    if (scale >= number.scale) return;
    const auto unit = pow10_i128(static_cast<std::uint8_t>(number.scale - scale));
    const auto rest = number.units % unit;
    number.units /= unit;
    if (rest >= unit - rest && rest > 0) ++number.units;
    if (rest < 0 && -rest >= unit + rest) --number.units;
    number.scale = scale;
}

inline void cut_to(Exact &number, std::uint8_t scale) {
    if (scale >= number.scale) return;
    number.units /= pow10_i128(static_cast<std::uint8_t>(number.scale - scale));
    number.scale = scale;
}

[[nodiscard]] inline bool add(Exact a, Exact b, Exact &out) {
    const auto scale = std::max(a.scale, b.scale);
    if (!widen(a, scale) || !widen(b, scale)) return false;
    out.scale = scale;
    return !__builtin_add_overflow(a.units, b.units, &out.units);
}

[[nodiscard]] inline bool subtract(const Exact &a, Exact b, Exact &out) {
    b.units = -b.units;
    return add(a, b, out);
}

// The result has at most 18 digits after the point. Further ones are rounded.
[[nodiscard]] inline bool multiply_rounded(const Exact &a, const Exact &b, Exact &out) {
    Exact product{0, static_cast<std::uint8_t>(a.scale + b.scale)};
    if (__builtin_mul_overflow(a.units, b.units, &product.units)) return false;
    round_to(product, max_scale);
    out = product;
    return true;
}

// With at least 6 digits after the point. b is not zero.
[[nodiscard]] inline bool divide_rounded(Exact a, const Exact &b, Exact &out) {
    const auto scale = std::max<std::uint8_t>({a.scale, b.scale, std::uint8_t{6}});
    // One digit more than the result, for rounding
    const auto more = static_cast<std::uint8_t>(scale + 1U + b.scale - a.scale);
    if (more > 36U || __builtin_mul_overflow(a.units, pow10_i128(more), &a.units)) return false;
    Exact result{a.units / b.units, static_cast<std::uint8_t>(scale + 1U)};
    round_to(result, scale);
    out = result;
    return true;
}

[[nodiscard]] inline bool modulo(Exact a, Exact b, Exact &out) {
    const auto scale = std::max(a.scale, b.scale);
    if (!widen(a, scale) || !widen(b, scale)) return false;
    out = {a.units % b.units, scale};
    return true;
}

// Less than 0, 0 or more. None where the numbers cannot be put on one scale.
[[nodiscard]] inline std::optional<int> compare(Exact a, Exact b) {
    const auto scale = std::max(a.scale, b.scale);
    if (!widen(a, scale) || !widen(b, scale)) return std::nullopt;
    return a.units < b.units ? -1 : a.units > b.units ? 1 : 0;
}

} // namespace ugarit::framework::decimal
