#pragma once

// Exact decimal numbers: whole numbers of 128 bits that count the last digit

#include "ugarit/framework/value.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

namespace ugarit::framework::decimal {

#if defined(__GNUC__) || defined(__clang__)
__extension__ using i128 = __int128;
__extension__ using u128 = unsigned __int128;
#endif

inline i128 pow10_i128(std::uint8_t exp) {
    i128 v = 1;
    for (std::uint8_t i = 0; i < exp; ++i) v *= 10;
    return v;
}

inline std::string format_decimal(i128 scaled, std::uint8_t scale) {
    const bool neg = scaled < 0;
    u128 mag = neg ? static_cast<u128>(-scaled) : static_cast<u128>(scaled);
    std::string digits;
    if (mag == 0) {
        digits = "0";
    } else {
        while (mag > 0) {
            digits.push_back(static_cast<char>('0' + static_cast<int>(mag % 10)));
            mag /= 10;
        }
        std::reverse(digits.begin(), digits.end());
    }
    if (scale == 0U) return (neg ? "-" : "") + digits;
    while (digits.size() <= scale) digits.insert(digits.begin(), '0');
    const std::size_t split = digits.size() - scale;
    return (neg ? "-" : "") + digits.substr(0, split) + "." + digits.substr(split);
}

inline Status parse_decimal(const Value &val, std::uint8_t precision, std::uint8_t scale, i128 &out_scaled) {
    std::string text;
    if (const auto *iv = std::get_if<std::int64_t>(&val)) {
        text = std::to_string(*iv);
    } else if (const auto *dv = std::get_if<double>(&val)) {
        if (!std::isfinite(*dv)) {
            return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Non-finite value for DECIMAL");
        }
        std::array<char, 64> buf{};
        std::snprintf(buf.data(), buf.size(), "%.*f", static_cast<int>(scale), *dv);
        text = buf.data();
    } else if (const auto *sv = std::get_if<std::string>(&val)) {
        text = *sv;
    } else {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid literal type for DECIMAL");
    }

    // Trim leading/trailing spaces
    while (!text.empty() && text.front() == ' ') text.erase(text.begin());
    while (!text.empty() && text.back() == ' ') text.pop_back();
    if (text.empty()) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Empty DECIMAL value");

    bool neg = false;
    std::size_t pos = 0;
    if (text[pos] == '-') { neg = true; ++pos; }
    else if (text[pos] == '+') { ++pos; }
    if (pos >= text.size()) return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid DECIMAL value");

    const auto dot = text.find('.', pos);
    std::string_view int_part = (dot == std::string::npos) ? std::string_view(text).substr(pos)
                                                           : std::string_view(text).substr(pos, dot - pos);
    std::string_view frac_part = (dot == std::string::npos) ? std::string_view{}
                                                            : std::string_view(text).substr(dot + 1);
    if (int_part.empty() && frac_part.empty()) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid DECIMAL value");
    }
    for (char c : int_part) if (c < '0' || c > '9') return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid DECIMAL digits");
    for (char c : frac_part) if (c < '0' || c > '9') return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid DECIMAL fraction");

    while (int_part.size() > 1 && int_part.front() == '0') int_part.remove_prefix(1);
    if (frac_part.size() > scale) {
        for (std::size_t i = scale; i < frac_part.size(); ++i) {
            if (frac_part[i] != '0') {
                return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "DECIMAL scale overflow");
            }
        }
        frac_part = frac_part.substr(0, scale);
    }
    if (int_part.size() > static_cast<std::size_t>(precision - scale)) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "DECIMAL precision overflow");
    }

    i128 scaled = 0;
    for (char c : int_part) scaled = scaled * 10 + (c - '0');
    for (std::uint8_t i = 0; i < scale; ++i) {
        const int d = (i < frac_part.size()) ? (frac_part[i] - '0') : 0;
        scaled = scaled * 10 + d;
    }
    out_scaled = neg ? -scaled : scaled;
    return Status::Ok();
}

} // namespace ugarit::framework::decimal
