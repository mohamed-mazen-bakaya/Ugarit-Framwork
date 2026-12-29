#ifndef UGARIT_FRAMEWORK_TEXT_HPP
#define UGARIT_FRAMEWORK_TEXT_HPP

// Characters of UTF-8 text, and bytes as base64 and as hexadecimal digits. A byte
// that is not valid UTF-8 counts as one character.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace ugarit::framework::text {

// Bytes of the character at pos.
inline std::size_t char_size(std::string_view s, std::size_t pos) {
    const auto byte = [&](std::size_t i) { return static_cast<unsigned char>(s[i]); };
    const unsigned char lead = byte(pos);
    const std::size_t size = lead < 0x80U ? 1U : lead < 0xC2U ? 1U : lead < 0xE0U ? 2U : lead < 0xF0U ? 3U : lead < 0xF5U ? 4U : 1U;
    if (size > s.size() - pos) return 1U;
    for (std::size_t i = 1; i < size; ++i) {
        if ((byte(pos + i) & 0xC0U) != 0x80U) return 1U;
    }
    if ((lead == 0xE0U && byte(pos + 1U) < 0xA0U) || (lead == 0xEDU && byte(pos + 1U) > 0x9FU) ||
        (lead == 0xF0U && byte(pos + 1U) < 0x90U) || (lead == 0xF4U && byte(pos + 1U) > 0x8FU)) {
        return 1U;
    }
    return size;
}

inline bool valid_utf8(std::string_view s) {
    for (std::size_t pos = 0; pos < s.size();) {
        const auto size = char_size(s, pos);
        if (size == 1U && static_cast<unsigned char>(s[pos]) >= 0x80U) return false;
        pos += size;
    }
    return true;
}

inline constexpr std::string_view base64_digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

inline std::string to_base64(std::string_view bytes) {
    std::string out;
    out.reserve((bytes.size() + 2U) / 3U * 4U);
    for (std::size_t i = 0; i < bytes.size(); i += 3U) {
        std::uint32_t group = 0;
        const auto count = std::min<std::size_t>(3U, bytes.size() - i);
        for (std::size_t b = 0; b < 3U; ++b) group = group << 8U | (b < count ? static_cast<unsigned char>(bytes[i + b]) : 0U);
        for (std::size_t d = 0; d < 4U; ++d) out += d <= count ? base64_digits[group >> (18U - 6U * d) & 63U] : '=';
    }
    return out;
}

// Of whole groups of four, and only with = at the end. An empty text has no bytes.
inline bool from_base64(std::string_view text, std::string &out) {
    out.clear();
    if (text.size() % 4U != 0U) return false;
    std::size_t padding = text.ends_with("==") ? 2U : text.ends_with('=') ? 1U : 0U;
    text.remove_suffix(padding);
    std::uint32_t group = 0;
    unsigned bits = 0;
    out.reserve(text.size());
    for (const char c : text) {
        const auto digit = base64_digits.find(c);
        if (digit == std::string_view::npos) return false;
        group = (group << 6U | static_cast<std::uint32_t>(digit)) & 0xFFFFFFU;
        bits += 6U;
        if (bits < 8U) continue;
        bits -= 8U;
        out.push_back(static_cast<char>(group >> bits & 0xFFU));
    }
    return true;
}

inline std::string to_hex(std::string_view bytes) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2U);
    for (const char c : bytes) {
        const auto byte = static_cast<unsigned char>(c);
        out.push_back(digits[byte >> 4U]);
        out.push_back(digits[byte & 15U]);
    }
    return out;
}

inline bool from_hex(std::string_view hex, std::string &out) {
    if (hex.size() % 2U != 0U) return false;
    std::string bytes;
    bytes.reserve(hex.size() / 2U);
    unsigned byte = 0;
    for (std::size_t i = 0; i < hex.size(); ++i) {
        const char c = hex[i];
        unsigned digit = 0;
        if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
        else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a') + 10U;
        else if (c >= 'A' && c <= 'F') digit = static_cast<unsigned>(c - 'A') + 10U;
        else return false;
        byte = (byte << 4U) | digit;
        if (i % 2U == 1U) {
            bytes.push_back(static_cast<char>(byte));
            byte = 0;
        }
    }
    out = std::move(bytes);
    return true;
}

} // namespace ugarit::framework::text

#endif // UGARIT_FRAMEWORK_TEXT_HPP
