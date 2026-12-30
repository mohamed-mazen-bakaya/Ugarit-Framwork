#pragma once

// A value, or that there is none, as bytes: a mark, its kind and the value itself

#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/value.hpp"

#include <bit>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace ugarit::framework::bytes {

inline void write_value(std::vector<std::uint8_t> &b, const std::optional<Value> &value) {
    if (!value) {
        b.push_back(0U);
        return;
    }
    b.push_back(1U);
    const auto &v = *value;
    if (std::holds_alternative<std::monostate>(v)) {
        b.push_back(0U);
    } else if (const auto *bv = std::get_if<bool>(&v)) {
        b.push_back(1U);
        b.push_back(*bv ? 1U : 0U);
    } else if (const auto *iv = std::get_if<std::int64_t>(&v)) {
        b.push_back(2U);
        write_u64(b, std::bit_cast<std::uint64_t>(*iv));
    } else if (const auto *dv = std::get_if<double>(&v)) {
        b.push_back(3U);
        write_u64(b, std::bit_cast<std::uint64_t>(*dv));
    } else if (const auto *sv = std::get_if<std::string>(&v)) {
        b.push_back(4U);
        write_str(b, *sv);
    }
}

inline bool read_value(const std::vector<std::uint8_t> &b, std::size_t &pos, std::optional<Value> &value) {
    if (pos >= b.size()) return false;
    const std::uint8_t present = b[pos++];
    if (present == 0U) { value = std::nullopt; return true; }
    if (present != 1U || pos >= b.size()) return false;
    const std::uint8_t tag = b[pos++];
    Value out;
    if (tag == 0U) out = std::monostate{};
    else if (tag == 1U) {
        if (pos >= b.size() || b[pos] > 1U) return false;
        out = (b[pos++] != 0U);
    } else if (tag == 2U) {
        std::uint64_t raw = 0;
        if (!read_u64(b, pos, raw)) return false;
        out = std::bit_cast<std::int64_t>(raw);
    } else if (tag == 3U) {
        std::uint64_t raw = 0;
        if (!read_u64(b, pos, raw)) return false;
        out = std::bit_cast<double>(raw);
    } else if (tag == 4U) {
        std::string s;
        if (!read_str(b, pos, s)) return false;
        out = std::move(s);
    } else {
        return false;
    }
    value = std::move(out);
    return true;
}

} // namespace ugarit::framework::bytes
