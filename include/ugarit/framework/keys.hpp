#pragma once

// Values in keys whose order is the one of the values, and reading of all keys with the same start

#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/mvcc.hpp"
#include "ugarit/framework/statement_limits.hpp"
#include "ugarit/framework/value.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::keys {

inline std::string key_suffix(const Value &value) {
    if (const auto *integer = std::get_if<std::int64_t>(&value)) {
        return framework::Catalog::encode_int64_ordered(*integer);
    }
    if (const auto *number = std::get_if<double>(&value)) {
        return framework::Catalog::encode_double_ordered(*number == 0.0 ? 0.0 : *number);
    }
    if (const auto *boolean = std::get_if<bool>(&value)) {
        return std::string(1, *boolean ? '\1' : '\0');
    }
    return std::get<std::string>(value);
}

// In an index of a column table. Ends at the first slash, so a text must not contain one.
inline std::string column_index_value(const Value &value) {
    const auto *text = std::get_if<std::string>(&value);
    if (!text) return key_suffix(value);
    std::string out;
    for (const char c : *text) {
        if (c == '/') out += std::string_view("\0s", 2U);
        else if (c == '\0') out += std::string_view("\0z", 2U);
        else out.push_back(c);
    }
    return out;
}

// Of several values. Each has a mark of its type before it.
inline std::string encode_composite_tuple(const std::vector<Value> &vals) {
    std::string out;
    for (const auto &v : vals) {
        if (std::holds_alternative<std::monostate>(v)) {
            out.push_back('N');
        } else if (const auto *i = std::get_if<std::int64_t>(&v)) {
            out.push_back('I');
            out += framework::Catalog::encode_int64_ordered(*i);
        } else if (const auto *d = std::get_if<double>(&v)) {
            out.push_back('D');
            out += framework::Catalog::encode_double_ordered(*d == 0.0 ? 0.0 : *d);
        } else if (const auto *b = std::get_if<bool>(&v)) {
            out.push_back('B');
            out.push_back(*b ? '1' : '0');
        } else if (const auto *s = std::get_if<std::string>(&v)) {
            out.push_back('S');
            const std::uint32_t len = static_cast<std::uint32_t>(s->size());
            out.push_back(static_cast<char>((len >> 24U) & 0xFFU));
            out.push_back(static_cast<char>((len >> 16U) & 0xFFU));
            out.push_back(static_cast<char>((len >> 8U) & 0xFFU));
            out.push_back(static_cast<char>(len & 0xFFU));
            out += *s;
        }
        out.push_back('\x1f');
    }
    return out;
}

template <typename Visitor>
inline Status visit_prefix(const MvccStore &store, const MvccTransaction &tx,
                           std::string_view prefix, bool &done, Visitor visit, std::string after = {}) {
    constexpr std::size_t page_size = 64;
    std::vector<MvccRow> page;
    while (!done) {
        auto status = store.scan_prefix_page(tx, prefix, after, page_size, &page);
        if (!status.ok() || page.empty()) return status;
        after = page.back().key;
        for (auto &row : page) {
            status = statement_limits.check();
            if (!status.ok()) return status;
            status = visit(std::move(row), done);
            if (!status.ok() || done) return status;
        }
        if (page.size() < page_size) break;
    }
    return Status::Ok();
}

} // namespace ugarit::framework::keys
