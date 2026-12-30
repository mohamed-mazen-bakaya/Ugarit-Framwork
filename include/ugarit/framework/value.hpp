#pragma once

// A value of a column, and rows of values

#include "ugarit/framework/status.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <variant>
#include <vector>

namespace ugarit::framework {

enum class ColumnType : std::uint8_t {
    INT64 = 1,
    DOUBLE = 2,
    TEXT = 3,
    BLOB = 4,
    BOOL = 5
};

// std::monostate is NULL. A TEXT and the bytes of a BLOB are both a string.
using Value = std::variant<std::monostate, bool, std::int64_t, double, std::string>;
using Row = std::vector<Value>;
using RowVisitor = std::function<Status(Row &&row, bool &done)>;

// About as much memory as they use
template <typename Row>
[[nodiscard]] std::size_t row_bytes(const Row &row) {
    std::size_t bytes = sizeof(Row) + row.size() * sizeof(typename Row::value_type);
    for (const auto &value : row) {
        if (const auto *text = std::get_if<std::string>(&value)) bytes += text->size();
    }
    return bytes;
}

template <typename Rows>
[[nodiscard]] std::size_t rows_bytes(const Rows &rows) {
    std::size_t bytes = 0;
    for (const auto &row : rows) bytes += row_bytes(row);
    return bytes;
}

} // namespace ugarit::framework
