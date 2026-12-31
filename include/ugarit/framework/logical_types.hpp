#pragma once

// Types whose values are stored as texts of a certain form, and tables of values as a result

#include "ugarit/framework/catalog.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/value.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace ugarit::framework {

enum class LogicalType : std::uint8_t { Native = 0, Decimal = 1, Date = 2, Timestamp = 3, Geometry = 4, Xml = 5, Json = 6, Vector = 7 };

// What the text of a result column is
struct ColumnKind {
    LogicalType type = LogicalType::Native;
    std::uint8_t scale = 0; // Of a DECIMAL. The result of a calculation can have more digits.
};

struct QueryResult {
    std::vector<ColumnDef> columns;
    std::vector<std::vector<Value>> rows;
    std::size_t affected_rows = 0;
    std::vector<ColumnKind> kinds{}; // Of the first columns. The others are what their type says.
};

// The size of a VECTOR is kept in the two numbers that a DECIMAL has. 0: any
[[nodiscard]] constexpr std::size_t vector_size(std::uint8_t precision, std::uint8_t scale) { return precision * std::size_t{256} + scale; }

// The one form in which a column of this type keeps the value. precision and scale: of a DECIMAL, or a VECTOR
[[nodiscard]] Status normalize(LogicalType type, std::uint8_t precision, std::uint8_t scale, const Value &in, Value &out);

} // namespace ugarit::framework
