#pragma once

// Rows that are processed together, column by column, with AVX2 where the processor has it

#include "ugarit/framework/filter.hpp"

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::batches {

// For tests and measurements
void set_enabled(bool on);
[[nodiscard]] bool enabled();
void set_avx2(bool on); // Has no effect without such a processor
[[nodiscard]] bool avx2();

enum class Kind : std::uint8_t {
    Null, // Every value is NULL
    Bool,
    Whole,
    Real,
    Text,
    Decimal // A calculated one. As a value it is a text.
};

// One column. The other lists than the one of its kind are empty.
struct Vector {
    Kind kind = Kind::Null;
    std::uint8_t scale = 0; // Of a DECIMAL
    std::size_t rows = 0;
    std::vector<std::uint8_t> nulls; // 1: NULL. Empty: there is none
    std::vector<std::uint8_t> truth;
    std::vector<std::int64_t> whole; // Also of a DECIMAL, without its point
    std::vector<double> real;
    std::vector<std::string_view> text;
    std::vector<std::string> owned; // Texts that nothing else keeps

    void start(Kind of, std::size_t count);
    [[nodiscard]] bool null(std::size_t row) const { return kind == Kind::Null || (!nulls.empty() && nulls[row] != 0U); }
    [[nodiscard]] Value at(std::size_t row) const;
    void set_null(std::size_t row) {
        if (nulls.empty()) nulls.assign(rows, 0U);
        nulls[row] = 1U;
    }
    // Takes the values of the rows that are on. False when they have different types.
    bool take(std::vector<Value> &&values, const std::uint8_t *on);
};

// The values of a batch, as far as someone asks for them
class Columns {
public:
    virtual ~Columns() = default;
    virtual bool load(std::size_t column, Vector &out) = 0; // False when their types differ
    virtual Value at(std::size_t column, std::size_t row) = 0;
};

class Batch {
public:
    Batch(Columns &columns, std::size_t width, std::size_t rows) : on(rows, 1U), columns_(columns), loaded_(width) {}

    std::vector<std::uint8_t> on; // 1 for the rows that are still part of it

    [[nodiscard]] std::size_t rows() const { return on.size(); }
    [[nodiscard]] std::size_t width() const { return loaded_.size(); }
    [[nodiscard]] std::size_t count() const;
    [[nodiscard]] const Vector *column(std::size_t number);
    [[nodiscard]] Value at(std::size_t column, std::size_t row);
    [[nodiscard]] Row row(std::size_t row);

private:
    Columns &columns_;
    struct Loaded {
        bool tried = false, good = false;
        Vector values;
    };
    std::vector<Loaded> loaded_;
};

// Rows in memory
class RowColumns final : public Columns {
public:
    RowColumns(const Row *rows, std::size_t count) : rows_(rows), count_(count) {}
    bool load(std::size_t column, Vector &out) override;
    Value at(std::size_t column, std::size_t row) override { return rows_[row][column]; }

private:
    const Row *rows_;
    std::size_t count_;
};

// Pairs of rows, each side of which is a batch or rows in memory
class JoinedColumns final : public Columns {
public:
    static constexpr std::uint32_t none = 0xFFFFFFFFU; // No partner: its columns are NULL
    struct Side {
        Batch *batch = nullptr;
        const std::vector<Row> *rows = nullptr;
        const std::vector<std::uint32_t> *places = nullptr;
    };
    JoinedColumns(Side left, Side right, std::size_t left_width) : left_(left), right_(right), left_width_(left_width) {}
    bool load(std::size_t column, Vector &out) override;
    Value at(std::size_t column, std::size_t row) override;

private:
    Side left_, right_;
    std::size_t left_width_;
};

// The same rows with their columns in another order
class OrderedColumns final : public Columns {
public:
    OrderedColumns(Batch &batch, const std::vector<std::size_t> &places) : batch_(batch), places_(places) {}
    bool load(std::size_t column, Vector &out) override;
    Value at(std::size_t column, std::size_t row) override { return batch_.at(places_[column], row); }

private:
    Batch &batch_;
    const std::vector<std::size_t> &places_;
};

// Copies the values at the places, with NULL for JoinedColumns::none.
void gather(const Vector &from, const std::vector<std::uint32_t> &places, Vector &out);

// Turns off the rows that do not pass. A value of another type never does.
void filter(const Vector &values, const Filter &filter, std::vector<std::uint8_t> &on);

// Equal for values that are one group: 5 and 5.0, and NULL and NULL.
[[nodiscard]] std::uint64_t hash_of(const Value &value);
[[nodiscard]] bool same_value(const Value &a, const Value &b);
[[nodiscard]] bool same_value(const Vector &values, std::size_t row, const Value &b);
inline std::uint64_t join_hashes(std::uint64_t so_far, std::uint64_t next) {
    so_far = (so_far ^ next) * 0x9E3779B97F4A7C15ULL;
    return so_far ^ so_far >> 32U;
}
void hash_all(const Vector &values, std::vector<std::uint64_t> &out); // Each hash
void join_all(const std::vector<std::uint64_t> &next, std::vector<std::uint64_t> &so_far);

__extension__ using Wide = __int128; // GCC reports it without the first word.
struct WholeSum {
    std::uint64_t low = 0;
    std::int64_t high = 0;
    std::uint64_t count = 0;
    [[nodiscard]] Wide value() const { return static_cast<Wide>(high) * (Wide{1} << 32U) + static_cast<Wide>(low); }
};
// For the rows that are on and not NULL
[[nodiscard]] WholeSum sum_whole(const std::int64_t *values, const std::uint8_t *used, std::size_t count);
[[nodiscard]] std::uint64_t count_used(const std::uint8_t *used, std::size_t count);
void bounds_whole(const std::int64_t *values, const std::uint8_t *used, std::size_t count, std::int64_t &low, std::int64_t &high);
void used_rows(const Vector &values, const std::vector<std::uint8_t> &on, std::vector<std::uint8_t> &used);

// Finds entries that someone else keeps by the hash of their key.
class HashTable {
public:
    static constexpr std::uint32_t none = 0xFFFFFFFFU;

    template <typename Same>
    [[nodiscard]] std::uint32_t find(std::uint64_t hash, const Same &same) const {
        if (slots_.empty()) return none;
        for (std::size_t at = hash & (slots_.size() - 1U);; at = (at + 1U) & (slots_.size() - 1U)) {
            const auto &slot = slots_[at];
            if (slot.entry == none || (slot.hash == hash && same(slot.entry))) return slot.entry;
        }
    }
    void add(std::uint64_t hash, std::uint32_t entry);
    void clear() {
        slots_.clear();
        used_ = 0;
    }
    [[nodiscard]] std::size_t size() const { return used_; }

private:
    struct Slot {
        std::uint64_t hash = 0;
        std::uint32_t entry = none;
    };
    std::vector<Slot> slots_;
    std::size_t used_ = 0;
};

// The numbers of DECIMAL values with this scale. False when one is not exact, or none.
bool to_decimal(const Vector &values, std::uint8_t scale, const std::uint8_t *on, std::vector<std::int64_t> &out);

// ---- Loops over columns ----

using Mask = std::vector<std::uint8_t>;
[[nodiscard]] inline const std::uint8_t *data(const Mask &mask) { return mask.data(); }

// out can be one of the inputs.
void and_all(const std::uint8_t *a, const std::uint8_t *b, std::size_t rows, std::uint8_t *out);
void and_not_all(const std::uint8_t *a, const std::uint8_t *not_b, std::size_t rows, std::uint8_t *out);
void to_real_all(const std::int64_t *from, std::size_t rows, double *out);
// False when it is no comparison. What is neither less nor greater is equal, also NaN.
bool compare_all(BinaryOp op, const std::int64_t *a, const std::int64_t *b, std::size_t rows, std::uint8_t *out);
bool compare_all(BinaryOp op, const double *a, const double *b, std::size_t rows, std::uint8_t *out);
bool compare_all(BinaryOp op, const std::uint8_t *a, const std::uint8_t *b, std::size_t rows, std::uint8_t *out);
// Add, Sub, Mul or Div
void calculate_all(BinaryOp op, const double *a, const double *b, std::size_t rows, double *out);
// Add or Sub. False when a used result does not fit.
[[nodiscard]] bool calculate_all(BinaryOp op, const std::int64_t *a, const std::int64_t *b, const std::uint8_t *used, std::size_t rows, std::int64_t *out);

} // namespace ugarit::framework::batches
