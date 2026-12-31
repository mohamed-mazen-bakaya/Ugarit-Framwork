#pragma once

// Vectors of numbers, such as a model makes from a text or a picture, and how far they are from each other

#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/status.hpp"
#include "ugarit/framework/value.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ugarit::framework::vectors {

inline constexpr std::size_t max_dimensions = 8192U;
using Vector = std::vector<float>;

// [1,2.5,-3]
[[nodiscard]] Status parse(std::string_view text, Vector &out);
[[nodiscard]] std::string to_text(std::span<const float> vector);
// The same vector always gets the same text, which is how a column of type VECTOR keeps it. dimensions: 0 for any number
[[nodiscard]] Status normalize(std::string_view text, std::size_t dimensions, std::string &out);

enum class Distance : std::uint8_t { Cosine, L2 };
[[nodiscard]] std::optional<Distance> find_distance(std::string_view name); // cosine or l2
[[nodiscard]] std::string_view name_of(Distance distance);
[[nodiscard]] std::optional<Distance> distance_of(std::string_view function); // cosine_distance or l2_distance

// ---- Functions of SQL ----

struct Function {
    std::string_view name;
    ColumnType type;
};
[[nodiscard]] const Function *find_function(std::string_view name);
// Arguments that are NULL give NULL, and so does the direction of a vector that has none.
[[nodiscard]] Status call(std::string_view name, const std::vector<Value> &args, Value &out);

// ---- Index ----
// An index puts each vector into the list of the center that is nearest to it. A search looks into the lists whose centers
// are nearest to what it looks for. How many it needs to find nearly all of the nearest rows is measured when the lists are made.

class Lists {
public:
    // sample: vectors one after the other, as prepare leaves them. rows: of the whole table
    [[nodiscard]] static Status make(Distance distance, std::size_t dimensions, std::vector<float> sample, std::uint64_t rows, Lists &out);

    // The form that the index keeps. False: the vector has no direction, so the index does not have it.
    [[nodiscard]] bool prepare(Vector &vector) const { return prepare(distance_, vector); }
    [[nodiscard]] static bool prepare(Distance distance, Vector &vector);
    // Grows with the distance. Both vectors are prepared.
    [[nodiscard]] float between(std::span<const float> a, std::span<const float> b) const;

    [[nodiscard]] std::uint32_t list_of(std::span<const float> vector) const;
    [[nodiscard]] std::vector<std::uint32_t> nearest_first(std::span<const float> vector) const;
    // How many lists a search for so many rows looks into
    [[nodiscard]] std::uint32_t enough(std::uint64_t rows) const;

    [[nodiscard]] std::uint32_t count() const { return static_cast<std::uint32_t>(centers_.size() / dimensions_); }
    [[nodiscard]] std::size_t dimensions() const { return dimensions_; }
    [[nodiscard]] const std::string &id() const { return id_; } // No other lists have it.

    // All but the centers
    void write(bytes::Bytes &out) const;
    [[nodiscard]] bool read(const bytes::Bytes &in, std::size_t &pos, std::uint32_t &count);
    [[nodiscard]] std::span<const float> center(std::uint32_t number) const { return std::span(centers_).subspan(number * dimensions_, dimensions_); }
    void add_center(std::span<const float> center) { centers_.insert(centers_.end(), center.begin(), center.end()); }

private:
    Distance distance_ = Distance::Cosine;
    std::size_t dimensions_ = 1U;
    std::string id_;
    std::vector<float> centers_;
    std::vector<std::pair<std::uint64_t, std::uint32_t>> enough_; // Rows and lists, both rising
};

void write(bytes::Bytes &out, std::span<const float> vector);
[[nodiscard]] bool read(const bytes::Bytes &in, Vector &out);

} // namespace ugarit::framework::vectors
