#pragma once

// Times, spans of time, and functions for rows that come one after the other in time.
// A DATE or TIMESTAMP is a text such as 2026-05-01 or 2026-05-01 13:45:00.25.

#include "ugarit/framework/aggregates.hpp"
#include "ugarit/framework/value.hpp"
#include "ugarit/framework/status.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::times {

// Months have different lengths, so they are counted apart from the rest.
struct Interval {
    std::int64_t months = 0;
    std::int64_t micros = 0;

    [[nodiscard]] Interval operator-() const { return {-months, -micros}; }
};

struct Moment {
    std::int64_t micros = 0; // Since 1970
    bool only_date = false;
};

// Such as '15 minutes', '1 day 12 hours' or '-3 months'
[[nodiscard]] Status parse_interval(std::string_view text, Interval &out);
[[nodiscard]] std::optional<Moment> parse_moment(std::string_view text);
[[nodiscard]] std::string to_text(const Moment &moment);
// None outside of the years 1 to 9999. The 31st of a month becomes the last day of a shorter one.
[[nodiscard]] std::optional<std::int64_t> add(std::int64_t micros, const Interval &interval);
[[nodiscard]] Moment now();

// Whether there is such a day, and the usual text of a DATE and of a TIMESTAMP
[[nodiscard]] bool valid_ymd(int y, int m, int d);
[[nodiscard]] Status normalize_date(const Value &val, Value &out);
[[nodiscard]] Status normalize_timestamp(const Value &val, Value &out);

// ---- Functions of SQL ----

// TIME_BUCKET(width, time[, origin]), DATE_ADD(time, interval) and EPOCH_SECONDS(time)
[[nodiscard]] bool is_function(std::string_view name);
[[nodiscard]] ColumnType type_of(std::string_view name, ColumnType first_argument);
[[nodiscard]] Status call(std::string_view name, const std::vector<Value> &args, Value &out);

// GENERATE_SERIES(start, end[, step]) with numbers or times. Any NULL gives no rows.
using Visit = std::function<Status(std::vector<Value> &&row, bool &done)>;
[[nodiscard]] Status series(const std::vector<Value> &args, bool of_times, const Visit &visit);

// ---- Windows ----

// The rows from first on and before second that belong to each row. Both only grow.
using Frames = std::vector<std::pair<std::size_t, std::size_t>>;

struct FrameBound {
    enum class Kind { UnboundedPreceding, Preceding, CurrentRow, Following, UnboundedFollowing };
    Kind kind = Kind::CurrentRow;
    Value distance{}; // Of PRECEDING and FOLLOWING: a number, or an interval as text
};

struct WindowFrame {
    bool rows = false; // Else RANGE, where the distance is one of the key
    FrameBound start{FrameBound::Kind::UnboundedPreceding};
    FrameBound end{};
};

struct Window {
    std::optional<WindowFrame> frame{};
    std::size_t keys = 0;    // Of ORDER BY
    bool descending = false; // The first of them
};

// keys: the values of ORDER BY, already sorted. scale: of a DECIMAL key, which is then a whole number.
[[nodiscard]] Status frames_of(const Window &window, const std::vector<std::vector<Value>> &keys,
                                          std::optional<std::uint8_t> scale, Frames &out);
// COUNT, SUM, AVG, MIN or MAX of the values in each frame, without reading all of them again. scale: of DECIMAL values.
using Compare = std::function<int(const Value &a, const Value &b)>;
[[nodiscard]] Status aggregate(aggregates::AggregateFunc function, bool all_rows, const std::vector<Value> &values,
                                          std::optional<std::uint8_t> scale, const Frames &frames, const Compare &compare, std::vector<Value> &out);
// Puts numbers on the line between the known neighbours where there is none.
[[nodiscard]] Status interpolate(const std::vector<Value> &values, const std::vector<std::vector<Value>> &keys, std::vector<Value> &out);

} // namespace ugarit::framework::times
