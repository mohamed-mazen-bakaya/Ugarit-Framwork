#pragma once

// Says how a series of numbers goes on in time, for FORECAST and FORECAST_CHECK.
//
// The methods are exponential smoothing with an additive trend (also damped) and an additive season, on the values
// or on their logarithms, and two simple ones: the last value, and the value one season ago. Each method has to
// forecast the end of the series from what was before it, and the one with the smallest error is used.

#include "ugarit/framework/status.hpp"
#include "ugarit/framework/times.hpp"
#include "ugarit/framework/value.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ugarit::framework::forecasting {

inline constexpr std::size_t least_points = 4, most_points = 100'000, most_steps = 10'000, most_season = 1'000;

struct Wanted {
    std::size_t steps = 1;               // Values to forecast
    std::optional<std::size_t> season{}; // Points until the series repeats itself. 0 or 1: it does not. None: from the distance of the times
    double confidence = 95.0;            // Percent of the values that should be between low and high
};

struct Forecast {
    std::vector<double> values, low, high;
    std::string method; // Such as "damped trend, season 12"
};

// values: one for each step of time, without gaps
[[nodiscard]] Status forecast(const std::vector<double> &values, const Wanted &wanted, Forecast &out);

// ---- Functions of SQL ----

// points: a time or a whole number, and a number, in any order. The times must have the same distance, in months or in shorter units.
// The rows are the time, the value, low, high and the method. No points give no rows.
[[nodiscard]] Status rows(std::vector<std::vector<Value>> points, const Wanted &wanted, const times::Visit &visit);
// Forecasts the last steps of the points from those before them. The rows are the time, the actual value, the forecast,
// low, high, and what the simple method says: the value one season ago or else the last one.
[[nodiscard]] Status check(std::vector<std::vector<Value>> points, const Wanted &wanted, const times::Visit &visit);

} // namespace ugarit::framework::forecasting
