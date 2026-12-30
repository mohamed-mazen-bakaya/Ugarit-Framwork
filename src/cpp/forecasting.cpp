#include "ugarit/framework/forecasting.hpp"

#include "ugarit/framework/checked_arithmetic.hpp"
#include "ugarit/framework/statement_limits.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <functional>
#include <limits>
#include <span>
#include <utility>

namespace ugarit::framework::forecasting {
namespace {

using Numbers = std::vector<double>;
using Series = std::span<const double>;

constexpr double infinite = std::numeric_limits<double>::infinity();

Status refuse(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(message)); }

// The value that a standard normal variable stays below with this probability, by bisection
double normal_quantile(double probability) {
    double low = -40.0, high = 40.0;
    for (int i = 0; i < 100; ++i) {
        const double middle = (low + high) / 2.0;
        (0.5 * std::erfc(-middle / std::sqrt(2.0)) < probability ? low : high) = middle;
    }
    return (low + high) / 2.0;
}

// ---- Methods -----------------------------------------------------------

struct Method {
    bool smooth = false;    // Else the last value, or the one a season ago
    bool trend = false;
    bool damped = false;
    std::size_t season = 0; // 0 = none
    bool logs = false;
};

std::string name_of(const Method &method) {
    std::string out = !method.smooth ? (method.season != 0U ? "same as one season ago" : "last value")
                      : method.damped ? "damped trend"
                      : method.trend  ? "trend"
                                      : "level";
    if (method.season != 0U) out += ", season " + std::to_string(method.season);
    if (method.logs) out += ", logarithms";
    return out;
}

// How much of an error goes into the level, the trend and the season, and what stays of the trend at each step
struct Weights {
    double level = 1.0, trend = 0.0, season = 0.0, damping = 1.0;
};

struct State {
    double level = 0.0, trend = 0.0;
    Numbers season; // The next step uses the first one after at.
    std::size_t at = 0;
};

struct Fitted {
    Method method;
    Weights weights;
    State end;
    double variance = 0.0; // Of the errors one step ahead
};

// Points that a method needs before it can be tried
std::size_t least_for(const Method &method) {
    if (!method.smooth) return method.season != 0U ? method.season + 2U : 2U;
    return std::max<std::size_t>(method.season * 2U + (method.season != 0U ? 1U : 0U), method.damped ? 8U : least_points);
}

// The first level, trend and season, from the first seasons or the first points
State start_of(Series values, const Method &method) {
    State out;
    if (method.season == 0U) {
        const auto count = std::min<std::size_t>(values.size(), 10U);
        const double middle = static_cast<double>(count - 1U) / 2.0;
        double mean = 0.0, above = 0.0, below = 0.0;
        for (std::size_t i = 0; i < count; ++i) mean += values[i] / static_cast<double>(count);
        for (std::size_t i = 0; i < count; ++i) {
            const double x = static_cast<double>(i) - middle;
            above += x * (values[i] - mean);
            below += x * x;
        }
        out.trend = method.trend && below > 0.0 ? above / below : 0.0;
        out.level = mean - out.trend * (middle + 1.0); // One step before the first point
        return out;
    }
    const auto season = method.season;
    const auto seasons = std::min<std::size_t>(values.size() / season, 5U);
    Numbers means(seasons);
    for (std::size_t s = 0; s < seasons; ++s) {
        for (std::size_t i = 0; i < season; ++i) means[s] += values[s * season + i] / static_cast<double>(season);
    }
    // The change over all seasons also decides about the season itself, whether the method has a trend or not.
    const double change = seasons > 1U ? (means.back() - means.front()) / static_cast<double>((seasons - 1U) * season) : 0.0;
    const double middle = static_cast<double>(season - 1U) / 2.0;
    out.season.assign(season, 0.0);
    for (std::size_t s = 0; s < seasons; ++s) {
        for (std::size_t i = 0; i < season; ++i) {
            out.season[i] += (values[s * season + i] - means[s] - change * (static_cast<double>(i) - middle)) / static_cast<double>(seasons);
        }
    }
    out.trend = method.trend ? change : 0.0;
    out.level = method.trend ? means.front() - change * (middle + 1.0) : means.front();
    return out;
}

// Goes through the values and gives the sum of the squared errors one step ahead.
double run(Series values, const Weights &weights, State &state) {
    double sum = 0.0;
    for (const double value : values) {
        const double trend = weights.damping * state.trend;
        const double before = state.level + trend;
        const double error = value - before - (state.season.empty() ? 0.0 : state.season[state.at]);
        state.level = before + weights.level * error;
        state.trend = trend + weights.trend * error;
        if (!state.season.empty()) {
            state.season[state.at] += weights.season * error;
            state.at = state.at + 1U == state.season.size() ? 0U : state.at + 1U;
        }
        sum += error * error;
    }
    return std::isfinite(sum) ? sum : infinite;
}

constexpr std::size_t dimensions = 4;
using Place = std::array<double, dimensions>;

// From numbers without limits to weights with which the past always counts less than the present
Weights weights_at(const Place &place, const Method &method) {
    const auto between = [](double x, double low, double high) { return low + (high - low) / (1.0 + std::exp(-x)); };
    Weights out;
    out.level = between(place[0], 0.0001, 0.9999);
    out.trend = method.trend ? between(place[1], 0.0, out.level) : 0.0;
    out.season = method.season != 0U ? between(place[2], 0.0, 1.0 - out.level) : 0.0;
    out.damping = method.damped ? between(place[3], 0.8, 0.98) : 1.0;
    return out;
}

// The search of Nelder and Mead for the place with the smallest result
Status smallest(const std::function<double(const Place &)> &result, const std::vector<std::size_t> &free, Place &best) {
    struct Corner {
        Place place{};
        double result = 0.0;
    };
    std::vector<Corner> corners(free.size() + 1U);
    for (std::size_t i = 0; i < corners.size(); ++i) {
        corners[i].place = best;
        if (i != 0U) corners[i].place[free[i - 1U]] += 1.5;
        corners[i].result = result(corners[i].place);
    }
    const auto order = [](const Corner &a, const Corner &b) { return a.result < b.result; };
    for (std::size_t round = 0; round < 60U * free.size(); ++round) {
        const auto status = statement_limits.check_now();
        if (!status.ok()) return status;
        std::stable_sort(corners.begin(), corners.end(), order);
        if (corners.back().result - corners.front().result <= 1e-9 * corners.front().result) break;
        Place center = best;
        for (const auto d : free) {
            center[d] = 0.0;
            for (std::size_t i = 0; i + 1U < corners.size(); ++i) center[d] += corners[i].place[d] / static_cast<double>(free.size());
        }
        const auto away = [&](double far) {
            Corner out{center, 0.0};
            for (const auto d : free) out.place[d] = std::clamp(center[d] + far * (corners.back().place[d] - center[d]), -12.0, 12.0);
            out.result = result(out.place);
            return out;
        };
        const auto reflected = away(-1.0);
        if (order(reflected, corners.front())) {
            const auto further = away(-2.0);
            corners.back() = order(further, reflected) ? further : reflected;
        } else if (order(reflected, corners[corners.size() - 2U])) {
            corners.back() = reflected;
        } else {
            const auto nearer = away(order(reflected, corners.back()) ? -0.5 : 0.5);
            if (nearer.result < std::min(reflected.result, corners.back().result)) {
                corners.back() = nearer;
                continue;
            }
            for (std::size_t i = 1; i < corners.size(); ++i) {
                for (const auto d : free) corners[i].place[d] = (corners[i].place[d] + corners.front().place[d]) / 2.0;
                corners[i].result = result(corners[i].place);
            }
        }
    }
    best = std::min_element(corners.begin(), corners.end(), order)->place;
    return Status::Ok();
}

// values: those of the method, so already logarithms
Status fit(Series values, const Method &method, Fitted &out) {
    out.method = method;
    if (!method.smooth) {
        const auto back = std::max<std::size_t>(method.season, 1U);
        double sum = 0.0;
        for (std::size_t i = back; i < values.size(); ++i) sum += (values[i] - values[i - back]) * (values[i] - values[i - back]);
        out.variance = sum / static_cast<double>(values.size() - back);
        out.end.season.assign(values.end() - static_cast<std::ptrdiff_t>(back), values.end());
        return Status::Ok();
    }
    const auto start = start_of(values, method);
    std::vector<std::size_t> free{0U};
    if (method.trend) free.push_back(1U);
    if (method.season != 0U) free.push_back(2U);
    if (method.damped) free.push_back(3U);
    double least = infinite;
    // From two places, because a search can end in a hollow that is not the deepest one
    for (const Place &from : {Place{-1.0, -2.0, -2.0, 1.0}, Place{1.0, -3.0, -1.0, 1.0}}) {
        Place place = from;
        const auto status = smallest([&](const Place &at) {
            State state = start;
            return run(values, weights_at(at, method), state);
        }, free, place);
        if (!status.ok()) return status;
        State state = start;
        const auto weights = weights_at(place, method);
        const double sum = run(values, weights, state);
        if (sum < least || least == infinite) {
            least = sum;
            out.weights = weights;
            out.end = std::move(state);
        }
    }
    // Each weight and the first level and trend were chosen to fit, which makes the errors look smaller than they are.
    const auto chosen = free.size() + 1U + (method.trend ? 1U : 0U);
    out.variance = least / static_cast<double>(std::max<std::size_t>(values.size() > chosen ? values.size() - chosen : 1U, 1U));
    return Status::Ok();
}

// The next values, and the standard deviation of each
void go_on(const Fitted &fitted, std::size_t steps, Numbers &values, Numbers &spread) {
    values.resize(steps);
    spread.resize(steps);
    const auto &state = fitted.end;
    if (!fitted.method.smooth) {
        for (std::size_t h = 0; h < steps; ++h) {
            values[h] = state.season[h % state.season.size()];
            spread[h] = std::sqrt(fitted.variance * static_cast<double>(h / state.season.size() + 1U));
        }
        return;
    }
    const auto &weights = fitted.weights;
    double level = state.level, trend = state.trend;
    double sum = 1.0, part = 0.0, power = 1.0; // Of the damping: phi + phi^2 + ...
    for (std::size_t h = 0; h < steps; ++h) {
        trend *= weights.damping;
        level += trend;
        values[h] = level + (state.season.empty() ? 0.0 : state.season[(state.at + h) % state.season.size()]);
        spread[h] = std::sqrt(fitted.variance * sum);
        // What an error now does to the value h + 1 steps later
        power *= weights.damping;
        part += power;
        const bool same_season = !state.season.empty() && (h + 1U) % state.season.size() == 0U;
        const double effect = weights.level + weights.trend * part + (same_season ? weights.season : 0.0);
        sum += effect * effect;
    }
}

Numbers seen_by(Series values, const Method &method) {
    Numbers out(values.begin(), values.end());
    if (method.logs) {
        for (auto &value : out) value = std::log(value);
    }
    return out;
}

// The mean distance between the values behind the place and what the method says about them from the values before it
Status error_of(Series values, std::size_t place, std::size_t steps, const Method &method, double &out) {
    const auto known = seen_by(values.first(place), method);
    Fitted fitted;
    const auto status = fit(known, method, fitted);
    if (!status.ok()) return status;
    Numbers said, spread;
    go_on(fitted, steps, said, spread);
    out = 0.0;
    for (std::size_t h = 0; h < steps; ++h) {
        out += std::fabs(values[place + h] - (method.logs ? std::exp(said[h]) : said[h])) / static_cast<double>(steps);
    }
    if (!std::isfinite(out)) out = infinite;
    return status;
}

std::vector<Method> methods_for(Series values, std::size_t season) {
    std::vector<Method> out{{}}; // The simple ones first: with the same error they stay.
    if (season > 1U) out.push_back({false, false, false, season, false});
    const bool positive = std::all_of(values.begin(), values.end(), [](double value) { return value > 0.0; });
    for (const bool logs : {false, true}) {
        if (logs && !positive) break;
        for (const std::size_t each : {std::size_t{0}, season}) {
            if (each == 0U || each > 1U) {
                for (const auto &[trend, damped] : {std::pair{false, false}, std::pair{true, true}, std::pair{true, false}}) {
                    if (logs && !trend && each == 0U) continue; // A level alone needs no logarithms.
                    out.push_back({true, trend, damped, each, logs});
                }
            }
        }
    }
    return out;
}

Status choose(Series values, std::size_t steps, std::size_t season, Method &out) {
    auto methods = methods_for(values, season);
    // Up to four places from which each method has to look ahead, one test behind the other
    const auto ahead = std::clamp<std::size_t>(values.size() / 5U, 1U, steps);
    std::size_t tests = 0;
    while (tests < 4U && values.size() >= (tests + 1U) * ahead + std::max<std::size_t>(least_points, values.size() / 2U)) ++tests;
    std::vector<double> errors(methods.size(), 0.0);
    std::vector<bool> tried(methods.size(), false);
    for (std::size_t m = 0; m < methods.size(); ++m) {
        if (tests == 0U || values.size() - tests * ahead < least_for(methods[m])) continue;
        tried[m] = true;
        for (std::size_t t = 1; t <= tests; ++t) {
            double error = 0.0;
            const auto status = error_of(values, values.size() - t * ahead, ahead, methods[m], error);
            if (!status.ok()) return status;
            errors[m] += error;
        }
    }
    std::size_t best = 0;
    for (std::size_t m = 1; m < methods.size(); ++m) {
        // Another method must be better by more than what rounding or luck gives.
        if (tried[m] && errors[m] < 0.98 * errors[best]) best = m;
    }
    out = methods[best];
    return Status::Ok();
}

} // namespace

Status forecast(const std::vector<double> &values, const Wanted &wanted, Forecast &out) {
    out = {};
    if (values.size() < least_points) return refuse("A forecast needs at least " + std::to_string(least_points) + " points, and there are " + std::to_string(values.size()));
    if (values.size() > most_points) return refuse("A forecast takes at most " + std::to_string(most_points) + " points. Group them by longer times");
    if (wanted.steps < 1U || wanted.steps > most_steps) return refuse("A forecast has 1 to " + std::to_string(most_steps) + " steps");
    const auto season = wanted.season.value_or(0U);
    if (season > most_season) return refuse("The season of a forecast has at most " + std::to_string(most_season) + " points");
    if (!(wanted.confidence >= 1.0 && wanted.confidence <= 99.99)) return refuse("The confidence of a forecast is a number of percent from 1 to 99.99");
    if (!std::all_of(values.begin(), values.end(), [](double value) { return std::fabs(value) < 1e150; })) return refuse("A forecast needs finite numbers below 1e150");
    Method method;
    auto status = choose(values, wanted.steps, season, method);
    Fitted fitted;
    if (status.ok()) status = fit(seen_by(values, method), method, fitted);
    if (!status.ok()) return status;
    Numbers spread;
    go_on(fitted, wanted.steps, out.values, spread);
    const double wide = normal_quantile(0.5 + wanted.confidence / 200.0);
    for (std::size_t h = 0; h < wanted.steps; ++h) {
        out.low.push_back(out.values[h] - wide * spread[h]);
        out.high.push_back(out.values[h] + wide * spread[h]);
        if (method.logs) {
            for (auto *value : {&out.values[h], &out.low[h], &out.high[h]}) *value = std::exp(*value);
        }
        if (!std::isfinite(out.values[h]) || !std::isfinite(out.low[h]) || !std::isfinite(out.high[h])) {
            return refuse("The forecast becomes too large at step " + std::to_string(h + 1U));
        }
    }
    out.method = name_of(method);
    return status;
}

// ---- Functions of SQL --------------------------------------------------

namespace {

// Times with the same distance
constexpr std::int64_t hour = std::int64_t{3'600'000'000}, day = 24 * hour;

struct Axis {
    bool of_times = false;
    bool only_dates = true;
    std::int64_t first = 0;
    std::int64_t months = 0, step = 0; // One of them is 0. Whole numbers have only step.
    std::int64_t before = 0;           // For the last days of months: each is one day before the first of the next one.

    [[nodiscard]] std::optional<std::int64_t> at(std::size_t i) const {
        const auto n = static_cast<std::int64_t>(i);
        std::int64_t far = 0;
        if (months != 0) {
            if (!checked_mul(months, n, far) || far > 120'000) return std::nullopt;
            const auto moment = times::add(first + before, {far, 0});
            return moment ? std::optional{*moment - before} : std::nullopt;
        }
        if (!checked_mul(step, n, far)) return std::nullopt;
        if (of_times) return times::add(first, {0, far});
        return checked_add(first, far, far) ? std::optional{far} : std::nullopt;
    }
    [[nodiscard]] Value value(std::int64_t place) const {
        if (!of_times) return place;
        return times::to_text({place, only_dates && place % day == 0});
    }
    [[nodiscard]] std::string text(std::int64_t place) const {
        return of_times ? times::to_text({place, only_dates}) : std::to_string(place);
    }
    // How many points a season usually has: a year of months or weeks, a week of days, or a day of shorter times
    [[nodiscard]] std::size_t season() const {
        if (months != 0) return months < 12 && 12 % months == 0 ? static_cast<std::size_t>(12 / months) : 0U;
        if (!of_times) return 0U;
        if (step == 7 * day) return 52U;
        if (step == day) return 7U;
        return step < day && day % step == 0 && day / step <= static_cast<std::int64_t>(most_season) ? static_cast<std::size_t>(day / step) : 0U;
    }
};

struct Points {
    Axis axis;
    Numbers values;
};

Status read_number(const Value &value, double &out) {
    if (const auto *whole = std::get_if<std::int64_t>(&value)) out = static_cast<double>(*whole);
    else if (const auto *real = std::get_if<double>(&value)) out = *real;
    else if (const auto *text = std::get_if<std::string>(&value)) { // A DECIMAL
        const auto read = std::from_chars(text->data(), text->data() + text->size(), out);
        if (read.ec != std::errc{} || read.ptr != text->data() + text->size()) return refuse("The second column of a forecast must be a number, not '" + *text + "'");
    } else if (std::holds_alternative<std::monostate>(value)) {
        return refuse("A value of the forecast is NULL. Leave the row out or give it a number, for example with COALESCE");
    } else {
        return refuse("The second column of a forecast must be a number");
    }
    return Status::Ok();
}

Status read_points(const std::vector<std::vector<Value>> &rows, Points &out) {
    std::vector<std::pair<std::int64_t, double>> points;
    points.reserve(rows.size());
    auto &axis = out.axis;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (rows[i].size() != 2U) return refuse("A forecast needs two columns: a time and a number");
        std::int64_t place = 0;
        bool time = false;
        if (const auto *text = std::get_if<std::string>(&rows[i][0])) {
            const auto moment = times::parse_moment(*text);
            if (!moment) return refuse("The first column of a forecast must be a time or a whole number, not '" + *text + "'");
            place = moment->micros;
            axis.only_dates = axis.only_dates && moment->only_date;
            time = true;
        } else if (const auto *whole = std::get_if<std::int64_t>(&rows[i][0])) {
            place = *whole;
        } else {
            return refuse("The first column of a forecast must be a time or a whole number, and not NULL");
        }
        if (i != 0U && time != axis.of_times) return refuse("The first column of a forecast has times and numbers");
        axis.of_times = time;
        auto &point = points.emplace_back(place, 0.0);
        const auto status = read_number(rows[i][1], point.second);
        if (!status.ok()) return status;
    }
    if (points.size() < least_points) return refuse("A forecast needs at least " + std::to_string(least_points) + " points, and there are " + std::to_string(points.size()));
    std::sort(points.begin(), points.end());
    for (std::size_t i = 1; i < points.size(); ++i) {
        if (points[i].first == points[i - 1U].first) return refuse("A forecast needs one value for each time, and there are several for " + axis.text(points[i].first));
    }
    axis.first = points.front().first;
    auto shortest = bigint_max;
    for (std::size_t i = 1; i < points.size(); ++i) {
        std::int64_t distance = 0;
        if (!checked_sub(points[i].first, points[i - 1U].first, distance)) return refuse("The numbers in the first column of a forecast are too far apart");
        shortest = std::min(shortest, distance);
    }
    // Whether all points are on the axis, and the first place on it that has none
    const auto fits = [&](const Axis &on, std::optional<std::int64_t> &missing) {
        std::size_t k = 0;
        for (const auto &[place, value] : points) {
            auto here = on.at(k);
            while (here && *here < place && k < 10U * most_points) {
                if (!missing) missing = here;
                here = on.at(++k);
            }
            if (here != place) return false;
            ++k;
        }
        return true;
    };
    std::vector<Axis> ways;
    if (axis.of_times) {
        auto months = axis;
        months.months = static_cast<std::int64_t>(std::llround(static_cast<double>(shortest) / (30.44 * static_cast<double>(day))));
        if (months.months != 0) {
            ways.push_back(months);
            months.before = day;
            ways.push_back(months);
        }
    }
    axis.step = shortest;
    ways.push_back(axis);
    std::optional<std::string> gap;
    for (const auto &way : ways) {
        std::optional<std::int64_t> missing;
        if (!fits(way, missing)) continue;
        if (!missing) {
            axis = way;
            out.values.reserve(points.size());
            for (const auto &point : points) out.values.push_back(point.second);
            return Status::Ok();
        }
        if (!gap) gap = way.text(*missing);
    }
    if (gap) return refuse("A forecast needs a value for each time, and there is none for " + *gap + ". GENERATE_SERIES with LEFT JOIN fills gaps");
    return refuse("The times of a forecast must have the same distance. TIME_BUCKET brings them into order");
}

} // namespace

Status rows(std::vector<std::vector<Value>> points, const Wanted &wanted, const times::Visit &visit) {
    if (points.empty()) return Status::Ok();
    Points known;
    auto status = read_points(points, known);
    if (!status.ok()) return status;
    auto with = wanted;
    if (!with.season) with.season = known.axis.season();
    Forecast said;
    status = forecast(known.values, with, said);
    bool done = false;
    for (std::size_t h = 0; h < said.values.size() && status.ok() && !done; ++h) {
        const auto place = known.axis.at(known.values.size() + h);
        if (!place) return refuse("The forecast goes too far: its times end at step " + std::to_string(h));
        status = visit({known.axis.value(*place), said.values[h], said.low[h], said.high[h], said.method}, done);
    }
    return status;
}

Status check(std::vector<std::vector<Value>> points, const Wanted &wanted, const times::Visit &visit) {
    if (points.empty()) return Status::Ok();
    Points known;
    auto status = read_points(points, known);
    if (!status.ok()) return status;
    if (known.values.size() < least_points || known.values.size() - least_points < wanted.steps) {
        return refuse("To check " + std::to_string(wanted.steps) + " steps, at least " + std::to_string(least_points) + " points must be before them");
    }
    auto with = wanted;
    if (!with.season) with.season = known.axis.season();
    const auto before = known.values.size() - wanted.steps;
    Forecast said;
    status = forecast({known.values.begin(), known.values.begin() + static_cast<std::ptrdiff_t>(before)}, with, said);
    const auto season = *with.season > 1U && *with.season <= before ? *with.season : 1U;
    bool done = false;
    for (std::size_t h = 0; h < said.values.size() && status.ok() && !done; ++h) {
        status = visit({known.axis.value(*known.axis.at(before + h)), known.values[before + h], said.values[h], said.low[h], said.high[h],
                        known.values[before - season + h % season]}, done);
    }
    return status;
}

} // namespace ugarit::framework::forecasting
