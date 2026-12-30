// How a series of numbers goes on in time
#include "ugarit/framework/checked_arithmetic.hpp"
#include "ugarit/framework/forecasting.hpp"
#include "ugarit/framework/statement_limits.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <numbers>
#include <random>

using namespace ugarit::framework;
using forecasting::Forecast;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

using Rows = std::vector<std::vector<Value>>;

bool near(double a, double b, double distance) { return std::fabs(a - b) <= distance; }

Forecast said(const std::vector<double> &values, const forecasting::Wanted &wanted) {
    Forecast out;
    const auto status = forecasting::forecast(values, wanted, out);
    if (!status.ok()) std::cerr << status.message << "\n";
    CHECK(status.ok() && out.values.size() == wanted.steps && out.low.size() == wanted.steps && out.high.size() == wanted.steps);
    for (std::size_t h = 0; h < wanted.steps; ++h) CHECK(out.low[h] <= out.values[h] && out.values[h] <= out.high[h]);
    return out;
}

void known_series() {
    // A line and a season that repeats go on exactly.
    std::vector<double> line, waves, constant(20, 7.0);
    for (int i = 0; i < 48; ++i) {
        line.push_back(5.0 + 2.0 * i);
        waves.push_back(100.0 + 3.0 * i + 10.0 * (i % 4));
    }
    const auto straight = said(line, {6, 0});
    const auto wavy = said(waves, {8, 4});
    for (std::size_t h = 0; h < 6; ++h) CHECK(near(straight.values[h], 101.0 + 2.0 * static_cast<double>(h), 0.2));
    for (std::size_t h = 0; h < 8; ++h) CHECK(near(wavy.values[h], 244.0 + 3.0 * static_cast<double>(h) + 10.0 * static_cast<double>(h % 4), 0.5));
    CHECK(wavy.method.find("season 4") != std::string::npos);
    const auto same = said(constant, {3, {}});
    CHECK(same.method == "last value" && same.values == std::vector<double>(3, 7.0) && same.low == same.high);

    // The airline passengers of Box and Jenkins, 1949 to 1960. The last year is forecast from the others.
    const std::vector<double> air{112, 118, 132, 129, 121, 135, 148, 148, 136, 119, 104, 118, 115, 126, 141, 135, 125, 149, 170, 170, 158, 133, 114, 140,
                                  145, 150, 178, 163, 172, 178, 199, 199, 184, 162, 146, 166, 171, 180, 193, 181, 183, 218, 230, 242, 209, 191, 172, 194,
                                  196, 196, 236, 235, 229, 243, 264, 272, 237, 211, 180, 201, 204, 188, 235, 227, 234, 264, 302, 293, 259, 229, 203, 229,
                                  242, 233, 267, 269, 270, 315, 364, 347, 312, 274, 237, 278, 284, 277, 317, 313, 318, 374, 413, 405, 355, 306, 271, 306,
                                  315, 301, 356, 348, 355, 422, 465, 467, 404, 347, 305, 336, 340, 318, 362, 348, 363, 435, 491, 505, 404, 359, 310, 337,
                                  360, 342, 406, 396, 420, 472, 548, 559, 463, 407, 362, 405, 417, 391, 419, 461, 472, 535, 622, 606, 508, 461, 390, 432};
    const auto year = said({air.begin(), air.end() - 12}, {12, 12});
    double error = 0.0, simple = 0.0;
    for (std::size_t h = 0; h < 12; ++h) {
        error += std::fabs(year.values[h] / air[132 + h] - 1.0) / 12.0;
        simple += std::fabs(air[120 + h] / air[132 + h] - 1.0) / 12.0;
    }
    std::cout << "passengers: " << year.method << ", error " << 100.0 * error << " %, one year ago " << 100.0 * simple << " %\n";
    // The same model with states chosen by statsmodels has an error of 5.1 %.
    CHECK(error < 0.07 && error < 0.65 * simple && year.method.find("season 12") != std::string::npos);
    const auto again = said({air.begin(), air.end() - 12}, {12, 12});
    CHECK(again.values == year.values && again.high == year.high);
}

// Of many series, about as many values as promised must be between low and high.
void ranges() {
    std::mt19937_64 random(7);
    std::normal_distribution<double> noise;
    std::size_t inside = 0, all = 0;
    for (int s = 0; s < 150; ++s) {
        double level = 50.0;
        std::vector<double> values;
        for (int i = 0; i < 90; ++i) {
            const double error = noise(random);
            values.push_back(level + 5.0 * std::sin(i * std::numbers::pi / 3.0) + error);
            level += 0.3 * error;
        }
        const auto out = said({values.begin(), values.end() - 6}, {6, 6, 80.0});
        for (std::size_t h = 0; h < 6; ++h, ++all) inside += values[84 + h] >= out.low[h] && values[84 + h] <= out.high[h] ? 1U : 0U;
    }
    const double part = 100.0 * static_cast<double>(inside) / static_cast<double>(all);
    std::cout << "ranges of 80 %: " << part << " % inside\n";
    CHECK(part > 72.0 && part < 88.0);
}

Rows call(bool check, Rows points, const forecasting::Wanted &wanted, std::string *problem = nullptr) {
    Rows out;
    const auto visit = [&](std::vector<Value> &&row, bool &) {
        out.push_back(std::move(row));
        return Status::Ok();
    };
    const auto status = check ? forecasting::check(std::move(points), wanted, visit) : forecasting::rows(std::move(points), wanted, visit);
    CHECK(status.ok() == (problem == nullptr));
    if (problem) *problem = status.message;
    return out;
}

Rows with(const std::vector<std::string> &times) {
    Rows out;
    for (const auto &time : times) out.push_back({time, static_cast<std::int64_t>(out.size())});
    return out;
}

void times_of_rows() {
    const auto next = [](const std::vector<std::string> &times, std::size_t steps = 2) {
        std::string out;
        for (const auto &row : call(false, with(times), {steps, {}})) out += (out.empty() ? "" : " ") + std::get<std::string>(row[0]);
        return out;
    };
    CHECK(next({"2026-01-01", "2026-02-01", "2026-03-01", "2026-04-01"}) == "2026-05-01 2026-06-01");
    CHECK(next({"2026-04-01", "2026-02-01", "2026-03-01", "2026-01-01"}) == "2026-05-01 2026-06-01"); // In any order
    CHECK(next({"2027-11-30", "2027-12-31", "2028-01-31", "2028-02-29"}) == "2028-03-31 2028-04-30");
    CHECK(next({"2025-02-28", "2025-03-31", "2025-04-30", "2025-05-31"}, 9).ends_with("2026-01-31 2026-02-28"));
    CHECK(next({"2025-01-01", "2025-04-01", "2025-07-01", "2025-10-01"}) == "2026-01-01 2026-04-01");
    CHECK(next({"2023-01-01", "2024-01-01", "2025-01-01", "2026-01-01"}) == "2027-01-01 2028-01-01");
    CHECK(next({"2026-02-26", "2026-02-27", "2026-02-28", "2026-03-01"}) == "2026-03-02 2026-03-03");
    CHECK(next({"2026-01-01 21:00:00", "2026-01-01 22:00:00", "2026-01-01 23:00:00", "2026-01-02 00:00:00"}) == "2026-01-02 01:00:00 2026-01-02 02:00:00");
    const auto numbers = call(false, {{std::int64_t{10}, 1.0}, {std::int64_t{20}, std::string("2.50")}, {std::int64_t{30}, 4.0}, {std::int64_t{40}, 5.5}}, {1, {}});
    CHECK(numbers.size() == 1U && numbers[0][0] == Value{std::int64_t{50}} && numbers[0].size() == 5U);
    CHECK(call(false, {}, {3, {}}).empty() && call(true, {}, {3, {}}).empty());

    std::string problem;
    const auto wrong = [&](Rows points, const std::string &part, forecasting::Wanted wanted = {1, {}}, bool check = false) {
        call(check, std::move(points), wanted, &problem);
        if (problem.find(part) == std::string::npos) std::cerr << problem << "\n";
        CHECK(problem.find(part) != std::string::npos);
    };
    wrong(with({"2026-01-01", "2026-02-01", "2026-04-01", "2026-05-01"}), "none for 2026-03-01");
    wrong(with({"2026-01-01", "2026-01-03", "2026-01-04", "2026-01-05"}), "none for 2026-01-02");
    wrong(with({"2026-01-01", "2026-01-01", "2026-01-04", "2026-01-05"}), "several for 2026-01-01");
    wrong(with({"2026-01-01 00:00:00", "2026-01-01 01:00:00", "2026-01-01 02:30:00", "2026-01-01 03:30:00.5"}), "same distance");
    wrong(with({"2026-01-01", "2026-01-02", "2026-01-03"}), "at least 4 points");
    wrong(with({"a", "b", "c", "d"}), "not 'a'");
    wrong({{std::int64_t{1}, Value{}}, {std::int64_t{2}, 1.0}, {std::int64_t{3}, 1.0}, {std::int64_t{4}, 1.0}}, "is NULL");
    wrong({{std::int64_t{1}, 1.0}, {std::string("2026-01-01"), 1.0}, {std::int64_t{3}, 1.0}, {std::int64_t{4}, 1.0}}, "times and numbers");
    wrong({{bigint_min, 1.0}, {std::int64_t{0}, 1.0}, {std::int64_t{3}, 1.0}, {bigint_max, 1.0}}, "too far apart");
    wrong({{bigint_max - 3, 1.0}, {bigint_max - 2, 1.0}, {bigint_max - 1, 1.0}, {bigint_max, 1.0}}, "too far");
    wrong(with({"9999-01-01", "9999-02-01", "9999-03-01", "9999-04-01"}), "step 8", {12, {}});
    const auto four = with({"2026-01-01", "2026-02-01", "2026-03-01", "2026-04-01"});
    wrong(four, "1 to 10000 steps", {0, {}});
    wrong(four, "at most 1000 points", {1, 1001});
    wrong(four, "from 1 to 99.99", {1, {}, 100.0});
    wrong(four, "points must be before them", {1, {}}, true);
    Rows large = four;
    large[2][1] = 1e200;
    wrong(large, "finite numbers");
}

void check_past() {
    Rows points;
    for (std::int64_t i = 0; i < 40; ++i) points.push_back({i, 10.0 * static_cast<double>(i % 7)});
    const auto rows = call(true, points, {14, 7});
    CHECK(rows.size() == 14U);
    for (std::size_t h = 0; h < rows.size(); ++h) {
        const auto place = static_cast<std::int64_t>(26 + h);
        CHECK(rows[h][0] == Value{place} && rows[h][1] == Value{10.0 * static_cast<double>(place % 7)} && rows[h][5] == rows[h][1]);
        CHECK(near(std::get<double>(rows[h][2]), std::get<double>(rows[h][1]), 0.5));
    }
    // What is checked must not be known: with other values at the end the forecast is the same.
    for (std::size_t i = 26; i < 40; ++i) points[i][1] = 1e6;
    const auto other = call(true, points, {14, 7});
    for (std::size_t h = 0; h < rows.size(); ++h) CHECK(rows[h][2] == other[h][2] && other[h][1] == Value{1e6});
}

void limits() {
    StatementLimits soon;
    soon.deadline = StatementLimits::Clock::now() + std::chrono::milliseconds(100);
    const StatementLimitsScope scope(soon);
    std::vector<double> values;
    for (int i = 0; i < 100'000; ++i) values.push_back(std::sin(i / 50.0) + i % 97);
    Forecast out;
    const auto start = StatementLimits::Clock::now();
    CHECK(forecasting::forecast(values, {100, 97}, out).code == UGARIT_ERR_LIMIT_EXCEEDED);
    CHECK(StatementLimits::Clock::now() - start < std::chrono::seconds(5));
}

} // namespace

int main() {
    known_series();
    ranges();
    times_of_rows();
    check_past();
    limits();
    std::cout << "ok\n";
    return 0;
}
