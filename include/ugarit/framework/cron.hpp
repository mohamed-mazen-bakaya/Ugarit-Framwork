#pragma once

// Schedules as in cron: minute, hour, day of the month, month and day of the week, such as '30 2 * * mon-fri'.

#include "ugarit/framework/status.hpp"

#include <cstdint>
#include <optional>
#include <string_view>

namespace ugarit::framework::cron {

struct Schedule {
    std::uint64_t minutes = 0; // One bit for each possible value
    std::uint32_t hours = 0, days = 0, months = 0, weekdays = 0; // Sunday is 0.
    bool last_day = false; // L: the last day of the month
    bool either = false;   // Both kinds of days are limited, so one of them is enough.
};

// Fields take *, 5, 1-5, */15, 10-50/10 and lists with commas, months and weekdays also English names of three letters, and days L.
// @hourly, @daily, @weekly, @monthly and @yearly stand for the usual ones. A schedule that never comes is an error.
[[nodiscard]] Status parse(std::string_view text, Schedule &out);
// The first time behind this one, in microseconds since 1970. None for a schedule that never comes.
[[nodiscard]] std::optional<std::int64_t> next(const Schedule &schedule, std::int64_t after);

} // namespace ugarit::framework::cron
