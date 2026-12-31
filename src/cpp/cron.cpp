#include "ugarit/framework/cron.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <chrono>
#include <string>
#include <vector>

namespace ugarit::framework::cron {
namespace {

using Names = std::array<std::string_view, 12>;
constexpr Names month_names{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"};
constexpr Names day_names{"sun", "mon", "tue", "wed", "thu", "fri", "sat"};

struct Field {
    std::string_view name;
    unsigned least, most;
    const Names *names = nullptr;
};
constexpr std::array fields{Field{"minute", 0, 59}, Field{"hour", 0, 23}, Field{"day", 1, 31}, Field{"month", 1, 12, &month_names}, Field{"day of the week", 0, 7, &day_names}};

std::vector<std::string_view> split(std::string_view text, std::string_view at) {
    std::vector<std::string_view> out;
    for (std::size_t from = 0; from <= text.size();) {
        const auto end = std::min(text.find_first_of(at, from), text.size());
        out.push_back(text.substr(from, end - from));
        from = end + 1U;
    }
    return out;
}

bool number(std::string_view text, const Field &field, unsigned &out) {
    if (field.names != nullptr && !text.empty()) {
        const auto *const found = std::ranges::find(*field.names, text);
        if (found != field.names->end()) {
            out = static_cast<unsigned>(found - field.names->begin()) + field.least;
            return true;
        }
    }
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), out);
    return error == std::errc{} && end == text.data() + text.size();
}

bool read(std::string_view text, const Field &field, std::uint64_t &bits, bool &last_day) {
    for (auto part : split(text, ",")) {
        if (part == "l" && field.name == "day") {
            last_day = true;
            continue;
        }
        unsigned step = 1, from = field.least, to = field.most;
        const auto slash = part.find('/');
        if (slash != std::string_view::npos) {
            if (!number(part.substr(slash + 1U), {"", 0, 0}, step) || step == 0U || step > field.most) return false;
            part = part.substr(0, slash);
        }
        if (part != "*") {
            const auto dash = part.find('-');
            if (!number(part.substr(0, dash), field, from)) return false;
            if (dash != std::string_view::npos) {
                if (!number(part.substr(dash + 1U), field, to)) return false;
                // From Friday to Sunday
                if (field.most == 7U && to == 0U && from > 0U) to = 7U;
            } else if (slash == std::string_view::npos) {
                to = from;
            }
        } else if (field.most == 7U) {
            to = 6U;
        }
        if (from < field.least || to > field.most || from > to) return false;
        for (auto i = from; i <= to; i += step) bits |= std::uint64_t{1} << i;
    }
    return true;
}

} // namespace

Status parse(std::string_view text, Schedule &out) {
    const auto wrong = [&](std::string_view why) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The schedule '" + std::string(text) + "' " + std::string(why));
    };
    std::string small(text);
    for (auto &c : small) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    constexpr std::array<std::pair<std::string_view, std::string_view>, 7> usual{{{"@hourly", "0 * * * *"}, {"@daily", "0 0 * * *"}, {"@midnight", "0 0 * * *"}, {"@weekly", "0 0 * * 0"},
                                                                                {"@monthly", "0 0 1 * *"}, {"@yearly", "0 0 1 1 *"}, {"@annually", "0 0 1 1 *"}}};
    for (const auto &[name, meaning] : usual) {
        if (small == name) {
            small = meaning;
            break;
        }
    }
    auto parts = split(small, " \t");
    std::erase(parts, std::string_view());
    if (parts.size() != fields.size()) return wrong("needs five parts: minute, hour, day, month and day of the week");
    std::array<std::uint64_t, fields.size()> bits{};
    out = {};
    for (std::size_t i = 0; i < fields.size(); ++i) {
        if (!read(parts[i], fields[i], bits[i], out.last_day)) return wrong("has no valid " + std::string(fields[i].name));
    }
    out.minutes = bits[0];
    out.hours = static_cast<std::uint32_t>(bits[1]);
    out.days = static_cast<std::uint32_t>(bits[2]);
    out.months = static_cast<std::uint32_t>(bits[3]);
    out.weekdays = static_cast<std::uint32_t>((bits[4] | bits[4] >> 7U) & 0x7FU); // 7 is Sunday too.
    out.either = !parts[2].starts_with('*') && !parts[4].starts_with('*');
    return next(out, 0) ? Status::Ok() : wrong("never comes");
}

std::optional<std::int64_t> next(const Schedule &schedule, std::int64_t after) {
    using namespace std::chrono;
    if (schedule.hours == 0U || schedule.minutes == 0U) return std::nullopt;
    const auto first = floor<minutes>(sys_time<microseconds>(microseconds(after))) + minutes(1);
    auto day = floor<days>(first);
    auto from = static_cast<unsigned>((first - day).count()); // Minutes of the day
    // The 29th of February on a certain weekday comes at least every 40 years.
    for (int i = 0; i < 366 * 41; ++i, day += days(1), from = 0U) {
        const year_month_day date(day);
        if (date.year() > year(9999)) break;
        if ((schedule.months >> static_cast<unsigned>(date.month()) & 1U) == 0U) continue;
        const bool of_month = (schedule.days >> static_cast<unsigned>(date.day()) & 1U) != 0U || (schedule.last_day && date.day() == year_month_day_last(date.year(), month_day_last(date.month())).day());
        const bool of_week = (schedule.weekdays >> weekday(day).c_encoding() & 1U) != 0U;
        if (schedule.either ? !of_month && !of_week : !of_month || !of_week) continue;
        for (auto hour = from / 60U; hour < 24U; ++hour) {
            if ((schedule.hours >> hour & 1U) == 0U) continue;
            const auto left = schedule.minutes >> (hour == from / 60U ? from % 60U : 0U) << (hour == from / 60U ? from % 60U : 0U);
            if (left != 0U) return duration_cast<microseconds>((day + hours(hour) + minutes(std::countr_zero(left))).time_since_epoch()).count();
        }
    }
    return std::nullopt;
}

} // namespace ugarit::framework::cron
