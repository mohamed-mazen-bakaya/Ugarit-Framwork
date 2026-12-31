#include "ugarit/framework/functions.hpp"

#include "ugarit/framework/cron.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/regex.hpp"
#include "ugarit/framework/statement_limits.hpp"
#include "ugarit/framework/text_functions.hpp"
#include "ugarit/framework/text_search.hpp"
#include "ugarit/framework/times.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <iterator>
#include <mutex>
#include <numbers>
#include <optional>
#include <random>

namespace ugarit::framework::functions {
namespace {

using enum ColumnType;

constexpr std::array table = {
    Function{"acos", DOUBLE, 1, 1, "a number from -1 to 1"},
    Function{"asin", DOUBLE, 1, 1, "a number from -1 to 1"},
    Function{"atan", DOUBLE, 1, 1, "a number"},
    Function{"atan2", DOUBLE, 2, 2, "y and x"},
    Function{"cos", DOUBLE, 1, 1, "an angle in radians"},
    Function{"cron_next", TEXT, 1, 2, "a schedule such as '30 2 * * mon-fri', and optionally the time after which it is wanted", true},
    Function{"degrees", DOUBLE, 1, 1, "an angle in radians"},
    Function{"from_base64", BLOB, 1, 1, "a text in base64"},
    Function{"gen_random_uuid", TEXT, 0, 0, "nothing", true},
    Function{"hmac_sha256", TEXT, 2, 2, "a key and a text"},
    Function{"ip_in_network", BOOL, 2, 2, "an address and a network such as 10.0.0.0/8"},
    Function{"ip_sort_key", TEXT, 1, 1, "an address"},
    Function{"jaro_winkler", DOUBLE, 2, 2, "two texts"},
    Function{"levenshtein", INT64, 2, 2, "two texts"},
    Function{"md5", TEXT, 1, 1, "a text"},
    Function{"radians", DOUBLE, 1, 1, "an angle in degrees"},
    Function{"random", DOUBLE, 0, 0, "nothing", true},
    Function{"regexp_count", INT64, 2, 4, "a text, an expression, and optionally where to begin and flags"},
    Function{"regexp_instr", INT64, 2, 6, "a text, an expression, and optionally where to begin, which match, 1 for the place behind it, and flags"},
    Function{"regexp_like", BOOL, 2, 3, "a text, an expression, and optionally flags"},
    Function{"regexp_replace", TEXT, 3, 6, "a text, an expression, what to put instead, and optionally where to begin, which match (0 for all) and flags"},
    Function{"regexp_substr", TEXT, 2, 6, "a text, an expression, and optionally where to begin, which match, flags and a group"},
    Function{"sha256", TEXT, 1, 1, "a text"},
    Function{"sha512", TEXT, 1, 1, "a text"},
    Function{"similarity", DOUBLE, 2, 2, "two texts"},
    Function{"sin", DOUBLE, 1, 1, "an angle in radians"},
    Function{"soundex", TEXT, 1, 1, "a text"},
    Function{"tan", DOUBLE, 1, 1, "an angle in radians"},
    Function{"to_base64", TEXT, 1, 1, "a text or binary data"},
    Function{"unaccent", TEXT, 1, 1, "a text"},
    Function{"url_decode", TEXT, 1, 1, "a text"},
    Function{"url_encode", TEXT, 1, 1, "a text"},
    Function{"uuid_v7", TEXT, 0, 0, "nothing", true},
};
static_assert(std::ranges::is_sorted(table, {}, &Function::name));

Status invalid(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(message)); }

std::string upper(std::string_view name) { return text::change_case(name, true); }

Status takes(const Function &function) { return invalid(upper(function.name) + " takes " + std::string(function.arguments)); }

bool to_text(const Value &value, std::string &out) {
    if (const auto *text = std::get_if<std::string>(&value)) out = *text;
    else if (const auto *whole = std::get_if<std::int64_t>(&value)) out = std::to_string(*whole);
    else if (const auto *truth = std::get_if<bool>(&value)) out = *truth ? "true" : "false";
    else if (const auto *number = std::get_if<double>(&value)) {
        std::array<char, 64> digits{};
        out.assign(digits.data(), std::to_chars(digits.data(), digits.data() + digits.size(), *number).ptr);
    } else return false;
    return true;
}

bool to_number(const Value &value, double &out) {
    if (const auto *number = std::get_if<double>(&value)) out = *number;
    else if (const auto *whole = std::get_if<std::int64_t>(&value)) out = static_cast<double>(*whole);
    else if (const auto *digits = std::get_if<std::string>(&value)) { // A DECIMAL
        const auto *end = digits->data() + digits->size();
        const auto [stop, error] = std::from_chars(digits->data(), end, out);
        if (error != std::errc{} || stop != end) return false;
    } else return false;
    return std::isfinite(out);
}

bool to_whole(const Value &value, std::int64_t &out) {
    if (const auto *whole = std::get_if<std::int64_t>(&value)) out = *whole;
    else if (const auto *digits = std::get_if<std::string>(&value)) {
        const auto *end = digits->data() + digits->size();
        const auto [stop, error] = std::from_chars(digits->data(), end, out);
        return error == std::errc{} && stop == end;
    } else return false;
    return true;
}

Status hash(const EVP_MD *kind, std::string_view text, std::string &out) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> bytes{};
    unsigned size = 0;
    if (kind == nullptr || EVP_Digest(text.data(), text.size(), bytes.data(), &size, kind, nullptr) != 1) return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "OpenSSL on this computer does not offer this hash");
    out = text::to_hex({reinterpret_cast<const char *>(bytes.data()), size});
    return Status::Ok();
}

std::vector<char32_t> letters(std::string_view text) {
    std::vector<char32_t> out;
    out.reserve(text.size());
    for (std::size_t at = 0; at < text.size();) {
        const auto size = text::char_size(text, at);
        char32_t c = 0;
        for (std::size_t i = 0; i < size; ++i) c = c << 8U | static_cast<unsigned char>(text[at + i]);
        out.push_back(c);
        at += size;
    }
    return out;
}

Status two_texts(std::string_view a, std::string_view b, std::vector<char32_t> &x, std::vector<char32_t> &y) {
    x = letters(a);
    y = letters(b);
    return x.size() <= max_alike && y.size() <= max_alike ? Status::Ok() : invalid("Texts with more than " + std::to_string(max_alike) + " characters cannot be compared letter by letter");
}

// The words of a text with two spaces before and one behind, in pieces of three letters
std::vector<std::string> pieces(std::string_view text) {
    std::vector<std::string> out;
    text_search::split(text, text_search::Language::Simple, [&](std::string &&word, std::uint32_t) {
        const auto padded = "  " + word + " ";
        std::vector<std::size_t> starts;
        for (std::size_t at = 0; at < padded.size(); at += text::char_size(padded, at)) starts.push_back(at);
        starts.push_back(padded.size());
        for (std::size_t i = 0; i + 3U < starts.size(); ++i) out.push_back(padded.substr(starts[i], starts[i + 3U] - starts[i]));
    });
    std::ranges::sort(out);
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

std::string uuid_text(std::array<std::uint8_t, 16> bytes, unsigned version) {
    bytes[6] = static_cast<std::uint8_t>((bytes[6] & 0x0FU) | version << 4U);
    bytes[8] = static_cast<std::uint8_t>((bytes[8] & 0x3FU) | 0x80U);
    auto out = text::to_hex({reinterpret_cast<const char *>(bytes.data()), bytes.size()});
    for (const std::size_t at : {20U, 16U, 12U, 8U}) out.insert(at, 1U, '-');
    return out;
}

Status random_bytes(std::span<std::uint8_t> out) {
    return ugarit_crypto_random_bytes(out.data(), out.size()) == UGARIT_OK ? Status::Ok() : Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Cannot get random numbers");
}

Status in_network(std::string_view address, std::string_view network, Value &out) {
    const auto slash = network.find('/');
    std::string a, b;
    bool a4 = false, b4 = false;
    if (!read_address(address, a, a4)) return invalid("This is no address: " + std::string(address.substr(0U, 60U)));
    unsigned bits = 0;
    bool good = read_address(network.substr(0U, slash), b, b4);
    if (good) bits = b4 ? 32U : 128U;
    if (good && slash != std::string_view::npos) {
        const auto digits = network.substr(slash + 1U);
        const auto most = bits;
        const auto [stop, error] = std::from_chars(digits.data(), digits.data() + digits.size(), bits);
        good = error == std::errc{} && stop == digits.data() + digits.size() && bits <= most;
    }
    if (!good) return invalid("This is no network such as 10.0.0.0/8: " + std::string(network.substr(0U, 60U)));
    bool same = a4 == b4;
    if (b4) bits += 96U;
    for (unsigned bit = 0; bit < bits && same; ++bit) same = ((static_cast<unsigned char>(a[bit / 8U]) ^ static_cast<unsigned char>(b[bit / 8U])) >> (7U - bit % 8U) & 1U) == 0U;
    out = same;
    return Status::Ok();
}

// The rows of a statement mostly have the same expression.
Status known(const std::string &pattern, const std::string &flags, const regex::Regex *&out) {
    struct Kept {
        std::string pattern, flags;
        regex::Regex regex;
    };
    static thread_local std::array<std::optional<Kept>, 4> kept;
    static thread_local std::size_t oldest = 0;
    for (const auto &one : kept) {
        if (one && one->pattern == pattern && one->flags == flags) {
            out = &one->regex;
            return Status::Ok();
        }
    }
    regex::Regex next;
    const auto status = regex::Regex::compile(pattern, flags, next);
    if (!status.ok()) return status;
    auto &place = kept[oldest];
    oldest = (oldest + 1U) % kept.size();
    out = &place.emplace(Kept{pattern, flags, std::move(next)}).regex;
    return status;
}

// Arguments in the order of Oracle, MySQL and SQL Server
Status call_regex(const Function &function, const std::vector<Value> &args, Value &out) {
    const auto &name = function.name;
    const bool replaces = name == "regexp_replace", counts = name == "regexp_count", likes = name == "regexp_like", place = name == "regexp_instr";
    const std::size_t start_at = replaces ? 3U : 2U, flags_at = likes ? 2U : counts ? 3U : replaces || place ? 5U : 4U;
    std::string text, pattern, instead, flags;
    std::int64_t start = 1, which = replaces ? 0 : 1, behind = 0, group = 0;
    bool good = to_text(args[0], text) && to_text(args[1], pattern) && (!replaces || to_text(args[2], instead));
    if (args.size() > flags_at) good = good && std::holds_alternative<std::string>(args[flags_at]) && to_text(args[flags_at], flags);
    if (!likes) {
        if (args.size() > start_at) good = good && to_whole(args[start_at], start) && start >= 1;
        if (!counts && args.size() > start_at + 1U) good = good && to_whole(args[start_at + 1U], which) && which >= (replaces ? 0 : 1);
        if (place && args.size() > 4U) good = good && to_whole(args[4], behind) && (behind == 0 || behind == 1);
        if (name == "regexp_substr" && args.size() > 5U) good = good && to_whole(args[5], group) && group >= 0;
    }
    if (!good) return takes(function);
    const regex::Regex *regex = nullptr;
    auto status = known(pattern, flags, regex);
    if (!status.ok()) return status;
    if (likes) {
        bool found = false;
        status = regex->matches(text, found);
        if (status.ok()) out = found;
        return status;
    }
    const bool past = start > text::length(text) + 1;
    auto at = past ? text.size() : text::offset(text, start - 1);
    if (replaces) {
        std::string result;
        status = past ? Status::Ok() : regex->replace(text, at, instead, static_cast<std::size_t>(which), result);
        if (status.ok()) out = past ? std::move(text) : std::move(result);
        return status;
    }
    if (static_cast<std::size_t>(group) > regex->groups() || static_cast<std::size_t>(group) > regex::max_groups) return invalid("REGEXP_SUBSTR: the expression has no group " + std::to_string(group));
    std::int64_t number = 0;
    regex::Match match;
    for (bool found = !past; found && at <= text.size();) {
        status = statement_limits.check();
        if (status.ok()) status = regex->search(text, at, found, match);
        if (!status.ok()) return status;
        if (!found) break;
        ++number;
        if (!counts && number == which) {
            const auto wanted = static_cast<std::size_t>(group);
            if (place) out = text::length(std::string_view(text).substr(0U, behind == 1 ? match.end() : match.begin())) + 1;
            else if (match.has(wanted)) out = text.substr(match.begin(wanted), match.end(wanted) - match.begin(wanted));
            return status;
        }
        at = regex::after(text, match);
    }
    if (counts) out = number;
    else if (place) out = std::int64_t{0};
    return status; // REGEXP_SUBSTR gives NULL without a match.
}

double with_angle(std::string_view name, double x, double y) {
    if (name == "sin") return std::sin(x);
    if (name == "cos") return std::cos(x);
    if (name == "tan") return std::tan(x);
    if (name == "asin") return std::asin(x);
    if (name == "acos") return std::acos(x);
    if (name == "atan") return std::atan(x);
    if (name == "atan2") return std::atan2(x, y);
    return name == "degrees" ? x * 180.0 / std::numbers::pi : x * std::numbers::pi / 180.0;
}

} // namespace

std::span<const Function> all() { return table; }

const Function *find_function(std::string_view name) {
    const auto place = std::ranges::lower_bound(table, name, {}, &Function::name);
    return place != table.end() && place->name == name ? &*place : nullptr;
}

Status levenshtein(std::string_view a, std::string_view b, std::int64_t &out) {
    std::vector<char32_t> x, y;
    auto status = two_texts(a, b, x, y);
    std::vector<std::int64_t> row(y.size() + 1U);
    for (std::size_t j = 0; j < row.size(); ++j) row[j] = static_cast<std::int64_t>(j);
    for (std::size_t i = 0; i < x.size() && status.ok(); ++i) {
        auto diagonal = std::exchange(row[0], static_cast<std::int64_t>(i) + 1);
        for (std::size_t j = 0; j < y.size(); ++j) {
            const auto here = std::min({row[j] + 1, row[j + 1U] + 1, diagonal + (x[i] == y[j] ? 0 : 1)});
            diagonal = std::exchange(row[j + 1U], here);
        }
        status = statement_limits.check();
    }
    if (status.ok()) out = row.back();
    return status;
}

Status jaro_winkler(std::string_view a, std::string_view b, double &out) {
    std::vector<char32_t> x, y;
    auto status = two_texts(a, b, x, y);
    if (!status.ok()) return status;
    if (x.empty() || y.empty()) {
        out = x.empty() && y.empty() ? 1.0 : 0.0;
        return status;
    }
    const auto longest = std::max(x.size(), y.size());
    const auto window = longest / 2U > 0U ? longest / 2U - 1U : 0U;
    std::vector<bool> in_x(x.size()), in_y(y.size());
    std::size_t common = 0;
    for (std::size_t i = 0; i < x.size() && status.ok(); ++i) {
        for (auto j = i > window ? i - window : 0U; j < std::min(y.size(), i + window + 1U); ++j) {
            if (in_y[j] || x[i] != y[j]) continue;
            in_x[i] = in_y[j] = true;
            ++common;
            break;
        }
        status = statement_limits.check();
    }
    if (!status.ok()) return status;
    if (common == 0U) {
        out = 0.0;
        return status;
    }
    std::size_t moved = 0;
    for (std::size_t i = 0, j = 0; i < x.size(); ++i) {
        if (!in_x[i]) continue;
        while (!in_y[j]) ++j;
        if (x[i] != y[j++]) ++moved;
    }
    const auto m = static_cast<double>(common);
    const auto jaro = (m / static_cast<double>(x.size()) + m / static_cast<double>(y.size()) + (m - static_cast<double>(moved / 2U)) / m) / 3.0;
    std::size_t start = 0;
    while (start < 4U && start < x.size() && start < y.size() && x[start] == y[start]) ++start;
    out = jaro + static_cast<double>(start) * 0.1 * (1.0 - jaro);
    return status;
}

double similarity(std::string_view a, std::string_view b) {
    const auto x = pieces(a), y = pieces(b);
    std::vector<std::string> both;
    std::ranges::set_intersection(x, y, std::back_inserter(both));
    const auto all_of_them = x.size() + y.size() - both.size();
    return all_of_them == 0U ? 0.0 : static_cast<double>(both.size()) / static_cast<double>(all_of_them);
}

std::string soundex(std::string_view text) {
    constexpr std::string_view codes = "01230120022455012623010202"; // A to Z
    std::string out;
    char last = '0';
    for (const char one : text_search::without_accents(text)) {
        const char c = one >= 'a' && one <= 'z' ? static_cast<char>(one - 'a' + 'A') : one;
        if (c < 'A' || c > 'Z') {
            if (!out.empty()) last = '0'; // Another word
            continue;
        }
        const char code = codes[static_cast<std::size_t>(c - 'A')];
        if (out.empty()) out.push_back(c);
        else if (code != '0' && code != last) out.push_back(code);
        if (c != 'H' && c != 'W') last = code; // These two are not heard between others.
        if (out.size() == 4U) break;
    }
    if (!out.empty()) out.resize(4U, '0');
    return out;
}

Status uuid_v4(std::string &out) {
    std::array<std::uint8_t, 16> bytes{};
    const auto status = random_bytes(bytes);
    if (status.ok()) out = uuid_text(bytes, 4U);
    return status;
}

Status uuid_v7(std::string &out) {
    static std::mutex mutex;
    static std::uint64_t last = 0; // Milliseconds, and 12 bits that count inside of one
    std::array<std::uint8_t, 16> bytes{};
    const auto status = random_bytes(bytes);
    if (!status.ok()) return status;
    std::uint64_t mine = 0;
    {
        const std::lock_guard lock(mutex);
        mine = static_cast<std::uint64_t>(times::now().micros / 1000) << 12U | (static_cast<std::uint64_t>(bytes[6] & 7U) << 8U | bytes[7]);
        last = mine = std::max(mine, last + 1U);
    }
    for (std::size_t i = 0; i < 6U; ++i) bytes[i] = static_cast<std::uint8_t>(mine >> (52U - 8U * i));
    bytes[6] = static_cast<std::uint8_t>(mine >> 8U & 0x0FU);
    bytes[7] = static_cast<std::uint8_t>(mine);
    out = uuid_text(bytes, 7U);
    return status;
}

std::string url_encode(std::string_view text) {
    std::string out;
    for (const char c : text) {
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_' || c == '.' || c == '~') out.push_back(c);
        else out += "%" + upper(text::to_hex({&c, 1U}));
    }
    return out;
}

bool url_decode(std::string_view text, std::string &out) {
    std::string built, byte;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '%') {
            built.push_back(text[i]);
            continue;
        }
        if (i + 2U >= text.size() || !text::from_hex(text.substr(i + 1U, 2U), byte)) return false;
        built += byte;
        i += 2U;
    }
    if (!text::valid_utf8(built)) return false;
    out = std::move(built);
    return true;
}

bool read_address(std::string_view text, std::string &bytes, bool &v4) {
    const auto read4 = [](std::string_view part, std::string &out) {
        for (int i = 0; i < 4; ++i) {
            const auto dot = part.find('.');
            const auto digits = part.substr(0U, dot);
            unsigned value = 0;
            // A zero in front means another number in some programs, so it is refused.
            if (digits.empty() || digits.size() > 3U || (digits.size() > 1U && digits[0] == '0') || (dot == std::string_view::npos) != (i == 3)) return false;
            const auto [stop, error] = std::from_chars(digits.data(), digits.data() + digits.size(), value);
            if (error != std::errc{} || stop != digits.data() + digits.size() || value > 255U) return false;
            out.push_back(static_cast<char>(value));
            if (dot != std::string_view::npos) part.remove_prefix(dot + 1U);
        }
        return true;
    };
    const auto read_groups = [&](std::string_view part, bool last, std::string &out) {
        while (!part.empty()) {
            const auto colon = part.find(':');
            const auto digits = part.substr(0U, colon);
            if (last && colon == std::string_view::npos && digits.find('.') != std::string_view::npos) return read4(digits, out);
            unsigned value = 0;
            const auto [stop, error] = std::from_chars(digits.data(), digits.data() + digits.size(), value, 16);
            if (digits.empty() || digits.size() > 4U || error != std::errc{} || stop != digits.data() + digits.size()) return false;
            out.push_back(static_cast<char>(value >> 8U));
            out.push_back(static_cast<char>(value & 0xFFU));
            if (colon == std::string_view::npos) break;
            part.remove_prefix(colon + 1U);
            if (part.empty()) return false;
        }
        return true;
    };
    std::string built;
    v4 = text.find(':') == std::string_view::npos;
    if (v4) {
        built = std::string(10U, '\0') + "\xFF\xFF";
        if (!read4(text, built)) return false;
    } else {
        const auto gap = text.find("::");
        std::string behind;
        if (!read_groups(text.substr(0U, gap), gap == std::string_view::npos, built)) return false;
        if (gap != std::string_view::npos) {
            if (!read_groups(text.substr(gap + 2U), true, behind) || built.size() + behind.size() > 14U) return false;
            built.append(16U - built.size() - behind.size(), '\0');
            built += behind;
        }
        if (built.size() != 16U) return false;
        v4 = built.starts_with(std::string(10U, '\0') + "\xFF\xFF");
    }
    bytes = std::move(built);
    return true;
}

Status call(const Function &function, const std::vector<Value> &args, Value &out) {
    out = std::monostate{};
    if (args.size() < function.least || args.size() > function.most) return takes(function);
    if (std::ranges::any_of(args, [](const Value &value) { return std::holds_alternative<std::monostate>(value); })) return Status::Ok();
    const auto &name = function.name;
    if (name.starts_with("regexp_")) return call_regex(function, args, out);
    auto status = Status::Ok();
    std::string a, b, result;
    if (name == "random") {
        static thread_local std::optional<std::mt19937_64> numbers;
        if (!numbers) {
            std::array<std::uint8_t, 8> bytes{};
            status = random_bytes(bytes);
            std::uint64_t seed = 0;
            for (const auto byte : bytes) seed = seed << 8U | byte;
            if (!status.ok()) return status;
            numbers.emplace(seed);
        }
        out = static_cast<double>((*numbers)() >> 11U) * 0x1.0p-53;
        return status;
    }
    if (name == "gen_random_uuid" || name == "uuid_v7") {
        status = name == "uuid_v7" ? uuid_v7(result) : uuid_v4(result);
        if (status.ok()) out = std::move(result);
        return status;
    }
    if (function.type == DOUBLE && name != "similarity" && name != "jaro_winkler") {
        double x = 0.0, y = 0.0;
        if (!to_number(args[0], x) || (args.size() == 2U && !to_number(args[1], y))) return takes(function);
        const auto angle = with_angle(name, x, y);
        if (!std::isfinite(angle)) return takes(function);
        out = angle;
        return status;
    }
    if (!to_text(args[0], a) || (args.size() == 2U && !to_text(args[1], b))) return takes(function);
    if (name == "cron_next") {
        cron::Schedule schedule;
        status = cron::parse(a, schedule);
        if (!status.ok()) return status;
        const auto after = args.size() == 2U ? times::parse_moment(b) : times::now();
        if (!after) return takes(function);
        if (const auto next = cron::next(schedule, after->micros)) out = times::to_text({*next, false});
        return status;
    }
    if (name == "levenshtein") {
        std::int64_t steps = 0;
        status = levenshtein(a, b, steps);
        if (status.ok()) out = steps;
        return status;
    }
    if (name == "jaro_winkler") {
        double alike = 0.0;
        status = jaro_winkler(a, b, alike);
        if (status.ok()) out = alike;
        return status;
    }
    if (name == "similarity") {
        out = similarity(a, b);
        return status;
    }
    if (name == "ip_in_network") return in_network(a, b, out);
    if (name == "ip_sort_key") {
        bool v4 = false;
        if (!read_address(a, b, v4)) return invalid("This is no address: " + a.substr(0U, 60U));
        out = text::to_hex(b);
        return status;
    }
    if (name == "sha256") status = hash(EVP_sha256(), a, result);
    else if (name == "sha512") status = hash(EVP_sha512(), a, result);
    else if (name == "md5") status = hash(EVP_md5(), a, result);
    else if (name == "hmac_sha256") {
        std::array<std::uint8_t, 32> bytes{};
        // An empty key is allowed, and must not be a null pointer.
        if (ugarit_crypto_hmac_sha256(reinterpret_cast<const std::uint8_t *>(a.c_str()), a.size(), reinterpret_cast<const std::uint8_t *>(b.c_str()), b.size(), bytes.data()) != UGARIT_OK) {
            return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Cannot calculate HMAC_SHA256");
        }
        result = text::to_hex({reinterpret_cast<const char *>(bytes.data()), bytes.size()});
    } else if (name == "from_base64") {
        std::erase_if(a, [](char c) { return c == '\n' || c == '\r'; }); // Lines, as in mails
        if (!text::from_base64(a, result)) return invalid("This is no text in base64");
    } else if (name == "url_decode") {
        if (!url_decode(a, result)) return invalid("URL_DECODE needs two hexadecimal digits behind each %, and text in UTF-8");
    } else if (name == "soundex") {
        result = soundex(a);
    } else { // These can be larger than their argument.
        if (a.size() > text::max_bytes / 3U) return text::too_long();
        result = name == "to_base64" ? text::to_base64(a) : name == "unaccent" ? text_search::without_accents(a) : url_encode(a);
    }
    if (status.ok()) out = std::move(result);
    return status;
}

} // namespace ugarit::framework::functions
