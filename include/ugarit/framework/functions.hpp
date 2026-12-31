#pragma once

// Functions that query and script languages share: regular expressions, how much two texts are alike, hashes, new IDs,
// addresses of networks, and angles. Each has a fixed type and takes values of SQL.

#include "ugarit/framework/status.hpp"
#include "ugarit/framework/value.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::functions {

struct Function {
    std::string_view name; // In small letters
    ColumnType type;
    std::uint8_t least, most; // Arguments
    std::string_view arguments; // For people
    bool changes = false; // Gives something else each time
};
[[nodiscard]] std::span<const Function> all(); // In the order of their names
[[nodiscard]] const Function *find_function(std::string_view name);
// An argument that is NULL gives NULL.
[[nodiscard]] Status call(const Function &function, const std::vector<Value> &args, Value &out);

// ---- The same for C++ ----

// Letters to insert, remove or replace until one text is the other. Both have at most max_alike characters.
inline constexpr std::size_t max_alike = 10000U;
[[nodiscard]] Status levenshtein(std::string_view a, std::string_view b, std::int64_t &out);
// From 0 to 1. The start of a text counts more, which fits names.
[[nodiscard]] Status jaro_winkler(std::string_view a, std::string_view b, double &out);
// From 0 to 1: the share of common groups of three letters in their words, without regard to capital letters and accents
[[nodiscard]] double similarity(std::string_view a, std::string_view b);
[[nodiscard]] std::string soundex(std::string_view text); // Empty without a letter from A to Z

[[nodiscard]] Status uuid_v4(std::string &out);
[[nodiscard]] Status uuid_v7(std::string &out); // Later ones are larger, so they are good keys.

[[nodiscard]] std::string url_encode(std::string_view text);
[[nodiscard]] bool url_decode(std::string_view text, std::string &out); // False: not UTF-8, or a % without two digits

// An address of IPv4 or IPv6 as 16 bytes. IPv4 is there as ::ffff:a.b.c.d.
[[nodiscard]] bool read_address(std::string_view text, std::string &bytes, bool &v4);

} // namespace ugarit::framework::functions
