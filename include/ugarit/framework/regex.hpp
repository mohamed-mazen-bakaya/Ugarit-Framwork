#pragma once

// Regular expressions for query and script languages. The time of one search grows with the size of the text
// times that of the expression and never faster, whatever both contain.
//
//   .  [a-z]  [^0-9]  \d \w \s \D \W \S     one character
//   ^  $  \b  \B                            a place: the start, the end, the edge of a word
//   a|b  (a)  (?:a)                         choices and groups
//   *  +  ?  {2}  {2,}  {2,5}               repetition. A ? behind it takes as little as possible
//
// Flags: i without regard to capital letters, m lets ^ and $ also match at lines, s lets . also match the end of a line.
// References to a group inside of the expression (\1) and looking ahead or behind are not there, because they need more time.

#include "ugarit/framework/status.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace ugarit::framework::regex {

inline constexpr std::size_t max_groups = 9U;
inline constexpr std::size_t nothing = static_cast<std::size_t>(-1);

// Bytes in the text: 0 is the whole match, 1 to 9 are the groups
struct Match {
    std::array<std::size_t, 2U * (max_groups + 1U)> places{};
    [[nodiscard]] std::size_t begin(std::size_t group = 0U) const { return places[2U * group]; }
    [[nodiscard]] std::size_t end(std::size_t group = 0U) const { return places[2U * group + 1U]; }
    [[nodiscard]] bool has(std::size_t group) const { return begin(group) != nothing && end(group) != nothing; }
};

struct Program;

class Regex {
public:
    [[nodiscard]] static Status compile(std::string_view pattern, std::string_view flags, Regex &out);

    // The first match at or behind this byte. A statement that must stop gets its error from its limits.
    [[nodiscard]] Status search(std::string_view text, std::size_t from, bool &found, Match &match) const;
    // Only whether there is one, which is faster
    [[nodiscard]] Status matches(std::string_view text, bool &found) const;
    // \1 to \9 in instead are groups, \0 is the whole match and \\ a backslash. occurrence 0: all of them
    [[nodiscard]] Status replace(std::string_view text, std::size_t from, std::string_view instead, std::size_t occurrence, std::string &out) const;
    [[nodiscard]] std::size_t groups() const;

private:
    std::shared_ptr<const Program> program_;
};

// Where the search goes on behind a match, also when that is empty
[[nodiscard]] std::size_t after(std::string_view text, const Match &match);

} // namespace ugarit::framework::regex
