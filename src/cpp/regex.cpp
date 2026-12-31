#include "ugarit/framework/regex.hpp"

#include "ugarit/framework/statement_limits.hpp"
#include "ugarit/framework/text_functions.hpp"

#include <algorithm>
#include <utility>
#include <vector>

namespace ugarit::framework::regex {

namespace {

constexpr std::size_t max_pattern = 16384U, max_code = 20000U, max_depth = 200U;
constexpr std::uint32_t max_repeat = 1000U;
constexpr char32_t no_letter = 0xFFFFFFFFU;

Status wrong(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Regular expression: " + std::move(message)); }

// A byte that is not UTF-8 is a character of its own, which no letter is equal to.
char32_t read_letter(std::string_view text, std::size_t at, std::size_t &size) {
    size = text::char_size(text, at);
    const auto byte = [&](std::size_t i) { return static_cast<char32_t>(static_cast<unsigned char>(text[at + i])); };
    if (size == 1U) return byte(0) < 0x80U ? byte(0) : 0x110000U + byte(0);
    char32_t out = byte(0) & (0xFFU >> (size + 1U));
    for (std::size_t i = 1; i < size; ++i) out = out << 6U | (byte(i) & 0x3FU);
    return out;
}

bool word_letter(char32_t c) {
    if (c < 0x80U) return (c >= U'0' && c <= U'9') || (c >= U'a' && c <= U'z') || (c >= U'A' && c <= U'Z') || c == U'_';
    // Letters of other scripts. Signs between and behind them are none.
    return c < 0x110000U && c != 0xD7U && c != 0xF7U && c >= 0xAAU && !(c >= 0xABU && c <= 0xBFU && c != 0xB5U && c != 0xBAU) && !(c >= 0x2000U && c <= 0x2BFFU) && !(c >= 0x3000U && c <= 0x3004U);
}

struct Set {
    std::vector<std::pair<char32_t, char32_t>> ranges;
    std::vector<std::pair<char, bool>> kinds; // d, w or s, and whether it is the opposite
    bool opposite = false;

    [[nodiscard]] bool has(char32_t c) const {
        if (std::ranges::any_of(ranges, [&](const auto &range) { return c >= range.first && c <= range.second; })) return true;
        return std::ranges::any_of(kinds, [&](const auto &kind) {
            const bool in = kind.first == 'd'   ? c >= U'0' && c <= U'9'
                            : kind.first == 'w' ? word_letter(c)
                                                : c == U' ' || (c >= 9U && c <= 13U) || c == 0xA0U || (c >= 0x2000U && c <= 0x200AU) || c == 0x2028U || c == 0x2029U || c == 0x3000U;
            return in != kind.second;
        });
    }
};

enum class Op : std::uint8_t { Letter, Any, AnyOfLine, InSet, Split, Jump, Save, Begin, End, BeginLine, EndLine, Edge, NoEdge, Found };

struct Step {
    Op op = Op::Found;
    std::uint32_t a = 0, b = 0; // Split goes to a first, and b if that leads nowhere.
};

// What was read, before it becomes steps
struct Node {
    enum class Kind : std::uint8_t { Empty, One, Then, Or, Repeat, Group };
    Kind kind = Kind::Empty;
    Step step{};
    std::vector<Node> parts{};
    std::uint32_t least = 0, most = 0; // most 0: no end
    bool greedy = true;
    std::size_t group = 0; // 0: only for the order
};

} // namespace

struct Program {
    std::vector<Step> code;
    std::vector<Set> sets;
    std::size_t groups = 0;
    bool no_case = false;
    int first = -1; // The byte that every match begins with

    [[nodiscard]] bool fits(const Step &step, char32_t c) const {
        switch (step.op) {
        case Op::Letter: return no_case ? text::lower_letter(c) == step.a : c == step.a;
        case Op::Any: return true;
        case Op::AnyOfLine: return c != U'\n';
        case Op::InSet: {
            const auto &set = sets[step.a];
            return (set.has(c) || (no_case && (set.has(text::lower_letter(c)) || set.has(text::upper_letter(c))))) != set.opposite;
        }
        default: return false;
        }
    }
};

namespace {

class Reader {
public:
    Reader(std::string_view pattern, Program &out) : pattern_(pattern), out_(out) {}
    bool lines = false, whole = false;

    Status read() {
        Node node;
        auto status = choices(node, 0U);
        if (status.ok() && at_ < pattern_.size()) status = wrong("there is a ) without a ( at character " + place());
        if (!status.ok()) return status;
        write({Op::Save, 0U, 0U});
        status = steps(node);
        write({Op::Save, 1U, 0U});
        write({Op::Found, 0U, 0U});
        if (status.ok() && !out_.no_case && out_.code[1].op == Op::Letter && out_.code[1].a < 0x80U) out_.first = static_cast<int>(out_.code[1].a);
        return status;
    }

private:
    [[nodiscard]] bool more() const { return at_ < pattern_.size(); }
    [[nodiscard]] bool next_is(char c) const { return more() && pattern_[at_] == c; }
    bool take(char c) {
        if (!next_is(c)) return false;
        ++at_;
        return true;
    }
    [[nodiscard]] std::string place() const { return std::to_string(text::length(pattern_.substr(0U, at_)) + 1); }
    char32_t letter() {
        std::size_t size = 0;
        const auto c = read_letter(pattern_, at_, size);
        at_ += size;
        return c;
    }

    Status choices(Node &out, std::size_t depth) {
        if (depth > max_depth) return wrong("it has too many ( inside of each other");
        std::vector<Node> all;
        do {
            Node &one = all.emplace_back();
            one.kind = Node::Kind::Then;
            while (more() && !next_is('|') && !next_is(')')) {
                const auto status = piece(one.parts.emplace_back(), depth);
                if (!status.ok()) return status;
            }
        } while (take('|'));
        if (all.size() == 1U) out = std::move(all.front());
        else out = {Node::Kind::Or, {}, std::move(all)};
        return Status::Ok();
    }

    Status piece(Node &out, std::size_t depth) {
        auto status = atom(out, depth);
        for (std::size_t times = 0; status.ok() && more(); ++times) {
            std::uint32_t least = 0, most = 0;
            const auto before = at_;
            if (take('*')) {}
            else if (take('+')) least = 1U;
            else if (take('?')) most = 1U;
            else if (next_is('{') && counted(least, most)) {
                if (least > max_repeat || most > max_repeat) return wrong("{} repeats at most " + std::to_string(max_repeat) + " times");
                if (most_given_ && most < least) return wrong("{} has its larger number first at character " + place());
            } else {
                break;
            }
            if (times != 0U) {
                at_ = before;
                return wrong("nothing to repeat at character " + place());
            }
            const bool none = most_given_ && most == 0U && pattern_[before] == '{';
            most_given_ = false;
            Node inner = std::move(out);
            out = {none ? Node::Kind::Empty : Node::Kind::Repeat, {}, {}, least, most, !take('?')};
            if (!none) out.parts.push_back(std::move(inner));
        }
        return status;
    }

    // {2}, {2,} or {2,5}. Anything else is the letter {.
    bool counted(std::uint32_t &least, std::uint32_t &most) {
        const auto before = at_++;
        const auto number = [&](std::uint32_t &value) {
            const auto start = at_;
            for (; more() && pattern_[at_] >= '0' && pattern_[at_] <= '9'; ++at_) value = std::min(value * 10U + static_cast<std::uint32_t>(pattern_[at_] - '0'), max_repeat + 1U);
            return at_ != start;
        };
        bool good = number(least);
        most_given_ = true;
        if (good && take(',')) most_given_ = number(most);
        else most = least;
        good = good && take('}');
        if (!good) {
            at_ = before;
            least = most = 0U;
            most_given_ = false;
        }
        return good;
    }

    Status atom(Node &out, std::size_t depth) {
        out.kind = Node::Kind::One;
        if (next_is('*') || next_is('+') || next_is('?')) return wrong("nothing to repeat at character " + place());
        if (take('(')) {
            out.kind = Node::Kind::Group;
            if (take('?')) {
                if (!take(':')) return wrong("(? is only there as (?: at character " + place());
            } else {
                out.group = ++out_.groups;
            }
            const auto status = choices(out.parts.emplace_back(), depth + 1U);
            if (status.ok() && !take(')')) return wrong("a ( has no )");
            return status;
        }
        if (take('.')) out.step.op = whole ? Op::Any : Op::AnyOfLine;
        else if (take('^')) out.step.op = lines ? Op::BeginLine : Op::Begin;
        else if (take('$')) out.step.op = lines ? Op::EndLine : Op::End;
        else if (take('[')) return set(out);
        else if (take('\\')) {
            if (!more()) return wrong("it ends with a \\");
            if (take('b')) out.step.op = Op::Edge;
            else if (take('B')) out.step.op = Op::NoEdge;
            else {
                Set one;
                char32_t c = no_letter;
                const auto status = escaped(one, c);
                if (!status.ok()) return status;
                if (c == no_letter) keep(std::move(one), out);
                else out.step = letter_step(c);
            }
        } else {
            out.step = letter_step(letter());
        }
        return Status::Ok();
    }

    [[nodiscard]] Step letter_step(char32_t c) const { return {Op::Letter, static_cast<std::uint32_t>(out_.no_case ? text::lower_letter(c) : c), 0U}; }

    void keep(Set set, Node &out) {
        out.step = {Op::InSet, static_cast<std::uint32_t>(out_.sets.size()), 0U};
        out_.sets.push_back(std::move(set));
    }

    // Behind a backslash: either a letter, or a kind that goes into the set
    Status escaped(Set &set, char32_t &c) {
        const char kind = pattern_[at_];
        const char small = static_cast<char>(kind | 0x20);
        if (small == 'd' || small == 'w' || small == 's') {
            ++at_;
            set.kinds.emplace_back(small, kind != small);
            return Status::Ok();
        }
        if (kind == 'n' || kind == 'r' || kind == 't') {
            ++at_;
            c = kind == 'n' ? U'\n' : kind == 'r' ? U'\r' : U'\t';
            return Status::Ok();
        }
        if ((kind >= '0' && kind <= '9') || (small >= 'a' && small <= 'z')) return wrong(std::string("\\") + kind + " is not known, at character " + place());
        c = letter();
        return Status::Ok();
    }

    Status set(Node &out) {
        Set one;
        one.opposite = take('^');
        for (bool first = true;; first = false) {
            if (!more()) return wrong("a [ has no ]");
            if (!first && take(']')) break;
            char32_t from = no_letter;
            if (pattern_.substr(at_).starts_with("[:")) return wrong("write \\d, \\w or \\s instead of [: at character " + place());
            if (take('\\')) {
                if (!more()) return wrong("a [ has no ]");
                const auto status = escaped(one, from);
                if (!status.ok()) return status;
                if (from == no_letter) continue;
            } else {
                from = letter();
            }
            auto to = from;
            if (next_is('-') && at_ + 1U < pattern_.size() && pattern_[at_ + 1U] != ']') {
                ++at_;
                if (take('\\')) {
                    if (!more()) return wrong("a [ has no ]");
                    to = no_letter;
                    Set ignored;
                    const auto status = escaped(ignored, to);
                    if (!status.ok()) return status;
                    if (to == no_letter) return wrong("a range in [ ] needs a letter at its end, at character " + place());
                } else {
                    to = letter();
                }
                if (to < from) return wrong("a range in [ ] has its larger end first, at character " + place());
            }
            one.ranges.emplace_back(from, to);
        }
        keep(std::move(one), out);
        return Status::Ok();
    }

    std::uint32_t write(Step step) {
        out_.code.push_back(step);
        return static_cast<std::uint32_t>(out_.code.size() - 1U);
    }
    [[nodiscard]] std::uint32_t here() const { return static_cast<std::uint32_t>(out_.code.size()); }
    void split(std::uint32_t at, std::uint32_t in, std::uint32_t past, bool greedy) { out_.code[at] = {Op::Split, greedy ? in : past, greedy ? past : in}; }

    Status steps(const Node &node) {
        if (out_.code.size() > max_code) return wrong("it is too large");
        auto status = Status::Ok();
        switch (node.kind) {
        case Node::Kind::Empty: break;
        case Node::Kind::One: (void)write(node.step); break;
        case Node::Kind::Then:
            for (const auto &part : node.parts) {
                if (status.ok()) status = steps(part);
            }
            break;
        case Node::Kind::Group: {
            const bool kept = node.group != 0U && node.group <= max_groups;
            if (kept) (void)write({Op::Save, static_cast<std::uint32_t>(2U * node.group), 0U});
            status = steps(node.parts.front());
            if (kept) (void)write({Op::Save, static_cast<std::uint32_t>(2U * node.group + 1U), 0U});
            break;
        }
        case Node::Kind::Or: {
            std::vector<std::uint32_t> ends;
            for (std::size_t i = 0; i < node.parts.size() && status.ok(); ++i) {
                const bool last = i + 1U == node.parts.size();
                const auto choice = last ? 0U : write({});
                status = steps(node.parts[i]);
                if (last) break;
                ends.push_back(write({}));
                split(choice, choice + 1U, here(), true);
            }
            for (const auto end : ends) out_.code[end] = {Op::Jump, here(), 0U};
            break;
        }
        case Node::Kind::Repeat: {
            const auto &part = node.parts.front();
            for (std::uint32_t i = 0; i < node.least && status.ok(); ++i) status = steps(part);
            if (node.most == 0U) {
                const auto choice = write({});
                if (status.ok()) status = steps(part);
                (void)write({Op::Jump, choice, 0U});
                split(choice, choice + 1U, here(), node.greedy);
                break;
            }
            std::vector<std::uint32_t> choices;
            for (auto i = node.least; i < node.most && status.ok(); ++i) {
                choices.push_back(write({}));
                status = steps(part);
            }
            for (const auto choice : choices) split(choice, choice + 1U, here(), node.greedy);
            break;
        }
        }
        return status;
    }

    std::string_view pattern_;
    Program &out_;
    std::size_t at_ = 0;
    bool most_given_ = false;
};

using Places = decltype(Match::places);

// All ways through the expression go on together, one character at a time. Of two ways that are at the same step only the
// first one is kept, so there are never more than steps.
class Search {
public:
    Search(const Program &program, std::string_view text, bool places) : program_(program), text_(text), places_(places), now_(program.code.size()), next_(program.code.size()) {}

    Status run(std::size_t from, bool &found, Match &match) {
        found = false;
        now_.clear();
        std::size_t work = 0;
        Places start;
        start.fill(nothing);
        for (std::size_t at = from;;) {
            if (now_.order.empty()) {
                if (found) break;
                if (program_.first >= 0) {
                    const auto hit = text_.find(static_cast<char>(program_.first), at);
                    if (hit == std::string_view::npos) break;
                    at = hit;
                }
            }
            if (!found) follow(now_, 0U, at, start);
            if (now_.order.empty() && at >= text_.size()) break;
            std::size_t size = 0;
            const auto c = at < text_.size() ? read_letter(text_, at, size) : no_letter;
            next_.clear();
            work += now_.order.size() + 1U;
            for (std::size_t i = 0; i < now_.order.size(); ++i) {
                const auto step = now_.order[i];
                if (program_.code[step].op == Op::Found) {
                    found = true;
                    if (places_) match.places = now_.places[i];
                    else return Status::Ok();
                    break; // Those behind it are worse.
                }
                if (c != no_letter && program_.fits(program_.code[step], c)) follow(next_, step + 1U, at + size, places_ ? now_.places[i] : start);
            }
            std::swap(now_, next_);
            if (work > 65536U) {
                work = 0;
                const auto status = statement_limits.check_now();
                if (!status.ok()) return status;
            }
            if (c == no_letter) break;
            at += size;
        }
        return Status::Ok();
    }

private:
    struct Ways {
        explicit Ways(std::size_t steps) : seen(steps, 0U) {}
        std::vector<std::uint32_t> order;
        std::vector<Places> places;
        std::vector<std::uint32_t> seen;
        std::uint32_t round = 1;
        void clear() {
            order.clear();
            places.clear();
            if (++round == 0U) {
                std::ranges::fill(seen, 0U);
                round = 1U;
            }
        }
    };

    [[nodiscard]] bool edge(std::size_t at) const {
        const auto word_at = [&](std::size_t place) {
            std::size_t size = 0;
            return place < text_.size() && word_letter(read_letter(text_, place, size));
        };
        auto before = at;
        for (std::size_t back = 1; back <= 4U && back <= at; ++back) {
            if (text::char_size(text_, at - back) == back) {
                before = at - back;
                break;
            }
        }
        return (at != 0U && word_at(before)) != word_at(at);
    }

    // Adds the steps that wait for a character, in the order of their choices.
    void follow(Ways &ways, std::uint32_t first, std::size_t at, const Places &places) {
        todo_.clear();
        todo_.emplace_back(first, places);
        while (!todo_.empty()) {
            auto [step, kept] = todo_.back();
            todo_.pop_back();
            for (bool on = true; on;) {
                if (ways.seen[step] == ways.round) break;
                ways.seen[step] = ways.round;
                const auto &one = program_.code[step];
                switch (one.op) {
                case Op::Jump: step = one.a; continue;
                case Op::Split:
                    todo_.emplace_back(one.b, kept);
                    step = one.a;
                    continue;
                case Op::Save: kept[one.a] = at; break;
                case Op::Begin: on = at == 0U; break;
                case Op::End: on = at == text_.size(); break;
                case Op::BeginLine: on = at == 0U || text_[at - 1U] == '\n'; break;
                case Op::EndLine: on = at == text_.size() || text_[at] == '\n'; break;
                case Op::Edge: on = edge(at); break;
                case Op::NoEdge: on = !edge(at); break;
                default:
                    ways.order.push_back(step);
                    if (places_) ways.places.push_back(kept);
                    on = false;
                    break;
                }
                ++step;
            }
        }
    }

    const Program &program_;
    std::string_view text_;
    bool places_;
    Ways now_, next_;
    std::vector<std::pair<std::uint32_t, Places>> todo_;
};

} // namespace

Status Regex::compile(std::string_view pattern, std::string_view flags, Regex &out) {
    if (pattern.size() > max_pattern) return wrong("it is longer than " + std::to_string(max_pattern) + " bytes");
    auto program = std::make_shared<Program>();
    Reader reader(pattern, *program);
    for (const char flag : flags) {
        if (flag == 'i') program->no_case = true;
        else if (flag == 'm') reader.lines = true;
        else if (flag == 's') reader.whole = true;
        else if (flag != 'c') return wrong(std::string("the flags are i, m and s, not ") + flag);
        if (flag == 'c') program->no_case = false; // As in other databases: capital letters count
    }
    const auto status = reader.read();
    if (status.ok()) out.program_ = std::move(program);
    return status;
}

Status Regex::search(std::string_view text, std::size_t from, bool &found, Match &match) const { return Search(*program_, text, true).run(from, found, match); }

Status Regex::matches(std::string_view text, bool &found) const {
    Match ignored;
    return Search(*program_, text, false).run(0U, found, ignored);
}

std::size_t Regex::groups() const { return program_->groups; }

std::size_t after(std::string_view text, const Match &match) {
    if (match.end() != match.begin()) return match.end();
    return match.end() < text.size() ? match.end() + text::char_size(text, match.end()) : text.size() + 1U;
}

Status Regex::replace(std::string_view text, std::size_t from, std::string_view instead, std::size_t occurrence, std::string &out) const {
    std::string built(text.substr(0U, from));
    std::size_t copied = from;
    Search search(*program_, text, true);
    for (std::size_t number = 1, at = from; at <= text.size(); ++number) {
        bool found = false;
        Match match;
        auto status = statement_limits.check();
        if (status.ok()) status = search.run(at, found, match);
        if (!status.ok()) return status;
        if (!found) break;
        at = after(text, match);
        if (occurrence != 0U && number != occurrence) continue;
        status = text::append(built, text.substr(copied, match.begin() - copied));
        for (std::size_t i = 0; i < instead.size() && status.ok(); ++i) {
            const char next = i + 1U < instead.size() ? instead[i + 1U] : '\0';
            if (instead[i] != '\\' || !((next >= '0' && next <= '9') || next == '\\')) {
                built.push_back(instead[i]);
                if (built.size() > text::max_bytes) status = text::too_long();
                continue;
            }
            ++i;
            const auto group = static_cast<std::size_t>(next - '0');
            if (next == '\\') built.push_back('\\');
            else if (group > groups()) return wrong("there is no group " + std::to_string(group));
            else if (match.has(group)) status = text::append(built, text.substr(match.begin(group), match.end(group) - match.begin(group)));
        }
        if (!status.ok()) return status;
        copied = match.end();
        if (occurrence != 0U) break;
    }
    const auto status = text::append(built, text.substr(copied));
    if (status.ok()) out = std::move(built);
    return status;
}

} // namespace ugarit::framework::regex
