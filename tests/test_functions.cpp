// Regular expressions and the other functions that all languages share
#include "ugarit/framework/functions.hpp"
#include "ugarit/framework/regex.hpp"
#include "ugarit/framework/statement_limits.hpp"
#include "ugarit/framework/text_functions.hpp"

#include <chrono>
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <set>

using namespace ugarit::framework;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

using Args = std::vector<Value>;

Status run(std::string_view name, const Args &args, Value &out) {
    const auto *function = functions::find_function(name);
    CHECK(function != nullptr);
    return functions::call(*function, args, out);
}
Value call(std::string_view name, const Args &args) {
    Value out;
    const auto status = run(name, args, out);
    if (!status.ok()) std::cerr << name << ": " << status.message << "\n";
    CHECK(status.ok());
    return out;
}
std::string text(std::string_view name, const Args &args) {
    const auto value = call(name, args);
    if (std::holds_alternative<std::monostate>(value)) return "NULL";
    if (const auto *whole = std::get_if<std::int64_t>(&value)) return std::to_string(*whole);
    if (const auto *truth = std::get_if<bool>(&value)) return *truth ? "true" : "false";
    if (const auto *number = std::get_if<double>(&value)) return std::to_string(*number);
    return std::get<std::string>(value);
}
std::string why(std::string_view name, const Args &args) {
    Value out;
    const auto status = run(name, args, out);
    CHECK(!status.ok());
    return status.message;
}
Value s(const char *value) { return std::string(value); }
Value n(std::int64_t value) { return value; }

// The first match, with [ ] around it and around its groups
std::string first(std::string_view pattern, std::string_view in, std::string_view flags = {}) {
    regex::Regex regex;
    const auto status = regex::Regex::compile(pattern, flags, regex);
    if (!status.ok()) return "! " + status.message;
    bool found = false, same = false;
    regex::Match match;
    CHECK(regex.search(in, 0U, found, match).ok() && regex.matches(in, same).ok() && found == same);
    if (!found) return "-";
    std::string out;
    for (std::size_t g = 0; g <= std::min(regex.groups(), regex::max_groups); ++g) out += match.has(g) ? "[" + std::string(in.substr(match.begin(g), match.end(g) - match.begin(g))) + "]" : "[-]";
    return out;
}

void expressions() {
    const std::vector<std::array<std::string, 4>> cases = {
        {"abc", "xabcx", "", "[abc]"}, {"a|ab", "ab", "", "[a]"}, {"(a|ab)(c|bcd)(d*)", "abcd", "", "[abcd][a][bcd][]"}, {"a*", "baa", "", "[]"}, {"a+", "baa", "", "[aa]"},
        {"a+?", "baa", "", "[a]"}, {"<.+>", "<a><b>", "", "[<a><b>]"}, {"<.+?>", "<a><b>", "", "[<a>]"}, {"a{2}", "aaaa", "", "[aa]"}, {"a{2,}", "aaaa", "", "[aaaa]"}, {"a{1,3}", "aaaa", "", "[aaa]"},
        {"a{1,3}?", "aaaa", "", "[a]"}, {"a{0}b", "aab", "", "[b]"}, {"a{,2}", "a{,2}", "", "[a{,2}]"}, {"x{a", "x{a", "", "[x{a]"}, {"^b", "ab", "", "-"}, {"b$", "ab", "", "[b]"}, {"^b", "a\nb", "", "-"}, {"^b", "a\nb", "m", "[b]"},
        {"a$", "a\nb", "m", "[a]"}, {"a.b", "a\nb", "", "-"}, {"a.b", "a\nb", "s", "[a\nb]"}, {"ABC", "xabc", "i", "[abc]"}, {"[A-C]+", "xabc", "i", "[abc]"}, {"ÄÖ", "xäö", "i", "[äö]"}, {"[^a-c]+", "abxyc", "", "[xy]"},
        {"[]a]+", "x]a", "", "[]a]"}, {"[a-]+", "x-a", "", "[-a]"}, {"\\d{4}-\\d\\d", "on 2026-12-31", "", "[2026-12]"}, {"[\\d.]+", "v1.2x", "", "[1.2]"}, {"[^\\s]+", " ab c", "", "[ab]"}, {"\\bcat\\b", "concat cat", "", "[cat]"},
        {"\\Bcat", "cat concat", "", "[cat]"}, {"\\bé", "aé é", "", "[é]"}, {"(?:ab)+(c)", "ababc", "", "[ababc][c]"}, {"(a)|(b)", "b", "", "[b][-][b]"}, {"(a*)*", "aa", "", "[aa][aa]"}, {"(a*)+b", "aab", "", "[aab][aa]"},
        {"\\.", "a.b", "", "[.]"}, {"[\\]]", "a]", "", "[]]"}, {"", "ab", "", "[]"}, {"a||b", "b", "", "[]"}, {"日.", "x日本", "", "[日本]"}, {"\\w+", "naïve!", "", "[naïve]"}, {"(((((((((((a)))))))))))", "a", "", "[a][a][a][a][a][a][a][a][a][a]"}};
    for (const auto &[pattern, in, flags, wanted] : cases) {
        const auto got = first(pattern, in, flags);
        if (got != wanted) std::cerr << pattern << " in " << in << " gives " << got << " and not " << wanted << "\n";
        CHECK(got == wanted);
    }
    for (const char *wrong : {"(", ")", "a)", "[a", "*a", "a**", "a{3,2}", "a{1001}", "\\", "\\1", "\\q", "(?=a)", "[b-a]", "[[:alpha:]]", "a|*", "(?", "[\\", "((a{1000}){1000}){1000}"}) CHECK(first(wrong, "a").starts_with("! "));
    CHECK(first(std::string(300U, '(') + std::string(300U, ')'), "a").starts_with("! ") && first("a", "a", "x").starts_with("! ") && first(std::string(20000U, 'a'), "a").starts_with("! "));

    // Expressions that need years elsewhere
    const auto start = std::chrono::steady_clock::now();
    const std::string many(20000U, 'a');
    CHECK(first("(a*)*b", many) == "-" && first("(a|aa)+$", many + "!") == "-" && first("(a?){50}a{50}", std::string(50U, 'a')).starts_with("[aaa"));
    CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(20));
    // And the limit of the statement ends a long one.
    StatementLimits limits;
    limits.deadline = StatementLimits::Clock::now();
    const StatementLimitsScope scope(limits);
    Value out;
    CHECK(run("regexp_like", {std::string(1000000U, 'a'), s("(a|b)*c")}, out).code == UGARIT_ERR_LIMIT_EXCEEDED);
}

void regexp_functions() {
    CHECK(text("regexp_like", {s("Ugarit"), s("^u"), s("i")}) == "true" && text("regexp_like", {s("Ugarit"), s("^u")}) == "false" && text("regexp_like", {Value{}, s("a")}) == "NULL");
    CHECK(text("regexp_replace", {s("2026-12-31"), s("(\\d+)-(\\d+)-(\\d+)"), s("\\3.\\2.\\1")}) == "31.12.2026" && text("regexp_replace", {s("a  b   c"), s("\\s+"), s(" ")}) == "a b c");
    CHECK(text("regexp_replace", {s("aaa"), s("a"), s("b"), n(2)}) == "abb" && text("regexp_replace", {s("aaa"), s("a"), s("b"), n(1), n(2)}) == "aba" && text("regexp_replace", {s("AbA"), s("a"), s("-"), n(1), n(0), s("i")}) == "-b-");
    CHECK(text("regexp_replace", {s("abc"), s("x*"), s("-")}) == "-a-b-c-" && text("regexp_replace", {s("a"), s("a"), s("\\\\\\0$1")}) == "\\a$1" && text("regexp_replace", {s("a"), s("a"), s("b"), n(9)}) == "a");
    CHECK(text("regexp_replace", {s("b"), s("(a)?b"), s("<\\1>")}) == "<>" && text("regexp_replace", {s("éé"), s("é"), s("e"), n(2)}) == "ée");
    CHECK(text("regexp_substr", {s("a1b22"), s("\\d+")}) == "1" && text("regexp_substr", {s("a1b22"), s("\\d+"), n(1), n(2)}) == "22" && text("regexp_substr", {s("a1b22"), s("\\d+"), n(3)}) == "22" && text("regexp_substr", {s("ab"), s("\\d")}) == "NULL");
    CHECK(text("regexp_substr", {s("x@y.org"), s("(\\w+)@(\\w+)"), n(1), n(1), s(""), n(2)}) == "y" && text("regexp_substr", {s("ab"), s("a"), n(9)}) == "NULL");
    CHECK(text("regexp_count", {s("banana"), s("a")}) == "3" && text("regexp_count", {s("banana"), s("A"), n(3), s("i")}) == "2" && text("regexp_count", {s("ab"), s("")}) == "3" && text("regexp_count", {s("ab"), s("a"), n(9)}) == "0");
    CHECK(text("regexp_instr", {s("éa1"), s("\\d")}) == "3" && text("regexp_instr", {s("éa1"), s("\\d"), n(1), n(1), n(1)}) == "4" && text("regexp_instr", {s("ab"), s("\\d")}) == "0");
    CHECK(why("regexp_replace", {s("a"), s("a"), s("\\1")}).find("no group 1") != std::string::npos && why("regexp_substr", {s("a"), s("a"), n(0)}).starts_with("REGEXP_SUBSTR takes a text") && !why("regexp_like", {s("a")}).empty() &&
          !why("regexp_like", {s("a"), s("("),}).empty() && !why("regexp_substr", {s("a"), s("a"), n(1), n(1), s(""), n(1)}).empty());
}

void alike() {
    CHECK(text("levenshtein", {s("kitten"), s("sitting")}) == "3" && text("levenshtein", {s(""), s("äö")}) == "2" && text("levenshtein", {s("Jürgen"), s("Jurgen")}) == "1" && text("levenshtein", {s("a"), s("a")}) == "0");
    CHECK(text("jaro_winkler", {s("MARTHA"), s("MARHTA")}) == "0.961111" && text("jaro_winkler", {s("DIXON"), s("DICKSONX")}) == "0.813333" && text("jaro_winkler", {s("a"), s("b")}) == "0.000000" && text("jaro_winkler", {s(""), s("")}) == "1.000000");
    CHECK(text("similarity", {s("word"), s("two words")}) == "0.363636" && text("similarity", {s("Café"), s("cafe")}) == "1.000000" && text("similarity", {s("!"), s("!")}) == "0.000000"); // As pg_trgm says
    CHECK(text("soundex", {s("Robert")}) == "R163" && text("soundex", {s("Rupert")}) == "R163" && text("soundex", {s("Ashcraft")}) == "A261" && text("soundex", {s("Tymczak")}) == "T522" && text("soundex", {s("Pfister")}) == "P236" &&
          text("soundex", {s("Émile")}) == "E540" && text("soundex", {s("12")}).empty());
    CHECK(text("unaccent", {s("Crème Brûlée, STRAẞE straße Ærø Łódź 3×4 日本")}) == "Creme Brulee, STRASSE strasse AEro Lodz 3×4 日本" && text("unaccent", {s("e\xCC\x81")}) == "e");
    CHECK(why("levenshtein", {std::string(10001U, 'a'), s("a")}).find("10000 characters") != std::string::npos);
}

void bytes() {
    CHECK(text("sha256", {s("abc")}) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" && text("md5", {s("")}) == "d41d8cd98f00b204e9800998ecf8427e" && text("sha512", {s("abc")}).starts_with("ddaf35a193617aba"));
    CHECK(text("hmac_sha256", {s("Jefe"), s("what do ya want for nothing?")}) == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843" && text("hmac_sha256", {s(""), s("")}) == "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad");
    CHECK(text("to_base64", {s("Ugarit")}) == "VWdhcml0" && text("from_base64", {s("VWdh\r\ncml0")}) == "Ugarit" && !why("from_base64", {s("a")}).empty());
    CHECK(text("url_encode", {s("a b&ü/~")}) == "a%20b%26%C3%BC%2F~" && text("url_decode", {s("a%20b%26%c3%bc+")}) == "a b&ü+" && !why("url_decode", {s("%4")}).empty() && !why("url_decode", {s("%ff")}).empty());
    std::set<std::string> seen;
    std::string last;
    for (int i = 0; i < 5000; ++i) {
        const auto seven = text("uuid_v7", {}), four = text("gen_random_uuid", {});
        CHECK(seven > last && seven.size() == 36U && seven[14] == '7' && four[14] == '4' && four[8] == '-' && std::string("89ab").find(four[19]) != std::string::npos && seen.insert(four).second);
        last = seven;
        const auto value = std::get<double>(call("random", {}));
        CHECK(value >= 0.0 && value < 1.0);
    }
    CHECK(functions::find_function("random")->changes && !functions::find_function("sha256")->changes && functions::find_function("RANDOM") == nullptr && functions::find_function("nothing") == nullptr);
}

void networks_and_angles() {
    const auto in = [](const char *address, const char *network) { return text("ip_in_network", {s(address), s(network)}) == "true"; };
    CHECK(in("10.1.2.3", "10.0.0.0/8") && !in("11.0.0.1", "10.0.0.0/8") && in("192.168.1.129", "192.168.1.128/25") && !in("192.168.1.127", "192.168.1.128/25") && in("1.2.3.4", "1.2.3.4") && in("1.2.3.4", "0.0.0.0/0"));
    CHECK(in("2001:db8::1", "2001:db8::/32") && !in("2001:db9::1", "2001:db8::/32") && in("::1", "::1/128") && !in("::1", "0.0.0.0/0") && in("::ffff:10.0.0.1", "10.0.0.0/8") && in("1:2:3:4:5:6:7:8", "1::/16"));
    CHECK(text("ip_sort_key", {s("9.0.0.1")}) < text("ip_sort_key", {s("10.0.0.1")}) && text("ip_sort_key", {s("2001:DB8::")}) == "20010db8000000000000000000000000");
    for (const char *wrong : {"", "1.2.3", "1.2.3.4.5", "1.2.3.256", "01.2.3.4", "1.2.3.4 ", ":::", "1::2::3", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "12345::", "g::", "1:2:3:4:5:6:7::8"}) CHECK(!why("ip_sort_key", {s(wrong)}).empty());
    for (const char *wrong : {"10.0.0.0/33", "10.0.0.0/", "10.0.0.0/x", "::/129", "10/8"}) CHECK(!why("ip_in_network", {s("10.0.0.1"), s(wrong)}).empty());
    CHECK(text("degrees", {3.14159265358979323846}) == "180.000000" && text("sin", {n(0)}) == "0.000000" && text("atan2", {n(1), n(1)}) == "0.785398" && text("cos", {call("radians", {s("60.0")})}) == "0.500000" && !why("asin", {n(2)}).empty() && !why("sin", {s("x")}).empty());
}

void schedules() {
    const auto after = [](const char *schedule, const char *time) { return text("cron_next", {s(schedule), s(time)}); };
    CHECK(after("30 2 * * *", "2026-12-31 02:29:59") == "2026-12-31 02:30:00" && after("30 2 * * *", "2026-12-31 02:30:00") == "2027-01-01 02:30:00");
    CHECK(after("*/15 9-17 * * mon-fri", "2027-01-01 17:50:00") == "2027-01-04 09:00:00" && after("*/15 9-17 * * 1-5", "2027-01-04 09:00:00.5") == "2027-01-04 09:15:00");
    CHECK(after("0 0 L * *", "2027-02-01") == "2027-02-28 00:00:00" && after("0 0 l * *", "2028-02-01") == "2028-02-29 00:00:00" && after("0 0 29 feb *", "2097-01-01") == "2104-02-29 00:00:00");
    CHECK(after("0 12 13 * 5", "2027-01-01 13:00:00") == "2027-01-08 12:00:00" && after("0 12 13 * 5", "2027-01-09") == "2027-01-13 12:00:00"); // One of both is enough.
    CHECK(after("5,10-50/20 1 1 JAN,jul *", "2027-01-01 01:05:00") == "2027-01-01 01:10:00" && after("5,10-50/20 1 1 JAN,jul *", "2027-01-01 01:50:00") == "2027-07-01 01:05:00");
    CHECK(after("0 0 * * 7", "2027-01-01") == "2027-01-03 00:00:00" && after("0 0 * * 0", "2027-01-01") == "2027-01-03 00:00:00" && after("0 0 * * sat-sun", "2027-01-03") == "2027-01-09 00:00:00");
    CHECK(after("@hourly", "2027-01-01 23:00:00") == "2027-01-02 00:00:00" && after("@yearly", "2027-01-01") == "2028-01-01 00:00:00" && after("59 23 * * *", "1969-12-31 23:58:59") == "1969-12-31 23:59:00");
    CHECK(after("7/20 * * * *", "2027-01-01 00:07:00") == "2027-01-01 00:27:00" && functions::find_function("cron_next")->changes && text("cron_next", {s("* * * * *")}) > "2026");
    for (const char *wrong : {"", "* * * *", "* * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * 32 * *", "* * * 13 *", "* * * * 8", "*/0 * * * *", "5-1 * * * *", "a * * * *", "* * * * mond", "1- * * * *", ", * * * *", "0 0 30 2 *", "@often", "-1 * * * *", "0 0 31 4,6 *", "1/ * * * *", "L * * * *"}) CHECK(!why("cron_next", {s(wrong), s("2027-01-01")}).empty());
    CHECK(!why("cron_next", {s("@daily"), s("soon")}).empty());
}

} // namespace

int main() {
    schedules();
    expressions();
    regexp_functions();
    alike();
    bytes();
    networks_and_angles();
    std::cout << "functions OK\n";
}
