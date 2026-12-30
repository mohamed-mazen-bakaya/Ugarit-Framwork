// Exact decimal numbers: reading, calculating, rounding and the limits of 128 bits
#include "ugarit/framework/decimal_math.hpp"

#include <cstdlib>
#include <iostream>

using namespace ugarit::framework;
using namespace ugarit::framework::decimal;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

Exact number(std::string_view text) {
    const auto out = parse_exact(text);
    CHECK(out.has_value());
    return *out;
}

template <class Function>
std::string result(Function function, std::string_view a, std::string_view b) {
    Exact out;
    return function(number(a), number(b), out) ? out.text() : "too large";
}

std::string rounded(std::string_view text, std::uint8_t scale) {
    auto out = number(text);
    round_to(out, scale);
    return out.text();
}

} // namespace

int main() {
    CHECK(number(" -0.50 ").text() == "-0.50" && number("+.5").units == 5 && number("12.").scale == 0U);
    for (const auto *wrong : {"", " ", ".", "-", "1e3", "1.2.3", "a", "--1", "0.1234567890123456789", "1000000000000000000000000000000000000000"}) CHECK(!parse_exact(wrong));
    CHECK(exact_of(Value{0.1})->text() == "0.1" && exact_of(Value{std::int64_t{-7}})->text() == "-7" && exact_of(Value{std::string("1.20")})->text() == "1.20");
    CHECK(!exact_of(Value{}) && !exact_of(Value{1e300}) && !exact_of(Value{std::string("x")}));

    CHECK(result(add, "0.1", "0.2") == "0.3" && result(add, "1", "-0.001") == "0.999");
    CHECK(result(subtract, "1.00", "0.9") == "0.10");
    CHECK(result(multiply_rounded, "1.10", "1.1") == "1.210");
    CHECK(result(multiply_rounded, "0.000000000000000001", "0.5") == "0.000000000000000001"); // 19 digits, rounded to 18
    CHECK(result(divide_rounded, "1", "3") == "0.333333" && result(divide_rounded, "2", "3") == "0.666667" && result(divide_rounded, "-2", "3") == "-0.666667");
    CHECK(result(modulo, "7.5", "2") == "1.5" && result(modulo, "-7", "3") == "-1");
    const std::string large = "170141183460469231731687303715884105727"; // 2^127 - 1
    CHECK(result(add, large, "1") == "too large" && result(multiply_rounded, large, "2") == "too large" && result(add, large, "0.1") == "too large");

    CHECK(rounded("2.5", 0U) == "3" && rounded("-2.5", 0U) == "-3" && rounded("2.49", 0U) == "2" && rounded("1.005", 2U) == "1.01" && rounded("1.2", 5U) == "1.2");
    auto cut = number("-2.99");
    cut_to(cut, 1U);
    CHECK(cut.text() == "-2.9");
    CHECK(compare(number("1.50"), number("1.5")) == 0 && compare(number("-1"), number("0.1")) == -1 && compare(number("2"), number("1.999")) == 1 && !compare(number(large), number("0.1")));
    std::cout << "All checks passed\n";
    return EXIT_SUCCESS;
}
