// Text, bytes, arithmetic, exact sums, limits on recursion, and password verifiers
#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/checked_arithmetic.hpp"
#include "ugarit/framework/exact_sum.hpp"
#include "ugarit/framework/recursion_guard.hpp"
#include "ugarit/framework/scram.hpp"
#include "ugarit/framework/text.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <random>

using namespace ugarit::framework;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n";   \
            return EXIT_FAILURE;                                              \
        }                                                                     \
    } while (false)

namespace {

int test_text() {
    // RFC 4648, section 10
    const std::pair<const char *, const char *> known[] = {{"", ""}, {"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"},
                                                           {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"}};
    for (const auto &[plain, digits] : known) {
        std::string out = "old";
        CHECK(text::to_base64(plain) == digits);
        CHECK(text::from_base64(digits, out) && out == plain);
    }
    for (const auto *wrong : {"Zg", "Zg=", "Z===", "====", "Zg==Zg==", "Zm9v\n", "Zm 9", "Zm9*", "=m9v"}) {
        std::string out;
        CHECK(!text::from_base64(wrong, out));
    }
    std::string all;
    for (int i = 0; i < 256; ++i) all.push_back(static_cast<char>(i));
    std::string out;
    CHECK(text::from_base64(text::to_base64(all), out) && out == all);
    CHECK(text::from_hex(text::to_hex(all), out) && out == all);
    CHECK(text::to_hex(std::string_view("\x00\xff", 2)) == "00ff" && text::from_hex("00FF", out) && out == std::string_view("\x00\xff", 2));
    CHECK(!text::from_hex("0", out) && !text::from_hex("0g", out));
    CHECK(text::valid_utf8("a\xC3\xA4\xE2\x82\xAC\xF0\x9F\x98\x80"));
    // Too long, half of a pair, above the last character, cut off, and a byte that only follows
    for (const auto *wrong : {"\xC0\x80", "\xE0\x80\x80", "\xED\xA0\x80", "\xF4\x90\x80\x80", "\xF0\x9F\x98", "\x80", "\xFF"}) CHECK(!text::valid_utf8(wrong));
    CHECK(text::char_size("\xE2\x82\xAC", 0) == 3U && text::char_size("\xE2\x82", 0) == 1U);
    return EXIT_SUCCESS;
}

int test_bytes() {
    bytes::Bytes b;
    bytes::write_u32(b, 0x01020304U);
    bytes::write_u64(b, 0x0102030405060708ULL);
    bytes::write_str(b, "text");
    CHECK(b.size() == 20U && b[0] == 4U && b[4] == 8U && b[12] == 4U && b[16] == 't');
    std::size_t pos = 0;
    std::uint32_t small = 0;
    std::uint64_t large = 0;
    std::string text;
    CHECK(bytes::read_u32(b, pos, small) && small == 0x01020304U && bytes::read_u64(b, pos, large) && large == 0x0102030405060708ULL);
    CHECK(bytes::read_str(b, pos, text) && text == "text" && pos == b.size());
    CHECK(!bytes::read_u32(b, pos, small) && !bytes::read_u64(b, pos, large));
    for (std::size_t cut = 12; cut < b.size(); ++cut) {
        pos = 12;
        CHECK(!bytes::read_str(bytes::Bytes(b.begin(), b.begin() + static_cast<std::ptrdiff_t>(cut)), pos, text));
    }
    const std::string message = bytes::Writer{}.number(7).yes(true).text("ab").texts({"c", ""}).bytes({1U, 2U}).out;
    bytes::Reader all{message};
    CHECK(all.number() == 7U && all.yes() && all.text() == "ab" && all.texts() == std::vector<std::string>({"c", ""}) && all.view() == "\1\2" && all.ended());
    for (std::size_t cut = 0; cut < message.size(); ++cut) {
        bytes::Reader part{std::string_view(message).substr(0, cut)};
        (void)part.number(), (void)part.yes(), (void)part.text(), (void)part.texts(), (void)part.view();
        CHECK(!part.good);
    }
    bytes::Reader huge{std::string_view("\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF", 8)};
    CHECK(huge.texts().size() <= 1U && !huge.good);
    return EXIT_SUCCESS;
}

int test_numbers() {
    std::int64_t out = 0;
    CHECK(checked_add(bigint_max - 1, 1, out) && out == bigint_max && !checked_add(bigint_max, 1, out) && !checked_add(bigint_min, -1, out));
    CHECK(checked_sub(bigint_min + 1, 1, out) && out == bigint_min && !checked_sub(bigint_min, 1, out) && !checked_sub(0, bigint_min, out));
    CHECK(checked_mul(bigint_min, 1, out) && !checked_mul(bigint_min, -1, out) && !checked_mul(-1, bigint_min, out) && !checked_mul(1LL << 32, 1LL << 31, out));
    CHECK(!checked_div(bigint_min, -1, out) && !checked_mod(bigint_min, -1, out) && checked_div(-7, 2, out) && out == -3);
    CHECK(checked_from_double(-0x1p63, out) && out == bigint_min && !checked_from_double(0x1p63, out) && !checked_from_double(std::nan(""), out));

    ExactSum sum;
    for (const double value : {1e308, 1.0, -1e308, 1e-300}) sum.add(value);
    CHECK(sum.value() == 1.0);
    std::mt19937_64 random(7); // The same numbers on each run
    std::vector<double> values;
    for (int i = 0; i < 2000; ++i) values.push_back(std::ldexp(static_cast<double>(random() >> 12U), static_cast<int>(random() % 200U) - 100) * (i % 2 ? 1 : -1));
    ExactSum forward;
    for (const auto value : values) forward.add(value);
    std::shuffle(values.begin(), values.end(), random);
    ExactSum first, second;
    for (std::size_t i = 0; i < values.size(); ++i) (i % 3U ? first : second).add(values[i]);
    first.add(second);
    CHECK(first.value() == forward.value());
    CHECK(ExactSum(first.parts(), first.special()).value() == first.value());
    first.add(std::numeric_limits<double>::infinity());
    CHECK(std::isinf(first.value()) && !first.finite());
    first.add(-std::numeric_limits<double>::infinity());
    CHECK(std::isnan(first.value()));

    std::size_t depth = 0;
    {
        const RecursionScope one(depth, 2U), two(depth, 2U), three(depth, 2U);
        CHECK(one.within_limit() && two.within_limit() && !three.within_limit() && depth == 3U);
    }
    CHECK(depth == 0U);
    return EXIT_SUCCESS;
}

int test_scram() {
    // RFC 7677, section 3: the password and the salt of its example
    scram::Verifier known;
    known.iterations = 4096U;
    std::string salt;
    CHECK(text::from_base64("W22ZaJ0SNY7soEsUEjb6gQ==", salt) && salt.size() == known.salt.size());
    std::transform(salt.begin(), salt.end(), known.salt.begin(), [](char c) { return static_cast<std::uint8_t>(c); });
    CHECK(scram::derive("pencil", known));
    const auto written = scram::to_text(known);
    CHECK(written == "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=");
    // Texts that are cut off, and texts with other bits that mean the same bytes
    scram::Verifier read;
    for (std::size_t size = 0; size < written.size(); ++size) CHECK(!scram::from_text(std::string_view(written).substr(0, size), read));
    CHECK(!scram::from_text("SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gR==" + written.substr(43), read) && !scram::from_text(written + "=", read));

    // Against the server side of this library, without channel binding
    const std::string password = "a, password = 1";
    AuthUserStore users;
    CHECK(users.create_user("us=e,r", password, UGARIT_SCRAM_MIN_ITERATIONS).ok());
    for (const bool right : {true, false}) {
        ScramServerSession server(users, {}, false);
        scram::PasswordClient client;
        std::string first, challenge, last, final;
        CHECK(client.begin("us=e,r", first));
        CHECK(server.process_client_first(first, &challenge).ok());
        CHECK(client.answer(right ? password : "another one", challenge, last));
        CHECK(server.process_client_final(last, &final).ok() == right);
        CHECK(client.proves(final) == right);
        CHECK(!client.proves("v=AAAA") && !client.proves(""));
        std::string again;
        for (const auto *wrong : {"", "r=x,s=W22Z,i=4096", "r=,s=,i="}) CHECK(!client.answer(password, wrong, again));
    }
    return EXIT_SUCCESS;
}

} // namespace

int main() {
    for (auto *test : {test_text, test_bytes, test_numbers, test_scram}) {
        if (const int failed = test(); failed != EXIT_SUCCESS) return failed;
    }
    return EXIT_SUCCESS;
}
