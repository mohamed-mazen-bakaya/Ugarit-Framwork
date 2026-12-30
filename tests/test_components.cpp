// Versions of the built-in parts, and the list of security problems
#include "ugarit/framework/components.hpp"
#include "ugarit/framework/times.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>

using namespace ugarit::framework;
using State = ComponentLine::State;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

void versions() {
    const std::vector<std::string> rising{"0.9.8", "1.0.0", "1.1.1", "1.1.1a", "1.1.1w", "1.1.1za", "3.0.0-beta1", "3", "3.0.2", "3.0.13", "3.5.0", "10.0", "99999999999999999999999.1"};
    for (std::size_t a = 0; a < rising.size(); ++a) {
        for (std::size_t b = 0; b < rising.size(); ++b) {
            const int order = compare_versions(rising[a], rising[b]);
            CHECK(a < b ? order < 0 : a > b ? order > 0 : order == 0);
        }
    }
    CHECK(compare_versions("v1", "1.0.0") == 0 && compare_versions("3.0.07", "3.0.7+build5") == 0 && compare_versions("", "0") == 0);
    const auto parts = framework_components();
    CHECK(parts.size() == 3U && parts[1].name == "OpenSSL" && compare_versions(parts[1].version, "3.0.0") >= 0);
    for (const auto &part : parts) CHECK(!part.version.empty() && part.version[0] >= '0' && part.version[0] <= '9');
}

std::string list(const std::string &updated, const std::string &problems) { return R"({"updated": ")" + updated + R"(", "problems": [)" + problems + "]}"; }

void lists() {
    SecurityList out;
    CHECK(parse_security_list(list("2026-12-30", R"({"id": "A", "component": "OpenSSL"}, {"id": "B", "component": "x", "from": "1", "fixed": null, "severity": "high", "summary": "s", "more": 1})"), out).ok());
    CHECK(out.updated == "2026-12-30" && out.problems.size() == 2U && out.problems[1].from == "1" && out.problems[1].fixed.empty() && out.problems[1].summary == "s");
    for (const auto &wrong : {std::string(), std::string("[]"), std::string("{"), std::string(R"({"problems": []})"), std::string(R"({"updated": "2026-12-30"})"), list("soon", ""), list("2026-12-30", "1"),
                              list("2026-12-30", R"({"component": "OpenSSL"})"), list("2026-12-30", R"({"id": "A"})"), list("2026-12-30", R"({"id": 5, "component": "OpenSSL"})"),
                              list("2026-12-30", R"({"id": "A", "component": "OpenSSL", "fixed": "soon"})")}) {
        CHECK(!parse_security_list(wrong, out).ok());
    }
}

void write(const std::string &file, const std::string &text) { std::ofstream(file, std::ios::binary) << text; }

void check() {
    const std::string file = "c11_components_list.json";
    std::filesystem::remove(file);
    const std::vector<Component> parts{{"OpenSSL", "3.0.5"}, {"Zstandard", "1.5.7"}};
    const auto none = ComponentCheck().run(parts);
    CHECK(none.good() && none.lines.size() == 2U && none.lines[0].state == State::Unchecked && none.updated.empty());
    const ComponentCheck one(file, {"cve-3"});
    CHECK(!one.run(parts).good() && one.run(parts).lines[0].state == State::Unchecked);

    const auto today = times::to_text({times::now().micros, false}).substr(0U, 10U);
    write(file, list(today, R"({"id": "CVE-1", "component": "openssl", "from": "3.0.0", "fixed": "3.0.7"}, {"id": "CVE-2", "component": "OpenSSL", "from": "3.1.0", "fixed": "3.1.2"},
                               {"id": "CVE-3", "component": "OpenSSL"}, {"id": "CVE-4", "component": "OpenSSL", "fixed": "3.0.5"}, {"id": "CVE-5", "component": "other"})"));
    const auto found = one.run(parts);
    CHECK(!found.good() && found.trouble.empty() && found.open() == 1U && found.updated == today && found.lines.size() == 3U);
    CHECK(found.lines[0].state == State::Open && found.lines[0].problem->id == "CVE-1" && found.lines[0].problem->fixed == "3.0.7");
    CHECK(found.lines[1].state == State::Accepted && found.lines[1].problem->id == "CVE-3" && found.lines[2].state == State::Ok && !found.lines[2].problem);
    CHECK(one.run({{"OpenSSL", "3.0.7"}, {"Zstandard", "1.5.7"}}).good());

    // A changed file is read again, and a damaged, old or missing one is never good.
    write(file, list(today, ""));
    CHECK(one.run(parts).good() && one.run(parts).lines[0].state == State::Ok);
    write(file, "{");
    CHECK(!one.run(parts).good() && !one.run(parts).trouble.empty() && one.run(parts).lines[0].state == State::Unchecked);
    write(file, list("2020-01-01", ""));
    CHECK(!one.run(parts).good() && one.run(parts).trouble.find("days old") != std::string::npos);
    write(file, std::string(5U * 1024U * 1024U, ' '));
    CHECK(one.run(parts).trouble.find("4 MiB") != std::string::npos);
    write(file, list(today, ""));
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < 200; ++i) CHECK(one.run(parts).good());
        });
    }
    for (auto &thread : threads) thread.join();
    std::filesystem::remove(file);
    CHECK(!one.run(parts).good());
}

} // namespace

int main() {
    versions();
    lists();
    check();
    std::cout << "ok\n";
    return 0;
}
