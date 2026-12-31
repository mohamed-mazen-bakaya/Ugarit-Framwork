// The list of released APIs, what a new version breaks, and the public header compared with the list of the framework
#include "ugarit/framework/released_apis.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>

using namespace ugarit::framework;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

std::string lines(const std::vector<ApiProblem> &problems) {
    std::string out;
    for (const auto &one : problems) out += one.api + " " + one.text + "\n";
    return out;
}

ApiList list(const std::string &version, const std::string &apis, const std::string &more = {}) {
    ApiList out;
    const auto status = parse_api_list("{\"component\": \"X\", \"version\": \"" + version + "\", \"apis\": [" + apis + "]" + more + "}", out);
    if (!status.ok()) std::cerr << status.message << "\n";
    CHECK(status.ok());
    return out;
}

const std::string jobs = R"({"kind": "VIEW", "name": "jobs", "since": "1", "parts": ["name TEXT", "runs BIGINT"]})";
const std::string stop = R"j({"kind": "FUNCTION", "name": "stop", "since": "1.2", "form": "void stop(void)"})j";
const std::string old = R"({"kind": "VIEW", "name": "old", "since": "1", "outdated": "2.4", "successor": "jobs", "parts": ["a TEXT"]})";

void reads() {
    const auto all = list("2.4", jobs + "," + stop + "," + old, R"(, "not_released": ["TYPE inner"])");
    CHECK(all.apis.size() == 3U && all.apis[0].parts.size() == 2U && all.apis[2].successor == "jobs" && all.not_released.size() == 1U);
    ApiList again;
    CHECK(parse_api_list(to_text(all), again).ok() && to_text(again) == to_text(all) && compare_with_version_before(all, again).empty());
    for (const std::string wrong : {"", "[]", R"({"version": "1", "apis": []})", R"({"component": "X", "version": "v1", "apis": []})", R"({"component": "X", "version": "1"})",
                                    R"({"component": "X", "version": "1", "apis": [], "not_released": [1]})"}) {
        CHECK(!parse_api_list(wrong, again).ok());
    }
    for (const auto &wrong : {std::string("1"), std::string(R"({"kind": "VIEW", "since": "1"})"), std::string(R"({"kind": "VIEW", "name": "a"})"), std::string(R"({"kind": "VIEW", "name": "a", "since": "3"})"),
                                    std::string(R"({"kind": "VIEW", "name": "a", "since": "1", "successor": "b"})"), std::string(R"({"kind": "VIEW", "name": "a", "since": "1.5", "outdated": "1.2"})"),
                                    std::string(R"({"kind": "VIEW", "name": "a", "since": "1", "parts": "b"})"), std::string(R"({"kind": "VIEW", "name": "a", "since": "1", "form": 5})"), jobs + "," + jobs}) {
        CHECK(!parse_api_list(R"({"component": "X", "version": "2", "apis": [)" + wrong + "]}", again).ok());
    }
}

void versions() {
    const auto before = list("2.4", jobs + "," + stop + "," + old);
    // More is no break.
    const std::string wider = R"({"kind": "VIEW", "name": "jobs", "since": "1", "parts": ["name TEXT", "next TEXT", "runs BIGINT"]})";
    CHECK(compare_with_version_before(before, list("2.5", wider + "," + stop + "," + old + R"(,{"kind": "VIEW", "name": "new", "since": "2.5"})")).empty());
    CHECK(lines(compare_with_version_before(before, list("2.5", R"j({"kind": "VIEW", "name": "jobs", "since": "1", "parts": ["name TEXT", "runs TEXT"]},{"kind": "FUNCTION", "name": "stop", "since": "1.2", "form": "int stop(void)"})j"))) ==
          "VIEW jobs has no longer runs BIGINT\nFUNCTION stop was void stop(void), and is int stop(void)\nVIEW old is gone too early: it is outdated since 2.4\n");
    CHECK(lines(compare_with_version_before(before, list("3.9", jobs + "," + stop))) == "VIEW old is gone too early: it is outdated since 2.4\n");
    CHECK(compare_with_version_before(before, list("4.0", jobs + "," + stop)).empty());
    CHECK(lines(compare_with_version_before(before, list("9", jobs))) == "FUNCTION stop is gone, and was never outdated\n");
    CHECK(lines(compare_with_version_before(before, list("2.3", jobs + "," + stop + R"(,{"kind": "VIEW", "name": "old", "since": "2", "parts": ["a TEXT"]})"))) ==
          "X has version 2.3, which is older than 2.4\nVIEW old was released with 1, and the list says 2\n");
}

void code() {
    const std::string header = R"(#ifndef A
/* A comment; with { */
#define A_NUMBER 9U // and one more;
#define A_WORD "x"
#define API __attribute__((visibility("default")))
#if defined(__cplusplus)
extern "C" {
#endif
typedef struct a_thing a_thing_t;
typedef enum a_kind { A_ONE = 1, A_TWO = 2, /* two */ } a_kind_t;
enum a_code {
    A_OK = 0,
    A_BAD
};
typedef struct a_pair { const char *name; size_t   len; } a_pair_t;
API int a_open(const a_pair_t *with,
               a_thing_t **out);
API void a_close( a_thing_t* thing );
#if defined(__cplusplus)
}
#endif
#endif
)";
    const auto found = apis_of_c_header(header, "API");
    std::string all;
    for (const auto &one : found) {
        all += one.kind + " " + one.name + ": " + one.form;
        for (const auto &part : one.parts) all += part + "|";
        all += "\n";
    }
    if (all.empty() || all.find("a_close") == std::string::npos) std::cerr << all;
    CHECK(all == "CONSTANT A_NUMBER: 9U\nCONSTANT A_WORD: \"x\"\nTYPE a_thing_t: struct a_thing a_thing_t\nENUM a_kind_t: A_ONE=1|A_TWO=2|\nENUM a_code: A_OK=0|A_BAD|\n"
                 "TYPE a_pair_t: struct a_pair{const char *name;size_t len;}a_pair_t\nFUNCTION a_open: int a_open(const a_pair_t *with, a_thing_t **out)\nFUNCTION a_close: void a_close(a_thing_t *thing)\n");

    auto promised = list("1", R"({"kind": "ENUM", "name": "a_code", "since": "1", "parts": ["A_OK=0"]},{"kind": "VIEW", "name": "gone", "since": "1"})", R"(, "not_released": ["TYPE a_pair_t", "TYPE nothing"])");
    CHECK(lines(compare_with_code(promised, {found[4], found[5], found[7]})) ==
          "ENUM a_code has A_BAD, which is not in the list\nVIEW gone is in the list, and not in the code\nFUNCTION a_close is in the code, and not in the list\nTYPE nothing is among those not released, and not in the code\n");
}

std::string read(const char *path) {
    std::ifstream file(path, std::ios::binary);
    CHECK(file.good());
    return {std::istreambuf_iterator<char>(file), {}};
}

} // namespace

// <list> <header>: also compares them. A third argument prints the list as the code has it.
int main(int argc, char **argv) {
    reads();
    versions();
    code();
    if (argc < 3) return EXIT_SUCCESS;
    ApiList promised;
    const auto status = parse_api_list(read(argv[1]), promised);
    if (!status.ok()) std::cerr << status.message << "\n";
    CHECK(status.ok());
    const auto found = apis_of_c_header(read(argv[2]), "UGARIT_API");
    if (argc > 3) {
        promised.apis = found;
        for (auto &one : promised.apis) one.since = promised.version;
        promised.not_released.clear();
        std::cout << to_text(promised);
        return EXIT_SUCCESS;
    }
    const auto problems = compare_with_code(promised, found);
    std::cerr << lines(problems);
    return problems.empty() ? EXIT_SUCCESS : EXIT_FAILURE;
}
