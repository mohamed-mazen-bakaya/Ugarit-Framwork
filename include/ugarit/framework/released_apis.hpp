#pragma once

// The released APIs of a program: what extensions and other programs may rely on, and what a new version may do to it.
//
// The list is a JSON file beside the source, so that it changes together with the code:
//   {"component": "UgaritDB", "version": "1", "apis": [
//     {"kind": "VIEW", "name": "information_schema.jobs", "since": "1", "parts": ["job_name TEXT", "schedule TEXT"]},
//     {"kind": "FUNCTION", "name": "ugarit_client_close", "since": "1", "form": "void ugarit_client_close(ugarit_client_t *client)"},
//     {"kind": "VIEW", "name": "old", "since": "1", "outdated": "2", "successor": "new", "parts": ["a TEXT"]}],
//    "not_released": ["TYPE ugarit_internal"]}
// form has to stay as it is, and parts can only get more. Something outdated stays for the whole next main version: what is
// outdated since 2.4 can go with 4.0.

#include "ugarit/framework/status.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework {

struct ReleasedApi {
    std::string kind, name, since, outdated, successor, form;
    std::vector<std::string> parts;
};

struct ApiList {
    std::string component, version;
    std::vector<ReleasedApi> apis;
    std::vector<std::string> not_released; // "<kind> <name>" of what others can see, but should not use
};

// Of at most 4 MiB
[[nodiscard]] Status parse_api_list(std::string_view text, ApiList &out);
[[nodiscard]] std::string to_text(const ApiList &list);

struct ApiProblem {
    std::string api, text; // "VIEW information_schema.jobs", "has no longer schedule TEXT"
};

// What the code does not keep of the list, and what it has that the list does not mention
[[nodiscard]] std::vector<ApiProblem> compare_with_code(const ApiList &list, const std::vector<ReleasedApi> &code);

// What breaks for those who used the version before
[[nodiscard]] std::vector<ApiProblem> compare_with_version_before(const ApiList &before, const ApiList &now);

// The functions, types, enumerations and constants of a C header. functions_begin_with is the macro before each released function.
// Fields of a struct are its form, because a new one changes its size.
[[nodiscard]] std::vector<ReleasedApi> apis_of_c_header(std::string_view header, std::string_view functions_begin_with);

} // namespace ugarit::framework
