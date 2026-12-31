#include "ugarit/framework/released_apis.hpp"

#include "ugarit/framework/components.hpp"
#include "ugarit/framework/json.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <set>
#include <tuple>

namespace ugarit::framework {
namespace {

constexpr std::size_t most_bytes = 4U * 1024U * 1024U;

Status refuse(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The list of released APIs " + std::move(message)); }

bool digit(char c) { return c >= '0' && c <= '9'; }
bool of_name(char c) { return digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
bool space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

bool version(std::string_view text) {
    return !text.empty() && digit(text.front()) && digit(text.back()) && text.find("..") == std::string_view::npos && std::ranges::all_of(text, [](char c) { return digit(c) || c == '.'; });
}

std::string label(const ReleasedApi &api) { return api.kind + " " + api.name; }

bool read_text(const json::Node &from, const char *name, std::string &out) {
    const auto *value = from.member(name);
    if (value == nullptr) return true;
    out = value->sval;
    return value->kind == json::Node::Kind::String && !out.empty();
}

bool read_texts(const json::Node &from, const char *name, std::vector<std::string> &out) {
    const auto *value = from.member(name);
    if (value == nullptr) return true;
    if (value->kind != json::Node::Kind::Array) return false;
    for (const auto &one : value->arr) {
        if (one.kind != json::Node::Kind::String || one.sval.empty()) return false;
        out.push_back(one.sval);
    }
    return true;
}

// The first version in which something outdated can be missing has a main number that is higher by two.
bool may_go(const std::string &outdated, std::string_view now) {
    if (outdated.empty()) return false;
    std::uint64_t main = 0;
    for (const char c : std::string_view(outdated).substr(0, outdated.find('.'))) {
        if (main > UINT64_MAX / 10U - 1U) return false;
        main = main * 10U + static_cast<std::uint64_t>(c - '0');
    }
    return compare_versions(now, std::to_string(main + 2U)) >= 0;
}

void compare_one(const ReleasedApi &promised, const ReleasedApi &there, std::vector<ApiProblem> &out) {
    if (promised.form != there.form) out.push_back({label(promised), "was " + (promised.form.empty() ? "without a form" : promised.form) + ", and is " + (there.form.empty() ? "without a form" : there.form)});
    for (const auto &part : promised.parts) {
        if (std::ranges::find(there.parts, part) == there.parts.end()) out.push_back({label(promised), "has no longer " + part});
    }
}

std::map<std::string, const ReleasedApi *> by_label(const std::vector<ReleasedApi> &all) {
    std::map<std::string, const ReleasedApi *> out;
    for (const auto &api : all) out.emplace(label(api), &api);
    return out;
}

// One space between two words and none elsewhere, except behind a comma and before a star
std::string tidy(std::string_view text) {
    std::string out;
    bool gap = false;
    for (const char c : text) {
        if (space(c)) {
            gap = true;
            continue;
        }
        if (!out.empty() && (out.back() == ',' || ((gap || c == '*') && of_name(out.back()) && (of_name(c) || c == '*')))) out += ' ';
        out += c;
        gap = false;
    }
    return out;
}

std::string_view trimmed(std::string_view text) {
    while (!text.empty() && space(text.front())) text.remove_prefix(1U);
    while (!text.empty() && space(text.back())) text.remove_suffix(1U);
    return text;
}

std::string_view last_name(std::string_view text) {
    text = trimmed(text);
    auto begin = text.size();
    while (begin > 0U && of_name(text[begin - 1U])) --begin;
    return text.substr(begin);
}

bool take(std::string_view &text, std::string_view word) {
    const auto rest = trimmed(text);
    if (!rest.starts_with(word) || (rest.size() > word.size() && of_name(rest[word.size()]))) return false;
    text = trimmed(rest.substr(word.size()));
    return true;
}

std::string without_comments(std::string_view text) {
    std::string out;
    for (std::size_t at = 0; at < text.size();) {
        const auto rest = text.substr(at);
        if (rest.starts_with("/*")) {
            const auto end = rest.find("*/", 2U);
            out += ' ';
            at = end == std::string_view::npos ? text.size() : at + end + 2U;
        } else if (rest.starts_with("//")) {
            at += std::min(rest.find('\n'), rest.size());
        } else {
            out += text[at++];
        }
    }
    return out;
}

} // namespace

Status parse_api_list(std::string_view text, ApiList &out) {
    out = {};
    json::Node all;
    if (text.size() > most_bytes) return refuse("has more than 4 MiB");
    if (!json::parse(text, all) || all.kind != json::Node::Kind::Object) return refuse("is not a JSON object");
    if (!read_text(all, "component", out.component) || out.component.empty()) return refuse("needs the name of its \"component\"");
    if (!read_text(all, "version", out.version) || !version(out.version)) return refuse("needs a \"version\" such as 1.4.0");
    if (!read_texts(all, "not_released", out.not_released)) return refuse("needs texts in \"not_released\"");
    const auto *apis = all.member("apis");
    if (apis == nullptr || apis->kind != json::Node::Kind::Array) return refuse("needs an array \"apis\"");
    std::set<std::string> seen(out.not_released.begin(), out.not_released.end());
    for (const auto &one : apis->arr) {
        const auto where = "has a mistake in API " + std::to_string(out.apis.size() + 1U) + ": ";
        if (one.kind != json::Node::Kind::Object) return refuse(where + "it is not an object");
        auto &api = out.apis.emplace_back();
        for (const auto &[name, place] : {std::tuple{"kind", &api.kind}, std::tuple{"name", &api.name}, std::tuple{"since", &api.since}, std::tuple{"outdated", &api.outdated},
                                          std::tuple{"successor", &api.successor}, std::tuple{"form", &api.form}}) {
            if (!read_text(one, name, *place)) return refuse(where + name + " is not a text, or empty");
        }
        if (api.kind.empty() || api.name.empty()) return refuse(where + "it needs a kind and a name");
        if (!read_texts(one, "parts", api.parts)) return refuse(where + "parts are texts");
        if (!version(api.since) || (!api.outdated.empty() && !version(api.outdated))) return refuse(where + "since and outdated are versions such as 1.4.0");
        if (!api.outdated.empty() && compare_versions(api.outdated, api.since) < 0) return refuse(where + "it is outdated before it was released");
        if (compare_versions(api.since, out.version) > 0) return refuse(where + "it is newer than the version of the list");
        if (!api.successor.empty() && api.outdated.empty()) return refuse(where + "only something outdated has a successor");
        if (!seen.insert(label(api)).second) return refuse(where + label(api) + " is there twice");
    }
    return Status::Ok();
}

std::string to_text(const ApiList &list) {
    const auto texts = [](const std::vector<std::string> &all, std::string_view between) {
        std::string out;
        for (const auto &one : all) out += (out.empty() ? "" : std::string(between)) + json::quote(one);
        return out;
    };
    std::string out = "{\"component\": " + json::quote(list.component) + ", \"version\": " + json::quote(list.version) + ", \"apis\": [";
    const char *next = "\n  ";
    for (const auto &api : list.apis) {
        out += next + std::string("{\"kind\": ") + json::quote(api.kind) + ", \"name\": " + json::quote(api.name) + ", \"since\": " + json::quote(api.since);
        for (const auto &[name, value] : {std::tuple{"outdated", &api.outdated}, std::tuple{"successor", &api.successor}, std::tuple{"form", &api.form}}) {
            if (!value->empty()) out += ", \"" + std::string(name) + "\": " + json::quote(*value);
        }
        if (!api.parts.empty()) out += ", \"parts\": [" + texts(api.parts, ", ") + "]";
        out += "}";
        next = ",\n  ";
    }
    out += "\n]";
    if (!list.not_released.empty()) out += ", \"not_released\": [\n  " + texts(list.not_released, ",\n  ") + "\n]";
    return out + "}\n";
}

std::vector<ApiProblem> compare_with_code(const ApiList &list, const std::vector<ReleasedApi> &code) {
    std::vector<ApiProblem> out;
    const auto promised = by_label(list.apis), there = by_label(code);
    for (const auto &api : list.apis) {
        const auto found = there.find(label(api));
        if (found == there.end()) {
            out.push_back({label(api), "is in the list, and not in the code"});
            continue;
        }
        compare_one(api, *found->second, out);
        for (const auto &part : found->second->parts) {
            if (std::ranges::find(api.parts, part) == api.parts.end()) out.push_back({label(api), "has " + part + ", which is not in the list"});
        }
    }
    for (const auto &api : code) {
        if (!promised.contains(label(api)) && std::ranges::find(list.not_released, label(api)) == list.not_released.end()) out.push_back({label(api), "is in the code, and not in the list"});
    }
    for (const auto &name : list.not_released) {
        if (!there.contains(name)) out.push_back({name, "is among those not released, and not in the code"});
    }
    return out;
}

std::vector<ApiProblem> compare_with_version_before(const ApiList &before, const ApiList &now) {
    std::vector<ApiProblem> out;
    if (compare_versions(now.version, before.version) < 0) out.push_back({now.component, "has version " + now.version + ", which is older than " + before.version});
    const auto there = by_label(now.apis);
    for (const auto &api : before.apis) {
        const auto found = there.find(label(api));
        if (found == there.end()) {
            if (!may_go(api.outdated, now.version)) out.push_back({label(api), api.outdated.empty() ? "is gone, and was never outdated" : "is gone too early: it is outdated since " + api.outdated});
            continue;
        }
        compare_one(api, *found->second, out);
        if (compare_versions(api.since, found->second->since) != 0) out.push_back({label(api), "was released with " + api.since + ", and the list says " + found->second->since});
    }
    return out;
}

std::vector<ReleasedApi> apis_of_c_header(std::string_view header, std::string_view functions_begin_with) {
    std::vector<ReleasedApi> out;
    std::string code;
    const auto clean = without_comments(header);
    // Lines for the preprocessor, of which only constants count
    for (std::size_t at = 0; at < clean.size();) {
        const auto end = std::min(clean.find('\n', at), clean.size());
        auto line = trimmed(std::string_view(clean).substr(at, end - at));
        at = end + 1U;
        if (!line.starts_with('#')) {
            code += std::string(line) + '\n';
            continue;
        }
        line.remove_prefix(1U);
        if (!take(line, "define")) continue;
        const auto size = static_cast<std::size_t>(std::ranges::find_if_not(line, of_name) - line.begin());
        const auto value = trimmed(line.substr(size));
        if (!value.empty() && (digit(value.front()) || value.front() == '"')) out.push_back({"CONSTANT", std::string(line.substr(0, size)), {}, {}, {}, tidy(value), {}});
    }
    int depth = 0;
    std::size_t begin = 0;
    for (std::size_t i = 0; i < code.size(); ++i) {
        // extern "C" { and its end are no declarations.
        if (depth == 0 && code[i] == '{' && trimmed(std::string_view(code).substr(begin, i - begin)) == "extern \"C\"") {
            begin = i + 1U;
            continue;
        }
        if (depth == 0 && code[i] == '}') {
            begin = i + 1U;
            continue;
        }
        depth += code[i] == '{' ? 1 : code[i] == '}' ? -1 : 0;
        if (depth != 0 || code[i] != ';') continue;
        auto one = trimmed(std::string_view(code).substr(begin, i - begin));
        begin = i + 1U;
        if (take(one, functions_begin_with)) {
            out.push_back({"FUNCTION", std::string(last_name(one.substr(0, one.find('(')))), {}, {}, {}, tidy(one), {}});
            continue;
        }
        const bool alias = take(one, "typedef");
        const auto open = one.find('{'), close = one.rfind('}');
        if (auto rest = one; take(rest, "enum") && open != std::string_view::npos) {
            ReleasedApi api{"ENUM", std::string(alias ? last_name(one) : last_name(one.substr(0, open))), {}, {}, {}, {}, {}};
            auto items = one.substr(open + 1U, close - open - 1U);
            while (!items.empty()) {
                const auto item = tidy(items.substr(0, items.find(',')));
                items.remove_prefix(std::min(items.find(','), items.size() - 1U) + 1U);
                if (!item.empty()) api.parts.push_back(item);
            }
            out.push_back(std::move(api));
        } else if (alias) {
            out.push_back({"TYPE", std::string(last_name(one)), {}, {}, {}, tidy(one), {}});
        }
    }
    return out;
}

} // namespace ugarit::framework
