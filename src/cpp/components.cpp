#include "ugarit/framework/components.hpp"

#include "ugarit/framework/json.hpp"
#include "ugarit/framework/times.hpp"
#include "ugarit/framework/zstd.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iterator>
#include <system_error>
#include <tuple>

namespace ugarit::framework {
namespace {

constexpr std::uintmax_t most_bytes = 4U * 1024U * 1024U;

Status refuse(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "The list of security problems " + std::move(message)); }

bool digit(char c) { return c >= '0' && c <= '9'; }
char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

bool same_name(std::string_view a, std::string_view b) {
    return std::equal(a.begin(), a.end(), b.begin(), b.end(), [](char x, char y) { return lower(x) == lower(y); });
}

// The next part between two dots, as a number of any length and what follows it
struct Part {
    std::string_view number, rest;
};
Part next_part(std::string_view &version) {
    const auto end = std::min(version.find('.'), version.size());
    auto part = version.substr(0, end);
    version.remove_prefix(std::min(end + 1U, version.size()));
    std::size_t digits = 0;
    while (digits < part.size() && digit(part[digits])) ++digits;
    Part out{part.substr(0, digits), part.substr(digits)};
    while (!out.number.empty() && out.number.front() == '0') out.number.remove_prefix(1U);
    return out;
}

} // namespace

std::vector<Component> framework_components() {
    return {{"Ugarit-Framwork", UGARIT_FRAMEWORK_VERSION}, {"OpenSSL", OpenSSL_version(OPENSSL_VERSION_STRING)}, {"Zstandard", zstd_version()}};
}

int compare_versions(std::string_view a, std::string_view b) {
    for (auto *version : {&a, &b}) {
        if (version->size() > 1U && lower(version->front()) == 'v' && digit((*version)[1])) version->remove_prefix(1U);
        *version = version->substr(0, version->find_first_of("+ ")); // What comes behind says how it was built.
    }
    while (!a.empty() || !b.empty()) {
        const auto x = next_part(a), y = next_part(b);
        if (x.number.size() != y.number.size()) return x.number.size() < y.number.size() ? -1 : 1;
        if (const int order = x.number.compare(y.number); order != 0) return order < 0 ? -1 : 1;
        if (x.rest == y.rest) continue;
        // 3.0.0-beta1 is before 3.0.0, and 1.1.1w behind 1.1.1.
        const bool early_x = x.rest.starts_with('-'), early_y = y.rest.starts_with('-');
        if (early_x != early_y) return early_x ? -1 : 1;
        return x.rest < y.rest ? -1 : 1;
    }
    return 0;
}

Status parse_security_list(std::string_view text, SecurityList &out) {
    out = {};
    json::Node all;
    if (text.size() > most_bytes) return refuse("has more than 4 MiB");
    if (!json::parse(text, all) || all.kind != json::Node::Kind::Object) return refuse("is not a JSON object");
    const auto *updated = all.member("updated");
    const auto day = updated != nullptr && updated->kind == json::Node::Kind::String ? times::parse_moment(updated->sval) : std::nullopt;
    if (!day) return refuse("needs the day of its last change as \"updated\"");
    out.updated = updated->sval;
    const auto *problems = all.member("problems");
    if (problems == nullptr || problems->kind != json::Node::Kind::Array) return refuse("needs an array \"problems\"");
    for (const auto &one : problems->arr) {
        const auto where = "has a mistake in problem " + std::to_string(out.problems.size() + 1U) + ": ";
        if (one.kind != json::Node::Kind::Object) return refuse(where + "it is not an object");
        auto &problem = out.problems.emplace_back();
        for (const auto &[name, place, needed] : {std::tuple{"id", &problem.id, true}, std::tuple{"component", &problem.component, true}, std::tuple{"from", &problem.from, false},
                                                  std::tuple{"fixed", &problem.fixed, false}, std::tuple{"severity", &problem.severity, false}, std::tuple{"summary", &problem.summary, false}}) {
            const auto *value = one.member(name);
            if (value != nullptr && value->kind != json::Node::Kind::Null) {
                if (value->kind != json::Node::Kind::String) return refuse(where + name + " is not a text");
                *place = value->sval;
            }
            if (needed && place->empty()) return refuse(where + name + " is missing");
        }
        for (const auto *version : {&problem.from, &problem.fixed}) {
            if (!version->empty() && std::none_of(version->begin(), version->end(), digit)) return refuse(where + "'" + *version + "' is not a version");
        }
    }
    return Status::Ok();
}

std::string_view to_text(ComponentLine::State state) {
    switch (state) {
    case ComponentLine::State::Ok: return "OK";
    case ComponentLine::State::Unchecked: return "UNCHECKED";
    case ComponentLine::State::Accepted: return "ACCEPTED";
    case ComponentLine::State::Open: break;
    }
    return "OPEN";
}

std::size_t ComponentReport::open() const {
    return static_cast<std::size_t>(std::count_if(lines.begin(), lines.end(), [](const auto &line) { return line.state == ComponentLine::State::Open; }));
}

ComponentReport ComponentCheck::run(const std::vector<Component> &components) const {
    ComponentReport out;
    const auto unchecked = [&] {
        for (const auto &component : components) out.lines.push_back({component, ComponentLine::State::Unchecked, std::nullopt});
        return out;
    };
    if (file_.empty()) return unchecked();
    const std::lock_guard lock(mu_);
    std::error_code problem;
    const std::filesystem::path path(std::u8string(file_.begin(), file_.end()));
    const auto changed = std::filesystem::last_write_time(path, problem);
    const auto size = problem ? 0U : std::filesystem::file_size(path, problem);
    if (problem) {
        read_ = false;
        out.trouble = "The list of security problems cannot be read: " + file_;
        return unchecked();
    }
    if (!read_ || changed != changed_ || size != size_) {
        std::string text;
        if (size <= most_bytes) {
            std::ifstream file(path, std::ios::binary);
            text.assign(std::istreambuf_iterator<char>(file), {});
            if (!file.good() && !file.eof()) {
                out.trouble = "The list of security problems cannot be read: " + file_;
                return unchecked();
            }
        } else {
            text.assign(static_cast<std::size_t>(most_bytes) + 1U, ' ');
        }
        status_ = parse_security_list(text, list_);
        changed_ = changed;
        size_ = size;
        read_ = true;
    }
    if (!status_.ok()) {
        out.trouble = status_.message;
        return unchecked();
    }
    out.updated = list_.updated;
    constexpr std::int64_t day = std::int64_t{86'400} * 1'000'000;
    const auto age = (times::now().micros - times::parse_moment(list_.updated)->micros) / day;
    if (age > most_days) out.trouble = "The list of security problems is " + std::to_string(age) + " days old";
    for (const auto &component : components) {
        const auto before = out.lines.size();
        for (const auto &one : list_.problems) {
            if (!same_name(one.component, component.name) || (!one.from.empty() && compare_versions(component.version, one.from) < 0) ||
                (!one.fixed.empty() && compare_versions(component.version, one.fixed) >= 0)) continue;
            const bool known = std::any_of(accepted_.begin(), accepted_.end(), [&](const auto &id) { return same_name(id, one.id); });
            out.lines.push_back({component, known ? ComponentLine::State::Accepted : ComponentLine::State::Open, one});
        }
        if (out.lines.size() == before) out.lines.push_back({component, ComponentLine::State::Ok, std::nullopt});
    }
    return out;
}

} // namespace ugarit::framework
