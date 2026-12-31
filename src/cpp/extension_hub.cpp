#include "ugarit/framework/extension_hub.hpp"

#include "ugarit/framework/filesystem.hpp"
#include "ugarit/framework/json.hpp"
#include "ugarit/framework/text.hpp"
#include "ugarit/framework/text_search.hpp"

#include <openssl/sha.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <set>

namespace ugarit::framework::extensions {
namespace {

constexpr std::string_view index_name = "index.json";
constexpr std::size_t max_file = 16U * 1024U * 1024U;

Status refuse(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(message)); }

std::string below(const std::string &folder, std::string_view name) { return folder + "/" + std::string(name); }

Status read(const std::string &path, std::string &out) {
    std::error_code error;
    const auto size = std::filesystem::file_size(path_of(path), error);
    if (error) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "Cannot read " + path);
    if (size > max_file) return refuse(path + " is larger than 16 MiB");
    std::ifstream file(path_of(path), std::ios::binary);
    out.assign(std::istreambuf_iterator<char>(file), {});
    return file && out.size() == size ? Status::Ok() : Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Cannot read " + path);
}

bool is_there(const std::string &path) {
    std::error_code error;
    return std::filesystem::exists(path_of(path), error);
}

// A signature is a line of base64 beside the file.
Status read_signature(const std::string &path, std::string &out) {
    out.clear();
    if (!is_there(path + ".sig")) return Status::Ok();
    const auto status = read(path + ".sig", out);
    out.erase(std::ranges::find_if(out, [](char c) { return c == '\n' || c == '\r'; }), out.end());
    return status;
}

std::string hash_of(std::string_view text) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(text.data()), text.size(), hash);
    return text::to_hex({reinterpret_cast<const char *>(hash), sizeof(hash)});
}

// The parser of extensions may keep a mark at the start of the file. The server sees the text without it.
std::string_view without_mark(std::string_view text) { return text.starts_with("\xEF\xBB\xBF") ? text.substr(3U) : text; }

std::string small(std::string_view text) {
    std::string out(text);
    for (auto &c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return out;
}

// No way out of the folder
bool safe_path(std::string_view path) {
    if (path.empty() || path.front() == '/' || path.find_first_of("\\:") != std::string_view::npos || path.find('\0') != std::string_view::npos) return false;
    for (std::size_t at = 0; at <= path.size();) {
        const auto end = std::min(path.find('/', at), path.size());
        const auto part = path.substr(at, end - at);
        if (part.empty() || part == "." || part == "..") return false;
        at = end + 1U;
    }
    return true;
}

bool text_of(const json::Node &from, std::string_view name, std::string &out) {
    const auto *one = from.member(name);
    if (one == nullptr) return true;
    if (one->kind != json::Node::Kind::String) return false;
    out = one->sval;
    return true;
}

bool list_of(const json::Node &from, std::string_view name, std::vector<std::string> &out) {
    const auto *all = from.member(name);
    if (all == nullptr) return true;
    if (all->kind != json::Node::Kind::Array) return false;
    for (const auto &one : all->arr) {
        if (one.kind != json::Node::Kind::String) return false;
        out.push_back(one.sval);
    }
    return true;
}

// What about.json and index.json have in common
Status read_about(const json::Node &from, HubEntry &out) {
    const bool good = from.kind == json::Node::Kind::Object && text_of(from, "category", out.category) && text_of(from, "level", out.level) && text_of(from, "side", out.side) &&
                      text_of(from, "owner", out.owner) && text_of(from, "license", out.license) && list_of(from, "keywords", out.keywords) && list_of(from, "similar", out.similar);
    if (!good) return refuse("Expected an object with the texts category, level, side, owner and license, and the lists keywords and similar");
    if (out.level != "A" && out.level != "B" && out.level != "C") return refuse("The level is A, B or C");
    if (out.side != "on-stack" && out.side != "side-by-side") return refuse("The side is on-stack or side-by-side");
    if (out.category.empty() || out.owner.empty() || out.license.empty()) return refuse("category, owner and license are needed");
    return Status::Ok();
}

std::string list_text(const std::vector<std::string> &all) {
    std::string out = "[";
    for (const auto &one : all) out += (out.size() == 1U ? "" : ", ") + json::quote(one);
    return out + "]";
}

} // namespace

Status Hub::make_index(const std::string &folder, std::string &index) {
    std::vector<HubEntry> entries;
    std::error_code error;
    std::vector<std::string> names;
    for (std::filesystem::directory_iterator at(path_of(folder), error), end; !error && at != end; at.increment(error)) {
        if (!at->is_directory(error)) continue;
        const auto name = at->path().filename().u8string();
        names.emplace_back(name.begin(), name.end());
    }
    if (error) return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Cannot read the folder " + folder);
    std::ranges::sort(names);
    for (const auto &name : names) {
        if (!is_there(below(folder, name + "/about.json"))) continue;
        const auto at = [&](Status status) {
            status.message = name + ": " + status.message;
            return status;
        };
        auto &entry = entries.emplace_back();
        entry.file = name + "/" + name + ".sql";
        std::string about, file;
        auto status = read(below(folder, name + "/about.json"), about);
        if (status.ok()) status = read(below(folder, entry.file), file);
        if (!status.ok()) return at(status);
        json::Node node;
        if (!json::parse(without_mark(about), node)) return refuse(name + ": about.json is no JSON");
        status = read_about(node, entry);
        Extension extension;
        if (status.ok()) status = parse(file, extension);
        if (status.ok() && extension.name != name) status = refuse("The file has the extension " + extension.name);
        if (status.ok() && extension.summary.empty()) status = refuse("The extension has no summary");
        if (!status.ok()) return at(status);
        entry.name = extension.name;
        entry.version = extension.version;
        entry.summary = extension.summary;
        entry.needs = extension.needs;
        entry.sha256 = hash_of(file);
    }
    if (entries.empty()) return refuse("The folder " + folder + " has no extension. Each has a folder with <name>.sql and about.json");
    index = "{\"format\": 1, \"extensions\": [";
    const char *next = "\n  ";
    for (const auto &one : entries) {
        std::string needs = "[";
        for (const auto &need : one.needs) {
            needs += (needs.size() == 1U ? "" : ", ") + std::string("{\"name\": ") + json::quote(need.name) + (need.from.empty() ? "" : ", \"from\": " + json::quote(need.from)) +
                     (need.below.empty() ? "" : ", \"below\": " + json::quote(need.below)) + "}";
        }
        index += next;
        index += "{\"name\": " + json::quote(one.name) + ", \"version\": " + json::quote(one.version) + ", \"summary\": " + json::quote(one.summary) + ",\n   \"category\": " + json::quote(one.category) +
                 ", \"level\": " + json::quote(one.level) + ", \"side\": " + json::quote(one.side) + ", \"owner\": " + json::quote(one.owner) + ", \"license\": " + json::quote(one.license) +
                 ",\n   \"keywords\": " + list_text(one.keywords) + ", \"similar\": " + list_text(one.similar) + ",\n   \"needs\": " + needs + "],\n   \"file\": " + json::quote(one.file) +
                 ", \"sha256\": " + json::quote(one.sha256) + "}";
        next = ",\n  ";
    }
    index += "\n]}\n";
    return Status::Ok();
}

Status Hub::open(const std::string &folder, std::string_view public_pems, Hub &out) {
    Hub hub;
    hub.folder_ = folder;
    const auto path = below(folder, index_name);
    std::string index, signature;
    auto status = read(path, index);
    if (!status.ok()) return Status::Error(status.code, StatusDetail::NONE, "There is no hub in " + folder + ": " + status.message);
    if (!public_pems.empty()) {
        status = read_signature(path, signature);
        if (status.ok() && signature.empty()) status = refuse("The index of the hub has no signature");
        if (status.ok()) status = verify(public_pems, index, signature, hub.signer_);
        if (!status.ok()) return status;
    }
    json::Node node;
    const auto wrong = [&](const std::string &what) { return refuse(path + ": " + what); };
    if (!json::parse(index, node)) return wrong("this is no JSON");
    const auto *format = node.member("format");
    const auto *all = node.member("extensions");
    if (format == nullptr || format->kind != json::Node::Kind::Int || all == nullptr || all->kind != json::Node::Kind::Array) return wrong("this is no index of a hub");
    if (format->ival != 1) return wrong("the index has the format " + std::to_string(format->ival) + ", which this version does not know");
    for (const auto &one : all->arr) {
        auto &entry = hub.entries_.emplace_back();
        const bool good = one.kind == json::Node::Kind::Object && text_of(one, "name", entry.name) && text_of(one, "version", entry.version) && text_of(one, "summary", entry.summary) &&
                          text_of(one, "file", entry.file) && text_of(one, "sha256", entry.sha256);
        if (!good || !valid_name(entry.name) || !valid_version(entry.version) || !safe_path(entry.file) || entry.sha256.size() != 64U) return wrong("the entry " + entry.name + " is wrong");
        status = read_about(one, entry);
        if (!status.ok()) return wrong(entry.name + ": " + status.message);
        if (const auto *needs = one.member("needs"); needs != nullptr) {
            for (const auto &need : needs->arr) {
                auto &to = entry.needs.emplace_back();
                if (!text_of(need, "name", to.name) || !text_of(need, "from", to.from) || !text_of(need, "below", to.below) || to.name.empty() ||
                    (!to.from.empty() && !valid_version(to.from)) || (!to.below.empty() && !valid_version(to.below))) return wrong("the needs of " + entry.name + " are wrong");
            }
        }
    }
    std::ranges::sort(hub.entries_, {}, &HubEntry::name);
    if (std::ranges::adjacent_find(hub.entries_, {}, &HubEntry::name) != hub.entries_.end()) return wrong("an extension is there twice");
    out = std::move(hub);
    return Status::Ok();
}

const HubEntry *Hub::find(std::string_view name) const {
    const auto place = std::ranges::lower_bound(entries_, name, {}, &HubEntry::name);
    return place != entries_.end() && place->name == name ? &*place : nullptr;
}

std::vector<const HubEntry *> Hub::search(std::string_view words) const {
    std::vector<std::string> wanted;
    text_search::split(words, text_search::Language::English, [&](std::string &&word, std::uint32_t) { wanted.push_back(std::move(word)); });
    std::vector<std::pair<int, const HubEntry *>> found;
    for (const auto &entry : entries_) {
        std::map<std::string, int> known;
        const auto learn = [&](std::string text, int points) {
            std::ranges::replace(text, '_', ' ');
            text_search::split(text, text_search::Language::English, [&](std::string &&word, std::uint32_t) {
                auto &best = known[std::move(word)];
                best = std::max(best, points);
            });
        };
        learn(entry.name, 8);
        for (const auto &one : entry.keywords) learn(one, 4);
        for (const auto &one : entry.similar) learn(one, 4);
        learn(entry.category, 2);
        learn(entry.summary, 1);
        int points = 0;
        bool all = true;
        for (const auto &word : wanted) {
            int best = 0;
            for (const auto &[one, worth] : known) if (one.starts_with(word)) best = std::max(best, 2 * worth + (one == word ? 1 : 0));
            all = all && best != 0;
            points += best;
        }
        if (all) found.emplace_back(-points, &entry);
    }
    std::ranges::stable_sort(found, {}, [](const auto &one) { return one.first; });
    std::vector<const HubEntry *> out;
    for (const auto &one : found) out.push_back(one.second);
    return out;
}

Status Hub::plan(std::string_view name, const Installed &installed, const std::vector<Component> &parts, std::vector<HubStep> &out) const {
    out.clear();
    Present present;
    for (const auto &part : parts) present.add(part.name, part.version);
    for (const auto &[one, version] : installed) present.add(one, version);
    std::set<std::string> open, done;
    const std::function<Status(const HubEntry &)> visit = [&](const HubEntry &entry) -> Status {
        if (done.contains(entry.name)) return Status::Ok();
        if (!open.insert(entry.name).second) return refuse("The extension " + entry.name + " needs itself through others");
        const auto there = installed.find(entry.name);
        const bool newer = there == installed.end() || compare_versions(there->second, entry.version) < 0;
        if (newer) {
            for (const auto &need : entry.needs) {
                if (present.trouble({need}).empty()) continue;
                const auto *other = find(small(need.name));
                if (other == nullptr) return refuse("The extension " + entry.name + " " + present.trouble({need}) + ", and the hub does not have it");
                const auto status = visit(*other);
                if (!status.ok()) return status;
            }
            if (const auto trouble = present.trouble(entry.needs); !trouble.empty()) return refuse("The extension " + entry.name + " " + trouble);
            out.push_back({&entry, there != installed.end()});
            present.add(entry.name, entry.version);
        }
        open.erase(entry.name);
        done.insert(entry.name);
        return Status::Ok();
    };
    const auto *entry = find(name);
    if (entry == nullptr) return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "The hub has no extension " + std::string(name));
    auto status = visit(*entry);
    if (!status.ok()) out.clear();
    return status;
}

Status Hub::load(const HubEntry &entry, std::string &file, std::string &signature) const {
    const auto path = below(folder_, entry.file);
    std::string text;
    auto status = read(path, text);
    if (!status.ok()) return status;
    if (hash_of(text) != entry.sha256) return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, path + " is not the file that the index names");
    Extension extension;
    status = parse(text, extension);
    if (status.ok() && (extension.name != entry.name || extension.version != entry.version)) status = refuse(path + " has another extension or version than the index");
    if (status.ok()) status = read_signature(path, signature);
    if (status.ok()) file = without_mark(text);
    return status;
}

} // namespace ugarit::framework::extensions
