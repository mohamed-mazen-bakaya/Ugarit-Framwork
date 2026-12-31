#include "ugarit/framework/extensions.hpp"

#include "ugarit/framework/text.hpp"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <algorithm>
#include <climits>
#include <memory>
#include <set>

namespace ugarit::framework::extensions {
namespace {

Status refuse(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, std::move(message)); }

std::string small(std::string_view text) {
    std::string out(text);
    for (auto &c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return out;
}

std::string_view trimmed(std::string_view text) {
    constexpr std::string_view space = " \t\r";
    const auto first = text.find_first_not_of(space);
    return first == std::string_view::npos ? std::string_view{} : text.substr(first, text.find_last_not_of(space) - first + 1U);
}

std::string_view take_word(std::string_view &rest) {
    rest = trimmed(rest);
    const auto word = rest.substr(0U, rest.find_first_of(" \t"));
    rest = trimmed(rest.substr(word.size()));
    return word;
}

struct Free {
    void operator()(EVP_PKEY *key) const { EVP_PKEY_free(key); }
    void operator()(EVP_PKEY_CTX *context) const { EVP_PKEY_CTX_free(context); }
    void operator()(EVP_MD_CTX *context) const { EVP_MD_CTX_free(context); }
    void operator()(BIO *bio) const { BIO_free(bio); }
};
template <typename T> using Owned = std::unique_ptr<T, Free>;

Owned<BIO> reader(std::string_view text) { return Owned<BIO>(text.size() > INT_MAX ? nullptr : BIO_new_mem_buf(text.data(), static_cast<int>(text.size()))); }

std::string content(BIO *bio) {
    char *data = nullptr;
    const auto size = BIO_get_mem_data(bio, &data);
    return size > 0 ? std::string(data, static_cast<std::size_t>(size)) : std::string();
}

const unsigned char *bytes(std::string_view text) { return reinterpret_cast<const unsigned char *>(text.data()); }

std::string fingerprint(EVP_PKEY *key) {
    unsigned char *der = nullptr;
    const int size = i2d_PUBKEY(key, &der);
    if (size <= 0) return {};
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(der, static_cast<std::size_t>(size), hash);
    OPENSSL_free(der);
    return text::to_hex({reinterpret_cast<const char *>(hash), sizeof(hash)}).substr(0U, 16U);
}

} // namespace

std::string to_text(const Need &need) { return need.name + (need.from.empty() ? "" : " " + need.from) + (need.below.empty() ? "" : " below " + need.below); }

bool valid_name(std::string_view name) {
    return !name.empty() && name.size() <= 63U && name[0] >= 'a' && name[0] <= 'z' &&
           std::ranges::all_of(name, [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'; });
}

bool valid_version(std::string_view version) {
    if (version.empty() || version.size() > 40U || version.front() == '.' || version.back() == '.' || version.find("..") != std::string_view::npos) return false;
    return std::ranges::all_of(version, [](char c) { return (c >= '0' && c <= '9') || c == '.'; });
}

Status parse(std::string_view file, Extension &out) {
    Extension read;
    if (file.starts_with("\xEF\xBB\xBF")) file.remove_prefix(3U);
    if (!text::valid_utf8(file) || file.find('\0') != std::string_view::npos) return refuse("The file of an extension is a text in UTF-8");
    std::size_t number = 0;
    std::set<std::string> needed;
    std::set<std::pair<std::string, std::string>> steps;
    for (std::size_t at = 0; at < file.size();) {
        const auto end = std::min(file.find('\n', at), file.size() - 1U) + 1U;
        const auto line = file.substr(at, end - at);
        at = end;
        ++number;
        const auto wrong = [&](std::string_view what) { return refuse("Line " + std::to_string(number) + " of the extension: " + std::string(what)); };
        if (!line.starts_with("--@")) {
            if (!read.scripts.empty()) read.scripts.back().text += line;
            else if (const auto rest = trimmed(line.substr(0U, line.find('\n'))); !rest.empty() && !rest.starts_with("--")) return wrong("--@ install must come before the first statement");
            continue;
        }
        auto rest = trimmed(line.substr(3U, line.find('\n') == std::string_view::npos ? std::string_view::npos : line.find('\n') - 3U));
        const auto word = take_word(rest);
        if (read.name.empty() != (word == "extension")) return wrong(read.name.empty() ? "--@ extension <name> <version> comes first" : "A file has one extension");
        if (word == "extension") {
            read.name = take_word(rest);
            read.version = take_word(rest);
            if (!valid_name(read.name)) return wrong("The name of an extension has small letters, digits and _, and begins with a letter");
            if (!valid_version(read.version) || !rest.empty()) return wrong("After the name comes a version such as 1.0.0");
        } else if (word == "summary" && read.scripts.empty()) {
            read.summary += (read.summary.empty() ? "" : " ") + std::string(rest);
        } else if (word == "needs" && read.scripts.empty()) {
            Need need{std::string(take_word(rest)), {}, {}};
            if (!rest.empty() && !rest.starts_with("below")) need.from = take_word(rest);
            if (rest.starts_with("below")) {
                (void)take_word(rest);
                need.below = take_word(rest);
                if (!valid_version(need.below)) return wrong("After below comes a version");
            }
            if (!rest.empty() || !valid_name(small(need.name)) || (!need.from.empty() && !valid_version(need.from))) return wrong("--@ needs <name> [<version>] [below <version>]");
            if (small(need.name) == read.name || !needed.insert(small(need.name)).second) return wrong("Each need has another name, and not that of the extension");
            read.needs.push_back(std::move(need));
        } else if (word == "install" && read.scripts.empty() && rest.empty()) {
            read.scripts.push_back({{}, read.version, {}, number + 1U});
        } else if (word == "upgrade" && !read.scripts.empty()) {
            Script script{std::string(take_word(rest)), {}, {}, number + 1U};
            const bool to = take_word(rest) == "to";
            script.to = take_word(rest);
            if (!to || !rest.empty() || !valid_version(script.from) || !valid_version(script.to)) return wrong("--@ upgrade <version> to <version>");
            if (compare_versions(script.from, script.to) >= 0 || compare_versions(script.to, read.version) > 0) return wrong("An upgrade leads to a higher version, and not beyond that of the file");
            if (!steps.emplace(script.from, script.to).second) return wrong("There is another upgrade between the same versions");
            read.scripts.push_back(std::move(script));
        } else {
            return wrong("Expected --@ summary, needs, install or upgrade, in this order");
        }
    }
    if (read.name.empty()) return refuse("The file has no line --@ extension <name> <version>");
    if (read.scripts.empty()) return refuse("The extension " + read.name + " has no line --@ install");
    out = std::move(read);
    return Status::Ok();
}

Status upgrade_path(const Extension &extension, std::string_view installed, std::vector<const Script *> &out) {
    out.clear();
    const auto order = compare_versions(installed, extension.version);
    if (order == 0) return Status::Ok();
    if (order > 0) return refuse("The extension " + extension.name + " has version " + std::string(installed) + ", and the file only " + extension.version);
    // Each round has the versions that one more script leads to.
    std::vector<std::vector<const Script *>> ways{{}};
    std::vector<std::string> seen{std::string(installed)};
    for (std::size_t i = 0; i < ways.size(); ++i) {
        const auto here = ways[i].empty() ? std::string(installed) : ways[i].back()->to;
        for (const auto &script : extension.scripts) {
            if (script.from.empty() || compare_versions(script.from, here) != 0) continue;
            if (std::ranges::any_of(seen, [&](const auto &version) { return compare_versions(version, script.to) == 0; })) continue;
            auto way = ways[i];
            way.push_back(&script);
            if (compare_versions(script.to, extension.version) == 0) {
                out = std::move(way);
                return Status::Ok();
            }
            seen.push_back(script.to);
            ways.push_back(std::move(way));
        }
    }
    return refuse("The file has no way to upgrade " + extension.name + " from " + std::string(installed) + " to " + extension.version);
}

void Present::add(std::string_view name, std::string version) { versions_[small(name)] = std::move(version); }

std::string Present::trouble(const std::vector<Need> &needs) const {
    for (const auto &need : needs) {
        const auto found = versions_.find(small(need.name));
        if (found == versions_.end()) return "needs " + to_text(need) + ", which is not there";
        const bool good = (need.from.empty() || compare_versions(found->second, need.from) >= 0) && (need.below.empty() || compare_versions(found->second, need.below) < 0);
        if (!good) return "needs " + to_text(need) + ", but " + found->second + " is there";
    }
    return {};
}

Status create_keys(KeyPair &out) {
    const Owned<EVP_PKEY_CTX> context(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
    EVP_PKEY *made = nullptr;
    const bool good = context && EVP_PKEY_keygen_init(context.get()) == 1 && EVP_PKEY_keygen(context.get(), &made) == 1;
    const Owned<EVP_PKEY> key(made);
    const Owned<BIO> secret(BIO_new(BIO_s_mem())), known(BIO_new(BIO_s_mem()));
    if (!good || !secret || !known || PEM_write_bio_PrivateKey(secret.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1 || PEM_write_bio_PUBKEY(known.get(), key.get()) != 1) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Cannot create a key");
    }
    out = {content(secret.get()), content(known.get())};
    return Status::Ok();
}

Status sign(std::string_view private_pem, std::string_view file, std::string &signature) {
    const auto bio = reader(private_pem);
    const Owned<EVP_PKEY> key(bio ? PEM_read_bio_PrivateKey(bio.get(), nullptr, [](char *, int, int, void *) { return 0; }, nullptr) : nullptr);
    if (!key || EVP_PKEY_get_id(key.get()) != EVP_PKEY_ED25519) return refuse("Expected a private key for Ed25519 in PEM format");
    const Owned<EVP_MD_CTX> context(EVP_MD_CTX_new());
    std::string out(64U, '\0');
    auto size = out.size();
    if (!context || EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1 ||
        EVP_DigestSign(context.get(), reinterpret_cast<unsigned char *>(out.data()), &size, bytes(file), file.size()) != 1 || size != out.size()) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Cannot sign the file");
    }
    signature = text::to_base64(out);
    return Status::Ok();
}

Status verify(std::string_view public_pems, std::string_view file, std::string_view signature, std::string &signer) {
    std::string raw;
    if (!text::from_base64(trimmed(signature), raw) || raw.size() != 64U) return refuse("A signature is 64 bytes as base64");
    const auto bio = reader(public_pems);
    std::size_t keys = 0;
    while (bio) {
        const Owned<EVP_PKEY> key(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
        if (!key) break;
        if (EVP_PKEY_get_id(key.get()) != EVP_PKEY_ED25519) return refuse("Expected public keys for Ed25519 in PEM format");
        ++keys;
        const Owned<EVP_MD_CTX> context(EVP_MD_CTX_new());
        if (context && EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr, key.get()) == 1 &&
            EVP_DigestVerify(context.get(), bytes(raw), raw.size(), bytes(file), file.size()) == 1) {
            signer = fingerprint(key.get());
            return Status::Ok();
        }
    }
    if (keys == 0U) return refuse("Expected public keys for Ed25519 in PEM format");
    return refuse("The signature does not fit the file and any of the trusted keys");
}

} // namespace ugarit::framework::extensions
