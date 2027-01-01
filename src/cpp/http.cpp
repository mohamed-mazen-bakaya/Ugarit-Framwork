#include "ugarit/framework/http.hpp"

#include "ugarit/framework/crypto_openssl.h"

#include <algorithm>
#include <charconv>
#include <cstdint>

namespace ugarit::framework::http {

namespace {

constexpr std::size_t head_limit = 16U * 1024U;

void wipe(std::string &text) {
    if (!text.empty()) ugarit_crypto_cleanse(text.data(), text.size());
}

bool token_text(std::string_view text) {
    return !text.empty() && std::all_of(text.begin(), text.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               std::string_view("!#$%&'*+-.^_`|~").find(c) != std::string_view::npos;
    });
}

const char *reason_of(int status) {
    switch (status) {
    case 100: return "Continue";
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Content Too Large";
    case 415: return "Unsupported Media Type";
    case 422: return "Unprocessable Content";
    case 429: return "Too Many Requests";
    case 503: return "Service Unavailable";
    default: return "Internal Server Error";
    }
}

} // namespace

std::string lower(std::string_view text) {
    std::string out(text);
    for (char &c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    }
    return out;
}

std::string_view trimmed(std::string_view text) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.remove_suffix(1);
    return text;
}

Request::~Request() {
    wipe(body);
    for (auto &[name, value] : headers) wipe(value);
}

Reader::State Reader::read(std::string &bytes, std::size_t body_limit, Request &out) {
    bool asked = false;
    if (!head_done_) {
        const auto end = bytes.find("\r\n\r\n");
        if (std::min(end, bytes.size()) > head_limit) return State::too_large;
        if (end == std::string::npos) return State::more;
        out = {};
        std::string_view head(bytes.data(), end);
        const auto line = [&] {
            const auto stop = head.find("\r\n");
            const auto one = head.substr(0, stop);
            head.remove_prefix(stop == std::string_view::npos ? head.size() : stop + 2U);
            return one;
        };
        const auto first = line();
        const auto method_end = first.find(' '), path_end = first.rfind(' ');
        if (method_end == std::string_view::npos || path_end <= method_end) return State::bad;
        out.method = first.substr(0, method_end);
        out.path = first.substr(method_end + 1U, path_end - method_end - 1U);
        const auto version = first.substr(path_end + 1U);
        if (!token_text(out.method) || !out.path.starts_with('/') || (version != "HTTP/1.1" && version != "HTTP/1.0") ||
            std::any_of(out.path.begin(), out.path.end(), [](char c) { return c <= ' ' || c >= 0x7F; })) return State::bad;
        while (!head.empty()) {
            const auto header = line();
            const auto colon = header.find(':');
            if (colon == std::string_view::npos || !token_text(header.substr(0, colon))) return State::bad;
            const auto value = trimmed(header.substr(colon + 1U));
            if (std::any_of(value.begin(), value.end(), [](char c) { return (static_cast<unsigned char>(c) < 0x20U && c != '\t') || c == 0x7F; })) return State::bad;
            // Two values for one of these headers can hide a second request.
            if (!out.headers.emplace(lower(header.substr(0, colon)), std::string(value)).second) return State::bad;
        }
        if (out.headers.contains("transfer-encoding") || (version == "HTTP/1.1" && !out.headers.contains("host"))) return State::bad;
        body_bytes_ = 0U;
        if (const auto length = out.headers.find("content-length"); length != out.headers.end()) {
            const auto &text = length->second;
            const auto read = std::from_chars(text.data(), text.data() + text.size(), body_bytes_);
            if (text.empty() || text[0] == '-' || read.ptr != text.data() + text.size()) return State::bad;
            if (read.ec != std::errc{} || body_bytes_ > body_limit) return State::too_large;
        }
        const auto connection = out.headers.find("connection");
        const auto wish = connection == out.headers.end() ? std::string{} : lower(connection->second);
        out.keep_alive = version == "HTTP/1.1" ? wish.find("close") == std::string::npos : wish.find("keep-alive") != std::string::npos;
        const auto expect = out.headers.find("expect");
        asked = expect != out.headers.end() && lower(expect->second) == "100-continue";
        ugarit_crypto_cleanse(bytes.data(), end + 4U);
        bytes.erase(0, end + 4U);
        head_done_ = true;
    }
    if (bytes.size() < body_bytes_) return asked && bytes.empty() ? State::wants_continue : State::more;
    out.body.assign(bytes, 0, body_bytes_);
    if (body_bytes_ != 0U) ugarit_crypto_cleanse(bytes.data(), body_bytes_);
    bytes.erase(0, body_bytes_);
    head_done_ = false;
    return State::done;
}

std::string http_text(const Response &response, bool keep_alive) {
    std::string out = "HTTP/1.1 " + std::to_string(response.status) + ' ' + reason_of(response.status) + "\r\n";
    if (response.status == 100) return out + "\r\n";
    out += "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n";
    if (!response.challenge.empty()) out += "WWW-Authenticate: " + response.challenge + "\r\n";
    if (!response.policy.empty()) out += "Content-Security-Policy: " + response.policy + "\r\n";
    if (response.retry_after != 0U) out += "Retry-After: " + std::to_string(response.retry_after) + "\r\n";
    if (!keep_alive) out += "Connection: close\r\n";
    if (response.status != 204) {
        out += "Content-Type: " + response.type + "\r\nContent-Length: " + std::to_string(response.body.size()) + "\r\n";
    }
    return out + "\r\n" + response.body;
}

} // namespace ugarit::framework::http
