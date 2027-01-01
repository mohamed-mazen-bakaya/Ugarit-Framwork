#include "ugarit/framework/status_page.hpp"

#include "ugarit/framework/json.hpp"

#include <algorithm>
#include <cstdint>
#include <iterator>

namespace ugarit::framework::http {

namespace {

constexpr std::string_view script = R"js('use strict';
async function look() {
  try {
    const answer = await fetch('/status', { cache: 'no-store', signal: AbortSignal.timeout(4000) });
    if (!answer.ok) throw new Error(answer.status);
    const now = new DOMParser().parseFromString(await answer.text(), 'text/html');
    document.getElementById('live').replaceWith(document.adoptNode(now.getElementById('live')));
    document.body.dataset.status = now.body.dataset.status;
    document.title = now.title;
    document.getElementById('checked').textContent = 'Last checked at ' + new Date().toLocaleTimeString();
  } catch {
    document.body.dataset.status = 'offline';
    document.title = document.body.dataset.product + ' \u2013 Offline';
    document.getElementById('pill').textContent = 'Offline';
    document.getElementById('state').textContent = 'Not reachable';
    document.getElementById('text').textContent = 'The server does not answer. The other values are from before. This page goes on trying.';
  }
  setTimeout(look, 5000);
}
setTimeout(look, 5000);
document.getElementById('checked').textContent = 'Last checked at ' + new Date().toLocaleTimeString();
)js";

constexpr std::string_view style = R"css(
:root { color-scheme: dark; --state: #4ADE80; --good: #4ADE80; --bad: #FBBF24; --muted: #A9B4C4; --line: #2A313D; }
body[data-status=degraded] { --state: #FBBF24; }
body[data-status=failed], body[data-status=offline] { --state: #F87171; }
* { box-sizing: border-box; }
body { margin: 0; padding: 40px 20px; background: #0E1116; color: #F8FAFC; font: 15px/1.5 system-ui, "Segoe UI", sans-serif; }
main { max-width: 768px; margin: 0 auto; }
.logo svg { display: block; width: 100%; max-width: 320px; height: auto; margin: 0 auto 32px; }
section { border: 1px solid var(--line); border-radius: 12px; background: #151A22; padding: 24px; margin-bottom: 20px; }
header { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
h1, h2 { margin: 0; font-size: 18px; line-height: 1.3; font-weight: 600; }
h2 { margin: 28px 0 8px; }
section > h2:first-child { margin-top: 0; }
p { margin: 4px 0 0; color: var(--muted); }
.pill { flex: none; padding: 2px 10px; border-radius: 99px; font-size: 13px; font-weight: 600; color: var(--muted); background: #222934; }
.pill.good { color: var(--good); background: #12291D; }
.pill.bad { color: var(--bad); background: #30260F; }
#pill { color: var(--state); background: color-mix(in srgb, var(--state) 15%, #151A22); }
dl { margin: 0; }
dt { color: var(--muted); font-size: 14px; }
dd { margin: 0; font-variant-numeric: tabular-nums; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 24px; margin-top: 24px; }
.tiles dd { font-size: 22px; line-height: 1.35; font-weight: 600; }
.tiles small { font-size: 13px; font-weight: 400; color: var(--muted); }
body[data-status=offline] :is(.tiles div:not(:first-child), .rows, .meter) { opacity: 0.4; }
#state { color: var(--state); }
.rows > div { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 8px 0; }
.rows dt { color: inherit; font-size: inherit; }
.rows small { display: block; font-size: 13px; color: var(--muted); }
.meter { margin-top: 12px; }
.meter > div:first-child { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 0 16px; font-size: 14px; color: var(--muted); }
.bar { height: 8px; margin-top: 6px; border-radius: 99px; background: #2A313D; overflow: hidden; }
.bar div { height: 100%; border-radius: 99px; background: #D99B38; }
.about { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px 28px; margin-top: 16px; }
.about dt { color: #F8FAFC; font-size: 15px; font-weight: 600; }
.about dt small { font-size: 13px; font-weight: 400; color: var(--muted); }
.about dd { color: var(--muted); }
nav { display: flex; flex-wrap: wrap; justify-content: center; gap: 8px 28px; margin-top: 28px; }
a { color: #F5C96B; text-underline-offset: 3px; }
#checked { text-align: center; font-size: 13px; }
@media (max-width: 420px) { body { padding: 28px 12px; } section { padding: 18px; } .about { grid-template-columns: 1fr; } .tiles { grid-template-columns: 1fr 1fr; gap: 18px; } .tiles dd { font-size: 19px; } }
)css";

std::string escaped(std::string_view text) {
    std::string out;
    for (const char c : text) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        default: out += c;
        }
    }
    return out;
}

std::string duration(std::chrono::seconds time) {
    const auto seconds = std::max<std::int64_t>(0, time.count());
    const auto part = [](std::int64_t count, const char *unit) { return std::to_string(count) + ' ' + unit; };
    if (seconds < 60) return part(seconds, "s");
    if (seconds < 3600) return part(seconds / 60, "min");
    if (seconds < 86400) return part(seconds / 3600, "h ") + part(seconds / 60 % 60, "min");
    return part(seconds / 86400, seconds < 2 * 86400 ? "day " : "days ") + part(seconds / 3600 % 24, "h");
}

} // namespace

std::string readable_size(std::uint64_t bytes) {
    constexpr const char *units[] = {"KB", "MB", "GB", "TB"};
    auto tenths = (static_cast<double>(bytes) / 1024.0) * 10.0;
    std::size_t unit = 0;
    while (tenths >= 10239.5 && unit + 1U < std::size(units)) {
        tenths /= 1024.0;
        ++unit;
    }
    const bool large = tenths >= 999.5;
    const auto whole = static_cast<std::uint64_t>((large ? tenths / 10.0 : tenths) + 0.5);
    return (large ? std::to_string(whole) : std::to_string(whole / 10U) + (whole % 10U != 0U ? "." + std::to_string(whole % 10U) : "")) + ' ' + units[unit];
}

bool host_is_address(std::string_view host) {
    if (host.starts_with('[')) {
        const auto end = host.find(']');
        if (end == std::string_view::npos || (end + 1U < host.size() && host[end + 1U] != ':')) return false;
        host = host.substr(1U, end - 1U);
        return !host.empty() && host.find_first_not_of("0123456789abcdefABCDEF:.") == std::string_view::npos;
    }
    host = host.substr(0, host.find(':'));
    // No name on the internet ends with a number.
    return lower(host) == "localhost" || (!host.empty() && host.find_first_not_of("0123456789.") == std::string_view::npos);
}

Response StatusPage::answer(const Request &request, const State &state) const {
    Response out;
    out.policy = "default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
    const auto plain = [&](int status, const char *text) {
        out.status = status;
        out.type = "text/plain; charset=utf-8";
        out.body = text;
        return out;
    };
    const auto host = request.headers.find("host");
    if (host == request.headers.end() || !host_is_address(host->second)) return plain(403, "Open this page with the address of the server, such as 127.0.0.1");
    if (request.method != "GET") return plain(405, "This page can only be read");

    const auto path = std::string_view(request.path).substr(0, request.path.find('?'));
    const bool good = state.works && state.problem.empty();
    const char *status = !state.works ? "failed" : good ? "ok" : "degraded";
    if (path == "/health") {
        out.status = state.works ? 200 : 503; // For programs that look only at this number
        out.body = std::string("{\"status\":\"") + status + "\",\"problem\":" + json::quote(state.problem) + ",\"uptime_seconds\":" + std::to_string(state.running.count()) +
                   ",\"clients\":" + std::to_string(state.clients) + ",\"parts\":{";
        for (const auto &part : state.parts) {
            if (&part != state.parts.data()) out.body += ',';
            out.body += json::quote(part.name) + ':' + json::quote(part.state);
        }
        out.body += "}}";
        return out;
    }
    if (path == "/status.js") {
        out.type = "text/javascript; charset=utf-8";
        out.body = script;
        return out;
    }
    if (path == "/icon.svg") {
        out.type = "image/svg+xml";
        out.body = icon;
        return out;
    }
    if (path != "/" && path != "/status") return plain(404, "There is nothing at this address");

    const std::string pill = !state.works ? "Stopped" : good ? "Operational" : "Degraded";
    const auto tile = [](const Value &one, const char *id = nullptr) {
        return "<div><dt>" + escaped(one.name) + "</dt><dd" + (id != nullptr ? std::string(" id=\"") + id + '"' : "") + '>' + escaped(one.value) +
               (one.note.empty() ? "" : " <small>" + escaped(one.note) + "</small>") + "</dd></div>\n";
    };
    const auto tiles = [&](const std::vector<Value> &values) {
        std::string html;
        for (const auto &one : values) html += tile(one);
        return html;
    };
    out.type = "text/html; charset=utf-8";
    auto &html = out.body;
    html = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>" +
           escaped(product) + " \u2013 " + pill + "</title>\n<link rel=\"icon\" type=\"image/svg+xml\" href=\"/icon.svg\">\n<style>" + std::string(style) +
           "</style>\n</head>\n<body data-product=\"" + escaped(product) + "\" data-status=\"" + status +
           "\">\n<main>\n<div class=\"logo\" role=\"img\" aria-label=\"" + escaped(product) + "\">" + logo + "</div>\n<section id=\"live\">\n<header><h1>Server status</h1><span class=\"pill\" id=\"pill\" role=\"status\">" +
           pill + "</span></header>\n<p id=\"text\">" + escaped(good ? "The server is ready for connections at " + host->second + "." : state.problem) + "</p>\n<dl class=\"tiles\">\n" +
           tile({"Database status", !state.works ? "Stopped" : good ? "Online" : "Degraded"}, "state") +
           tile({"Active connections", std::to_string(state.clients), state.max_clients != 0U ? "of " + std::to_string(state.max_clients) : ""}) + tiles(state.values) +
           tile({"Uptime", duration(state.running)}) + "</dl>\n";
    if (!state.parts.empty()) {
        html += "<h2>Operational monitoring</h2>\n<dl class=\"rows\">\n";
        for (const auto &part : state.parts) {
            html += "<div><dt>" + escaped(part.name) + (part.detail.empty() ? "" : "<small>" + escaped(part.detail) + "</small>") + "</dt><dd class=\"pill" + (part.level == Part::Level::good ? " good" : part.level == Part::Level::bad ? " bad" : "") + "\">" + escaped(part.state) + "</dd></div>\n";
        }
        html += "</dl>\n";
    }
    const auto meters = [](const char *title, const std::vector<Meter> &values) {
        std::string text;
        if (!values.empty()) text = std::string("<h2>") + title + "</h2>\n";
        for (const auto &meter : values) text += "<div class=\"meter\"><div><span>" + escaped(meter.name) + "</span><span>" + escaped(meter.text) + "</span></div><div class=\"bar\"><div style=\"width:" + std::to_string(std::min(meter.percent, 100U)) + "%\"></div></div></div>\n";
        return text;
    };
    html += meters("Computer", state.host) + meters("Memory of the database", state.meters);
    const auto texts = [](const std::string &title, const std::vector<Value> &values) {
        if (values.empty()) return std::string{};
        auto text = "<h2>" + escaped(title) + "</h2>\n<dl class=\"about\">\n";
        for (const auto &one : values) text += "<div><dt>" + escaped(one.name) + (one.note.empty() ? "" : " <small>" + escaped(one.note) + "</small>") + "</dt><dd>" + escaped(one.value) + "</dd></div>\n";
        return text + "</dl>\n";
    };
    html += "</section>\n";
    if (!about.empty()) html += "<section>\n" + texts(about_title, about) + "</section>\n";
    html += "<p id=\"checked\"></p>\n";
    if (!links.empty()) html += "<nav aria-label=\"Websites\">\n";
    for (const auto &link : links) html += "<a href=\"" + escaped(link.url) + "\" target=\"_blank\" rel=\"noopener noreferrer\">" + escaped(link.text) + "</a>\n";
    if (!links.empty()) html += "</nav>\n";
    html += "</main>\n<script src=\"/status.js\"></script>\n</body>\n</html>\n";
    return out;
}

} // namespace ugarit::framework::http
