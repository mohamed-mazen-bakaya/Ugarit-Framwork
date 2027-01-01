// A server and its clients over TLS 1.3, HTTP/1.1, and connections with a common key
#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <aclapi.h>
#endif

#include "ugarit/framework/bytes.hpp"
#include "ugarit/framework/frame_client.hpp"
#include "ugarit/framework/frame_server.hpp"
#include "ugarit/framework/host_load.hpp"
#include "ugarit/framework/network.hpp"
#include "ugarit/framework/statement_limits.hpp"
#include "ugarit/framework/status_page.hpp"
#include "ugarit/framework/wire_frame.h"
#include "ugarit/framework/wire_message.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <thread>

using namespace ugarit::framework;
using namespace std::chrono_literals;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

const std::string folder = "c11_frame_server_test_dir";
const std::string password = "a long password";

void write_file(const std::string &path, BIO *bio) {
    char *data = nullptr;
    const long size = BIO_get_mem_data(bio, &data);
    std::FILE *file = std::fopen(path.c_str(), "wb");
    CHECK(file != nullptr && std::fwrite(data, 1U, static_cast<std::size_t>(size), file) == static_cast<std::size_t>(size));
    std::fclose(file);
    BIO_free(bio);
}

void only_for_owner(const std::string &path) {
#ifdef _WIN32
    char user[] = "CURRENT_USER";
    EXPLICIT_ACCESSA access{};
    BuildExplicitAccessWithNameA(&access, user, GENERIC_ALL, SET_ACCESS, NO_INHERITANCE);
    PACL acl = nullptr;
    CHECK(SetEntriesInAclA(1U, &access, nullptr, &acl) == ERROR_SUCCESS);
    std::string name = path;
    CHECK(SetNamedSecurityInfoA(name.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS);
    LocalFree(acl);
#else
    std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
#endif
}

void make_certificate(const std::string &name, const char *use) {
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *x = X509_new();
    CHECK(key != nullptr && x != nullptr && X509_set_version(x, 2) == 1);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), -60);
    X509_gmtime_adj(X509_getm_notAfter(x), 3600);
    X509_set_pubkey(x, key);
    auto *subject = X509_NAME_new();
    X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>(name.c_str()), -1, -1, 0);
    X509_set_subject_name(x, subject);
    X509_set_issuer_name(x, subject);
    X509_NAME_free(subject);
    X509V3_CTX context;
    X509V3_set_ctx(&context, x, x, nullptr, nullptr, 0);
    const std::pair<int, const char *> parts[] = {{NID_basic_constraints, "critical,CA:TRUE"}, {NID_subject_key_identifier, "hash"},
                                                  {NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1"}, {NID_ext_key_usage, use}};
    for (const auto &[kind, value] : parts) {
        auto *extension = X509V3_EXT_conf_nid(nullptr, &context, kind, value);
        CHECK(extension != nullptr && X509_add_ext(x, extension, -1) == 1);
        X509_EXTENSION_free(extension);
    }
    CHECK(X509_sign(x, key, EVP_sha256()) != 0);
    BIO *certificate = BIO_new(BIO_s_mem()), *secret = BIO_new(BIO_s_mem());
    CHECK(PEM_write_bio_X509(certificate, x) == 1 && PEM_write_bio_PrivateKey(secret, key, nullptr, nullptr, 0, nullptr, nullptr) == 1);
    write_file(folder + "/" + name + ".crt", certificate);
    write_file(folder + "/" + name + ".key", secret);
    only_for_owner(folder + "/" + name + ".key");
    X509_free(x);
    EVP_PKEY_free(key);
}

struct Echo final : net::Service {
    struct Session final : net::ServiceSession {
        bool in_transaction() const override { return open; }
        std::string user;
        bool open = false;
    };

    Echo() {
        CHECK(users.create_user("anna", password, UGARIT_SCRAM_MIN_ITERATIONS).ok());
        CHECK(users.create_user("gone", password, UGARIT_SCRAM_MIN_ITERATIONS).ok());
    }
    bool available() const override { return open; }
    Status find_user(const std::string &user, AuthUserRecord &record, std::unique_ptr<net::ServiceSession> &session) override {
        auto made = std::make_unique<Session>();
        made->user = user;
        session = std::move(made);
        return users.get_user(user, &record);
    }
    Status confirm(net::ServiceSession &session) override {
        return static_cast<Session &>(session).user == "gone" ? Status::Error(UGARIT_ERR_PERMISSION_DENIED) : Status::Ok();
    }
    Answer run(net::ServiceSession &session, std::string_view query) override {
        auto &one = static_cast<Session &>(session);
        if (query == "begin") one.open = true;
        if (query == "end") one.open = false;
        if (query == "wait") {
            while (!cancel_request->cancelled()) std::this_thread::sleep_for(1ms);
            const auto status = statement_limits.check_now();
            return {UGARIT_WIRE_MSG_ERROR, encode_error(status, status.message)};
        }
        const auto text = one.user + ":" + std::string(query);
        return {UGARIT_WIRE_MSG_RESULT, {text.begin(), text.end()}};
    }
    HttpAnswer respond(const http::Request &request, const std::string &source) override {
        HttpAnswer out;
        out.known = true;
        out.response.type = "text/plain";
        out.response.body = request.method + " " + request.path + " " + request.body + " " + source;
        return out;
    }
    http::Response page(const http::Request &request, const Activity &activity) override {
        http::StatusPage::State state;
        state.running = activity.running;
        state.clients = activity.clients;
        return http::StatusPage{}.answer(request, state);
    }
    std::atomic<bool> open = true;
    AuthUserStore users;
};

net::ServerConfig server_config() {
    net::ServerConfig config;
    config.certificate_file = folder + "/server.crt";
    config.private_key_file = folder + "/server.key";
    config.protocol = "test-v1";
    config.connection_workers = 3;
    config.io_timeout = 2s;
    return config;
}

net::ClientOptions client_options(std::uint16_t port, const std::string &user = "anna", const std::string &secret = password) {
    net::ClientOptions options;
    options.host = "127.0.0.1";
    options.port = port;
    options.ca_file = folder + "/server.crt";
    options.protocol = "test-v1";
    options.username = user;
    options.password = secret;
    options.io_timeout = 20s;
    return options;
}

std::unique_ptr<net::FrameClient> connected(const net::ClientOptions &options) {
    std::unique_ptr<net::FrameClient> client;
    CHECK(net::FrameClient::connect(options, client) == UGARIT_OK && client);
    return client;
}

std::string ask(net::FrameClient &client, std::string_view query) {
    std::uint16_t type = 0;
    std::vector<std::uint8_t> answer;
    auto failed = net::FrameClient::Failed::nothing;
    CHECK(client.ask(query, type, answer, failed) == UGARIT_OK && type == UGARIT_WIRE_MSG_RESULT);
    return {answer.begin(), answer.end()};
}

void test_logins() {
    Echo echo;
    net::FrameServer server;
    auto config = server_config();
    CHECK(server.start(echo, config, "0.0.0.0", {}).code == UGARIT_ERR_INVALID_ARG && server.port() == 0U);
    auto wrong = config;
    wrong.private_key_file = folder + "/client.key";
    CHECK(server.start(echo, wrong, "127.0.0.1", {}).code == UGARIT_ERR_TLS);
#ifndef _WIN32
    std::filesystem::permissions(folder + "/server.key", std::filesystem::perms::group_read, std::filesystem::perm_options::add);
    CHECK(server.start(echo, config, "127.0.0.1", {}).code == UGARIT_ERR_TLS); // Others can read the key.
    std::filesystem::permissions(folder + "/server.key", std::filesystem::perms::group_read, std::filesystem::perm_options::remove);
#endif
    wrong = config;
    wrong.connection_workers = 0U;
    CHECK(server.start(echo, wrong, "127.0.0.1", {}).code == UGARIT_ERR_INVALID_ARG);
    CHECK(server.start(echo, config, "127.0.0.1", {}).ok() && server.port() != 0U);
    CHECK(server.start(echo, config, "127.0.0.1", {}).code == UGARIT_ERR_ALREADY_EXISTS);

    const auto client = connected(client_options(server.port()));
    CHECK(ask(*client, "hello") == "anna:hello");
    const std::string large(3'000'000U, 'x');
    CHECK(ask(*client, large) == "anna:" + large);
    std::unique_ptr<net::FrameClient> none;
    CHECK(net::FrameClient::connect(client_options(server.port(), "anna", "another password"), none) == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(net::FrameClient::connect(client_options(server.port(), "nobody"), none) == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(net::FrameClient::connect(client_options(server.port(), "gone"), none) == UGARIT_ERR_PERMISSION_DENIED);
    auto options = client_options(server.port());
    options.protocol = "another";
    CHECK(net::FrameClient::connect(options, none) == UGARIT_ERR_TLS);
    options = client_options(server.port());
    options.ca_file = folder + "/client.crt"; // Does not know the server
    CHECK(net::FrameClient::connect(options, none) == UGARIT_ERR_TLS && !none);

    // The query that runs ends early, and the connection goes on.
    std::thread other([&] {
        std::this_thread::sleep_for(50ms);
        client->cancel();
    });
    std::uint16_t type = 0;
    std::vector<std::uint8_t> answer;
    auto failed = net::FrameClient::Failed::nothing;
    CHECK(client->ask("wait", type, answer, failed) == UGARIT_OK && type == UGARIT_WIRE_MSG_ERROR);
    other.join();
    ugarit_status_t code = UGARIT_OK;
    std::uint32_t detail = 0;
    std::string message;
    CHECK(decode_error(answer, code, detail, message) && code == UGARIT_ERR_LIMIT_EXCEEDED && detail == 100U && message == "Statement cancelled");
    for (std::size_t size = 0; size < answer.size(); ++size) CHECK(size == 8U || !decode_error(std::span(answer).first(size), code, detail, message));
    CHECK(ask(*client, "again") == "anna:again");

    echo.open = false;
    CHECK(client->ask("late", type, answer, failed) != UGARIT_OK && failed != net::FrameClient::Failed::nothing);
    server.stop();
    CHECK(server.port() == 0U);
    CHECK(net::FrameClient::connect(client_options(1U), none) == UGARIT_ERR_IO);
}

void test_many_clients() {
    Echo echo;
    net::FrameServer server;
    auto config = server_config();
    config.shared_sessions = 2U;
    config.client_certificates = UGARIT_TLS_CLIENT_AUTH_REQUIRED;
    config.client_ca_file = folder + "/client.crt";
    CHECK(server.start(echo, config, "127.0.0.1", {}).ok());
    std::unique_ptr<net::FrameClient> none;
    CHECK(net::FrameClient::connect(client_options(server.port()), none) != UGARIT_OK); // Without a certificate
    auto options = client_options(server.port());
    options.certificate_file = folder + "/client.crt";
    options.private_key_file = folder + "/client.key";
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i) {
        threads.emplace_back([&, i] {
            const auto client = connected(options);
            for (int j = 0; j < 40; ++j) {
                const auto text = std::to_string(i * 1000 + j);
                CHECK(ask(*client, "begin") == "anna:begin");
                CHECK(ask(*client, text) == "anna:" + text);
                CHECK(ask(*client, "end") == "anna:end");
            }
        });
    }
    for (auto &thread : threads) thread.join();
}

void test_http() {
    http::Reader reader;
    http::Request request;
    using State = http::Reader::State;
    const std::string text = "POST /a?b HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nX-One:  two \r\n\r\nabcGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    std::string bytes;
    int requests = 0;
    for (const char c : text) {
        bytes += c;
        if (reader.read(bytes, 100U, request) != State::done) continue;
        if (++requests == 1) CHECK(request.method == "POST" && request.path == "/a?b" && request.body == "abc" && request.headers.at("x-one") == "two" && request.keep_alive);
        else CHECK(request.method == "GET" && request.body.empty() && !request.keep_alive);
    }
    CHECK(requests == 2 && bytes.empty());
    for (const auto *wrong : {"GET /\r\n\r\n", "GET / HTTP/1.1\r\n\r\n", "GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n", "G@T / HTTP/1.1\r\nHost: x\r\n\r\n",
                              "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n", "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n"}) {
        std::string one = wrong;
        CHECK(http::Reader().read(one, 100U, request) == State::bad);
    }
    std::string large = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 101\r\n\r\n", endless(20'000U, 'a');
    CHECK(http::Reader().read(large, 100U, request) == State::too_large && http::Reader().read(endless, 100U, request) == State::too_large);
    std::string asks = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nExpect: 100-continue\r\n\r\n";
    CHECK(http::Reader().read(asks, 100U, request) == State::wants_continue);

    Echo echo;
    net::FrameServer server;
    auto config = server_config();
    config.protocol = "http/1.1";
    config.http = true;
    CHECK(server.start(echo, config, "127.0.0.1", {}).ok());
    net::Connection client("The test server", 10s);
    CHECK(client.connect({"127.0.0.1", std::to_string(server.port()), "/"}).ok());
    CHECK(client.secure("127.0.0.1", folder + "/server.crt").ok());
    const auto answer = [&] {
        std::string line, body, status;
        std::size_t size = 0;
        CHECK(client.receive_line(status).ok());
        while (client.receive_line(line).ok() && !line.empty()) {
            if (line.starts_with("Content-Length: ")) size = std::stoul(line.substr(16U));
        }
        CHECK(client.receive(size, body).ok());
        return status + "|" + body;
    };
    CHECK(client.send("POST /q HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi").ok());
    CHECK(answer() == "HTTP/1.1 200 OK|POST /q hi 127.0.0.1");
    CHECK(client.send("nonsense\r\n\r\n").ok());
    CHECK(answer() == "HTTP/1.1 400 Bad Request|The request is not valid HTTP");
}

void test_host_load() {
    HostWatch watch;
    std::this_thread::sleep_for(50ms);
    const auto load = watch.now(folder);
    CHECK(load.disk_bytes != 0U && load.disk_free_bytes <= load.disk_bytes);
#if defined(_WIN32) || defined(__linux__)
    CHECK(load.cpu_percent && *load.cpu_percent <= 100U && load.memory_bytes != 0U && load.memory_free_bytes <= load.memory_bytes);
#endif
    CHECK(watch.now(folder + "/nothing").disk_bytes == 0U && folder_bytes(folder + "/nothing") == 0U);
    CHECK(folder_bytes(folder) > std::filesystem::file_size(folder + "/server.crt"));
}

void test_page() {
    for (const auto *host : {"127.0.0.1", "127.0.0.1:5433", "LocalHost:1", "[::1]:5433", "[::1]"}) CHECK(http::host_is_address(host));
    for (const auto *host : {"", "db.example", "127.0.0.1.example:80", "localhost.example", "[::1].example", "[]", "[::1"}) CHECK(!http::host_is_address(host));
    for (const auto &[bytes, text] : {std::pair<std::uint64_t, const char *>{0U, "0 KB"}, {1536U, "1.5 KB"}, {1024U * 1024U, "1 MB"}, {13'743'895'347U, "12.8 GB"}, {500'000'000U, "477 MB"}}) CHECK(http::readable_size(bytes) == text);
    http::StatusPage page;
    page.product = "A & <B>";
    page.logo = "<svg id=\"logo\"/>";
    page.links = {{"Home", "https://a.example/?b&c"}};
    page.about_title = "<Parts>";
    page.about = {{"One", "First & best", "v1"}};
    http::Request request;
    request.method = "GET";
    request.path = "/";
    CHECK(page.answer(request, {}).status == 403); // No host
    request.headers["host"] = "127.0.0.1";
    http::StatusPage::State state;
    state.running = 90'061s;
    state.clients = 3U;
    state.values = {{"Size", "<1>"}};
    state.parts = {{"Engine", "Running", http::StatusPage::Part::Level::good, "all & more"}, {"Copy", "Not \"set up\"", http::StatusPage::Part::Level::neutral}};
    state.host = {{"Disk", "much", 250U}};
    auto answer = page.answer(request, state);
    const auto has = [&](std::string_view text) { return answer.body.find(text) != std::string::npos; };
    CHECK(answer.status == 200 && !answer.policy.empty() && has("<svg id=\"logo\"/>") && has("A &amp; &lt;B&gt;") && !has("<B>") && has("1 day 1 h") && has(">Operational<"));
    CHECK(has("&lt;1&gt;") && has("width:100%") && has("all &amp; more") && has("&lt;Parts&gt;") && has("First &amp; best"));
    CHECK(has("<a href=\"https://a.example/?b&amp;c\" target=\"_blank\" rel=\"noopener noreferrer\">Home</a>"));
    request.path = "/health?x";
    answer = page.answer(request, state);
    CHECK(answer.status == 200 && answer.body == "{\"status\":\"ok\",\"problem\":\"\",\"uptime_seconds\":90061,\"clients\":3,\"parts\":{\"Engine\":\"Running\",\"Copy\":\"Not \\\"set up\\\"\"}}");
    state.problem = "Not well";
    answer = page.answer(request, state);
    CHECK(answer.status == 200 && has("\"degraded\"") && has("Not well"));
    state.works = false;
    answer = page.answer(request, state);
    CHECK(answer.status == 503 && has("\"failed\""));
    request.path = "/status";
    answer = page.answer(request, state);
    CHECK(answer.status == 200 && has(">Stopped<") && has("Not well"));

    Echo echo;
    net::FrameServer server;
    auto config = server_config();
    const auto ask_page = [&](bool tls, std::string_view text) {
        net::Connection client("The test server", 10s);
        CHECK(client.connect({"127.0.0.1", std::to_string(server.port()), "/"}).ok());
        if (tls) CHECK(client.secure("127.0.0.1", folder + "/server.crt").ok());
        std::string line;
        return client.send(text).ok() && client.receive_line(line).ok() ? line : std::string("nothing");
    };
    const std::string get = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    CHECK(server.start(echo, config, "127.0.0.1", {}).ok());
    CHECK(ask_page(false, get) == "nothing"); // Only who asks for the page has it.
    server.stop();
    config.page_for_this_computer = true;
    CHECK(server.start(echo, config, "127.0.0.1", {}).ok());
    const auto client = connected(client_options(server.port()));
    for (int i = 0; i < 50; ++i) CHECK(ask_page(false, get) == "HTTP/1.1 200 OK");
    CHECK(ask_page(false, "NONSENSE\r\n\r\n") == "HTTP/1.1 400 Bad Request");
    CHECK(ask_page(false, "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1\r\n\r\n") == "HTTP/1.1 413 Content Too Large");
    CHECK(ask_page(true, get) == "nothing"); // Without the name of HTTP in TLS it is a client that logs in.
    CHECK(ask(*client, "hello") == "anna:hello" && ask(*connected(client_options(server.port())), "new") == "anna:new");
    config.http = true;
    CHECK(!net::FrameServer::valid(config));
}

void test_common_key() {
    net::Address address;
    CHECK(net::parse_address("[::1]:55/path", "1", address) && address.host == "::1" && address.port == "55" && address.path == "/path" && address.local());
    CHECK(net::parse_address("host", "7", address) && address.host == "host" && address.port == "7");
    CHECK(!net::parse_address("host:x", "7", address) && !net::parse_address("", "7", address));

    net::SharedKey key{}, other{};
    key.fill(7U);
    other.fill(8U);
    std::uint16_t port = 0;
    net::Listener listener;
    for (std::uint16_t next = 42'000U; next < 42'100U && port == 0U; ++next) {
        if (listener.open({"127.0.0.1", std::to_string(next), "/"}).ok()) port = next;
    }
    CHECK(port != 0U);
    for (const bool same : {true, false}) {
        std::thread server([&] {
            const auto connection = listener.accept(5s, 5s, {});
            CHECK(connection);
            const bool good = connection->secure_with_key(key, true).ok();
            std::string text;
            if (good && connection->receive(5U, text).ok()) CHECK(connection->send(text + text).ok() && same);
            else CHECK(!same);
        });
        net::Connection client("The other server", 5s);
        CHECK(client.connect({"127.0.0.1", std::to_string(port), "/"}).ok());
        std::string text;
        const bool good = client.secure_with_key(same ? key : other, false).ok() && client.send("hello").ok() && client.receive(10U, text).ok();
        CHECK(good == same && (!same || text == "hellohello"));
        server.join();
    }
}

} // namespace

int main() {
    std::filesystem::create_directories(folder);
    make_certificate("server", "serverAuth");
    make_certificate("client", "clientAuth");
    test_logins();
    test_many_clients();
    test_http();
    test_page();
    test_host_load();
    test_common_key();
    std::filesystem::remove_all(folder);
    return EXIT_SUCCESS;
}
