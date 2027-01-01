#ifndef UGARIT_FRAMEWORK_FRAME_SERVER_HPP
#define UGARIT_FRAMEWORK_FRAME_SERVER_HPP

// A server for many clients over TLS 1.3. It logs them in, waits for them with one thread,
// and gives what they ask to a few workers. What an answer is, only the service knows.

#include "ugarit/framework/auth.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/http.hpp"
#include "ugarit/framework/status.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::net {

struct ServerConfig {
    std::string certificate_file;
    std::string private_key_file; // Only its owner may read it.
    std::uint16_t port = 0;       // Zero requests an available port.
    std::string protocol;         // The name that clients ask for (ALPN)
    bool only_this_computer = false;
    // Threads that run queries. A client that waits, also in a transaction, needs none.
    std::size_t connection_workers = 8;
    std::size_t max_clients = 1024; // That are logged in
    // 0: each client has a session of its own. Else all clients share so many: a client keeps
    // one until its transaction ends, and the queries of others wait for up to io_timeout.
    std::size_t shared_sessions = 0;
    std::size_t queued_connections = 16; // Most clients that log in or wait for a place
    std::chrono::seconds io_timeout{30};
    std::chrono::seconds session_timeout{0}; // 0: without an end
    std::chrono::seconds handshake_timeout{10};
    std::chrono::seconds auth_timeout{15};
    std::chrono::seconds idle_timeout{300};
    std::size_t max_frame_payload_bytes = 16U * 1024U * 1024U;
    ugarit_tls_client_auth_t client_certificates = UGARIT_TLS_CLIENT_AUTH_NONE;
    std::string client_ca_file;
    bool http = false; // HTTP/1.1 instead of frames
    // A browser on this computer gets Service::page at the same port, with and without TLS. Others get nothing.
    bool page_for_this_computer = false;
};

// What a client that has logged in keeps between its queries
class ServiceSession {
public:
    virtual ~ServiceSession() = default;
    [[nodiscard]] virtual bool in_transaction() const = 0;
};

// Its functions run on the threads of the server, several at the same time, but for one
// session only one. While run and respond work, cancel_request tells whether the client
// still wants the answer.
class Service {
public:
    virtual ~Service() = default;

    // False: all connections end.
    [[nodiscard]] virtual bool available() const = 0;

    // ---- Frames, with a login by SCRAM-SHA-256-PLUS
    // Fails with UGARIT_ERR_NOT_FOUND for a user that does not exist. The client gets no sign of that.
    [[nodiscard]] virtual Status find_user(const std::string &user, AuthUserRecord &record, std::unique_ptr<ServiceSession> &session) = 0;
    // The password was right. The user can have changed since find_user.
    [[nodiscard]] virtual Status confirm(ServiceSession &session) = 0;
    struct Answer {
        std::uint16_t type = 0; // Of the frame
        std::vector<std::uint8_t> body;
    };
    [[nodiscard]] virtual Answer run(ServiceSession &session, std::string_view query) = 0;

    // ---- HTTP, where each request says who sends it
    struct HttpAnswer {
        http::Response response;
        bool known = false;          // The client has shown who it is.
        bool in_transaction = false; // Of its session
    };
    [[nodiscard]] virtual HttpAnswer respond(const http::Request &, const std::string &) { return {}; } // And the address of the client
    [[nodiscard]] virtual http::Response refuse(int status, std::string_view message); // A request that is not valid
    [[nodiscard]] virtual bool any_transaction() const { return false; }
    virtual void clean() {} // Once in a second

    // ---- The page for browsers, without a login. It must not wait for queries.
    struct Activity {
        std::chrono::seconds running{0};
        std::size_t clients = 0, max_clients = 0; // That are logged in
    };
    [[nodiscard]] virtual http::Response page(const http::Request &, const Activity &) { return refuse(404, "There is no page"); }
};

class FrameServer {
public:
    FrameServer();
    ~FrameServer();
    FrameServer(const FrameServer &) = delete;
    FrameServer &operator=(const FrameServer &) = delete;

    // Whether the numbers make sense
    [[nodiscard]] static bool valid(const ServerConfig &config);

    // address: one IPv4 or IPv6 address of this computer. The service must outlive the server.
    // secret: the same on each start, for the salts of users that do not exist
    [[nodiscard]] Status start(Service &service, const ServerConfig &config, std::string_view address, const std::array<std::uint8_t, 32> &secret);
    void stop() noexcept;
    [[nodiscard]] std::uint16_t port() const noexcept; // 0: stopped

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace ugarit::framework::net

#endif // UGARIT_FRAMEWORK_FRAME_SERVER_HPP
