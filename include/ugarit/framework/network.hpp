#ifndef UGARIT_FRAMEWORK_NETWORK_HPP
#define UGARIT_FRAMEWORK_NETWORK_HPP

// A connection to another server, with or without TLS, that is given up after a time

#include "ugarit/framework/status.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace ugarit::framework::net {

struct Address {
    std::string host, port, path;
    [[nodiscard]] bool local() const { return host == "localhost" || host == "127.0.0.1" || host == "::1"; }
};

[[nodiscard]] bool printable(std::string_view text);
// host, host:port or [ipv6]:port, and a path
[[nodiscard]] bool parse_address(std::string_view text, const char *port, Address &out);

using SharedKey = std::array<std::uint8_t, 48>;

class Connection {
public:
    // name: who is at the other end, for messages. interrupted: asked while waiting, several times in a second
    Connection(std::string name, std::chrono::milliseconds limit, std::function<Status()> interrupted = {});
    ~Connection();
    Connection(const Connection &) = delete;
    Connection &operator=(const Connection &) = delete;

    [[nodiscard]] Status connect(const Address &address);
    // Trusts the certificates in ca_file, or else those of the system. The certificate must be for this host.
    [[nodiscard]] Status secure(const std::string &host, const std::string &ca_file);
    // TLS 1.3 for both sides that have the same key, and no certificates
    [[nodiscard]] Status secure_with_key(const SharedKey &key, bool server);
    // Whether bytes come within this time, or the other side has closed the connection
    [[nodiscard]] bool wait_for_bytes(std::chrono::milliseconds limit) const;
    [[nodiscard]] Status send(std::string_view text);
    // Without the end of the line
    [[nodiscard]] Status receive_line(std::string &line);
    [[nodiscard]] Status receive(std::size_t count, std::string &bytes);
    // What came before TLS began is not part of it.
    [[nodiscard]] bool nothing_waits() const;
    void extend(std::chrono::milliseconds limit); // From now on
    [[nodiscard]] Status failed(const std::string &why) const;

private:
    friend class Listener;
    struct State;
    std::unique_ptr<State> state_;
};

class Listener {
public:
    Listener();
    ~Listener();
    Listener(const Listener &) = delete;
    Listener &operator=(const Listener &) = delete;

    [[nodiscard]] Status open(const Address &address);
    // The next connection, or none within this time
    [[nodiscard]] std::unique_ptr<Connection> accept(std::chrono::milliseconds wait, std::chrono::milliseconds limit,
                                                     std::function<Status()> interrupted);

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace ugarit::framework::net

#endif // UGARIT_FRAMEWORK_NETWORK_HPP
