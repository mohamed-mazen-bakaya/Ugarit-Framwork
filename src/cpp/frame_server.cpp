#include "sockets.hpp"

#include "ugarit/framework/frame_server.hpp"

#include "tls_context.hpp"
#include "ugarit/framework/statement_limits.hpp"
#include "ugarit/framework/wire_frame.h"
#include "ugarit/framework/wire_message.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <limits>
#include <list>
#include <mutex>
#include <new>
#include <span>
#include <stop_token>
#include <system_error>
#include <thread>
#include <unordered_map>

namespace ugarit::framework::net {

namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
constexpr std::uint16_t wire_version = UGARIT_WIRE_PROTOCOL_V1 << 8U;
constexpr std::size_t packet_limit = 16U * 1024U * 1024U;
constexpr std::size_t login_limit = 2048U;
constexpr std::string_view browser_protocol = "http/1.1";

Status error(ugarit_status_t code, const char *message) { return Status::Error(code, StatusDetail::NONE, message); }

std::vector<std::uint8_t> failure(ugarit_status_t code, const char *message) { return encode_error(error(code, message), message); }

struct Frame {
    ugarit_wire_header_t header{};
    std::vector<std::uint8_t> payload;
    ~Frame() { if (!payload.empty()) ugarit_crypto_cleanse(payload.data(), payload.size()); }
};

bool wait_for_socket(NativeSocket socket, bool write, Clock::time_point deadline,
                     std::stop_token stop) {
    while (!stop.stop_requested() && Clock::now() < deadline) {
        const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        std::vector<PollEntry> entry{{socket, static_cast<short>(write ? POLLOUT : POLLIN), 0}};
        const int result = poll_sockets(entry, std::clamp<std::chrono::milliseconds>(left, 1ms, 100ms));
        if (result < 0) return false;
        if (result > 0) return !stop.stop_requested() && Clock::now() < deadline;
    }
    return false;
}

// Connections that may see the page have app data.
int select_protocol(SSL *tls, const unsigned char **selected, unsigned char *selected_size,
                          const unsigned char *offered, unsigned int size, void *arg) {
    const auto find = [&](std::string_view protocol) {
        const auto *name = offered;
        for (auto left = size; left != 0U;) {
            const auto length = *name++;
            if (length == 0 || length >= left) break;
            if (std::string_view(reinterpret_cast<const char *>(name), length) == protocol) {
                *selected = name;
                *selected_size = length;
                return true;
            }
            name += length;
            left -= 1U + length;
        }
        return false;
    };
    if (find(*static_cast<const std::string_view *>(arg))) return SSL_TLSEXT_ERR_OK;
    return SSL_get_app_data(tls) != nullptr && find(browser_protocol) ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_ALERT_FATAL;
}

class TlsStream : public CancelRequest {
public:
    TlsStream(SSL *tls, NativeSocket socket, std::stop_token stop, const ServerConfig &config)
        : tls_(tls), socket_(socket), stop_(stop), config_(config),
          expires_(config.session_timeout.count() ? Clock::now() + config.session_timeout : Clock::time_point::max()) {}

    bool handshake(std::string_view protocol) {
        if constexpr (sizeof(NativeSocket) > sizeof(int)) {
            if (socket_ > static_cast<NativeSocket>(std::numeric_limits<int>::max())) return false;
        }
        if (SSL_set_fd(tls_, static_cast<int>(socket_)) != 1) return false;
        if (!perform([&] { return SSL_accept(tls_); }, std::min(expires_, Clock::now() + config_.handshake_timeout))) return false;
        const unsigned char *selected = nullptr;
        unsigned int size = 0;
        SSL_get0_alpn_selected(tls_, &selected, &size);
        if (selected == nullptr) return config_.http; // Clients of HTTP need not name it.
        const std::string_view name(reinterpret_cast<const char *>(selected), size);
        browser_ = name != protocol && name == browser_protocol && SSL_get_app_data(tls_) != nullptr;
        return browser_ || name == protocol;
    }
    bool browser() const { return browser_; } // That wants the page

    // For the page. Takes what has come, at least one byte.
    bool read_some(std::string &bytes) {
        std::array<char, 4096> part{};
        std::size_t count = 0;
        if (!perform([&] { return SSL_read_ex(tls_, part.data(), part.size(), &count); }, deadline())) return false;
        bytes.append(part.data(), count);
        return true;
    }
    bool send_all(std::string_view text) { return write({reinterpret_cast<const std::uint8_t *>(text.data()), text.size()}, deadline()); }

    void begin_authentication() { auth_deadline_ = Clock::now() + config_.auth_timeout; }
    void end_authentication() { auth_deadline_ = Clock::time_point::max(); }
    ugarit_status_t frame_status = UGARIT_OK;

    bool read_frame(Frame &frame, std::size_t limit) {
        std::array<std::uint8_t, UGARIT_WIRE_HEADER_BYTES> buffer{};
        frame_status = UGARIT_OK;
        // An idle client may wait longer than a peer partway through a frame.
        // The header may have come while the last statement ran.
        auto header = std::span(buffer);
        std::copy_n(early_.begin(), early_size_, header.begin());
        if (early_size_ == 0U) {
            if (!read(header.first(1), std::min({expires_, auth_deadline_, Clock::now() + config_.idle_timeout})))
                return false;
            early_size_ = 1U;
        }
        const auto until = deadline();
        if (!read(header.subspan(std::exchange(early_size_, 0U)), until)) return false;
        frame_status = ugarit_wire_decode_header(buffer.data(), &frame.header);
        if (frame_status == UGARIT_OK && frame.header.version_flags != wire_version)
            frame_status = UGARIT_ERR_INVALID_ARG;
        if (frame_status == UGARIT_OK && frame.header.payload_len > limit)
            frame_status = UGARIT_ERR_LIMIT_EXCEEDED;
        if (frame_status != UGARIT_OK) return false;
        frame.payload.resize(frame.header.payload_len);
        return read(frame.payload, until);
    }

    bool send_frame(std::uint16_t type, std::span<const std::uint8_t> payload) {
        std::array<std::uint8_t, UGARIT_WIRE_HEADER_BYTES> buffer{};
        const ugarit_wire_header_t header{wire_version, type, static_cast<std::uint32_t>(payload.size())};
        if (ugarit_wire_encode_header(&header, buffer.data()) != UGARIT_OK) return false;
        // The header leaves with the first bytes of the payload. In a packet of
        // its own it would delay the rest until the peer acknowledges it.
        const auto until = deadline();
        const auto first = payload.first(std::min(payload.size(), first_record - buffer.size()));
        std::vector<std::uint8_t> record(buffer.begin(), buffer.end());
        record.insert(record.end(), first.begin(), first.end());
        const bool sent = write(record, until) && write(payload.subspan(first.size()), until);
        ugarit_crypto_cleanse(record.data(), record.size());
        return sent;
    }

    bool send_text(std::uint16_t type, std::string_view value) {
        return send_frame(type, {reinterpret_cast<const std::uint8_t *>(value.data()), value.size()});
    }

    bool export_binding(std::vector<std::uint8_t> &binding) { return net::export_binding(tls_, binding); }

    // What a client that is logged in needs next. None of these functions waits.
    enum class Step { done, read, write, failed };

    // Goes on with the next frame. done: it is complete.
    Step receive(Frame &frame, std::size_t limit) {
        frame_status = UGARIT_OK;
        if (early_size_ != 0U && until_ == Clock::time_point{}) until_ = deadline(); // It began while the last statement ran.
        while (early_size_ < early_.size()) {
            std::size_t count = 0;
            const auto step = take(early_.data() + early_size_, early_.size() - early_size_, count);
            if (step != Step::done) return step;
            if (early_size_ == 0U) until_ = deadline();
            early_size_ += count;
        }
        if (!known_) {
            frame_status = ugarit_wire_decode_header(early_.data(), &frame.header);
            if (frame_status == UGARIT_OK && frame.header.version_flags != wire_version) frame_status = UGARIT_ERR_INVALID_ARG;
            if (frame_status == UGARIT_OK && frame.header.payload_len > limit) frame_status = UGARIT_ERR_LIMIT_EXCEEDED;
            if (frame_status != UGARIT_OK) return Step::failed;
            known_ = true;
            received_ = 0U;
        }
        while (received_ < frame.header.payload_len) {
            if (received_ == frame.payload.size()) {
                // Memory for what has come, and not for what a client only announces
                std::vector<std::uint8_t> larger(std::min<std::size_t>(frame.header.payload_len, std::max<std::size_t>(65536U, received_ * 2U)));
                std::copy(frame.payload.begin(), frame.payload.end(), larger.begin());
                frame.payload.swap(larger);
                if (!larger.empty()) ugarit_crypto_cleanse(larger.data(), larger.size());
            }
            std::size_t count = 0;
            const auto step = take(frame.payload.data() + received_, frame.payload.size() - received_, count);
            if (step != Step::done) return step;
            received_ += count;
        }
        known_ = false;
        early_size_ = 0U;
        until_ = {};
        return Step::done;
    }

    // The same for HTTP. state says more about it when a client waits for an answer.
    Step receive(http::Reader &reader, http::Request &request, std::size_t limit, http::Reader::State &state) {
        in_.append(reinterpret_cast<const char *>(early_.data()), std::exchange(early_size_, 0U));
        while (true) {
            if (!in_.empty() && until_ == Clock::time_point{}) until_ = deadline();
            state = reader.read(in_, limit, request);
            if (state == http::Reader::State::done) until_ = {};
            if (state != http::Reader::State::more) return Step::done;
            std::array<std::uint8_t, 16384> part{};
            std::size_t count = 0;
            const auto step = take(part.data(), part.size(), count);
            if (step != Step::done) return step;
            in_.append(reinterpret_cast<const char *>(part.data()), count);
            ugarit_crypto_cleanse(part.data(), count);
        }
    }

    void answer(std::string_view text) {
        out_.assign(text.begin(), text.end());
        sent_ = 0U;
        write_until_ = deadline();
    }

    // The answer, which flush sends
    void answer(std::uint16_t type, std::span<const std::uint8_t> payload) {
        out_.assign(UGARIT_WIRE_HEADER_BYTES, 0U);
        const ugarit_wire_header_t header{wire_version, type, static_cast<std::uint32_t>(payload.size())};
        (void)ugarit_wire_encode_header(&header, out_.data());
        out_.insert(out_.end(), payload.begin(), payload.end());
        sent_ = 0U;
        write_until_ = deadline();
    }

    Step flush() {
        while (sent_ < out_.size()) {
            ERR_clear_error();
            std::size_t count = 0;
            const int result = SSL_write_ex(tls_, out_.data() + sent_, std::min<std::size_t>(out_.size() - sent_, 262144U), &count);
            if (result != 1) return step_of(result);
            sent_ += count;
        }
        if (!out_.empty()) ugarit_crypto_cleanse(out_.data(), out_.size());
        out_ = {};
        sent_ = 0U;
        return Step::done;
    }

    // Until when the client may take for what it does now
    Clock::time_point patience() const {
        if (!out_.empty()) return write_until_;
        return until_ != Clock::time_point{} ? until_ : std::min({expires_, auth_deadline_, Clock::now() + config_.idle_timeout});
    }
    bool expired() const { return Clock::now() >= expires_; }

    bool stopped() const { return stop_.stop_requested(); }

    void begin_statement() { cancelled_ = false; }

    // Looks for a cancel message, and also stops the statement of a client that
    // has gone or of a server that stops. Runs on the thread of the statement.
    bool cancelled() override {
        if (cancelled_ || stopped()) return true;
        const auto now = Clock::now();
        if (now < next_look_) return false;
        next_look_ = now + std::chrono::milliseconds(20);
        while (early_size_ < early_.size()) {
            ERR_clear_error();
            std::size_t count = 0;
            const int result = SSL_read_ex(tls_, early_.data() + early_size_, early_.size() - early_size_, &count);
            if (result != 1) {
                const int ssl_error = SSL_get_error(tls_, result);
                cancelled_ = ssl_error != SSL_ERROR_WANT_READ && ssl_error != SSL_ERROR_WANT_WRITE;
                return cancelled_;
            }
            early_size_ += count;
        }
        ugarit_wire_header_t header{};
        if (!config_.http && ugarit_wire_decode_header(early_.data(), &header) == UGARIT_OK && header.version_flags == wire_version &&
            is_cancel(header)) {
            early_size_ = 0U;
            cancelled_ = true;
        }
        return cancelled_; // Another message waits for its turn.
    }

    static bool is_cancel(const ugarit_wire_header_t &header) {
        return header.msg_type == UGARIT_WIRE_MSG_CANCEL && header.payload_len == 0U;
    }

private:
    static constexpr std::size_t first_record = 16384U;

    Step step_of(int result) const {
        const int ssl_error = SSL_get_error(tls_, result);
        return ssl_error == SSL_ERROR_WANT_READ ? Step::read : ssl_error == SSL_ERROR_WANT_WRITE ? Step::write : Step::failed;
    }
    Step take(std::uint8_t *to, std::size_t most, std::size_t &count) {
        ERR_clear_error();
        const int result = SSL_read_ex(tls_, to, most, &count);
        return result == 1 ? Step::done : step_of(result);
    }

    Clock::time_point deadline() const { return std::min({expires_, auth_deadline_, Clock::now() + config_.io_timeout}); }

    template <class Operation>
    bool perform(Operation operation, Clock::time_point until) {
        while (!stop_.stop_requested() && Clock::now() < until) {
            ERR_clear_error();
            const int result = operation();
            if (result == 1) return true;
            const int ssl_error = SSL_get_error(tls_, result);
            if (ssl_error != SSL_ERROR_WANT_READ && ssl_error != SSL_ERROR_WANT_WRITE) return false;
            if (!wait_for_socket(socket_, ssl_error == SSL_ERROR_WANT_WRITE, until, stop_)) return false;
        }
        return false;
    }

    bool read(std::span<std::uint8_t> buffer, Clock::time_point until) {
        while (!buffer.empty()) {
            std::size_t count = 0;
            if (!perform([&] { return SSL_read_ex(tls_, buffer.data(), buffer.size(), &count); }, until)) return false;
            buffer = buffer.subspan(count);
        }
        return true;
    }

    bool write(std::span<const std::uint8_t> buffer, Clock::time_point until) {
        while (!buffer.empty()) {
            std::size_t count = 0;
            if (!perform([&] { return SSL_write_ex(tls_, buffer.data(), buffer.size(), &count); }, until)) return false;
            buffer = buffer.subspan(count);
        }
        return true;
    }

    SSL *tls_;
    NativeSocket socket_;
    std::stop_token stop_;
    const ServerConfig &config_;
    Clock::time_point auth_deadline_ = Clock::time_point::max();
    Clock::time_point expires_;
    std::array<std::uint8_t, UGARIT_WIRE_HEADER_BYTES> early_{};
    std::size_t early_size_ = 0U;
    bool known_ = false; // The header, whose frame is not complete
    std::size_t received_ = 0U;
    std::string in_; // Of HTTP
    std::vector<std::uint8_t> out_;
    std::size_t sent_ = 0U;
    Clock::time_point until_{}, write_until_{}; // Of the frame that comes, and of the answer
    Clock::time_point next_look_{};
    bool cancelled_ = false;
    bool browser_ = false;
};

// One client. It logs in with a thread of its own. After that it belongs to a worker, to the
// thread that waits for the sockets, or to one of the queues.
struct Connection {
    enum class Stage { login, waiting, session, finished };

    Connection(Socket &&accepted, std::string address, bool local) : socket(std::move(accepted)), source(std::move(address)), sees_page(local) {}

    // Wakes a thread that waits for the peer.
    void close() {
        stop.request_stop();
#ifdef _WIN32
        (void)shutdown(socket.get(), SD_BOTH);
#else
        (void)shutdown(socket.get(), SHUT_RDWR);
#endif
    }

    Socket socket;
    std::string source;
    bool sees_page; // A browser at the other end would be on this computer.
    std::stop_source stop;
    Stage stage = Stage::login; // This and closing are guarded by the mutex of the server.
    bool closing = false;

    std::unique_ptr<SSL, decltype(&SSL_free)> tls{nullptr, SSL_free};
    std::unique_ptr<TlsStream> stream;
    std::unique_ptr<ServiceSession> session;
    Frame frame;              // That has come so far
    http::Reader reader;      // The same for HTTP
    http::Request request;
    bool known = false;       // A client of HTTP that has logged in
    bool complete = false;    // It is a statement that waits for its turn.
    bool last_answer = false; // The connection ends after it.
    bool holds_place = false; // One of the shared sessions
    bool waits_for_place = false;
    bool in_transaction = false;
    TlsStream::Step wait = TlsStream::Step::read;
    Clock::time_point until{}; // The end of the wait

    std::jthread thread; // Joins before the socket closes
};

std::string_view string_view_of(std::span<const std::uint8_t> bytes) {
    return bytes.empty() ? std::string_view{} :
        std::string_view(reinterpret_cast<const char *>(bytes.data()), bytes.size());
}

} // namespace

http::Response Service::refuse(int status, std::string_view message) {
    http::Response out;
    out.status = status;
    out.type = "text/plain";
    out.body = message;
    return out;
}

class FrameServer::Impl {
public:
    Impl(Service &service, const ServerConfig &config, int family, const std::array<std::uint8_t, 32> &secret)
        : listener(socket(family, SOCK_STREAM, IPPROTO_TCP)), service_(service), config_(config), protocol_(config_.protocol), unknown_users(secret) {}

    ~Impl() {
        acceptor = {};
        {
            std::lock_guard lock(mutex);
            stopping = true;
            for (auto &connection : connections) connection.close();
        }
        changed.notify_all();
        work.notify_all();
        wake();
    }

    Status open(std::string_view listen_address) {
        if (!runtime.ready || !listener.valid() || !make_nonblocking(listener.get())) {
            return error(UGARIT_ERR_IO, "Could not initialize listener socket");
        }
        sockaddr_storage address{};
        AddressLength length = 0;
        if (listen_address.empty() || listen_address.size() >= INET6_ADDRSTRLEN ||
            listen_address.find('\0') != std::string_view::npos)
            return error(UGARIT_ERR_INVALID_ARG, "A numeric unicast address is required");
        const std::string ip(listen_address);
        if (ip.find(':') != std::string::npos) {
            sockaddr_in6 addr{};
            addr.sin6_family = AF_INET6;
            addr.sin6_port = htons(config_.port);
            if (inet_pton(AF_INET6, ip.c_str(), &addr.sin6_addr) != 1 ||
                IN6_IS_ADDR_UNSPECIFIED(&addr.sin6_addr) || IN6_IS_ADDR_MULTICAST(&addr.sin6_addr) ||
                IN6_IS_ADDR_V4MAPPED(&addr.sin6_addr) || IN6_IS_ADDR_LINKLOCAL(&addr.sin6_addr))
                return error(UGARIT_ERR_INVALID_ARG, "A single, unscoped IPv6 unicast address is required");
            const int v6_only = 1;
            if (setsockopt(listener.get(), IPPROTO_IPV6, IPV6_V6ONLY,
                           reinterpret_cast<const char *>(&v6_only), sizeof(v6_only)) != 0)
                return error(UGARIT_ERR_IO, "Could not restrict listener to IPv6");
            std::memcpy(&address, &addr, sizeof(addr));
            length = sizeof(addr);
        } else {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(config_.port);
            if (inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1 ||
                (ntohl(addr.sin_addr.s_addr) >> 24U) == 0 || (ntohl(addr.sin_addr.s_addr) >> 24U) >= 224)
                return error(UGARIT_ERR_INVALID_ARG, "A single IPv4 unicast address is required");
            std::memcpy(&address, &addr, sizeof(addr));
            length = sizeof(addr);
        }
        const auto status = server_context({config_.certificate_file, config_.private_key_file, config_.client_ca_file}, config_.client_certificates, tls);
        if (!status.ok()) return status;
        SSL_CTX_set_alpn_select_cb(tls.get(), select_protocol, &protocol_);
#ifdef _WIN32
        const BOOL exclusive = TRUE;
        if (setsockopt(listener.get(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                       reinterpret_cast<const char *>(&exclusive), sizeof(exclusive)) != 0) {
            return error(UGARIT_ERR_IO, "Could not reserve listener address");
        }
#else
        // Or a server that starts again waits a minute for the connections from before.
        const int again = 1;
        if (setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR, &again, sizeof(again)) != 0) return error(UGARIT_ERR_IO, "Could not reserve listener address");
#endif
        if (bind(listener.get(), reinterpret_cast<const sockaddr *>(&address), length) != 0 ||
            listen(listener.get(), listen_backlog) != 0) {
            return error(UGARIT_ERR_IO, "Could not bind the requested address");
        }
        sockaddr_storage bound{};
        length = sizeof(bound);
        if (getsockname(listener.get(), reinterpret_cast<sockaddr *>(&bound), &length) != 0 ||
            bound.ss_family != address.ss_family)
            return error(UGARIT_ERR_IO, "Could not obtain listener port");
        port = ntohs(bound.ss_family == AF_INET6 ? reinterpret_cast<sockaddr_in6 *>(&bound)->sin6_port :
                                                  reinterpret_cast<sockaddr_in *>(&bound)->sin_port);
        if (!open_waker()) return error(UGARIT_ERR_IO, "Could not start the TLS listener");
        try {
            for (std::size_t i = 0; i < config_.connection_workers; ++i) {
                workers.emplace_back([this] { run_thread([this] { run_worker(false); }); });
            }
            waiter = std::jthread([this] { run_thread([this] { run_waiter(); }); });
            acceptor = std::jthread([this](std::stop_token stop) { run_acceptor(stop); });
        } catch (const std::system_error &) {
            return error(UGARIT_ERR_IO, "Could not start the TLS listener");
        } catch (const std::bad_alloc &) {
            return error(UGARIT_ERR_LIMIT_EXCEEDED, "Could not allocate the TLS listener");
        }
        return Status::Ok();
    }

    std::uint16_t port = 0;

private:
    static constexpr int listen_backlog = 128;

    void run_acceptor(std::stop_token stop) {
        while (!stop.stop_requested() && !!service_.available()) {
            remove_finished();
            if (!wait_for_socket(listener.get(), false, Clock::now() + 200ms, stop)) continue;
            sockaddr_storage peer{};
            AddressLength length = sizeof(peer);
            Socket socket(accept(listener.get(), reinterpret_cast<sockaddr *>(&peer), &length));
            if (!socket.valid() || !make_nonblocking(socket.get())) continue;
            const int no_delay = 1;
            (void)setsockopt(socket.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&no_delay), sizeof(no_delay));
            const void *address = nullptr;
            if (peer.ss_family == AF_INET) {
                const auto &ip = reinterpret_cast<const sockaddr_in *>(&peer)->sin_addr;
                if (config_.only_this_computer && ntohl(ip.s_addr) != INADDR_LOOPBACK) continue;
                address = &ip;
            } else if (peer.ss_family == AF_INET6) {
                const auto &ip6 = reinterpret_cast<const sockaddr_in6 *>(&peer)->sin6_addr;
                if (config_.only_this_computer && !IN6_IS_ADDR_LOOPBACK(&ip6)) continue;
                address = &ip6;
            } else continue;
            char source[INET6_ADDRSTRLEN]{};
            if (!inet_ntop(peer.ss_family, address, source, sizeof(source))) continue;
            try {
                const bool sees_page = config_.page_for_this_computer && from_this_computer(socket.get(), peer);
                admit(std::move(socket), source, sees_page, stop);
            } catch (const std::bad_alloc &) {
                // The connection closes if there is no memory or thread for it.
            } catch (const std::system_error &) {
            }
        }
    }

    // Its own address is at both ends, or the one of the loopback.
    static bool from_this_computer(NativeSocket socket, const sockaddr_storage &peer) {
        sockaddr_storage own{};
        AddressLength length = sizeof(own);
        if (getsockname(socket, reinterpret_cast<sockaddr *>(&own), &length) != 0 || own.ss_family != peer.ss_family) return false;
        if (peer.ss_family == AF_INET) {
            const auto &from = reinterpret_cast<const sockaddr_in &>(peer).sin_addr;
            return ntohl(from.s_addr) >> 24U == 127U || from.s_addr == reinterpret_cast<const sockaddr_in &>(own).sin_addr.s_addr;
        }
        const auto &from = reinterpret_cast<const sockaddr_in6 &>(peer).sin6_addr;
        return IN6_IS_ADDR_LOOPBACK(&from) || std::memcmp(&from, &reinterpret_cast<const sockaddr_in6 &>(own).sin6_addr, sizeof(from)) == 0;
    }

    void remove_finished() {
        std::list<Connection> finished;
        std::lock_guard lock(mutex);
        for (auto it = connections.begin(); it != connections.end();) {
            const auto next = std::next(it);
            if (it->stage == Connection::Stage::finished) finished.splice(finished.end(), connections, it);
            it = next;
        }
        // Their threads need no lock any more, so they may end after it is gone.
    }

    std::size_t count(Connection::Stage stage) const {
        return static_cast<std::size_t>(std::count_if(connections.begin(), connections.end(),
                                                      [&](const auto &item) { return item.stage == stage; }));
    }

    std::size_t without_session() const { return count(Connection::Stage::login) + count(Connection::Stage::waiting); }

    // Clients that do not log in must not keep others out. When all places are
    // taken, the oldest connection of the address that holds most of them goes.
    void make_room(std::unique_lock<std::mutex> &lock, std::stop_token stop) {
        if (without_session() < config_.queued_connections) return;
        const auto stage = count(Connection::Stage::login) != 0U ? Connection::Stage::login : Connection::Stage::waiting;
        std::unordered_map<std::string_view, std::size_t> by_source;
        for (const auto &item : connections) by_source[item.source] += item.stage == stage ? 1U : 0U;
        Connection *victim = nullptr;
        for (auto &item : connections) {
            if (item.stage != stage || item.closing) continue;
            if (!victim || by_source[item.source] > by_source[victim->source]) victim = &item;
        }
        if (victim) {
            victim->closing = true;
            victim->close();
            wake();
        }
        (void)changed.wait_for(lock, stop, 1s, [&] { return without_session() < config_.queued_connections; });
    }

    void admit(Socket &&socket, const char *source, bool sees_page, std::stop_token stop) {
        std::unique_lock lock(mutex);
        make_room(lock, stop);
        if (stop.stop_requested() || without_session() >= config_.queued_connections) return;
        auto &connection = connections.emplace_back(std::move(socket), source, sees_page);
        try {
            connection.thread = std::jthread([this, &connection] {
                bool entered = false;
                run_thread([&] { entered = enter(connection); });
                if (!entered) finish(connection);
            });
        } catch (...) {
            connections.pop_back();
            throw;
        }
    }

    void set_stage(Connection &connection, Connection::Stage stage) {
        {
            std::lock_guard lock(mutex);
            connection.stage = stage;
        }
        changed.notify_all();
    }

    template <class Work> static void run_thread(Work &&run) {
#ifndef _WIN32
        // A peer may close during an OpenSSL socket write. Block SIGPIPE only
        // in this thread so the application retains its own signal policy.
        sigset_t signals;
        sigemptyset(&signals);
        sigaddset(&signals, SIGPIPE);
        if (pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) return;
#endif
        try {
            run();
        } catch (const std::exception &) {
            // Only a login that fails gets here.
        }
    }

    // Its locks are free when this returns.
    void finish(Connection &connection) {
        connection.session.reset();
        connection.stream.reset();
        connection.tls.reset();
        if (connection.holds_place) give_back(connection);
        connection.close();
        set_stage(connection, Connection::Stage::finished);
    }

    // A logged-in client gets a place, or waits for one.
    bool enter_session(Connection &connection, std::stop_token stop) {
        set_stage(connection, Connection::Stage::waiting);
        std::unique_lock lock(mutex);
        if (!changed.wait_for(lock, stop, config_.io_timeout,
                              [&] { return count(Connection::Stage::session) < config_.max_clients; })) {
            return false;
        }
        connection.stage = Connection::Stage::session;
        lock.unlock();
        changed.notify_all();
        return true;
    }

    Status login(TlsStream &stream, const std::string &source, std::unique_ptr<ServiceSession> &session) {
        const auto denied = [] { return error(UGARIT_ERR_PERMISSION_DENIED, "Authentication failed"); };
        const auto now = [] {
            return static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
        };
        if (!limiter.check_allowed("", source, now()).ok()) return denied();
        Frame first;
        if (!stream.read_frame(first, login_limit)) {
            if (stream.frame_status != UGARIT_OK) limiter.record_failure("", source, now());
            return denied();
        }
        if (first.header.msg_type != UGARIT_WIRE_MSG_AUTH_CLIENT_FIRST) {
            limiter.record_failure("", source, now());
            return denied();
        }
        std::vector<std::uint8_t> binding;
        if (!stream.export_binding(binding)) return denied();
        if (!service_.available()) return denied();
        std::unique_ptr<ServiceSession> pending;
        std::string username;
        ScramServerSession exchange(
            [&](const std::string &user, AuthUserRecord *record, bool *real) {
                username = user;
                auto status = limiter.check_allowed(user, source, now());
                if (!status.ok()) return status;
                status = service_.find_user(user, *record, pending);
                if (status.code == UGARIT_ERR_NOT_FOUND) return unknown_users.challenge_for_user(user, record, real);
                *real = status.ok();
                return status;
            }, std::move(binding));
        std::string server_first;
        if (!exchange.process_client_first(std::string(string_view_of(first.payload)), &server_first).ok()) {
            if (username.empty()) limiter.record_failure("", source, now());
            return denied();
        }
        if (!stream.send_text(UGARIT_WIRE_MSG_AUTH_SERVER_FIRST, server_first)) return denied();

        Frame final;
        std::string server_final;
        if (!stream.read_frame(final, login_limit) || final.header.msg_type != UGARIT_WIRE_MSG_AUTH_CLIENT_FINAL ||
            !exchange.process_client_final(std::string(string_view_of(final.payload)), &server_final).ok()) {
            if (stream.stopped()) return denied(); // Not the client's failure
            limiter.record_failure(username, source, now());
            return denied();
        }
        if (!pending || !service_.confirm(*pending).ok() ||
            !stream.send_text(UGARIT_WIRE_MSG_AUTH_SERVER_FINAL, server_final)) return denied();
        limiter.record_success(username, source);
        session = std::move(pending);
        return Status::Ok();
    }

    // ---- The page for browsers ---------------------------------------------

    // One request for each connection, which never counts as a login that failed
    template <class Receive, class Send> void show_page(Receive &&receive, Send &&send_text) {
        http::Reader reader;
        http::Request request;
        std::string bytes;
        auto state = http::Reader::State::more;
        const auto until = Clock::now() + config_.handshake_timeout;
        while ((state = reader.read(bytes, 0U, request)) == http::Reader::State::more) {
            if (Clock::now() >= until || !receive(bytes)) return;
        }
        http::Response response;
        if (state == http::Reader::State::done) {
            Service::Activity activity;
            activity.running = std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - started);
            activity.max_clients = config_.max_clients;
            {
                const std::lock_guard lock(mutex);
                activity.clients = count(Connection::Stage::session);
            }
            response = service_.page(request, activity);
        } else {
            response = service_.refuse(state == http::Reader::State::too_large ? 413 : 400, "The request is not valid");
        }
        (void)send_text(http::http_text(response, false));
    }

    // Whether the client speaks HTTP without TLS. TLS never begins with a letter.
    bool speaks_plain_http(const Connection &client) const {
        char first = 0;
        return wait_for_socket(client.socket.get(), false, Clock::now() + config_.handshake_timeout, client.stop.get_token()) &&
               recv(client.socket.get(), &first, 1, MSG_PEEK) == 1 && first >= 'A' && first <= 'Z';
    }

    void show_plain_page(const Connection &client) {
        const auto socket = client.socket.get();
        const auto wait = [&](bool write) {
            return wait_for_socket(socket, write, Clock::now() + config_.handshake_timeout, client.stop.get_token());
        };
        show_page(
            [&](std::string &bytes) {
                std::array<char, 4096> part{};
                if (!wait(false)) return false;
                const auto count = recv(socket, part.data(), static_cast<int>(part.size()), 0);
                if (count > 0) bytes.append(part.data(), static_cast<std::size_t>(count));
                return count > 0;
            },
            [&](std::string_view text) {
                while (!text.empty()) {
                    if (!wait(true)) return false;
                    const auto count = send(socket, text.data(), static_cast<int>(text.size()), 0);
                    if (count <= 0) return false;
                    text.remove_prefix(static_cast<std::size_t>(count));
                }
                return true;
            });
    }

    // Logs the client in. After that it belongs to the other threads.
    bool enter(Connection &client) {
        const auto stop = client.stop.get_token();
        if (client.sees_page && speaks_plain_http(client)) {
            show_plain_page(client);
            return false;
        }
        client.tls.reset(SSL_new(tls.get()));
        if (!client.tls) return false;
        if (client.sees_page) SSL_set_app_data(client.tls.get(), &client);
        client.stream = std::make_unique<TlsStream>(client.tls.get(), client.socket.get(), stop, config_);
        auto &stream = *client.stream;
        if (!stream.handshake(protocol_)) return false;
        if (stream.browser()) {
            show_page([&](std::string &bytes) { return stream.read_some(bytes); }, [&](std::string_view text) { return stream.send_all(text); });
            return false;
        }

        stream.begin_authentication();
        if (config_.http) { // Each request says who sends it.
            client.until = stream.patience();
            park(client);
            return true;
        }
        const auto status = login(stream, client.source, client.session);
        if (!status.ok()) {
            (void)stream.send_frame(UGARIT_WIRE_MSG_ERROR, encode_error(status, "Authentication failed"));
            return false;
        }
        if (!enter_session(client, stop)) {
            // The client reads the answer to its first query.
            Frame query;
            stream.begin_authentication();
            if (stream.read_frame(query, config_.max_frame_payload_bytes)) {
                (void)stream.send_frame(UGARIT_WIRE_MSG_ERROR, failure(UGARIT_ERR_LIMIT_EXCEEDED, "All sessions of the server are in use"));
            }
            return false;
        }
        stream.end_authentication();
        client.until = stream.patience();
        park(client);
        return true;
    }

    // ---- Clients that wait -------------------------------------------------

    // A socket that sends to itself ends the wait for the others.
    bool open_waker() {
        sockaddr_in self{};
        self.sin_family = AF_INET;
        self.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        AddressLength length = sizeof(self);
        return waker.valid() && make_nonblocking(waker.get()) && bind(waker.get(), reinterpret_cast<const sockaddr *>(&self), length) == 0 &&
               getsockname(waker.get(), reinterpret_cast<sockaddr *>(&self), &length) == 0 &&
               connect(waker.get(), reinterpret_cast<const sockaddr *>(&self), length) == 0;
    }
    void wake() { (void)send(waker.get(), "", 1, 0); }

    void park(Connection &client) {
        {
            const std::lock_guard lock(mutex);
            arrivals.push_back(&client);
        }
        wake();
    }

    // The one thread for all sockets without a worker
    void run_waiter() {
        std::vector<Connection *> parked;
        std::vector<PollEntry> entries;
        Clock::time_point next_clean{};
        while (true) {
            bool ended = !service_.available();
            {
                const std::lock_guard lock(mutex);
                if (stopping) return;
                parked.insert(parked.end(), arrivals.begin(), arrivals.end());
                arrivals.clear();
                // Statements that got none of the shared sessions in time
                const auto now = Clock::now();
                while (!without_place.empty() && (ended || without_place.front()->until <= now)) {
                    ready.push_back(without_place.front());
                    without_place.pop_front();
                    work.notify_one();
                }
                extra.remove_if([](const Extra &one) { return one.done.load(); });
                // All workers may wait for a lock of a REST session, whose next request can come through any connection.
                if (config_.http && service_.any_transaction() && !ready.empty() && now - last_taken > 500ms) {
                    last_taken = now;
                    add_worker(true);
                }
            }
            if (config_.http && Clock::now() >= next_clean) {
                service_.clean();
                next_clean = Clock::now() + 1s;
            }
            entries.assign(1U, {waker.get(), POLLIN, 0});
            for (const auto *client : parked) {
                entries.push_back({client->socket.get(), static_cast<short>(client->wait == TlsStream::Step::write ? POLLOUT : POLLIN), 0});
            }
            if (!ended && poll_sockets(entries, 100ms) < 0) std::this_thread::sleep_for(10ms);
            if (entries[0].revents != 0) {
                std::array<char, 64> bytes{};
                while (recv(waker.get(), bytes.data(), static_cast<int>(bytes.size()), 0) > 0) {}
            }
            const auto now = Clock::now();
            std::size_t kept = 0;
            for (std::size_t i = 0; i < parked.size(); ++i) {
                auto &client = *parked[i];
                if (ended || client.stop.stop_requested() || (entries[i + 1U].revents == 0 && client.until <= now)) finish(client);
                else if (entries[i + 1U].revents != 0) enqueue(client);
                else parked[kept++] = &client;
            }
            parked.resize(kept);
        }
    }

    // ---- Workers -----------------------------------------------------------

    struct Extra {
        std::atomic<bool> done{false};
        std::jthread thread;
    };

    void enqueue(Connection &client) {
        const std::lock_guard lock(mutex);
        if (!client.in_transaction) {
            if (ready.empty()) last_taken = Clock::now();
            ready.push_back(&client);
            work.notify_one();
            return;
        }
        // All workers may wait for a lock that this client holds, so it never waits for them.
        urgent.push_back(&client);
        work.notify_one();
        if (urgent.size() > idle && !stopping) add_worker(false);
    }

    // One that ends when nothing is urgent. any: it can begin with another client. The caller holds the mutex.
    void add_worker(bool any) {
        auto &one = extra.emplace_back();
        try {
            one.thread = std::jthread([this, any, &one] {
                run_thread([this, any] { run_worker(true, any); });
                one.done = true;
            });
        } catch (const std::system_error &) {
            extra.pop_back(); // The next worker takes it.
        }
    }

    void run_worker(bool temporary, bool any = false) {
        std::unique_lock lock(mutex);
        while (true) {
            if (!temporary) {
                ++idle;
                work.wait(lock, [&] { return stopping || !urgent.empty() || !ready.empty(); });
                --idle;
            }
            if (stopping || (temporary && urgent.empty() && (!std::exchange(any, false) || ready.empty()))) return;
            auto &queue = urgent.empty() ? ready : urgent;
            if (urgent.empty()) last_taken = Clock::now();
            auto &client = *queue.front();
            queue.pop_front();
            lock.unlock();
            bool alive = false;
            try {
                alive = serve(client);
            } catch (const std::exception &) {
                // Such as no memory. Only this connection closes, not the server.
            }
            if (!alive) finish(client);
            lock.lock();
        }
    }

    // Whether another client needs this worker
    bool busy() {
        const std::lock_guard lock(mutex);
        return stopping || idle == 0U || !ready.empty() || !urgent.empty();
    }

    // Goes on with a client until it has to wait. False: the connection has ended.
    // Afterwards the client belongs to another thread.
    bool serve(Connection &client) {
        auto &stream = *client.stream;
        using Step = TlsStream::Step;
        const auto fail = [&](ugarit_status_t code, const char *message) {
            stream.answer(UGARIT_WIRE_MSG_ERROR, failure(code, message));
        };
        for (bool answered = false;;) {
            if (stream.stopped() || stream.expired() || !service_.available()) return false;
            auto step = stream.flush();
            if (step == Step::done && client.last_answer) return false;
            if (step == Step::done && !client.complete) {
                if (answered && std::exchange(answered, false)) {
                    // A client that sends many statements at once takes turns with the others.
                    const std::lock_guard lock(mutex);
                    if (!ready.empty() && !client.in_transaction) {
                        ready.push_back(&client);
                        work.notify_one();
                        return true;
                    }
                }
                if (config_.http) {
                    auto state = http::Reader::State::more;
                    step = stream.receive(client.reader, client.request, config_.max_frame_payload_bytes, state);
                    if (step == Step::done) {
                        answer_request(client, state);
                        answered = true;
                        continue;
                    }
                } else {
                    step = stream.receive(client.frame, config_.max_frame_payload_bytes);
                }
                client.complete = step == Step::done;
                if (step == Step::failed) {
                    if (stream.frame_status != UGARIT_ERR_LIMIT_EXCEEDED) return false;
                    fail(UGARIT_ERR_LIMIT_EXCEEDED, "Frame exceeds configured maximum");
                    client.last_answer = true;
                    continue;
                }
            }
            if (step == Step::failed) return false;
            if (step != Step::done) {
                // The next statement often comes at once.
                if (!busy() && wait_for_socket(client.socket.get(), step == Step::write, Clock::now() + 5ms, client.stop.get_token())) continue;
                client.wait = step;
                client.until = stream.patience();
                if (client.until <= Clock::now()) return false;
                park(client);
                return true;
            }
            if (client.frame.header.msg_type != UGARIT_WIRE_MSG_QUERY) {
                client.complete = false;
                if (TlsStream::is_cancel(client.frame.header)) continue; // Its statement has ended.
                fail(UGARIT_ERR_INVALID_ARG, "SQL query frame required");
                client.last_answer = true;
                continue;
            }
            switch (take_place(client)) {
            case Place::later: return true;
            case Place::none:
                fail(UGARIT_ERR_LIMIT_EXCEEDED, "All sessions of the server are in use");
                break;
            case Place::here: run_statement(client); break;
            }
            Frame().payload.swap(client.frame.payload);
            client.complete = false;
            answered = true;
        }
    }

    void run_statement(Connection &client) {
        auto &stream = *client.stream;
        Service::Answer answer;
        {
            stream.begin_statement();
            const CancelRequestScope cancel(stream);
            const auto text = std::span(client.frame.payload).first(client.frame.header.payload_len);
            answer = service_.run(*client.session, string_view_of(text));
        }
        client.in_transaction = client.session->in_transaction();
        if (client.holds_place && !client.in_transaction) give_back(client);
        stream.answer(answer.type, answer.body);
    }

    // ---- HTTP --------------------------------------------------------------

    void answer_request(Connection &client, http::Reader::State state) {
        auto &stream = *client.stream;
        using State = http::Reader::State;
        http::Response response;
        if (state == State::wants_continue) {
            response.status = 100;
            stream.answer(http::http_text(response, true));
            return;
        }
        if (state != State::done) {
            response = state == State::too_large ? service_.refuse(413, "The request is too large") : service_.refuse(400, "The request is not valid HTTP");
            client.last_answer = true;
            stream.answer(http::http_text(response, false));
            return;
        }
        stream.begin_statement();
        const CancelRequestScope cancel(stream);
        auto outcome = service_.respond(client.request, client.source);
        client.in_transaction = outcome.in_transaction;
        bool keep = client.request.keep_alive;
        if (outcome.known && !client.known) {
            // From now on it does not count as a client that logs in.
            const std::lock_guard lock(mutex);
            client.known = count(Connection::Stage::session) < config_.max_clients;
            if (client.known) client.stage = Connection::Stage::session;
            else keep = false;
        }
        if (client.known) stream.end_authentication();
        client.last_answer = !keep;
        client.request = {};
        stream.answer(http::http_text(outcome.response, keep));
    }

    // ---- Shared sessions ---------------------------------------------------

    enum class Place { here, later, none };

    Place take_place(Connection &client) {
        if (config_.shared_sessions == 0U || client.holds_place) return Place::here;
        const std::lock_guard lock(mutex);
        if (places < config_.shared_sessions) {
            ++places;
            client.holds_place = true;
            client.waits_for_place = false;
            return Place::here;
        }
        if (std::exchange(client.waits_for_place, !client.waits_for_place)) return Place::none; // It has waited long enough.
        client.until = Clock::now() + config_.io_timeout;
        without_place.push_back(&client);
        return Place::later;
    }

    void give_back(Connection &client) {
        const std::lock_guard lock(mutex);
        client.holds_place = false;
        if (without_place.empty()) {
            --places;
            return;
        }
        // The next statement in the line gets it.
        auto &next = *without_place.front();
        without_place.pop_front();
        next.holds_place = true;
        next.waits_for_place = false;
        ready.push_back(&next);
        work.notify_one();
    }

    SocketRuntime runtime;
    Socket listener;
    Service &service_;
    ServerConfig config_;
    std::string_view protocol_;
    const Clock::time_point started = Clock::now();
    TlsContext tls{nullptr, SSL_CTX_free};
    AuthRateLimiter limiter;
    AuthUserStore unknown_users;
    std::mutex mutex;
    std::condition_variable_any changed;
    std::condition_variable work; // For the workers
    bool stopping = false;
    std::size_t idle = 0;   // Workers without a client
    std::size_t places = 0; // Shared sessions in use
    Clock::time_point last_taken{}; // From ready
    std::vector<Connection *> arrivals;
    std::deque<Connection *> urgent, ready, without_place;
    Socket waker{socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)};
    std::list<Connection> connections;
    // All threads join before the members above are destroyed.
    std::list<Extra> extra;
    std::vector<std::jthread> workers;
    std::jthread waiter, acceptor;
};

FrameServer::FrameServer() = default;
FrameServer::~FrameServer() = default;

bool FrameServer::valid(const ServerConfig &config) {
    return !(config.connection_workers == 0U || config.max_clients == 0U || config.queued_connections == 0U || config.queued_connections > 256U ||
             config.io_timeout < 1s || config.io_timeout > 60s ||
             config.session_timeout < 0s || config.session_timeout > 24h ||
             config.handshake_timeout < 1s || config.handshake_timeout > 5min ||
             config.auth_timeout < 1s || config.auth_timeout > 5min ||
             config.idle_timeout < 1s || config.idle_timeout > 24h ||
             config.protocol.empty() || config.protocol.size() > 255U ||
             (config.http && (config.only_this_computer || config.shared_sessions != 0U || config.page_for_this_computer)) ||
             config.max_frame_payload_bytes < 16U || config.max_frame_payload_bytes > packet_limit);
}

Status FrameServer::start(Service &service, const ServerConfig &config, std::string_view address, const std::array<std::uint8_t, 32> &secret) {
    if (impl_) return error(UGARIT_ERR_ALREADY_EXISTS, "TLS server is already running");
    if (!valid(config)) return error(UGARIT_ERR_INVALID_ARG, "Invalid TLS connection bounds");
    const int family = address.find(':') == std::string_view::npos ? AF_INET : AF_INET6;
    auto server = std::make_unique<Impl>(service, config, family, secret);
    auto status = server->open(address);
    if (status.ok()) impl_ = std::move(server);
    return status;
}

void FrameServer::stop() noexcept { impl_.reset(); }

std::uint16_t FrameServer::port() const noexcept { return impl_ ? impl_->port : 0; }

} // namespace ugarit::framework::net
