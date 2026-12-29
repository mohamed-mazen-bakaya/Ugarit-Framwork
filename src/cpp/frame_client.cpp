#include "sockets.hpp"

#include "ugarit/framework/frame_client.hpp"

#include "tls_context.hpp"
#include "ugarit/framework/wire_frame.h"
#include "ugarit/framework/wire_message.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <limits>
#include <mutex>
#include <new>

namespace ugarit::framework::net {

namespace {

using Clock = std::chrono::steady_clock;
constexpr std::uint16_t wire_version = UGARIT_WIRE_PROTOCOL_V1 << 8U;

bool wait_for_socket(NativeSocket sock, bool write, Clock::time_point deadline) noexcept {
    while (Clock::now() < deadline) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        if (remaining.count() <= 0) return false;
#ifdef _WIN32
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(sock, &fds);
        const long ms = static_cast<long>(std::min<long long>(remaining.count(), 100LL));
        timeval tv{0, ms * 1000L};
        fd_set failed = fds; // Where Windows shows that nobody listens there
        const int rc = select(0, write ? nullptr : &fds, write ? &fds : nullptr, write ? &failed : nullptr, &tv);
        if (rc < 0 && WSAGetLastError() != WSAEINTR) return false;
#else
        const int ms = static_cast<int>(std::min<long long>(remaining.count(), 100LL));
        pollfd entry{sock, static_cast<short>(write ? POLLOUT : POLLIN), 0};
        const int rc = poll(&entry, 1, ms);
        if (rc < 0 && errno != EINTR) return false;
#endif
        if (rc > 0) return true;
    }
    return false;
}

ugarit_status_t connect_socket(const std::string &host, std::uint16_t port, std::chrono::milliseconds timeout, Socket &out) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo *res = nullptr;
    const std::string port_str = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        return UGARIT_ERR_IO;
    }
    std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> ai_guard(res, freeaddrinfo);

    const auto deadline = Clock::now() + timeout;
    for (addrinfo *p = res; p != nullptr; p = p->ai_next) {
        Socket s(::socket(p->ai_family, p->ai_socktype, p->ai_protocol));
        if (!s.valid() || !make_nonblocking(s.get())) continue;
#ifdef _WIN32
        const int rc = ::connect(s.get(), p->ai_addr, static_cast<int>(p->ai_addrlen));
        if (rc != 0) {
            const int err = WSAGetLastError();
            if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) continue;
            if (!wait_for_socket(s.get(), true, deadline)) continue;
            int so_err = 0;
            int slen = sizeof(so_err);
            if (getsockopt(s.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&so_err), &slen) != 0 || so_err != 0) {
                continue;
            }
        }
#else
        const int rc = ::connect(s.get(), p->ai_addr, p->ai_addrlen);
        if (rc != 0) {
            if (errno != EINPROGRESS) continue;
            if (!wait_for_socket(s.get(), true, deadline)) continue;
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(s.get(), SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                continue;
            }
        }
#endif
        if constexpr (sizeof(NativeSocket) > sizeof(int)) {
            if (s.get() > static_cast<NativeSocket>(std::numeric_limits<int>::max())) continue;
        }
        const int no_delay = 1;
        (void)setsockopt(s.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&no_delay), sizeof(no_delay));
        out = std::move(s);
        return UGARIT_OK;
    }
    return UGARIT_ERR_IO;
}

} // namespace

ClientOptions::~ClientOptions() {
    if (!password.empty()) ugarit_crypto_cleanse(password.data(), password.size());
}

struct FrameClient::State {
    SocketRuntime runtime;
    Socket socket;
    TlsContext context{nullptr, SSL_CTX_free};
    std::unique_ptr<SSL, decltype(&SSL_free)> tls{nullptr, SSL_free};
    std::chrono::milliseconds io_timeout{};
    std::uint32_t max_payload = 0;

    enum class Statement : std::uint8_t { None, Running, Cancel, CancelSent };
    std::atomic<Statement> statement{Statement::None};

    // Waits for the socket. While a statement runs, this thread also sends the
    // cancel that another thread asks for, because TLS allows only one of them.
    bool wait(bool write, Clock::time_point deadline) {
        constexpr auto slice = std::chrono::milliseconds(50);
        while (Clock::now() < deadline) {
            auto expected = Statement::Cancel;
            if (!write && statement.compare_exchange_strong(expected, Statement::CancelSent) &&
                !send_frame(UGARIT_WIRE_MSG_CANCEL, {})) {
                return false;
            }
            const auto until = std::min(deadline, Clock::now() + slice);
            if (wait_for_socket(socket.get(), write, until)) return true;
            if (Clock::now() < until) return false; // Not a timeout
        }
        return false;
    }

    bool perform_ssl(auto op, Clock::time_point deadline) {
        while (Clock::now() < deadline) {
            ERR_clear_error();
            const int rc = op();
            if (rc == 1) return true;
            const int err = SSL_get_error(tls.get(), rc);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return false;
            if (!wait(err == SSL_ERROR_WANT_WRITE, deadline)) return false;
        }
        return false;
    }

    bool write_all(std::span<const std::uint8_t> data, Clock::time_point deadline) {
        while (!data.empty()) {
            std::size_t wrote = 0;
            if (!perform_ssl([&] { return SSL_write_ex(tls.get(), data.data(), data.size(), &wrote); }, deadline) ||
                wrote == 0) {
                return false;
            }
            data = data.subspan(wrote);
        }
        return true;
    }

    bool read_all(std::span<std::uint8_t> data, Clock::time_point deadline) {
        while (!data.empty()) {
            std::size_t got = 0;
            if (!perform_ssl([&] { return SSL_read_ex(tls.get(), data.data(), data.size(), &got); }, deadline) ||
                got == 0) {
                return false;
            }
            data = data.subspan(got);
        }
        return true;
    }

    bool send_frame(std::uint16_t type, std::span<const std::uint8_t> payload) {
        if (payload.size() > max_payload) return false;
        std::array<std::uint8_t, UGARIT_WIRE_HEADER_BYTES> hdr{};
        const ugarit_wire_header_t h{wire_version, type, static_cast<std::uint32_t>(payload.size())};
        if (ugarit_wire_encode_header(&h, hdr.data()) != UGARIT_OK) return false;
        // The header leaves with the first bytes of the payload. In a packet of
        // its own it would delay the rest until the server acknowledges it.
        const auto deadline = Clock::now() + io_timeout;
        constexpr std::size_t first_record = 16384U;
        const auto first = payload.first(std::min(payload.size(), first_record - hdr.size()));
        std::vector<std::uint8_t> record(hdr.begin(), hdr.end());
        record.insert(record.end(), first.begin(), first.end());
        const bool sent = write_all(record, deadline) && write_all(payload.subspan(first.size()), deadline);
        ugarit_crypto_cleanse(record.data(), record.size());
        return sent;
    }

    bool send_text(std::uint16_t type, std::string_view text) {
        return send_frame(type, {reinterpret_cast<const std::uint8_t *>(text.data()), text.size()});
    }

    ugarit_status_t receive_frame(std::uint16_t &out_type, std::vector<std::uint8_t> &out_payload) {
        std::array<std::uint8_t, UGARIT_WIRE_HEADER_BYTES> hdr{};
        const auto deadline = Clock::now() + io_timeout;
        if (!read_all(hdr, deadline)) {
            return UGARIT_ERR_TLS;
        }
        ugarit_wire_header_t h{};
        const ugarit_status_t dec = ugarit_wire_decode_header(hdr.data(), &h);
        if (dec != UGARIT_OK) return dec;
        if (h.version_flags != wire_version) return UGARIT_ERR_CORRUPTION;
        if (h.payload_len > max_payload) return UGARIT_ERR_LIMIT_EXCEEDED;
        out_payload.resize(h.payload_len);
        if (!read_all(out_payload, deadline)) {
            return UGARIT_ERR_TLS;
        }
        out_type = h.msg_type;
        return UGARIT_OK;
    }
};

FrameClient::FrameClient() : state_(std::make_unique<State>()) {}

FrameClient::~FrameClient() {
    if (!state_->tls) return;
    ERR_clear_error();
    (void)SSL_shutdown(state_->tls.get());
    ERR_clear_error();
}

ugarit_status_t FrameClient::connect(const ClientOptions &options, std::unique_ptr<FrameClient> &out) {
    try {
#ifndef _WIN32
        static std::once_flag sigpipe_once;
        std::call_once(sigpipe_once, [] {
            struct sigaction sa{};
            sa.sa_handler = SIG_IGN;
            sigemptyset(&sa.sa_mask);
            sa.sa_flags = 0;
            (void)sigaction(SIGPIPE, &sa, nullptr);
        });
#endif
        std::unique_ptr<FrameClient> client(new FrameClient());
        auto &state = *client->state_;
        if (!state.runtime.ready) return UGARIT_ERR_IO;
        state.io_timeout = options.io_timeout;
        state.max_payload = options.max_payload;
        const auto prepared = client_context({options.certificate_file, options.private_key_file, options.ca_file, false}, state.context);
        if (!prepared.ok()) return prepared.code;
        const ugarit_status_t reached = connect_socket(options.host, options.port, state.io_timeout, state.socket);
        if (reached != UGARIT_OK) return reached;

        state.tls.reset(SSL_new(state.context.get()));
        if (!state.tls) return UGARIT_ERR_TLS;

        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(state.tls.get()), options.host.c_str()) != 1) {
            if (X509_VERIFY_PARAM_set1_host(SSL_get0_param(state.tls.get()), options.host.c_str(), options.host.size()) != 1 ||
                SSL_set_tlsext_host_name(state.tls.get(), options.host.c_str()) != 1) {
                return UGARIT_ERR_INVALID_ARG;
            }
        }

        const std::string_view alpn = options.protocol;
        if (alpn.empty() || alpn.size() > 255U) return UGARIT_ERR_INVALID_ARG;
        std::string alpn_wire(1, static_cast<char>(alpn.size()));
        alpn_wire.append(alpn);
        if (SSL_set_alpn_protos(state.tls.get(),
                                reinterpret_cast<const unsigned char *>(alpn_wire.data()),
                                static_cast<unsigned>(alpn_wire.size())) != 0) {
            return UGARIT_ERR_TLS;
        }
        if (SSL_set_fd(state.tls.get(), static_cast<int>(state.socket.get())) != 1) {
            return UGARIT_ERR_TLS;
        }
        const auto hs_deadline = Clock::now() + state.io_timeout;
        if (!state.perform_ssl([&] { return SSL_connect(state.tls.get()); }, hs_deadline)) {
            return UGARIT_ERR_TLS;
        }
        const unsigned char *selected = nullptr;
        unsigned int selected_len = 0;
        SSL_get0_alpn_selected(state.tls.get(), &selected, &selected_len);
        if (!selected || std::string_view(reinterpret_cast<const char *>(selected), selected_len) != alpn) {
            return UGARIT_ERR_TLS;
        }

        std::vector<std::uint8_t> binding;
        if (!export_binding(state.tls.get(), binding)) return UGARIT_ERR_TLS;
        ScramClientSession scram(options.username, options.password, std::move(binding), true, options.max_iterations);

        struct StringCleanser {
            std::string &s;
            ~StringCleanser() {
                if (!s.empty()) ugarit_crypto_cleanse(s.data(), s.size());
            }
        };

        std::string client_first;
        StringCleanser cf_clean{client_first};
        auto st = scram.start(&client_first);
        if (!st.ok()) return st.code;
        if (!state.send_text(UGARIT_WIRE_MSG_AUTH_CLIENT_FIRST, client_first)) return UGARIT_ERR_TLS;

        std::uint16_t rtype = 0;
        std::vector<std::uint8_t> payload;
        struct PayloadCleanser {
            std::vector<std::uint8_t> &buf;
            ~PayloadCleanser() {
                if (!buf.empty()) ugarit_crypto_cleanse(buf.data(), buf.size());
            }
        } cleanser{payload};

        const ugarit_status_t rx1 = state.receive_frame(rtype, payload);
        if (rx1 != UGARIT_OK) return rx1;
        if (rtype == UGARIT_WIRE_MSG_ERROR) {
            ugarit_status_t err_code = UGARIT_ERR_PERMISSION_DENIED;
            std::uint32_t err_detail = 0;
            std::string err_msg;
            (void)decode_error(payload, err_code, err_detail, err_msg);
            return err_code;
        }
        if (rtype != UGARIT_WIRE_MSG_AUTH_SERVER_FIRST) return UGARIT_ERR_CORRUPTION;

        std::string server_first(reinterpret_cast<const char *>(payload.data()), payload.size());
        StringCleanser sf_clean{server_first};
        std::string client_final;
        StringCleanser cfin_clean{client_final};
        st = scram.process_server_first(server_first, &client_final);
        if (!st.ok()) return st.code;
        if (!state.send_text(UGARIT_WIRE_MSG_AUTH_CLIENT_FINAL, client_final)) return UGARIT_ERR_TLS;

        const ugarit_status_t rx2 = state.receive_frame(rtype, payload);
        if (rx2 != UGARIT_OK) return rx2;
        if (rtype == UGARIT_WIRE_MSG_ERROR) {
            ugarit_status_t err_code = UGARIT_ERR_PERMISSION_DENIED;
            std::uint32_t err_detail = 0;
            std::string err_msg;
            (void)decode_error(payload, err_code, err_detail, err_msg);
            return err_code;
        }
        if (rtype != UGARIT_WIRE_MSG_AUTH_SERVER_FINAL) return UGARIT_ERR_CORRUPTION;

        std::string server_final(reinterpret_cast<const char *>(payload.data()), payload.size());
        StringCleanser sfin_clean{server_final};
        st = scram.verify_server_final(server_final);
        if (!st.ok()) return st.code;
        out = std::move(client);
        return UGARIT_OK;
    } catch (const std::bad_alloc &) {
        return UGARIT_ERR_LIMIT_EXCEEDED;
    } catch (...) {
        return UGARIT_ERR_IO;
    }
}

ugarit_status_t FrameClient::ask(std::string_view query, std::uint16_t &type, std::vector<std::uint8_t> &answer, Failed &failed) {
    struct Running {
        std::atomic<State::Statement> &statement;
        ~Running() { statement = State::Statement::None; }
    } const running{state_->statement};
    state_->statement = State::Statement::Running;
    failed = Failed::sending;
    if (!state_->send_text(UGARIT_WIRE_MSG_QUERY, query)) return UGARIT_ERR_TLS;
    failed = Failed::receiving;
    const auto status = state_->receive_frame(type, answer);
    if (status == UGARIT_OK) failed = Failed::nothing;
    return status;
}

void FrameClient::cancel() noexcept {
    auto expected = State::Statement::Running;
    (void)state_->statement.compare_exchange_strong(expected, State::Statement::Cancel);
}

void FrameClient::set_io_timeout(std::chrono::milliseconds limit) { state_->io_timeout = limit; }

std::uint32_t FrameClient::max_payload() const noexcept { return state_->max_payload; }

} // namespace ugarit::framework::net
