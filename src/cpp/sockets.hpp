#ifndef UGARIT_FRAMEWORK_SOCKETS_HPP
#define UGARIT_FRAMEWORK_SOCKETS_HPP

// What sockets of Windows and of other systems have in common. Include it before anything
// that includes windows.h.

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <utility>
#include <vector>

namespace ugarit::framework::net {

#ifdef _WIN32
using NativeSocket = SOCKET;
constexpr NativeSocket invalid_socket = INVALID_SOCKET;
using AddressLength = int;
using PollEntry = WSAPOLLFD;
struct SocketRuntime {
    bool ready = false;
    SocketRuntime() {
        WSADATA data{};
        ready = WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }
    ~SocketRuntime() { if (ready) WSACleanup(); }
    SocketRuntime(const SocketRuntime &) = delete;
    SocketRuntime &operator=(const SocketRuntime &) = delete;
};
#else
using NativeSocket = int;
constexpr NativeSocket invalid_socket = -1;
using AddressLength = socklen_t;
using PollEntry = pollfd;
struct SocketRuntime {
    bool ready = true;
};
#endif

inline bool make_nonblocking(NativeSocket socket) {
#ifdef _WIN32
    u_long enabled = 1;
    return ioctlsocket(socket, FIONBIO, &enabled) == 0;
#else
    const int flags = fcntl(socket, F_GETFL);
    return flags >= 0 && fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0 && fcntl(socket, F_SETFD, FD_CLOEXEC) == 0;
#endif
}

class Socket {
public:
    explicit Socket(NativeSocket value = invalid_socket) : value_(value) {}
    ~Socket() {
        if (value_ == invalid_socket) return;
#ifdef _WIN32
        closesocket(value_);
#else
        close(value_);
#endif
    }
    Socket(const Socket &) = delete;
    Socket &operator=(const Socket &) = delete;
    Socket(Socket &&other) noexcept : value_(std::exchange(other.value_, invalid_socket)) {}
    Socket &operator=(Socket &&other) noexcept {
        std::swap(value_, other.value_);
        return *this;
    }
    NativeSocket get() const { return value_; }
    bool valid() const { return value_ != invalid_socket; }

private:
    NativeSocket value_;
};

// Negative after an error
inline int poll_sockets(std::vector<PollEntry> &entries, std::chrono::milliseconds wait) {
#ifdef _WIN32
    const int result = WSAPoll(entries.data(), static_cast<ULONG>(entries.size()), static_cast<INT>(wait.count()));
    return result < 0 && WSAGetLastError() == WSAEINTR ? 0 : result;
#else
    const int result = poll(entries.data(), static_cast<nfds_t>(entries.size()), static_cast<int>(wait.count()));
    return result < 0 && errno == EINTR ? 0 : result;
#endif
}

} // namespace ugarit::framework::net

#endif // UGARIT_FRAMEWORK_SOCKETS_HPP
