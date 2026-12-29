#ifndef UGARIT_FRAMEWORK_FRAME_CLIENT_HPP
#define UGARIT_FRAMEWORK_FRAME_CLIENT_HPP

// The other side of FrameServer: one connection over TLS 1.3 that is logged in

#include "ugarit/framework/auth.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::framework::net {

struct ClientOptions {
    std::string host; // A name or an address, which the certificate of the server must have
    std::uint16_t port = 0;
    std::string ca_file;
    std::string certificate_file, private_key_file; // Empty without a certificate
    std::string protocol;                           // The same as at the server
    std::string username, password;
    std::uint32_t max_iterations = UGARIT_SCRAM_CLIENT_MAX_ITERATIONS;
    std::chrono::milliseconds io_timeout{30000};
    std::uint32_t max_payload = 16U * 1024U * 1024U;

    ~ClientOptions();
};

class FrameClient {
public:
    // UGARIT_ERR_IO: nobody answers there. After an error of the server its code
    [[nodiscard]] static ugarit_status_t connect(const ClientOptions &options, std::unique_ptr<FrameClient> &out);
    ~FrameClient();
    FrameClient(const FrameClient &) = delete;
    FrameClient &operator=(const FrameClient &) = delete;

    // Sends a query and waits for the answer. An error means that the connection cannot be used any more.
    enum class Failed { nothing, sending, receiving };
    [[nodiscard]] ugarit_status_t ask(std::string_view query, std::uint16_t &type, std::vector<std::uint8_t> &answer, Failed &failed);
    // From another thread: the query that runs is not wanted any more.
    void cancel() noexcept;

    void set_io_timeout(std::chrono::milliseconds limit);
    [[nodiscard]] std::uint32_t max_payload() const noexcept;

private:
    FrameClient();
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace ugarit::framework::net

#endif // UGARIT_FRAMEWORK_FRAME_CLIENT_HPP
