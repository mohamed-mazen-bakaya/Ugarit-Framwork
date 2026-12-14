#pragma once

#include <array>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "ugarit/framework/status.hpp"

namespace ugarit::framework {

inline constexpr std::uint32_t UGARIT_SCRAM_MIN_ITERATIONS = 100000U;
inline constexpr std::uint32_t UGARIT_SCRAM_DEFAULT_ITERATIONS = 600000U;
inline constexpr std::uint32_t UGARIT_SCRAM_CLIENT_MAX_ITERATIONS = 1200000U;
inline constexpr std::uint32_t UGARIT_SCRAM_SERVER_MAX_ITERATIONS = 10000000U;
inline constexpr std::size_t UGARIT_AUTH_MAX_USERNAME_BYTES = 255U;
inline constexpr std::size_t UGARIT_AUTH_MAX_NONCE_BYTES = 128U;

struct AuthUserRecord {
    std::string username;
    std::array<std::uint8_t, 16> salt{};
    std::uint32_t iterations = UGARIT_SCRAM_DEFAULT_ITERATIONS;
    std::array<std::uint8_t, 32> stored_key{};
    std::array<std::uint8_t, 32> server_key{};
};

class AuthUserStore {
public:
    explicit AuthUserStore(const std::array<std::uint8_t, 32> &fake_salt_secret);
    AuthUserStore();
    ~AuthUserStore();

    [[nodiscard]] Status create_user(const std::string &username,
                                     const std::string &password,
                                     std::uint32_t iterations = UGARIT_SCRAM_DEFAULT_ITERATIONS);

    [[nodiscard]] Status change_password(const std::string &username,
                                         const std::string &new_password,
                                         std::uint32_t new_iterations = UGARIT_SCRAM_DEFAULT_ITERATIONS);

    [[nodiscard]] Status get_user(const std::string &username,
                                  AuthUserRecord *out_record) const;

    [[nodiscard]] Status challenge_for_user(const std::string &username,
                                            AuthUserRecord *out_record,
                                            bool *out_is_real_user) const;

    [[nodiscard]] Status rotate_fake_salt_secret();

private:
    static Status derive_verifiers(const std::string &password,
                                   const std::array<std::uint8_t, 16> &salt,
                                   std::uint32_t iterations,
                                   std::array<std::uint8_t, 32> *out_stored_key,
                                   std::array<std::uint8_t, 32> *out_server_key);

    mutable std::mutex mu_;
    std::array<std::uint8_t, 32> fake_salt_secret_{};
    std::map<std::string, AuthUserRecord> users_;
};

class PasswordDerivationQueue {
public:
    explicit PasswordDerivationQueue(std::size_t max_pending = 64U);
    ~PasswordDerivationQueue();

    PasswordDerivationQueue(const PasswordDerivationQueue &) = delete;
    PasswordDerivationQueue &operator=(const PasswordDerivationQueue &) = delete;

    [[nodiscard]] Status enqueue_create_user(
        AuthUserStore *store,
        std::string username,
        std::string password,
        std::uint32_t iterations,
        std::future<Status> *out_future);

    [[nodiscard]] Status enqueue_change_password(
        AuthUserStore *store,
        std::string username,
        std::string new_password,
        std::uint32_t new_iterations,
        std::future<Status> *out_future);

    [[nodiscard]] Status enqueue(std::function<Status()> derive, std::future<Status> *out_future);
    void shutdown();

private:
    struct Job {
        std::function<Status()> fn;
        std::promise<Status> promise;
    };

    void worker_loop();

    std::size_t max_pending_ = 64U;
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<Job> queue_;
    bool stop_ = false;
    std::thread worker_;
};

class AuthRateLimiter {
public:
    explicit AuthRateLimiter(std::size_t max_concurrent_handshakes = 64U,
                    std::uint64_t base_backoff_ms = 250ULL,
                    std::uint64_t max_backoff_ms = 30000ULL,
                    std::size_t max_tracked_entries = 4096U,
                    std::uint32_t source_spray_threshold = 16U);

    [[nodiscard]] Status check_allowed(const std::string &username,
                                       const std::string &source,
                                       std::uint64_t now_ms) const;

    void record_failure(const std::string &username,
                        const std::string &source,
                        std::uint64_t now_ms);

    void record_success(const std::string &username,
                        const std::string &source);

    [[nodiscard]] Status try_acquire_handshake_slot();
    void release_handshake_slot();

    [[nodiscard]] std::size_t active_handshakes() const;
    [[nodiscard]] std::size_t tracked_pair_count() const;
    [[nodiscard]] std::size_t tracked_source_count() const;

private:
    struct FailState {
        std::uint32_t failures = 0;
        std::uint64_t blocked_until_ms = 0;
        std::uint64_t last_seen_ms = 0;
    };

    static std::string clamp_key(std::string_view s);
    void evict_if_needed_locked(std::uint64_t now_ms);

    std::size_t max_concurrent_ = 64U;
    std::uint64_t base_backoff_ms_ = 250ULL;
    std::uint64_t max_backoff_ms_ = 30000ULL;
    std::size_t max_tracked_entries_ = 4096U;
    std::uint32_t source_spray_threshold_ = 16U;
    mutable std::mutex mu_;
    std::size_t active_ = 0;
    std::map<std::pair<std::string, std::string>, FailState> failures_;
    std::map<std::string, FailState> source_failures_;
};

class ScramClientSession {
public:
    ScramClientSession(std::string username,
                       std::string password,
                       std::vector<std::uint8_t> tls_exporter,
                       bool use_plus = true,
                       std::uint32_t max_iterations = UGARIT_SCRAM_CLIENT_MAX_ITERATIONS);
    ~ScramClientSession();

    [[nodiscard]] Status start(std::string *out_client_first);
    [[nodiscard]] Status process_server_first(const std::string &server_first,
                                              std::string *out_client_final);
    [[nodiscard]] Status verify_server_final(const std::string &server_final);

private:
    std::string username_;
    std::string password_;
    std::vector<std::uint8_t> tls_exporter_;
    bool use_plus_ = true;
    std::uint32_t max_iterations_ = UGARIT_SCRAM_CLIENT_MAX_ITERATIONS;
    std::string client_nonce_;
    std::string client_first_bare_;
    std::array<std::uint8_t, 32> server_key_{};
    std::string auth_message_;
    bool have_server_key_ = false;
};

class ScramServerSession {
public:
    using VerifierLookup = std::function<Status(const std::string &, AuthUserRecord *, bool *)>;

    ScramServerSession(const AuthUserStore &store,
                       std::vector<std::uint8_t> tls_exporter,
                       bool require_plus = true);
    // Unknown accounts must return a synthetic verifier and set is_real_user to false.
    ScramServerSession(VerifierLookup lookup,
                       std::vector<std::uint8_t> tls_exporter,
                       bool require_plus = true);
    ~ScramServerSession();

    [[nodiscard]] Status process_client_first(const std::string &client_first,
                                              std::string *out_server_first);
    [[nodiscard]] Status process_client_final(const std::string &client_final,
                                              std::string *out_server_final);

    [[nodiscard]] const std::string &authenticated_user() const noexcept {
        return username_;
    }

private:
    VerifierLookup lookup_;
    std::vector<std::uint8_t> tls_exporter_;
    bool require_plus_ = true;
    bool is_real_user_ = false;
    bool client_used_plus_ = false;
    std::string username_;
    std::string combined_nonce_;
    std::string client_first_bare_;
    std::string server_first_;
    AuthUserRecord record_{};
};

class GatewayAuthenticator {
public:
    [[nodiscard]] static Status authenticate_mtls(
        bool has_verified_client_cert,
        const std::string &peer_identity,
        std::string *out_identity);

    [[nodiscard]] static Status sign_gateway_header(
        const std::array<std::uint8_t, 32> &shared_hmac_key,
        std::uint64_t timestamp_s,
        const std::string &forwarded_user,
        const std::string &forwarded_source,
        std::string *out_header);

    [[nodiscard]] static Status verify_gateway_header(
        bool trusted_peer,
        const std::array<std::uint8_t, 32> &shared_hmac_key,
        const std::string &header,
        std::uint64_t now_s,
        std::uint64_t max_skew_s,
        std::string *out_user,
        std::string *out_source);
};

} // namespace ugarit::framework
