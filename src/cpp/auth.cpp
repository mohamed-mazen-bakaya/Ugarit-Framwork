#include "ugarit/framework/auth.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

#include "ugarit/framework/crypto_openssl.h"

namespace ugarit::framework {

namespace {

inline constexpr std::size_t kMaxScramMessageBytes = 1024U;
inline constexpr std::size_t kMaxGatewayFieldBytes = 256U;
inline constexpr std::size_t kMaxGatewayHeaderBytes = 1024U;

std::string base64_encode(const std::uint8_t *data, std::size_t len) {
    static constexpr char kB64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2U) / 3U) * 4U);
    for (std::size_t i = 0; i < len; i += 3U) {
        std::uint32_t n = static_cast<std::uint32_t>(data[i]) << 16U;
        if (i + 1U < len) n |= static_cast<std::uint32_t>(data[i + 1U]) << 8U;
        if (i + 2U < len) n |= static_cast<std::uint32_t>(data[i + 2U]);
        out.push_back(kB64[(n >> 18U) & 0x3FU]);
        out.push_back(kB64[(n >> 12U) & 0x3FU]);
        out.push_back((i + 1U < len) ? kB64[(n >> 6U) & 0x3FU] : '=');
        out.push_back((i + 2U < len) ? kB64[n & 0x3FU] : '=');
    }
    return out;
}

bool base64_decode(std::string_view in, std::vector<std::uint8_t> *out) {
    if (in.size() % 4U != 0U) return false;
    auto val = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    out->clear();
    out->reserve((in.size() / 4U) * 3U);
    for (std::size_t i = 0; i < in.size(); i += 4U) {
        const bool p1 = (in[i + 2U] == '=');
        const bool p2 = (in[i + 3U] == '=');
        const int a = val(static_cast<unsigned char>(in[i]));
        const int b = val(static_cast<unsigned char>(in[i + 1U]));
        const int c = p1 ? 0 : val(static_cast<unsigned char>(in[i + 2U]));
        const int d = p2 ? 0 : val(static_cast<unsigned char>(in[i + 3U]));
        if (a < 0 || b < 0 || c < 0 || d < 0) return false;
        if (p1 && !p2) return false;
        if (p2 && i + 4U != in.size()) return false; // Only at the end
        const std::uint32_t n = (static_cast<std::uint32_t>(a) << 18U) |
                                (static_cast<std::uint32_t>(b) << 12U) |
                                (static_cast<std::uint32_t>(c) << 6U) |
                                static_cast<std::uint32_t>(d);
        out->push_back(static_cast<std::uint8_t>((n >> 16U) & 0xFFU));
        if (!p1) out->push_back(static_cast<std::uint8_t>((n >> 8U) & 0xFFU));
        if (!p2) out->push_back(static_cast<std::uint8_t>(n & 0xFFU));
    }
    return true;
}

std::string to_lower_hex(const std::uint8_t *data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2U);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4U) & 0x0FU]);
        out.push_back(kHex[data[i] & 0x0FU]);
    }
    return out;
}

bool hex_to_bytes(std::string_view hex, std::vector<std::uint8_t> *out) {
    if (hex.size() % 2U != 0U) return false;
    out->clear();
    out->reserve(hex.size() / 2U);
    auto nib = [](char c, std::uint8_t *v) -> bool {
        if (c >= '0' && c <= '9') { *v = static_cast<std::uint8_t>(c - '0'); return true; }
        if (c >= 'a' && c <= 'f') { *v = static_cast<std::uint8_t>(10 + (c - 'a')); return true; }
        if (c >= 'A' && c <= 'F') { *v = static_cast<std::uint8_t>(10 + (c - 'A')); return true; }
        return false;
    };
    for (std::size_t i = 0; i < hex.size(); i += 2U) {
        std::uint8_t hi = 0;
        std::uint8_t lo = 0;
        if (!nib(hex[i], &hi) || !nib(hex[i + 1U], &lo)) return false;
        out->push_back(static_cast<std::uint8_t>((hi << 4U) | lo));
    }
    return true;
}

bool is_valid_gateway_field(std::string_view s) {
    if (s.empty() || s.size() > kMaxGatewayFieldBytes) return false;
    for (unsigned char c : s) {
        if (c <= 0x20U || c >= 0x7FU || c == ';' || c == '=' || c == ',') {
            return false;
        }
    }
    return true;
}

std::string sanitize_scram_user(std::string_view u) {
    std::string out;
    out.reserve(u.size());
    for (char c : u) {
        if (c == '=') out += "=3D";
        else if (c == ',') out += "=2C";
        else out.push_back(c);
    }
    return out;
}

bool unsanitize_scram_user(std::string_view s, std::string *out) {
    out->clear();
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '=') {
            if (i + 2U >= s.size()) return false;
            if (s.substr(i, 3U) == "=3D") {
                out->push_back('=');
                i += 2U;
            } else if (s.substr(i, 3U) == "=2C") {
                out->push_back(',');
                i += 2U;
            } else {
                return false;
            }
        } else {
            out->push_back(s[i]);
        }
    }
    return !out->empty() && out->size() <= UGARIT_AUTH_MAX_USERNAME_BYTES;
}

std::vector<std::string_view> split_char(std::string_view s, char delim) {
    std::vector<std::string_view> parts;
    std::size_t start = 0;
    for (;;) {
        const std::size_t pos = s.find(delim, start);
        if (pos == std::string_view::npos) {
            parts.push_back(s.substr(start));
            break;
        }
        parts.push_back(s.substr(start, pos - start));
        start = pos + 1U;
    }
    return parts;
}

bool parse_u32_strict(std::string_view s, std::uint32_t *out) {
    if (s.empty()) return false;
    std::uint64_t v = 0;
    for (char c : s) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        v = v * 10ULL + static_cast<std::uint64_t>(c - '0');
        if (v > UINT32_MAX) return false;
    }
    *out = static_cast<std::uint32_t>(v);
    return true;
}

bool parse_u64_strict(std::string_view s, std::uint64_t *out) {
    if (s.empty()) return false;
    std::uint64_t v = 0;
    for (char c : s) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        std::uint64_t d = static_cast<std::uint64_t>(c - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return false;
        v = v * 10ULL + d;
    }
    *out = v;
    return true;
}

std::string build_gs2_header(bool use_plus) {
    return use_plus ? "p=tls-exporter,," : "n,,";
}

std::vector<std::uint8_t> build_cbind_input(bool use_plus,
                                            const std::vector<std::uint8_t> &tls_exporter) {
    const std::string gs2 = build_gs2_header(use_plus);
    std::vector<std::uint8_t> out(gs2.begin(), gs2.end());
    if (use_plus) {
        out.insert(out.end(), tls_exporter.begin(), tls_exporter.end());
    }
    return out;
}

Status hmac_str(const std::uint8_t key[32],
                std::string_view msg,
                std::array<std::uint8_t, 32> *out) {
    ugarit_status_t st = ugarit_crypto_hmac_sha256(
        key, 32U,
        msg.empty() ? nullptr : reinterpret_cast<const std::uint8_t *>(msg.data()),
        msg.size(),
        out->data());
    if (st != UGARIT_OK) {
        return Status::Error(st, StatusDetail::NONE, "HMAC-SHA-256 failed");
    }
    return Status::Ok();
}

} // namespace

AuthUserStore::AuthUserStore(const std::array<std::uint8_t, 32> &fake_salt_secret)
    : fake_salt_secret_(fake_salt_secret) {}

AuthUserStore::AuthUserStore() {
    (void)ugarit_crypto_random_bytes(fake_salt_secret_.data(), fake_salt_secret_.size());
}

AuthUserStore::~AuthUserStore() {
    ugarit_crypto_cleanse(fake_salt_secret_.data(), fake_salt_secret_.size());
    for (auto &[_, rec] : users_) {
        ugarit_crypto_cleanse(rec.stored_key.data(), rec.stored_key.size());
        ugarit_crypto_cleanse(rec.server_key.data(), rec.server_key.size());
    }
}

Status AuthUserStore::derive_verifiers(const std::string &password,
                                       const std::array<std::uint8_t, 16> &salt,
                                       std::uint32_t iterations,
                                       std::array<std::uint8_t, 32> *out_stored_key,
                                       std::array<std::uint8_t, 32> *out_server_key) {
    std::array<std::uint8_t, 32> salted_pw{};
    ugarit_status_t st = ugarit_crypto_pbkdf2_hmac_sha256(
        password.data(), password.size(), salt.data(), salt.size(), iterations,
        salted_pw.data(), salted_pw.size());
    if (st != UGARIT_OK) {
        ugarit_crypto_cleanse(salted_pw.data(), salted_pw.size());
        return Status::Error(st, StatusDetail::NONE, "PBKDF2-HMAC-SHA-256 failed");
    }

    std::array<std::uint8_t, 32> client_key{};
    Status cst = hmac_str(salted_pw.data(), "Client Key", &client_key);
    Status sst = hmac_str(salted_pw.data(), "Server Key", out_server_key);
    ugarit_crypto_cleanse(salted_pw.data(), salted_pw.size());
    if (!cst.ok() || !sst.ok()) {
        ugarit_crypto_cleanse(client_key.data(), client_key.size());
        return !cst.ok() ? cst : sst;
    }

    st = ugarit_crypto_sha256(client_key.data(), client_key.size(), out_stored_key->data());
    ugarit_crypto_cleanse(client_key.data(), client_key.size());
    if (st != UGARIT_OK) {
        return Status::Error(st, StatusDetail::NONE, "SHA-256 failed");
    }
    return Status::Ok();
}

Status AuthUserStore::create_user(const std::string &username,
                                  const std::string &password,
                                  std::uint32_t iterations) {
    if (username.empty() || username.size() > UGARIT_AUTH_MAX_USERNAME_BYTES ||
        password.empty() ||
        iterations < UGARIT_SCRAM_MIN_ITERATIONS ||
        iterations > UGARIT_SCRAM_SERVER_MAX_ITERATIONS) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Invalid username, password, or iteration count");
    }
    std::array<std::uint8_t, 16> salt{};
    if (ugarit_crypto_random_bytes(salt.data(), salt.size()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "CSPRNG failed");
    }
    std::array<std::uint8_t, 32> stored{};
    std::array<std::uint8_t, 32> server{};
    Status st = derive_verifiers(password, salt, iterations, &stored, &server);
    if (!st.ok()) return st;

    std::lock_guard<std::mutex> lk(mu_);
    if (users_.find(username) != users_.end()) {
        return Status::Error(UGARIT_ERR_ALREADY_EXISTS, StatusDetail::NONE,
                             "User already exists: " + username);
    }
    AuthUserRecord rec{};
    rec.username = username;
    rec.salt = salt;
    rec.iterations = iterations;
    rec.stored_key = stored;
    rec.server_key = server;
    users_.emplace(username, std::move(rec));
    return Status::Ok();
}

Status AuthUserStore::change_password(const std::string &username,
                                      const std::string &new_password,
                                      std::uint32_t new_iterations) {
    if (username.empty() || username.size() > UGARIT_AUTH_MAX_USERNAME_BYTES ||
        new_password.empty() ||
        new_iterations < UGARIT_SCRAM_MIN_ITERATIONS ||
        new_iterations > UGARIT_SCRAM_SERVER_MAX_ITERATIONS) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Invalid password change arguments");
    }
    std::array<std::uint8_t, 16> salt{};
    if (ugarit_crypto_random_bytes(salt.data(), salt.size()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "CSPRNG failed");
    }
    std::array<std::uint8_t, 32> stored{};
    std::array<std::uint8_t, 32> server{};
    Status st = derive_verifiers(new_password, salt, new_iterations, &stored, &server);
    if (!st.ok()) return st;

    std::lock_guard<std::mutex> lk(mu_);
    auto it = users_.find(username);
    if (it == users_.end()) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "User not found");
    }
    it->second.salt = salt;
    it->second.iterations = new_iterations;
    it->second.stored_key = stored;
    it->second.server_key = server;
    return Status::Ok();
}

Status AuthUserStore::get_user(const std::string &username,
                               AuthUserRecord *out_record) const {
    if (out_record == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Null out_record");
    }
    std::lock_guard<std::mutex> lk(mu_);
    auto it = users_.find(username);
    if (it == users_.end()) {
        return Status::Error(UGARIT_ERR_NOT_FOUND, StatusDetail::NONE, "User not found");
    }
    *out_record = it->second;
    return Status::Ok();
}

Status AuthUserStore::challenge_for_user(const std::string &username,
                                         AuthUserRecord *out_record,
                                         bool *out_is_real_user) const {
    if (out_record == nullptr || out_is_real_user == nullptr ||
        username.empty() || username.size() > UGARIT_AUTH_MAX_USERNAME_BYTES) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid challenge args");
    }
    std::lock_guard<std::mutex> lk(mu_);
    auto it = users_.find(username);
    if (it != users_.end()) {
        *out_record = it->second;
        *out_is_real_user = true;
        return Status::Ok();
    }

    std::string msg = std::string("UGARIT-FAKE-SALT") + username;
    std::array<std::uint8_t, 32> mac{};
    Status st = hmac_str(fake_salt_secret_.data(), msg, &mac);
    if (!st.ok()) return st;

    AuthUserRecord fake{};
    fake.username = username;
    std::memcpy(fake.salt.data(), mac.data(), 16U);
    fake.iterations = UGARIT_SCRAM_DEFAULT_ITERATIONS;
    *out_record = fake;
    *out_is_real_user = false;
    return Status::Ok();
}

Status AuthUserStore::rotate_fake_salt_secret() {
    std::array<std::uint8_t, 32> next_secret{};
    if (ugarit_crypto_random_bytes(next_secret.data(), next_secret.size()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "CSPRNG failed");
    }
    std::lock_guard<std::mutex> lk(mu_);
    ugarit_crypto_cleanse(fake_salt_secret_.data(), fake_salt_secret_.size());
    fake_salt_secret_ = next_secret;
    return Status::Ok();
}

PasswordDerivationQueue::PasswordDerivationQueue(std::size_t max_pending)
    : max_pending_(max_pending == 0U ? 1U : max_pending),
      worker_(&PasswordDerivationQueue::worker_loop, this) {}

PasswordDerivationQueue::~PasswordDerivationQueue() {
    shutdown();
}

void PasswordDerivationQueue::worker_loop() {
    for (;;) {
        Job job;
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait(lk, [this]() { return stop_ || !queue_.empty(); });
            if (stop_ && queue_.empty()) break;
            job = std::move(queue_.front());
            queue_.pop_front();
        }
        try {
            job.promise.set_value(job.fn());
        } catch (...) {
            job.promise.set_exception(std::current_exception());
        }
    }
}

Status PasswordDerivationQueue::enqueue_create_user(
    AuthUserStore *store,
    std::string username,
    std::string password,
    std::uint32_t iterations,
    std::future<Status> *out_future) {
    if (store == nullptr || out_future == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid queue args");
    }
    return enqueue([store, u = std::move(username), p = std::move(password), iterations]() {
        return store->create_user(u, p, iterations);
    }, out_future);
}

Status PasswordDerivationQueue::enqueue_change_password(
    AuthUserStore *store,
    std::string username,
    std::string new_password,
    std::uint32_t new_iterations,
    std::future<Status> *out_future) {
    if (store == nullptr || out_future == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid queue args");
    }
    return enqueue([store, u = std::move(username), p = std::move(new_password), new_iterations]() {
        return store->change_password(u, p, new_iterations);
    }, out_future);
}

Status PasswordDerivationQueue::enqueue(std::function<Status()> derive, std::future<Status> *out_future) {
    if (!derive || !out_future)
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Missing derivation job or result");
    std::lock_guard<std::mutex> lk(mu_);
    if (stop_) {
        return Status::Error(UGARIT_ERR_POISONED, StatusDetail::NONE, "Derivation queue stopped");
    }
    if (queue_.size() >= max_pending_) {
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE,
                             "Password derivation queue full");
    }
    Job job;
    job.fn = std::move(derive);
    *out_future = job.promise.get_future();
    queue_.push_back(std::move(job));
    cv_.notify_one();
    return Status::Ok();
}

void PasswordDerivationQueue::shutdown() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (stop_) return;
        stop_ = true;
    }
    cv_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
}

AuthRateLimiter::AuthRateLimiter(std::size_t max_concurrent_handshakes,
                                 std::uint64_t base_backoff_ms,
                                 std::uint64_t max_backoff_ms,
                                 std::size_t max_tracked_entries,
                                 std::uint32_t source_spray_threshold)
    : max_concurrent_(max_concurrent_handshakes),
      base_backoff_ms_(base_backoff_ms),
      max_backoff_ms_(max_backoff_ms),
      max_tracked_entries_(max_tracked_entries == 0U ? 1U : max_tracked_entries),
      source_spray_threshold_(source_spray_threshold == 0U ? 1U : source_spray_threshold) {}

std::string AuthRateLimiter::clamp_key(std::string_view s) {
    if (s.size() <= UGARIT_AUTH_MAX_USERNAME_BYTES) {
        return std::string(s);
    }
    return std::string(s.substr(0U, UGARIT_AUTH_MAX_USERNAME_BYTES));
}

void AuthRateLimiter::evict_if_needed_locked(std::uint64_t now_ms) {
    auto prune_map = [&](auto &mp) {
        if (mp.size() < max_tracked_entries_) return;
        for (auto it = mp.begin(); it != mp.end();) {
            if (it->second.blocked_until_ms <= now_ms) {
                it = mp.erase(it);
            } else {
                ++it;
            }
        }
        while (mp.size() >= max_tracked_entries_ && !mp.empty()) {
            auto oldest = mp.begin();
            for (auto it = mp.begin(); it != mp.end(); ++it) {
                if (it->second.last_seen_ms < oldest->second.last_seen_ms) {
                    oldest = it;
                }
            }
            mp.erase(oldest);
        }
    };
    prune_map(failures_);
    prune_map(source_failures_);
}

Status AuthRateLimiter::check_allowed(const std::string &username,
                                      const std::string &source,
                                      std::uint64_t now_ms) const {
    const std::string ukey = clamp_key(username);
    const std::string skey = clamp_key(source);
    std::lock_guard<std::mutex> lk(mu_);
    auto it = failures_.find({ukey, skey});
    if (it != failures_.end() && now_ms < it->second.blocked_until_ms) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "Auth rate-limited due to prior failures");
    }
    auto sit = source_failures_.find(skey);
    if (sit != source_failures_.end() && now_ms < sit->second.blocked_until_ms) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "Auth rate-limited due to source failure threshold");
    }
    return Status::Ok();
}

void AuthRateLimiter::record_failure(const std::string &username,
                                     const std::string &source,
                                     std::uint64_t now_ms) {
    const std::string ukey = clamp_key(username);
    const std::string skey = clamp_key(source);
    std::lock_guard<std::mutex> lk(mu_);
    evict_if_needed_locked(now_ms);

    // Before a username is known, count only the source failure.
    if (!ukey.empty()) {
        auto &fs = failures_[{ukey, skey}];
        ++fs.failures;
        fs.last_seen_ms = now_ms;
        const std::uint32_t shift = std::min<std::uint32_t>(fs.failures - 1U, 10U);
        const std::uint64_t delay = std::min<std::uint64_t>(
            max_backoff_ms_, base_backoff_ms_ << shift);
        fs.blocked_until_ms = now_ms + delay;
    }

    auto &sfs = source_failures_[skey];
    ++sfs.failures;
    sfs.last_seen_ms = now_ms;
    if (sfs.failures >= source_spray_threshold_) {
        const std::uint32_t sshift = std::min<std::uint32_t>(sfs.failures - source_spray_threshold_, 10U);
        const std::uint64_t sdelay = std::min<std::uint64_t>(
            max_backoff_ms_, base_backoff_ms_ << sshift);
        sfs.blocked_until_ms = now_ms + sdelay;
    }
}

void AuthRateLimiter::record_success(const std::string &username,
                                     const std::string &source) {
    const std::string ukey = clamp_key(username);
    const std::string skey = clamp_key(source);
    std::lock_guard<std::mutex> lk(mu_);
    failures_.erase({ukey, skey});
    source_failures_.erase(skey);
}

Status AuthRateLimiter::try_acquire_handshake_slot() {
    std::lock_guard<std::mutex> lk(mu_);
    if (active_ >= max_concurrent_) {
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE,
                             "Global concurrent TLS/auth handshake cap reached");
    }
    ++active_;
    return Status::Ok();
}

void AuthRateLimiter::release_handshake_slot() {
    std::lock_guard<std::mutex> lk(mu_);
    if (active_ > 0U) --active_;
}

std::size_t AuthRateLimiter::active_handshakes() const {
    std::lock_guard<std::mutex> lk(mu_);
    return active_;
}

std::size_t AuthRateLimiter::tracked_pair_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return failures_.size();
}

std::size_t AuthRateLimiter::tracked_source_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return source_failures_.size();
}

ScramClientSession::ScramClientSession(std::string username,
                                       std::string password,
                                       std::vector<std::uint8_t> tls_exporter,
                                       bool use_plus,
                                       std::uint32_t max_iterations)
    : username_(std::move(username)),
      password_(std::move(password)),
      tls_exporter_(std::move(tls_exporter)),
      use_plus_(use_plus),
      max_iterations_(max_iterations) {}

ScramClientSession::~ScramClientSession() {
    if (!password_.empty()) {
        ugarit_crypto_cleanse(password_.data(), password_.size());
    }
    ugarit_crypto_cleanse(server_key_.data(), server_key_.size());
}

Status ScramClientSession::start(std::string *out_client_first) {
    if (out_client_first == nullptr || username_.empty() ||
        username_.size() > UGARIT_AUTH_MAX_USERNAME_BYTES) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid SCRAM start args");
    }
    if (use_plus_ && tls_exporter_.empty()) {
        return Status::Error(UGARIT_ERR_TLS, StatusDetail::NONE,
                             "SCRAM-SHA-256-PLUS requires tls-exporter binding");
    }
    std::array<std::uint8_t, 18> rbytes{};
    if (ugarit_crypto_random_bytes(rbytes.data(), rbytes.size()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "CSPRNG failed");
    }
    client_nonce_ = base64_encode(rbytes.data(), rbytes.size());
    client_first_bare_ = "n=" + sanitize_scram_user(username_) + ",r=" + client_nonce_;
    *out_client_first = build_gs2_header(use_plus_) + client_first_bare_;
    return Status::Ok();
}

Status ScramClientSession::process_server_first(const std::string &server_first,
                                                std::string *out_client_final) {
    if (out_client_final == nullptr || client_nonce_.empty() ||
        server_first.size() > kMaxScramMessageBytes) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid SCRAM state");
    }
    std::string combined_nonce;
    std::string salt_b64;
    std::uint32_t iterations = 0;
    bool has_r = false;
    bool has_s = false;
    bool has_i = false;

    for (const auto part : split_char(server_first, ',')) {
        if (part.size() < 2U || part[1] != '=') {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Malformed server-first");
        }
        const char k = part[0];
        const std::string_view v = part.substr(2U);
        if (k == 'm') {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                 "Unsupported mandatory SCRAM extension");
        } else if (k == 'r') {
            combined_nonce = std::string(v);
            has_r = true;
        } else if (k == 's') {
            salt_b64 = std::string(v);
            has_s = true;
        } else if (k == 'i') {
            if (!parse_u32_strict(v, &iterations)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid iteration count");
            }
            has_i = true;
        }
    }
    if (!has_r || !has_s || !has_i) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Incomplete server-first");
    }
    if (combined_nonce.size() <= client_nonce_.size() ||
        combined_nonce.size() > UGARIT_AUTH_MAX_NONCE_BYTES * 2U ||
        combined_nonce.compare(0, client_nonce_.size(), client_nonce_) != 0) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Server nonce mismatch");
    }
    if (iterations < UGARIT_SCRAM_MIN_ITERATIONS || iterations > max_iterations_) {
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, StatusDetail::NONE,
                             "Server PBKDF2 iteration count outside client policy bounds");
    }

    std::vector<std::uint8_t> salt;
    if (!base64_decode(salt_b64, &salt) || salt.empty()) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid server salt");
    }

    std::array<std::uint8_t, 32> salted_pw{};
    if (ugarit_crypto_pbkdf2_hmac_sha256(
            password_.data(), password_.size(),
            salt.data(), salt.size(), iterations,
            salted_pw.data(), salted_pw.size()) != UGARIT_OK) {
        ugarit_crypto_cleanse(salted_pw.data(), salted_pw.size());
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Client PBKDF2 failed");
    }

    std::array<std::uint8_t, 32> client_key{};
    Status st1 = hmac_str(salted_pw.data(), "Client Key", &client_key);
    Status st2 = hmac_str(salted_pw.data(), "Server Key", &server_key_);
    ugarit_crypto_cleanse(salted_pw.data(), salted_pw.size());
    if (!st1.ok() || !st2.ok()) {
        ugarit_crypto_cleanse(client_key.data(), client_key.size());
        return !st1.ok() ? st1 : st2;
    }
    have_server_key_ = true;

    std::array<std::uint8_t, 32> stored_key{};
    if (ugarit_crypto_sha256(client_key.data(), client_key.size(), stored_key.data()) != UGARIT_OK) {
        ugarit_crypto_cleanse(client_key.data(), client_key.size());
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "Client SHA-256 failed");
    }

    const auto cbind_input = build_cbind_input(use_plus_, tls_exporter_);
    const std::string client_final_without_proof =
        "c=" + base64_encode(cbind_input.data(), cbind_input.size()) + ",r=" + combined_nonce;
    auth_message_ = client_first_bare_ + "," + server_first + "," + client_final_without_proof;

    std::array<std::uint8_t, 32> client_sig{};
    Status st3 = hmac_str(stored_key.data(), auth_message_, &client_sig);
    ugarit_crypto_cleanse(stored_key.data(), stored_key.size());
    if (!st3.ok()) {
        ugarit_crypto_cleanse(client_key.data(), client_key.size());
        return st3;
    }

    std::array<std::uint8_t, 32> client_proof{};
    for (std::size_t i = 0; i < 32U; ++i) {
        client_proof[i] = client_key[i] ^ client_sig[i];
    }
    ugarit_crypto_cleanse(client_key.data(), client_key.size());

    *out_client_final = client_final_without_proof + ",p=" +
                        base64_encode(client_proof.data(), client_proof.size());
    return Status::Ok();
}

Status ScramClientSession::verify_server_final(const std::string &server_final) {
    if (!have_server_key_ || server_final.size() < 3U || server_final.compare(0, 2U, "v=") != 0) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "Invalid server-final message");
    }
    std::vector<std::uint8_t> got_sig;
    if (!base64_decode(server_final.substr(2U), &got_sig) || got_sig.size() != 32U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                             "Invalid server signature encoding");
    }
    std::array<std::uint8_t, 32> expected_sig{};
    Status st = hmac_str(server_key_.data(), auth_message_, &expected_sig);
    if (!st.ok()) return st;
    if (ugarit_crypto_ct_equal(got_sig.data(), expected_sig.data(), 32U) != 1) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "Server signature verification failed");
    }
    return Status::Ok();
}

ScramServerSession::ScramServerSession(const AuthUserStore &store,
                                       std::vector<std::uint8_t> tls_exporter,
                                       bool require_plus)
    : ScramServerSession(
          [&store](const std::string &name, AuthUserRecord *record, bool *real) {
              return store.challenge_for_user(name, record, real);
          }, std::move(tls_exporter), require_plus) {}

ScramServerSession::ScramServerSession(VerifierLookup lookup,
                                       std::vector<std::uint8_t> tls_exporter,
                                       bool require_plus)
    : lookup_(std::move(lookup)),
      tls_exporter_(std::move(tls_exporter)),
      require_plus_(require_plus) {}

ScramServerSession::~ScramServerSession() {
    ugarit_crypto_cleanse(record_.stored_key.data(), record_.stored_key.size());
    ugarit_crypto_cleanse(record_.server_key.data(), record_.server_key.size());
}

Status ScramServerSession::process_client_first(const std::string &client_first,
                                                std::string *out_server_first) {
    if (out_server_first == nullptr || client_first.size() > kMaxScramMessageBytes) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid client-first args");
    }

    std::string_view bare;
    if (client_first.rfind("p=tls-exporter,,", 0) == 0) {
        if (tls_exporter_.empty()) {
            return Status::Error(UGARIT_ERR_TLS, StatusDetail::NONE,
                                 "Client requested PLUS without tls-exporter");
        }
        client_used_plus_ = true;
        bare = std::string_view(client_first).substr(16U);
    } else if (client_first.rfind("n,,", 0) == 0 || client_first.rfind("y,,", 0) == 0) {
        if (require_plus_ || !tls_exporter_.empty()) {
            return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                                 "SCRAM-SHA-256-PLUS downgrade rejected");
        }
        client_used_plus_ = false;
        bare = std::string_view(client_first).substr(3U);
    } else {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Unsupported GS2 header");
    }

    std::string raw_user;
    std::string client_nonce;
    for (const auto part : split_char(bare, ',')) {
        if (part.size() < 2U || part[1] != '=') {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Malformed client-first");
        }
        if (part[0] == 'm') {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                                 "Unsupported mandatory SCRAM extension");
        } else if (part[0] == 'n') {
            if (!unsanitize_scram_user(part.substr(2U), &raw_user)) {
                return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid username");
            }
        } else if (part[0] == 'r') {
            client_nonce = std::string(part.substr(2U));
        }
    }
    if (raw_user.empty() || raw_user.size() > UGARIT_AUTH_MAX_USERNAME_BYTES ||
        client_nonce.empty() || client_nonce.size() > UGARIT_AUTH_MAX_NONCE_BYTES) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE,
                             "Invalid or oversized username or nonce");
    }

    if (!lookup_) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Missing SCRAM verifier lookup");
    }
    Status st = lookup_(raw_user, &record_, &is_real_user_);
    if (!st.ok()) return st;

    std::array<std::uint8_t, 18> sn_bytes{};
    if (ugarit_crypto_random_bytes(sn_bytes.data(), sn_bytes.size()) != UGARIT_OK) {
        return Status::Error(UGARIT_ERR_IO, StatusDetail::NONE, "CSPRNG failed");
    }
    username_ = std::move(raw_user);
    client_first_bare_ = std::string(bare);
    combined_nonce_ = client_nonce + base64_encode(sn_bytes.data(), sn_bytes.size());
    server_first_ = "r=" + combined_nonce_ +
                    ",s=" + base64_encode(record_.salt.data(), record_.salt.size()) +
                    ",i=" + std::to_string(record_.iterations);
    *out_server_first = server_first_;
    return Status::Ok();
}

Status ScramServerSession::process_client_final(const std::string &client_final,
                                                std::string *out_server_final) {
    if (out_server_final == nullptr || combined_nonce_.empty() ||
        client_final.size() > kMaxScramMessageBytes) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE, "Invalid SCRAM server state");
    }

    const auto p_pos = client_final.rfind(",p=");
    if (p_pos == std::string::npos) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Missing client proof");
    }
    const std::string_view cf_without_proof = std::string_view(client_final).substr(0, p_pos);
    const std::string_view proof_b64 = std::string_view(client_final).substr(p_pos + 3U);

    std::string cbind_b64;
    std::string nonce;
    for (const auto part : split_char(cf_without_proof, ',')) {
        if (part.size() < 2U || part[1] != '=') {
            return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Malformed client-final");
        }
        if (part[0] == 'c') cbind_b64 = std::string(part.substr(2U));
        else if (part[0] == 'r') nonce = std::string(part.substr(2U));
    }
    if (nonce != combined_nonce_) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE, "Authentication failed");
    }

    std::vector<std::uint8_t> got_cbind;
    const auto expected_cbind = build_cbind_input(client_used_plus_, tls_exporter_);
    if (!base64_decode(cbind_b64, &got_cbind) ||
        got_cbind.size() != expected_cbind.size() ||
        ugarit_crypto_ct_equal(got_cbind.data(), expected_cbind.data(), expected_cbind.size()) != 1) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "TLS channel-binding mismatch");
    }

    std::vector<std::uint8_t> client_proof;
    if (!base64_decode(proof_b64, &client_proof) || client_proof.size() != 32U) {
        return Status::Error(UGARIT_ERR_CORRUPTION, StatusDetail::NONE, "Invalid proof encoding");
    }

    const std::string auth_message =
        client_first_bare_ + "," + server_first_ + "," + std::string(cf_without_proof);

    // Execute identical HMAC + SHA-256 + ct_equal work for both unknown and real users
    // and return the exact same error code and message to prevent user enumeration.
    std::array<std::uint8_t, 32> client_sig{};
    Status st = hmac_str(record_.stored_key.data(), auth_message, &client_sig);
    if (!st.ok()) return st;

    std::array<std::uint8_t, 32> candidate_client_key{};
    for (std::size_t i = 0; i < 32U; ++i) {
        candidate_client_key[i] = client_proof[i] ^ client_sig[i];
    }
    std::array<std::uint8_t, 32> candidate_stored_key{};
    const ugarit_status_t hst = ugarit_crypto_sha256(
        candidate_client_key.data(), candidate_client_key.size(), candidate_stored_key.data());
    ugarit_crypto_cleanse(candidate_client_key.data(), candidate_client_key.size());
    if (hst != UGARIT_OK) {
        return Status::Error(hst, StatusDetail::NONE, "Server SHA-256 failed");
    }

    const int eq = ugarit_crypto_ct_equal(
        candidate_stored_key.data(), record_.stored_key.data(), 32U);
    if (!is_real_user_ || eq != 1) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "Authentication failed");
    }

    std::array<std::uint8_t, 32> server_sig{};
    st = hmac_str(record_.server_key.data(), auth_message, &server_sig);
    if (!st.ok()) return st;

    *out_server_final = "v=" + base64_encode(server_sig.data(), server_sig.size());
    return Status::Ok();
}

Status GatewayAuthenticator::authenticate_mtls(
    bool has_verified_client_cert,
    const std::string &peer_identity,
    std::string *out_identity) {
    if (!has_verified_client_cert || peer_identity.empty()) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "Valid client mTLS certificate required");
    }
    if (out_identity != nullptr) {
        *out_identity = peer_identity;
    }
    return Status::Ok();
}

Status GatewayAuthenticator::sign_gateway_header(
    const std::array<std::uint8_t, 32> &shared_hmac_key,
    std::uint64_t timestamp_s,
    const std::string &forwarded_user,
    const std::string &forwarded_source,
    std::string *out_header) {
    if (!is_valid_gateway_field(forwarded_user) ||
        !is_valid_gateway_field(forwarded_source) ||
        out_header == nullptr) {
        return Status::Error(UGARIT_ERR_INVALID_ARG, StatusDetail::NONE,
                             "Invalid gateway header field");
    }
    const std::string body = "ts=" + std::to_string(timestamp_s) +
                             ";user=" + forwarded_user +
                             ";src=" + forwarded_source;
    std::array<std::uint8_t, 32> mac{};
    Status st = hmac_str(shared_hmac_key.data(), body, &mac);
    if (!st.ok()) return st;

    *out_header = body + ";sig=" + to_lower_hex(mac.data(), mac.size());
    return Status::Ok();
}

Status GatewayAuthenticator::verify_gateway_header(
    bool trusted_peer,
    const std::array<std::uint8_t, 32> &shared_hmac_key,
    const std::string &header,
    std::uint64_t now_s,
    std::uint64_t max_skew_s,
    std::string *out_user,
    std::string *out_source) {
    if (!trusted_peer) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "Forwarded gateway header rejected from untrusted peer");
    }
    if (header.size() > kMaxGatewayHeaderBytes) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "Oversized gateway header");
    }
    const auto sig_pos = header.rfind(";sig=");
    if (sig_pos == std::string::npos) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "Malformed gateway header");
    }
    const std::string_view body = std::string_view(header).substr(0, sig_pos);
    const std::string_view sig_hex = std::string_view(header).substr(sig_pos + 5U);

    std::uint64_t ts = 0;
    std::string user;
    std::string src;
    bool seen_ts = false;
    bool seen_user = false;
    bool seen_src = false;

    for (const auto part : split_char(body, ';')) {
        if (part.rfind("ts=", 0) == 0) {
            if (seen_ts || !parse_u64_strict(part.substr(3U), &ts)) {
                return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE, "Bad ts");
            }
            seen_ts = true;
        } else if (part.rfind("user=", 0) == 0) {
            const std::string_view u = part.substr(5U);
            if (seen_user || !is_valid_gateway_field(u)) {
                return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE, "Bad user");
            }
            user = std::string(u);
            seen_user = true;
        } else if (part.rfind("src=", 0) == 0) {
            const std::string_view s = part.substr(4U);
            if (seen_src || !is_valid_gateway_field(s)) {
                return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE, "Bad src");
            }
            src = std::string(s);
            seen_src = true;
        } else {
            return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                                 "Unknown gateway header field");
        }
    }
    if (!seen_ts || !seen_user || !seen_src) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "Incomplete gateway header");
    }
    const std::uint64_t skew = (now_s >= ts) ? (now_s - ts) : (ts - now_s);
    if (skew > max_skew_s) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "Expired gateway header timestamp");
    }

    std::vector<std::uint8_t> got_mac;
    if (!hex_to_bytes(sig_hex, &got_mac) || got_mac.size() != 32U) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE, "Bad gateway HMAC");
    }
    std::array<std::uint8_t, 32> expected_mac{};
    Status st = hmac_str(shared_hmac_key.data(), body, &expected_mac);
    if (!st.ok()) return st;
    if (ugarit_crypto_ct_equal(got_mac.data(), expected_mac.data(), 32U) != 1) {
        return Status::Error(UGARIT_ERR_PERMISSION_DENIED, StatusDetail::NONE,
                             "Gateway header HMAC verification failed");
    }
    if (out_user != nullptr) *out_user = std::move(user);
    if (out_source != nullptr) *out_source = std::move(src);
    return Status::Ok();
}

} // namespace ugarit::framework
