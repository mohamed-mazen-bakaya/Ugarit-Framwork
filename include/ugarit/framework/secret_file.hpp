#pragma once

// Passwords in files that nobody else can read

#include "ugarit/framework/crypto_openssl.h"

#include <string>

namespace ugarit::framework {

// Is overwritten when it is no longer needed.
struct SecretString {
    std::string value;
    void clear_now() noexcept {
        if (!value.empty()) {
            ugarit_crypto_cleanse(value.data(), value.size());
            value.clear();
            value.shrink_to_fit();
        }
    }
    ~SecretString() { clear_now(); }
};

// Linux and macOS: the first line of a file of this user with mode 0600. Windows: a file that DPAPI has
// encrypted, for this user, the system and administrators alone. False when it is not like that.
[[nodiscard]] bool read_password_file(const std::string &path, SecretString &out);

} // namespace ugarit::framework
