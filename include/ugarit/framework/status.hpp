#ifndef UGARIT_FRAMEWORK_STATUS_HPP
#define UGARIT_FRAMEWORK_STATUS_HPP

#include "ugarit/framework/ugarit_abi.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace ugarit::framework {

enum class StatusDetail : std::uint32_t {
    NONE = 0,
    DATA_DIR_LOCKED = 1,
    WATERMARK_SLOT_MISSING = 2,
    WATERMARK_BOTH_SLOTS_INVALID = 3,
    KEYSTORE_IO_OR_PERM = 4,
    KEY_NOT_FOUND = 5,
    KCV_MISMATCH = 6,
    KEK_UNAVAILABLE = 7,
    OUTCOME_UNKNOWN = 8,
    LOCK_TIMEOUT = 9,
    DEADLOCK = 10,
    CANCELLED = 100 // The one who asked for the work does not want it any more.
};

[[nodiscard]] std::string_view status_detail_name(StatusDetail detail) noexcept;

struct Status {
    ugarit_status_t code = UGARIT_OK;
    StatusDetail detail = StatusDetail::NONE;
    std::string message{};

    [[nodiscard]] bool ok() const noexcept {
        return code == UGARIT_OK;
    }

    [[nodiscard]] static Status Ok() noexcept {
        return Status{};
    }

    [[nodiscard]] static Status Error(
        ugarit_status_t err_code,
        StatusDetail err_detail = StatusDetail::NONE,
        std::string err_message = {}) {
        return Status{err_code, err_detail, std::move(err_message)};
    }

    [[nodiscard]] std::string format() const;
};

} // namespace ugarit::framework

#endif // UGARIT_FRAMEWORK_STATUS_HPP
