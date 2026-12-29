#include "ugarit/framework/status.hpp"

namespace ugarit::framework {

std::string_view status_detail_name(StatusDetail detail) noexcept {
    switch (detail) {
        case StatusDetail::NONE:
            return "NONE";
        case StatusDetail::DATA_DIR_LOCKED:
            return "DATA_DIR_LOCKED";
        case StatusDetail::WATERMARK_SLOT_MISSING:
            return "WATERMARK_SLOT_MISSING";
        case StatusDetail::WATERMARK_BOTH_SLOTS_INVALID:
            return "WATERMARK_BOTH_SLOTS_INVALID";
        case StatusDetail::KEYSTORE_IO_OR_PERM:
            return "KEYSTORE_IO_OR_PERM";
        case StatusDetail::KEY_NOT_FOUND:
            return "KEY_NOT_FOUND";
        case StatusDetail::KCV_MISMATCH:
            return "KCV_MISMATCH";
        case StatusDetail::KEK_UNAVAILABLE:
            return "KEK_UNAVAILABLE";
        case StatusDetail::OUTCOME_UNKNOWN:
            return "OUTCOME_UNKNOWN";
        case StatusDetail::LOCK_TIMEOUT:
            return "LOCK_TIMEOUT";
        case StatusDetail::DEADLOCK:
            return "DEADLOCK";
        case StatusDetail::CANCELLED:
            return "CANCELLED";
    }
    return "UNKNOWN_DETAIL";
}

std::string Status::format() const {
    std::string out = ugarit_status_name(code);
    if (detail != StatusDetail::NONE) {
        out.append(" [");
        out.append(status_detail_name(detail));
        out.push_back(']');
    }
    if (!message.empty()) {
        out.append(": ");
        out.append(message);
    }
    return out;
}

} // namespace ugarit::framework
