#include "ugarit/framework/status.hpp"

#include <iostream>
#include <utility>

int main() {
    using ugarit::framework::Status;
    using ugarit::framework::StatusDetail;
    using ugarit::framework::status_detail_name;

    const Status ok = Status::Ok();
    if (!ok.ok() || ok.code != UGARIT_OK || ok.detail != StatusDetail::NONE) {
        std::cerr << "Status::Ok() check failed\n";
        return 1;
    }

    const Status wm = Status::Error(
        UGARIT_ERR_CORRUPTION,
        StatusDetail::WATERMARK_SLOT_MISSING,
        "missing wal_acked.slot1");
    if (wm.ok() || wm.code != UGARIT_ERR_CORRUPTION ||
        wm.detail != StatusDetail::WATERMARK_SLOT_MISSING ||
        wm.format() != "UGARIT_ERR_CORRUPTION [WATERMARK_SLOT_MISSING]: missing wal_acked.slot1") {
        std::cerr << "Unexpected Status::format(): " << wm.format() << '\n';
        return 1;
    }

    const std::pair<StatusDetail, const char *> expected_details[] = {
        {StatusDetail::NONE, "NONE"},
        {StatusDetail::DATA_DIR_LOCKED, "DATA_DIR_LOCKED"},
        {StatusDetail::WATERMARK_SLOT_MISSING, "WATERMARK_SLOT_MISSING"},
        {StatusDetail::WATERMARK_BOTH_SLOTS_INVALID, "WATERMARK_BOTH_SLOTS_INVALID"},
        {StatusDetail::KEYSTORE_IO_OR_PERM, "KEYSTORE_IO_OR_PERM"},
        {StatusDetail::KEY_NOT_FOUND, "KEY_NOT_FOUND"},
        {StatusDetail::KCV_MISMATCH, "KCV_MISMATCH"},
        {StatusDetail::KEK_UNAVAILABLE, "KEK_UNAVAILABLE"},
    };

    for (const auto &[detail, expected] : expected_details) {
        if (status_detail_name(detail) != expected) {
            std::cerr << "StatusDetail mismatch for " << expected << '\n';
            return 1;
        }
    }

    return 0;
}
