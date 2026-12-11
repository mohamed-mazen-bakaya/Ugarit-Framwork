/*
 * GCC 14.2 (Debian 13 floor) reports __STDC_VERSION__ == 202000L under -std=c23,
 * while Clang 18+ and GCC 15+ report 202311L.
 */
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 202000L
#error "Internal C test must compile under ISO C23 (-std=c23, __STDC_VERSION__ >= 202000L)"
#endif

#include "ugarit/framework/ugarit_abi.h"

static_assert(UGARIT_WAL_HEADER_BYTES == 64);
static_assert(UGARIT_WAL_BATCH_HEADER_BYTES == 40);
static_assert(UGARIT_WAL_WATERMARK_BYTES == 64);
static_assert(UGARIT_WIRE_HEADER_BYTES == 12);
static_assert(UGARIT_MAX_WIRE_FRAME_BYTES == 16 * 1024 * 1024);
static_assert(UGARIT_MAX_RECORD_BYTES == 17 * 1024 * 1024);
static_assert(UGARIT_MAX_GROUP_COMMIT_BATCH_BYTES == 20 * 1024 * 1024);

int main(void) {
    ugarit_uuid_t u = {0};
    ugarit_slice_t s = {.data = u.bytes, .len = sizeof(u.bytes)};
    bool ok = (s.len == 16 && ugarit_status_is_valid(UGARIT_OK) == 1);
    const void *p = nullptr;
    return (ok == true && p == nullptr) ? 0 : 1;
}
