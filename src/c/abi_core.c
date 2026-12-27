/*
 * GCC 14.2 (Debian 13 floor) reports __STDC_VERSION__ == 202000L under -std=c23,
 * while Clang 18+ and GCC 15+ report 202311L. CMake also probes C23 features directly.
 */
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 202000L
#error "Internal C sources require ISO C23 (-std=c23, __STDC_VERSION__ >= 202000L)"
#endif

#include "ugarit/framework/ugarit_abi.h"

static_assert(sizeof(ugarit_status_t) == 4, "ugarit_status_t must be 32-bit");
static_assert(sizeof(ugarit_uuid_t) == 16, "ugarit_uuid_t must be 16 bytes");
static_assert(UGARIT_OK == 0, "UGARIT_OK must be 0");
static_assert(UGARIT_ERR_KEY_MISMATCH == 13, "UGARIT_ERR_KEY_MISMATCH must be 13");
static_assert(UGARIT_ERR_READ_ONLY == 14, "UGARIT_ERR_READ_ONLY must be 14");
static_assert(UGARIT_STATUS_COUNT == 15);

uint32_t ugarit_abi_version(void) {
    return ((uint32_t)UGARIT_ABI_VERSION_MAJOR << 16U) |
           ((uint32_t)UGARIT_ABI_VERSION_MINOR << 8U) |
           (uint32_t)UGARIT_ABI_VERSION_PATCH;
}

int ugarit_status_is_valid(ugarit_status_t status) {
    return (status >= UGARIT_OK && status <= UGARIT_ERR_READ_ONLY) ? 1 : 0;
}

const char *ugarit_status_name(ugarit_status_t status) {
    switch (status) {
        case UGARIT_OK:
            return "UGARIT_OK";
        case UGARIT_ERR_INVALID_ARG:
            return "UGARIT_ERR_INVALID_ARG";
        case UGARIT_ERR_NOT_FOUND:
            return "UGARIT_ERR_NOT_FOUND";
        case UGARIT_ERR_ALREADY_EXISTS:
            return "UGARIT_ERR_ALREADY_EXISTS";
        case UGARIT_ERR_IO:
            return "UGARIT_ERR_IO";
        case UGARIT_ERR_CORRUPTION:
            return "UGARIT_ERR_CORRUPTION";
        case UGARIT_ERR_PERMISSION_DENIED:
            return "UGARIT_ERR_PERMISSION_DENIED";
        case UGARIT_ERR_WRITE_BUSY:
            return "UGARIT_ERR_WRITE_BUSY";
        case UGARIT_ERR_STALE_SNAPSHOT:
            return "UGARIT_ERR_STALE_SNAPSHOT";
        case UGARIT_ERR_POISONED:
            return "UGARIT_ERR_POISONED";
        case UGARIT_ERR_LIMIT_EXCEEDED:
            return "UGARIT_ERR_LIMIT_EXCEEDED";
        case UGARIT_ERR_TLS:
            return "UGARIT_ERR_TLS";
        case UGARIT_ERR_STALE_GENERATION:
            return "UGARIT_ERR_STALE_GENERATION";
        case UGARIT_ERR_KEY_MISMATCH:
            return "UGARIT_ERR_KEY_MISMATCH";
        case UGARIT_ERR_READ_ONLY:
            return "UGARIT_ERR_READ_ONLY";
        default:
            return "UGARIT_ERR_UNKNOWN";
    }
}
