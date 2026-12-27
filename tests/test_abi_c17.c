#if !defined(__STDC_VERSION__) || __STDC_VERSION__ != 201710L
#error "Public ABI test must compile strictly under ISO C17 (__STDC_VERSION__ == 201710L)"
#endif

#include "ugarit/framework/ugarit_abi.h"
#include "ugarit/framework/cpu_features.h"

#include <stdio.h>
#include <string.h>

int main(void) {
    if (ugarit_abi_version() != 0x00010000U) {
        fprintf(stderr, "Unexpected ABI version: 0x%08x\n", ugarit_abi_version());
        return 1;
    }

    static const char *const expected_names[UGARIT_STATUS_COUNT] = {
        "UGARIT_OK",
        "UGARIT_ERR_INVALID_ARG",
        "UGARIT_ERR_NOT_FOUND",
        "UGARIT_ERR_ALREADY_EXISTS",
        "UGARIT_ERR_IO",
        "UGARIT_ERR_CORRUPTION",
        "UGARIT_ERR_PERMISSION_DENIED",
        "UGARIT_ERR_WRITE_BUSY",
        "UGARIT_ERR_STALE_SNAPSHOT",
        "UGARIT_ERR_POISONED",
        "UGARIT_ERR_LIMIT_EXCEEDED",
        "UGARIT_ERR_TLS",
        "UGARIT_ERR_STALE_GENERATION",
        "UGARIT_ERR_KEY_MISMATCH",
        "UGARIT_ERR_READ_ONLY"
    };

    for (ugarit_status_t code = 0; code < UGARIT_STATUS_COUNT; ++code) {
        if (ugarit_status_is_valid(code) != 1) {
            fprintf(stderr, "Expected valid status code %d\n", (int)code);
            return 1;
        }
        const char *name = ugarit_status_name(code);
        if (name == NULL || strcmp(name, expected_names[code]) != 0) {
            fprintf(stderr, "Mismatch for code %d: got %s\n", (int)code, name ? name : "<null>");
            return 1;
        }
    }

    if (ugarit_status_is_valid(-1) != 0 || ugarit_status_is_valid(UGARIT_STATUS_COUNT) != 0) {
        fprintf(stderr, "Out-of-range status unexpectedly accepted\n");
        return 1;
    }

    if (strcmp(ugarit_status_name(99), "UGARIT_ERR_UNKNOWN") != 0) {
        fprintf(stderr, "Unexpected unknown status name\n");
        return 1;
    }

    ugarit_cpu_features_t cpu = {0};
    if (ugarit_cpu_detect(&cpu) != UGARIT_OK) {
        fprintf(stderr, "ugarit_cpu_detect failed\n");
        return 1;
    }
    if (cpu.has_avx2 != 0U && cpu.osxsave_verified == 0U) {
        fprintf(stderr, "AVX2 reported without OSXSAVE verification\n");
        return 1;
    }

    return 0;
}
