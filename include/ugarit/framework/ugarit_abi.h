#ifndef UGARIT_FRAMEWORK_UGARIT_ABI_H
#define UGARIT_FRAMEWORK_UGARIT_ABI_H

/*
 * Public C17-compatible ABI for Ugarit-Framwork.
 * Must compile cleanly with -std=c17 -Wall -Wextra -Wpedantic -Werror
 * and preprocess cleanly for Python cffi (-DUGARIT_CFFI_CDEF).
 */

#ifndef UGARIT_CFFI_CDEF
#include <stddef.h>
#include <stdint.h>
#endif

#if defined(__cplusplus) && !defined(UGARIT_CFFI_CDEF)
extern "C" {
#endif

#define UGARIT_ABI_VERSION_MAJOR 1U
#define UGARIT_ABI_VERSION_MINOR 0U
#define UGARIT_ABI_VERSION_PATCH 0U

#if defined(UGARIT_CFFI_CDEF)
#define UGARIT_API
#elif defined(UGARIT_SHARED)
#if defined(_WIN32)
#if defined(UGARIT_BUILDING_LIBRARY)
#define UGARIT_API __declspec(dllexport)
#else
#define UGARIT_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) && __GNUC__ >= 4
#define UGARIT_API __attribute__((visibility("default")))
#else
#define UGARIT_API
#endif
#else
#define UGARIT_API
#endif

typedef int32_t ugarit_status_t;

enum ugarit_status_code {
    UGARIT_OK = 0,
    UGARIT_ERR_INVALID_ARG = 1,
    UGARIT_ERR_NOT_FOUND = 2,
    UGARIT_ERR_ALREADY_EXISTS = 3,
    UGARIT_ERR_IO = 4,
    UGARIT_ERR_CORRUPTION = 5,
    UGARIT_ERR_PERMISSION_DENIED = 6,
    UGARIT_ERR_WRITE_BUSY = 7,
    UGARIT_ERR_STALE_SNAPSHOT = 8,
    UGARIT_ERR_POISONED = 9,
    UGARIT_ERR_LIMIT_EXCEEDED = 10,
    UGARIT_ERR_TLS = 11,
    UGARIT_ERR_STALE_GENERATION = 12,
    UGARIT_ERR_KEY_MISMATCH = 13,
    UGARIT_ERR_READ_ONLY = 14 /* A standby of a cluster was asked to change something. */
};

enum ugarit_abi_limits {
    UGARIT_STATUS_COUNT = 15,
    UGARIT_WAL_HEADER_BYTES = 64,
    UGARIT_WAL_BATCH_HEADER_BYTES = 40,
    UGARIT_WAL_WATERMARK_BYTES = 64,
    /* Architecture §3.2 (v1-r25): 12-byte big-endian 'UGWF' wire frame header */
    UGARIT_WIRE_HEADER_BYTES = 12,
    UGARIT_MAX_WIRE_FRAME_BYTES = 16777216,
    UGARIT_MAX_RECORD_BYTES = 17825792,
    UGARIT_MAX_GROUP_COMMIT_BATCH_BYTES = 20971520
};

typedef struct ugarit_uuid {
    uint8_t bytes[16];
} ugarit_uuid_t;

typedef struct ugarit_slice {
    const uint8_t *data;
    size_t len;
} ugarit_slice_t;

typedef struct ugarit_mut_slice {
    uint8_t *data;
    size_t len;
    size_t cap;
} ugarit_mut_slice_t;

UGARIT_API uint32_t ugarit_abi_version(void);
UGARIT_API int ugarit_status_is_valid(ugarit_status_t status);
UGARIT_API const char *ugarit_status_name(ugarit_status_t status);

#if defined(__cplusplus) && !defined(UGARIT_CFFI_CDEF)
}
#endif

#endif /* UGARIT_FRAMEWORK_UGARIT_ABI_H */
