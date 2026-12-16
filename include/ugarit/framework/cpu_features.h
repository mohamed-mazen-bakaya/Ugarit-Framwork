#ifndef UGARIT_FRAMEWORK_CPU_FEATURES_H
#define UGARIT_FRAMEWORK_CPU_FEATURES_H

#include <stddef.h>
#include <stdint.h>

#include "ugarit/framework/ugarit_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ugarit_cpu_features {
    uint32_t has_sse42;
    uint32_t has_avx2;
    uint32_t has_bmi2;
    uint32_t has_arm_crc32;
    uint32_t osxsave_verified;
} ugarit_cpu_features_t;

UGARIT_API ugarit_status_t ugarit_cpu_detect(ugarit_cpu_features_t *out_features);

UGARIT_API ugarit_status_t ugarit_scalar_filter_eq_i64(
    const int64_t *values,
    size_t count,
    int64_t target,
    uint32_t *out_indices,
    size_t out_capacity,
    size_t *out_count);

UGARIT_API ugarit_status_t ugarit_avx2_filter_eq_i64(
    const int64_t *values,
    size_t count,
    int64_t target,
    uint32_t *out_indices,
    size_t out_capacity,
    size_t *out_count);

#ifdef __cplusplus
}
#endif

#endif /* UGARIT_FRAMEWORK_CPU_FEATURES_H */
