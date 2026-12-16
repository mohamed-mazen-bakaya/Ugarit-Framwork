#include "ugarit/framework/cpu_features.h"

#include <stdatomic.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <cpuid.h>
#include <immintrin.h>

__attribute__((target("xsave")))
static uint64_t read_xcr0_xsave(void) {
    return (uint64_t)_xgetbv(0);
}

__attribute__((target("avx2")))
static ugarit_status_t filter_eq_i64_avx2_impl(
    const int64_t *values,
    size_t count,
    int64_t target,
    uint32_t *out_indices,
    size_t out_capacity,
    size_t *out_count) {
    size_t matched = 0U;
    size_t i = 0U;
    const __m256i vtarget = _mm256_set1_epi64x((long long)target);

    for (; i + 4U <= count; i += 4U) {
        const __m256i chunk = _mm256_loadu_si256((const __m256i *)(const void *)(values + i));
        const __m256i cmp = _mm256_cmpeq_epi64(chunk, vtarget);
        const int mask = _mm256_movemask_pd(_mm256_castsi256_pd(cmp));
        if (mask != 0) {
            for (size_t k = 0U; k < 4U; ++k) {
                if ((mask & (1 << k)) != 0) {
                    if (matched >= out_capacity) {
                        *out_count = matched;
                        return UGARIT_ERR_LIMIT_EXCEEDED;
                    }
                    out_indices[matched++] = (uint32_t)(i + k);
                }
            }
        }
    }

    for (; i < count; ++i) {
        if (values[i] == target) {
            if (matched >= out_capacity) {
                *out_count = matched;
                return UGARIT_ERR_LIMIT_EXCEEDED;
            }
            out_indices[matched++] = (uint32_t)i;
        }
    }

    *out_count = matched;
    return UGARIT_OK;
}
#endif

static atomic_int g_cached_avx2 = -1;

ugarit_status_t ugarit_cpu_detect(ugarit_cpu_features_t *out_features) {
    if (out_features == nullptr) {
        return UGARIT_ERR_INVALID_ARG;
    }
    *out_features = (ugarit_cpu_features_t){0};

#if defined(__x86_64__) || defined(_M_X64)
    const unsigned int max_leaf = __get_cpuid_max(0U, nullptr);
    if (max_leaf >= 1U) {
        unsigned int eax = 0U;
        unsigned int ebx = 0U;
        unsigned int ecx = 0U;
        unsigned int edx = 0U;
        __cpuid_count(1U, 0U, eax, ebx, ecx, edx);
        (void)eax;
        (void)ebx;
        (void)edx;

        out_features->has_sse42 = ((ecx & (1U << 20)) != 0U) ? 1U : 0U;
        const bool osxsave = ((ecx & (1U << 27)) != 0U);
        if (osxsave && ((read_xcr0_xsave() & 0x06ULL) == 0x06ULL)) {
            out_features->osxsave_verified = 1U;
            if (max_leaf >= 7U) {
                unsigned int eax7 = 0U;
                unsigned int ebx7 = 0U;
                unsigned int ecx7 = 0U;
                unsigned int edx7 = 0U;
                __cpuid_count(7U, 0U, eax7, ebx7, ecx7, edx7);
                (void)eax7;
                (void)ecx7;
                (void)edx7;

                out_features->has_avx2 = ((ebx7 & (1U << 5)) != 0U) ? 1U : 0U;
                out_features->has_bmi2 = ((ebx7 & (1U << 8)) != 0U) ? 1U : 0U;
            }
        }
    }
#elif defined(__ARM_FEATURE_CRC32)
    out_features->has_arm_crc32 = 1U;
#endif

    return UGARIT_OK;
}

ugarit_status_t ugarit_scalar_filter_eq_i64(
    const int64_t *values,
    size_t count,
    int64_t target,
    uint32_t *out_indices,
    size_t out_capacity,
    size_t *out_count) {
    if (out_count == nullptr || count > UINT32_MAX ||
        (count > 0U && values == nullptr) ||
        (out_capacity > 0U && out_indices == nullptr)) {
        return UGARIT_ERR_INVALID_ARG;
    }

    size_t matched = 0U;
    for (size_t i = 0U; i < count; ++i) {
        if (values[i] == target) {
            if (matched >= out_capacity) {
                *out_count = matched;
                return UGARIT_ERR_LIMIT_EXCEEDED;
            }
            out_indices[matched++] = (uint32_t)i;
        }
    }

    *out_count = matched;
    return UGARIT_OK;
}

ugarit_status_t ugarit_avx2_filter_eq_i64(
    const int64_t *values,
    size_t count,
    int64_t target,
    uint32_t *out_indices,
    size_t out_capacity,
    size_t *out_count) {
    if (out_count == nullptr || count > UINT32_MAX ||
        (count > 0U && values == nullptr) ||
        (out_capacity > 0U && out_indices == nullptr)) {
        return UGARIT_ERR_INVALID_ARG;
    }

#if defined(__x86_64__) || defined(_M_X64)
    int avx2_ready = atomic_load_explicit(&g_cached_avx2, memory_order_relaxed);
    if (avx2_ready < 0) {
        ugarit_cpu_features_t features = {0};
        if (ugarit_cpu_detect(&features) == UGARIT_OK &&
            features.osxsave_verified == 1U &&
            features.has_avx2 == 1U) {
            avx2_ready = 1;
        } else {
            avx2_ready = 0;
        }
        atomic_store_explicit(&g_cached_avx2, avx2_ready, memory_order_relaxed);
    }
    if (avx2_ready == 1) {
        return filter_eq_i64_avx2_impl(values, count, target, out_indices, out_capacity, out_count);
    }
#else
    (void)g_cached_avx2;
#endif

    return ugarit_scalar_filter_eq_i64(values, count, target, out_indices, out_capacity, out_count);
}
