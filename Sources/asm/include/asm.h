//
//  asm.h
//  CSChecksum
//
//  Created by Charles Srstka on 1/19/25.
//

#import "additional_hw_features.h"

#define ALWAYS_INLINE static __inline __attribute__((always_inline))

#if defined(__aarch64__) || defined(_M_ARM64)

#include <arm_neon.h>

ALWAYS_INLINE uint64x2_t clmul_lo(uint64x2_t a, uint64x2_t b) {
    uint64x2_t r;
    __asm(".arch_extension aes\n\t"
          "pmull %0.1q, %1.1d, %2.1d"
          : "=w"(r)
          : "w"(a), "w"(b));
    return r;
}

ALWAYS_INLINE uint64x2_t clmul_hi(uint64x2_t a, uint64x2_t b) {
    uint64x2_t r;
    __asm(".arch_extension aes\n\t"
          "pmull2 %0.1q, %1.2d, %2.2d"
          : "=w"(r)
          : "w"(a), "w"(b));
    return r;
}

ALWAYS_INLINE uint64x2_t eor3(uint64x2_t a, uint64x2_t b, uint64x2_t c) {
    uint64x2_t r;
    asm(".arch_extension sha3\n" "eor3 %0.16b, %1.16b, %2.16b, %3.16b" : "=w"(r) : "w"(a), "w"(b), "w"(c));
    return r;
}

#ifdef __linux__
// Swift 6.4.4 compiler crashes on Linux when trying to compile intrinsics. Use inline assembly instead.

ALWAYS_INLINE uint32_t crc32b(uint32_t crc, uint8_t byte) {
    asm(".arch_extension crc\n\t"
        "crc32b %w0, %w0, %w1"
        : "+r"(crc)
        : "r"((uint32_t)byte));
    return crc;
}

ALWAYS_INLINE uint32_t crc32w(uint32_t crc, uint32_t word) {
    asm(".arch_extension crc\n\t"
        "crc32w %w0, %w0, %w1"
        : "+r"(crc)
        : "r"(word));
    return crc;
}

ALWAYS_INLINE uint32_t crc32d(uint32_t crc, uint64_t dword) {
    asm(".arch_extension crc\n\t"
        "crc32x %w0, %w0, %x1"
        : "+r"(crc)
        : "r"(dword));
    return crc;
}

ALWAYS_INLINE uint32_t crc32cb(uint32_t crc, uint8_t byte) {
    asm(".arch_extension crc\n\t"
        "crc32cb %w0, %w0, %w1"
        : "+r"(crc)
        : "r"((uint32_t)byte));
    return crc;
}

ALWAYS_INLINE uint32_t crc32cw(uint32_t crc, uint32_t word) {
    asm(".arch_extension crc\n\t"
        "crc32cw %w0, %w0, %w1"
        : "+r"(crc)
        : "r"(word));
    return crc;
}

ALWAYS_INLINE uint32_t crc32cd(uint32_t crc, uint64_t dword) {
    asm(".arch_extension crc\n\t"
        "crc32cx %w0, %w0, %x1"
        : "+r"(crc)
        : "r"(dword));
    return crc;
}

#else

ALWAYS_INLINE __attribute__((target("crc"))) uint32_t crc32b(uint32_t crc, uint8_t byte) {
    return __builtin_arm_crc32b(crc, byte);
}

ALWAYS_INLINE __attribute__((target("crc"))) uint32_t crc32w(uint32_t crc, uint32_t word) {
    return __builtin_arm_crc32w(crc, word);
}

ALWAYS_INLINE __attribute__((target("crc"))) uint32_t crc32d(uint32_t crc, uint64_t quad) {
    return __builtin_arm_crc32d(crc, quad);
}

ALWAYS_INLINE __attribute__((target("crc"))) uint32_t crc32cb(uint32_t crc, uint8_t byte) {
    return __builtin_arm_crc32cb(crc, byte);
}

ALWAYS_INLINE __attribute__((target("crc"))) uint32_t crc32cw(uint32_t crc, uint32_t word) {
    return __builtin_arm_crc32cw(crc, word);
}

ALWAYS_INLINE __attribute__((target("crc"))) uint32_t crc32cd(uint32_t crc, uint64_t quad) {
    return __builtin_arm_crc32cd(crc, quad);
}

#endif

#elif defined(__x86_64__) || defined(_M_X64)

#include <stdint.h>
#include <nmmintrin.h>
#include <immintrin.h>
#include <wmmintrin.h>

ALWAYS_INLINE __m128i clmul_lo(__m128i a, __m128i b) {
    __asm__("pclmulqdq $0x00, %1, %0"
            : "+x"(a)
            : "xm"(b));
    return a;
}

ALWAYS_INLINE __m128i clmul_hi(__m128i a, __m128i b) {
    __asm__("pclmulqdq $0x11, %1, %0"
            : "+x"(a)
            : "xm"(b));
    return a;
}

ALWAYS_INLINE uint32_t crc32cb(uint32_t crc, uint8_t byte) {
    __asm__("crc32b %1, %0"
            : "+r"(crc)
            : "rm"(byte));
    return crc;
}

ALWAYS_INLINE uint32_t crc32ch(uint32_t crc, uint16_t halfword) {
    __asm__("crc32w %1, %0"
            : "+r"(crc)
            : "rm"(halfword));
    return crc;
}

ALWAYS_INLINE uint32_t crc32cw(uint32_t crc, uint32_t word) {
    __asm__("crc32l %1, %0"
            : "+r"(crc)
            : "rm"(word));
    return crc;
}

ALWAYS_INLINE uint32_t crc32cd(uint32_t crc, uint64_t dword) {
    uint64_t crc64 = crc;
    __asm__("crc32q %1, %0"
            : "+r"(crc64)
            : "rm"(dword));
    return (uint32_t)crc64;
}

#endif
