/*
 * poly1305.c — constant-time reference, 5×26-bit limbs (Bernstein-style).
 *
 * Layout of the accumulator h:
 *   h[0]  bits   0..25
 *   h[1]  bits  26..51
 *   h[2]  bits  52..77
 *   h[3]  bits  78..103
 *   h[4]  bits 104..129
 *
 * After full reduction every limb < 2^26.
 *
 * No secret-dependent branches. Final compare exposed via
 * poly1305_verify() uses an OR-accumulator and a single equality test.
 */

#include "poly1305.h"
#include <string.h>

static uint32_t load32_le(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] <<  8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v      );
    p[1] = (uint8_t)(v >>  8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

void poly1305_init(poly1305_ctx_t *st, const uint8_t key[POLY1305_KEY_SIZE])
{
    /* r = key[0..16] with 22 specific bits cleared (RFC 8439 §2.5) */
    st->r[0] = (load32_le(key +  0)     ) & 0x03ffffffu;
    st->r[1] = (load32_le(key +  3) >> 2) & 0x03ffff03u;
    st->r[2] = (load32_le(key +  6) >> 4) & 0x03ffc0ffu;
    st->r[3] = (load32_le(key +  9) >> 6) & 0x03f03fffu;
    st->r[4] = (load32_le(key + 12) >> 8) & 0x000fffffu;

    st->s[0] = load32_le(key + 16);
    st->s[1] = load32_le(key + 20);
    st->s[2] = load32_le(key + 24);
    st->s[3] = load32_le(key + 28);

    st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0;
    st->leftover = 0;
    st->final    = 0;
}

static void poly1305_blocks(poly1305_ctx_t *st,
                            const uint8_t  *m,
                            size_t          bytes)
{
    const uint32_t hibit = st->final ? 0u : (1u << 24);
    const uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2],
                   r3 = st->r[3], r4 = st->r[4];
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;

    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2],
             h3 = st->h[3], h4 = st->h[4];

    while (bytes >= 16) {
        /* h += m[i], treating the 16 bytes as a 128-bit LE integer plus
         * the "1" bit at position 128 (or zero if we're finalising a
         * partial block that already had its 0x01 terminator baked in). */
        h0 += (load32_le(m +  0)     ) & 0x03ffffffu;
        h1 += (load32_le(m +  3) >> 2) & 0x03ffffffu;
        h2 += (load32_le(m +  6) >> 4) & 0x03ffffffu;
        h3 += (load32_le(m +  9) >> 6) & 0x03ffffffu;
        h4 += (load32_le(m + 12) >> 8) | hibit;

        /* h *= r */
        uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4
                    + (uint64_t)h2 * s3 + (uint64_t)h3 * s2
                    + (uint64_t)h4 * s1;
        uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0
                    + (uint64_t)h2 * s4 + (uint64_t)h3 * s3
                    + (uint64_t)h4 * s2;
        uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1
                    + (uint64_t)h2 * r0 + (uint64_t)h3 * s4
                    + (uint64_t)h4 * s3;
        uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2
                    + (uint64_t)h2 * r1 + (uint64_t)h3 * r0
                    + (uint64_t)h4 * s4;
        uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3
                    + (uint64_t)h2 * r2 + (uint64_t)h3 * r1
                    + (uint64_t)h4 * r0;

        /* partial carry chain */
        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c;
        c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c;
        c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c;
        c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c;
        c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5;
        c  = h0 >> 26;             h0 &= 0x3ffffff;
        h1 += c;

        m     += 16;
        bytes -= 16;
    }

    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2;
    st->h[3] = h3; st->h[4] = h4;
}

void poly1305_update(poly1305_ctx_t *st, const uint8_t *m, size_t bytes)
{
    if (st->leftover) {
        size_t want = 16 - st->leftover;
        if (want > bytes) want = bytes;
        memcpy(st->buffer + st->leftover, m, want);
        bytes        -= want;
        m            += want;
        st->leftover += (uint32_t)want;
        if (st->leftover < 16) return;
        poly1305_blocks(st, st->buffer, 16);
        st->leftover = 0;
    }

    if (bytes >= 16) {
        size_t want = bytes & ~(size_t)15;
        poly1305_blocks(st, m, want);
        m     += want;
        bytes -= want;
    }

    if (bytes) {
        memcpy(st->buffer + st->leftover, m, bytes);
        st->leftover += (uint32_t)bytes;
    }
}

void poly1305_final(poly1305_ctx_t *st, uint8_t tag[POLY1305_TAG_SIZE])
{
    if (st->leftover) {
        size_t i = st->leftover;
        st->buffer[i++] = 1;
        while (i < 16) st->buffer[i++] = 0;
        st->final = 1;
        poly1305_blocks(st, st->buffer, 16);
    }

    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2],
             h3 = st->h[3], h4 = st->h[4];
    uint32_t c;

    /* fully carry the accumulator */
    c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;

    /* compute h + (-p) = h + 5 - 2^130 */
    uint32_t g0 = h0 + 5;
    c  = g0 >> 26; g0 &= 0x3ffffff;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    uint32_t g4 = h4 + c - (1u << 26);

    /* select g if g4's sign bit is clear (h >= p), else keep h */
    uint32_t mask = (g4 >> 31) - 1;   /* 0xFFFFFFFF if h >= p, 0 if h < p */
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    /* re-pack 5×26-bit into 4×32-bit LE */
    uint32_t f0 = (h0      ) | (h1 << 26);
    uint32_t f1 = (h1 >>  6) | (h2 << 20);
    uint32_t f2 = (h2 >> 12) | (h3 << 14);
    uint32_t f3 = (h3 >> 18) | (h4 <<  8);

    /* tag = (h + s) mod 2^128 */
    uint64_t f;
    f = (uint64_t)f0 + st->s[0];              f0 = (uint32_t)f;
    f = (uint64_t)f1 + st->s[1] + (f >> 32);  f1 = (uint32_t)f;
    f = (uint64_t)f2 + st->s[2] + (f >> 32);  f2 = (uint32_t)f;
    f = (uint64_t)f3 + st->s[3] + (f >> 32);  f3 = (uint32_t)f;

    store32_le(tag +  0, f0);
    store32_le(tag +  4, f1);
    store32_le(tag +  8, f2);
    store32_le(tag + 12, f3);

    /* wipe */
    memset(st, 0, sizeof(*st));
}

void poly1305_auth(uint8_t        tag[POLY1305_TAG_SIZE],
                   const uint8_t *m, size_t bytes,
                   const uint8_t  key[POLY1305_KEY_SIZE])
{
    poly1305_ctx_t st;
    poly1305_init  (&st, key);
    poly1305_update(&st, m, bytes);
    poly1305_final (&st, tag);
}

int poly1305_verify(const uint8_t a[POLY1305_TAG_SIZE],
                    const uint8_t b[POLY1305_TAG_SIZE])
{
    uint32_t diff = 0;
    for (int i = 0; i < POLY1305_TAG_SIZE; i++) {
        diff |= (uint32_t)(a[i] ^ b[i]);
    }
    /* diff == 0 iff inputs equal. Map to {0,1} in constant time. */
    return (int)((diff - 1) >> 31);
}
