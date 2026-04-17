/*
 * poly1305.h — RFC 8439 Poly1305 MAC, constant-time C99 reference.
 *
 * Uses a 5 × 26-bit limb representation for the 130-bit accumulator.
 * All arithmetic stays in uint32_t / uint64_t; no secret-dependent
 * branches, no secret-indexed memory access.
 */
#ifndef CTCRYPT_POLY1305_H
#define CTCRYPT_POLY1305_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define POLY1305_KEY_SIZE 32
#define POLY1305_TAG_SIZE 16

typedef struct {
    uint32_t r[5];       /* clamped key r, 5×26-bit */
    uint32_t h[5];       /* accumulator,    5×26-bit */
    uint32_t s[4];       /* key s (second half), 4×u32 LE */
    uint8_t  buffer[16]; /* partial-block staging */
    uint32_t leftover;
    uint8_t  final;
} poly1305_ctx_t;

void poly1305_init  (poly1305_ctx_t *st,
                     const uint8_t key[POLY1305_KEY_SIZE]);

void poly1305_update(poly1305_ctx_t *st,
                     const uint8_t *m, size_t bytes);

void poly1305_final (poly1305_ctx_t *st,
                     uint8_t tag[POLY1305_TAG_SIZE]);

/* One-shot: equivalent to init + update + final. */
void poly1305_auth  (uint8_t        tag[POLY1305_TAG_SIZE],
                     const uint8_t *m, size_t bytes,
                     const uint8_t  key[POLY1305_KEY_SIZE]);

/* Constant-time 16-byte tag compare.
 * Returns 1 on exact match, 0 otherwise. Runtime independent of values. */
int  poly1305_verify(const uint8_t a[POLY1305_TAG_SIZE],
                     const uint8_t b[POLY1305_TAG_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* CTCRYPT_POLY1305_H */
