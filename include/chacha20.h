/*
 * chacha20.h — RFC 8439 ChaCha20 stream cipher, constant-time C99 reference.
 *
 * Implements the IETF ChaCha20 variant: 32-byte key, 12-byte nonce,
 * 32-bit block counter, 20 rounds, 64-byte output blocks.
 *
 * All operations are data-independent: u32 add, xor, rotate-left only.
 * No table lookups indexed by secret bytes. No branches on secret data.
 */
#ifndef CTCRYPT_CHACHA20_H
#define CTCRYPT_CHACHA20_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CHACHA20_KEY_SIZE    32
#define CHACHA20_NONCE_SIZE  12
#define CHACHA20_BLOCK_SIZE  64

typedef struct {
    uint32_t state[16];
} chacha20_ctx_t;

/* Seed the context. counter is typically 1 for AEAD message encryption
 * (block 0 is reserved for Poly1305 key derivation). */
void chacha20_init(chacha20_ctx_t *ctx,
                   const uint8_t   key  [CHACHA20_KEY_SIZE],
                   const uint8_t   nonce[CHACHA20_NONCE_SIZE],
                   uint32_t        counter);

/* Update only the counter (e.g. jump to a specific block). */
void chacha20_set_counter(chacha20_ctx_t *ctx, uint32_t counter);

/* Encrypt or decrypt: XOR `len` bytes of keystream with `in` into `out`.
 * `in` and `out` may alias. Advances the block counter internally. */
void chacha20_xor(chacha20_ctx_t *ctx,
                  const uint8_t  *in,
                  uint8_t        *out,
                  size_t          len);

/* One 64-byte keystream block from a pre-seeded state array.
 * Handy for test vectors and building other constructions. */
void chacha20_block(const uint32_t state[16],
                    uint8_t        out[CHACHA20_BLOCK_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* CTCRYPT_CHACHA20_H */
