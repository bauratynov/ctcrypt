/*
 * aead.c — ChaCha20-Poly1305 AEAD (RFC 8439 §2.8).
 *
 * Construction:
 *   1. poly_key = ChaCha20(key, nonce, counter=0)[0..32]
 *   2. ct       = ChaCha20(key, nonce, counter=1) XOR pt
 *   3. mac_in   = aad || pad16(aad) || ct || pad16(ct)
 *              || u64_LE(aad_len) || u64_LE(ct_len)
 *   4. tag      = Poly1305(poly_key, mac_in)
 *
 * Pad16 pads up to the next 16-byte boundary with zeros (no pad if
 * already aligned).
 */

#include "aead.h"
#include "chacha20.h"
#include "poly1305.h"

#include <string.h>

static void store64_le(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)(v >> (i * 8));
    }
}

/* Absorb `bytes` bytes into the Poly1305 state plus zero padding to the
 * next 16-byte boundary. */
static void poly1305_absorb_padded(poly1305_ctx_t *st,
                                   const uint8_t  *b, size_t n)
{
    static const uint8_t zeros[16] = {0};
    poly1305_update(st, b, n);
    size_t pad = (16 - (n % 16)) % 16;
    if (pad) poly1305_update(st, zeros, pad);
}

static void aead_mac(uint8_t        tag [AEAD_TAG_SIZE],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct,  size_t ct_len,
                     const uint8_t  poly_key[POLY1305_KEY_SIZE])
{
    poly1305_ctx_t st;
    poly1305_init(&st, poly_key);
    poly1305_absorb_padded(&st, aad, aad_len);
    poly1305_absorb_padded(&st, ct,  ct_len);

    uint8_t lens[16];
    store64_le(lens + 0, (uint64_t)aad_len);
    store64_le(lens + 8, (uint64_t)ct_len);
    poly1305_update(&st, lens, sizeof lens);

    poly1305_final(&st, tag);
}

static void derive_poly_key(uint8_t        poly_key[POLY1305_KEY_SIZE],
                            const uint8_t  key     [AEAD_KEY_SIZE],
                            const uint8_t  nonce   [AEAD_NONCE_SIZE])
{
    chacha20_ctx_t c;
    chacha20_init(&c, key, nonce, 0);

    uint8_t block[CHACHA20_BLOCK_SIZE];
    /* generate one keystream block — the first 32 bytes are the poly key */
    chacha20_block(c.state, block);
    memcpy(poly_key, block, POLY1305_KEY_SIZE);
    /* wipe the unused remainder */
    memset(block, 0, sizeof block);
}

void aead_seal(uint8_t        ct[],
               uint8_t        tag [AEAD_TAG_SIZE],
               const uint8_t *pt,  size_t pt_len,
               const uint8_t *aad, size_t aad_len,
               const uint8_t  key [AEAD_KEY_SIZE],
               const uint8_t  nonce[AEAD_NONCE_SIZE])
{
    uint8_t poly_key[POLY1305_KEY_SIZE];
    derive_poly_key(poly_key, key, nonce);

    chacha20_ctx_t c;
    chacha20_init(&c, key, nonce, 1);
    chacha20_xor(&c, pt, ct, pt_len);

    aead_mac(tag, aad, aad_len, ct, pt_len, poly_key);

    memset(poly_key, 0, sizeof poly_key);
}

int aead_open(uint8_t       *pt,
              const uint8_t *ct,  size_t ct_len,
              const uint8_t  tag [AEAD_TAG_SIZE],
              const uint8_t *aad, size_t aad_len,
              const uint8_t  key [AEAD_KEY_SIZE],
              const uint8_t  nonce[AEAD_NONCE_SIZE])
{
    uint8_t poly_key[POLY1305_KEY_SIZE];
    derive_poly_key(poly_key, key, nonce);

    uint8_t expected_tag[AEAD_TAG_SIZE];
    aead_mac(expected_tag, aad, aad_len, ct, ct_len, poly_key);

    int ok = poly1305_verify(expected_tag, tag);

    if (ok) {
        chacha20_ctx_t c;
        chacha20_init(&c, key, nonce, 1);
        chacha20_xor(&c, ct, pt, ct_len);
    } else {
        /* On auth failure wipe the output buffer to make it harder for
         * callers to accidentally use unauthenticated plaintext. */
        memset(pt, 0, ct_len);
    }

    memset(poly_key,      0, sizeof poly_key);
    memset(expected_tag,  0, sizeof expected_tag);
    return ok;
}
