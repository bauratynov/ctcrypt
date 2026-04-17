/*
 * aead.h — ChaCha20-Poly1305 AEAD, RFC 8439 §2.8.
 *
 *   seal(key, nonce, aad, plaintext)   -> (ciphertext, tag)
 *   open(key, nonce, aad, ciphertext, tag) -> plaintext | fail
 *
 * open() is constant-time wrt the tag comparison.
 */
#ifndef CTCRYPT_AEAD_H
#define CTCRYPT_AEAD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AEAD_KEY_SIZE   32
#define AEAD_NONCE_SIZE 12
#define AEAD_TAG_SIZE   16

/* Encrypt + authenticate.
 * ct buffer must hold at least pt_len bytes. in-place (pt == ct) is safe. */
void aead_seal(uint8_t        ct  [/* pt_len */],
               uint8_t        tag [AEAD_TAG_SIZE],
               const uint8_t *pt,  size_t pt_len,
               const uint8_t *aad, size_t aad_len,
               const uint8_t  key [AEAD_KEY_SIZE],
               const uint8_t  nonce[AEAD_NONCE_SIZE]);

/* Verify + decrypt.
 * Returns 1 on authentic, 0 on tag mismatch.
 * pt is only written on success; on failure its contents are wiped. */
int  aead_open(uint8_t       *pt,
               const uint8_t *ct,  size_t ct_len,
               const uint8_t  tag [AEAD_TAG_SIZE],
               const uint8_t *aad, size_t aad_len,
               const uint8_t  key [AEAD_KEY_SIZE],
               const uint8_t  nonce[AEAD_NONCE_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* CTCRYPT_AEAD_H */
