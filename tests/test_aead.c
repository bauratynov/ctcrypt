/*
 * test_aead.c — RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD vector +
 * authentication failure modes.
 */

#include "aead.h"

#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails = 0, passes = 0;

#define CHECK(cond, label)                                                    \
    do {                                                                      \
        if (cond) { passes++; printf("  [ok]   %s\n", label); }               \
        else { fails++; printf("  [FAIL] %s\n", label); }                     \
    } while (0)

int main(void)
{
    printf("RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD\n");

    static const uint8_t key[32] = {
        0x80,0x81,0x82,0x83, 0x84,0x85,0x86,0x87,
        0x88,0x89,0x8a,0x8b, 0x8c,0x8d,0x8e,0x8f,
        0x90,0x91,0x92,0x93, 0x94,0x95,0x96,0x97,
        0x98,0x99,0x9a,0x9b, 0x9c,0x9d,0x9e,0x9f
    };
    static const uint8_t nonce[12] = {
        0x07,0x00,0x00,0x00, 0x40,0x41,0x42,0x43,
        0x44,0x45,0x46,0x47
    };
    static const uint8_t aad[12] = {
        0x50,0x51,0x52,0x53, 0xc0,0xc1,0xc2,0xc3,
        0xc4,0xc5,0xc6,0xc7
    };
    static const char *pt_str =
        "Ladies and Gentlemen of the class of '99: "
        "If I could offer you only one tip for the future, "
        "sunscreen would be it.";
    static const uint8_t expected_ct[114] = {
        0xd3,0x1a,0x8d,0x34, 0x64,0x8e,0x60,0xdb, 0x7b,0x86,0xaf,0xbc, 0x53,0xef,0x7e,0xc2,
        0xa4,0xad,0xed,0x51, 0x29,0x6e,0x08,0xfe, 0xa9,0xe2,0xb5,0xa7, 0x36,0xee,0x62,0xd6,
        0x3d,0xbe,0xa4,0x5e, 0x8c,0xa9,0x67,0x12, 0x82,0xfa,0xfb,0x69, 0xda,0x92,0x72,0x8b,
        0x1a,0x71,0xde,0x0a, 0x9e,0x06,0x0b,0x29, 0x05,0xd6,0xa5,0xb6, 0x7e,0xcd,0x3b,0x36,
        0x92,0xdd,0xbd,0x7f, 0x2d,0x77,0x8b,0x8c, 0x98,0x03,0xae,0xe3, 0x28,0x09,0x1b,0x58,
        0xfa,0xb3,0x24,0xe4, 0xfa,0xd6,0x75,0x94, 0x55,0x85,0x80,0x8b, 0x48,0x31,0xd7,0xbc,
        0x3f,0xf4,0xde,0xf0, 0x8e,0x4b,0x7a,0x9d, 0xe5,0x76,0xd2,0x65, 0x86,0xce,0xc6,0x4b,
        0x61,0x16
    };
    static const uint8_t expected_tag[16] = {
        0x1a,0xe1,0x0b,0x59, 0x4f,0x09,0xe2,0x6a,
        0x7e,0x90,0x2e,0xcb, 0xd0,0x60,0x06,0x91
    };

    const size_t pt_len = strlen(pt_str);
    CHECK(pt_len == sizeof expected_ct, "plaintext length matches vector");

    uint8_t ct[114], tag[16];
    aead_seal(ct, tag, (const uint8_t *)pt_str, pt_len,
              aad, sizeof aad, key, nonce);

    CHECK(memcmp(ct,  expected_ct,  sizeof expected_ct ) == 0,
          "ciphertext matches RFC vector");
    CHECK(memcmp(tag, expected_tag, sizeof expected_tag) == 0,
          "tag matches RFC vector");

    /* authentic open round-trip */
    uint8_t recovered[114];
    int ok = aead_open(recovered, expected_ct, sizeof expected_ct,
                       expected_tag, aad, sizeof aad, key, nonce);
    CHECK(ok == 1, "open accepts authentic");
    CHECK(memcmp(recovered, pt_str, pt_len) == 0, "open recovers plaintext");

    /* tag tamper */
    uint8_t t[16]; memcpy(t, expected_tag, 16); t[0] ^= 1;
    uint8_t scratch[114];
    CHECK(aead_open(scratch, expected_ct, sizeof expected_ct,
                    t, aad, sizeof aad, key, nonce) == 0,
          "open rejects tampered tag (flip tag[0])");

    /* ciphertext tamper */
    uint8_t c2[114]; memcpy(c2, expected_ct, sizeof c2); c2[50] ^= 0x80;
    CHECK(aead_open(scratch, c2, sizeof c2,
                    expected_tag, aad, sizeof aad, key, nonce) == 0,
          "open rejects tampered ciphertext");

    /* AAD tamper */
    uint8_t a2[12]; memcpy(a2, aad, 12); a2[11] ^= 1;
    CHECK(aead_open(scratch, expected_ct, sizeof expected_ct,
                    expected_tag, a2, 12, key, nonce) == 0,
          "open rejects tampered AAD");

    /* wrong key */
    uint8_t k2[32]; memcpy(k2, key, 32); k2[7] ^= 1;
    CHECK(aead_open(scratch, expected_ct, sizeof expected_ct,
                    expected_tag, aad, sizeof aad, k2, nonce) == 0,
          "open rejects wrong key");

    /* empty-plaintext edge case */
    uint8_t etag[16];
    aead_seal(NULL, etag, NULL, 0, aad, sizeof aad, key, nonce);
    CHECK(aead_open(NULL, NULL, 0, etag, aad, sizeof aad, key, nonce) == 1,
          "empty-plaintext AEAD round-trip");

    /* AAD-only (no plaintext): changing AAD must change tag */
    uint8_t etag2[16];
    uint8_t aad_alt[12]; memcpy(aad_alt, aad, 12); aad_alt[3] ^= 0x10;
    aead_seal(NULL, etag2, NULL, 0, aad_alt, 12, key, nonce);
    CHECK(memcmp(etag, etag2, 16) != 0, "empty-pt tag depends on AAD");

    printf("\n%d passed, %d failed\n", passes, fails);
    return fails ? 1 : 0;
}
