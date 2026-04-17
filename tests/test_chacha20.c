/*
 * test_chacha20.c — RFC 8439 official test vectors.
 *
 * Section 2.3.2: block function test.
 * Section 2.4.2: encryption of the famous "Sunscreen" plaintext.
 */

#include "chacha20.h"

#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails  = 0;
static int passes = 0;

static int memeq(const void *a, const void *b, size_t n)
{
    return memcmp(a, b, n) == 0;
}

static void hexdump(const char *name, const uint8_t *p, size_t n)
{
    printf("  %s:", name);
    for (size_t i = 0; i < n; i++) {
        if (i && i % 16 == 0) printf("\n%*s", (int)strlen(name) + 4, "");
        printf(" %02x", p[i]);
    }
    printf("\n");
}

#define CHECK(cond, label)                                                    \
    do {                                                                      \
        if (cond) { passes++; printf("  [ok]   %s\n", label); }               \
        else { fails++; printf("  [FAIL] %s\n", label); }                     \
    } while (0)

/* ---------- RFC 8439 §2.3.2: block function test ---------- */
static void test_block_function(void)
{
    printf("RFC 8439 §2.3.2 block function\n");

    static const uint8_t key[32] = {
        0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13, 0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b, 0x1c,0x1d,0x1e,0x1f
    };
    static const uint8_t nonce[12] = {
        0x00,0x00,0x00,0x09, 0x00,0x00,0x00,0x4a, 0x00,0x00,0x00,0x00
    };
    static const uint8_t expected[64] = {
        0x10,0xf1,0xe7,0xe4, 0xd1,0x3b,0x59,0x15, 0x50,0x0f,0xdd,0x1f, 0xa3,0x20,0x71,0xc4,
        0xc7,0xd1,0xf4,0xc7, 0x33,0xc0,0x68,0x03, 0x04,0x22,0xaa,0x9a, 0xc3,0xd4,0x6c,0x4e,
        0xd2,0x82,0x64,0x46, 0x07,0x9f,0xaa,0x09, 0x14,0xc2,0xd7,0x05, 0xd9,0x8b,0x02,0xa2,
        0xb5,0x12,0x9c,0xd1, 0xde,0x16,0x4e,0xb9, 0xcb,0xd0,0x83,0xe8, 0xa2,0x50,0x3c,0x4e
    };

    chacha20_ctx_t ctx;
    chacha20_init(&ctx, key, nonce, 1);

    uint8_t out[64];
    chacha20_block(ctx.state, out);

    int ok = memeq(out, expected, 64);
    CHECK(ok, "block matches RFC vector");
    if (!ok) {
        hexdump("got     ", out,      64);
        hexdump("expected", expected, 64);
    }
}

/* ---------- RFC 8439 §2.4.2: Sunscreen encryption ---------- */
static void test_encryption_sunscreen(void)
{
    printf("\nRFC 8439 §2.4.2 encryption\n");

    static const uint8_t key[32] = {
        0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13, 0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b, 0x1c,0x1d,0x1e,0x1f
    };
    static const uint8_t nonce[12] = {
        0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x4a, 0x00,0x00,0x00,0x00
    };
    static const char *plaintext =
        "Ladies and Gentlemen of the class of '99: "
        "If I could offer you only one tip for the future, "
        "sunscreen would be it.";

    static const uint8_t expected[] = {
        0x6e,0x2e,0x35,0x9a, 0x25,0x68,0xf9,0x80, 0x41,0xba,0x07,0x28, 0xdd,0x0d,0x69,0x81,
        0xe9,0x7e,0x7a,0xec, 0x1d,0x43,0x60,0xc2, 0x0a,0x27,0xaf,0xcc, 0xfd,0x9f,0xae,0x0b,
        0xf9,0x1b,0x65,0xc5, 0x52,0x47,0x33,0xab, 0x8f,0x59,0x3d,0xab, 0xcd,0x62,0xb3,0x57,
        0x16,0x39,0xd6,0x24, 0xe6,0x51,0x52,0xab, 0x8f,0x53,0x0c,0x35, 0x9f,0x08,0x61,0xd8,
        0x07,0xca,0x0d,0xbf, 0x50,0x0d,0x6a,0x61, 0x56,0xa3,0x8e,0x08, 0x8a,0x22,0xb6,0x5e,
        0x52,0xbc,0x51,0x4d, 0x16,0xcc,0xf8,0x06, 0x81,0x8c,0xe9,0x1a, 0xb7,0x79,0x37,0x36,
        0x5a,0xf9,0x0b,0xbf, 0x74,0xa3,0x5b,0xe6, 0xb4,0x0b,0x8e,0xed, 0xf2,0x78,0x5e,0x42,
        0x87,0x4d
    };

    size_t n = strlen(plaintext);

    chacha20_ctx_t ctx;
    chacha20_init(&ctx, key, nonce, 1);

    uint8_t ct[256];
    chacha20_xor(&ctx, (const uint8_t *)plaintext, ct, n);

    int ok = (n == sizeof(expected)) && memeq(ct, expected, n);
    CHECK(ok, "ciphertext matches RFC vector");
    if (!ok) {
        printf("  n=%zu expected=%zu\n", n, sizeof expected);
        hexdump("got     ", ct,       n);
        hexdump("expected", expected, sizeof expected);
    }

    /* Decrypt (XOR is involutive). Should round-trip. */
    chacha20_init(&ctx, key, nonce, 1);
    uint8_t pt[256];
    chacha20_xor(&ctx, ct, pt, n);
    CHECK(memeq(pt, plaintext, n), "decryption round-trip");
}

/* ---------- counter advancement across a multi-block message ---------- */
static void test_multi_block_counter(void)
{
    printf("\nmulti-block counter\n");

    uint8_t key[32]   = {0};
    uint8_t nonce[12] = {0};
    uint8_t pt[256]   = {0};
    uint8_t ct1[256], ct2[256];

    /* Encrypt in one shot */
    chacha20_ctx_t c1;
    chacha20_init(&c1, key, nonce, 0);
    chacha20_xor(&c1, pt, ct1, sizeof pt);

    /* Encrypt block-by-block */
    chacha20_ctx_t c2;
    chacha20_init(&c2, key, nonce, 0);
    for (size_t i = 0; i < sizeof pt; i += 64) {
        chacha20_xor(&c2, pt + i, ct2 + i, 64);
    }

    CHECK(memeq(ct1, ct2, sizeof ct1),
          "one-shot vs block-by-block produce same ciphertext");
}

/* ---------- in-place encryption (in == out aliasing) ---------- */
static void test_in_place(void)
{
    printf("\nin-place encryption\n");

    uint8_t key[32]   = {0xff};
    uint8_t nonce[12] = {0x42};
    uint8_t buf[128];
    uint8_t orig[128];
    for (size_t i = 0; i < sizeof buf; i++) buf[i] = orig[i] = (uint8_t)i;

    chacha20_ctx_t c;
    chacha20_init(&c, key, nonce, 1);
    chacha20_xor(&c, buf, buf, sizeof buf);
    CHECK(!memeq(buf, orig, sizeof buf), "ciphertext differs from plaintext");

    chacha20_init(&c, key, nonce, 1);
    chacha20_xor(&c, buf, buf, sizeof buf);
    CHECK(memeq(buf, orig, sizeof buf), "decryption restores plaintext");
}

int main(void)
{
    test_block_function();
    test_encryption_sunscreen();
    test_multi_block_counter();
    test_in_place();

    printf("\n%d passed, %d failed\n", passes, fails);
    return fails ? 1 : 0;
}
