/*
 * test_poly1305.c — RFC 8439 §2.5.2 vector + verify() semantics.
 */

#include "poly1305.h"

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
    printf("RFC 8439 §2.5.2 Poly1305\n");

    static const uint8_t key[32] = {
        0x85,0xd6,0xbe,0x78, 0x57,0x55,0x6d,0x33,
        0x7f,0x44,0x52,0xfe, 0x42,0xd5,0x06,0xa8,
        0x01,0x03,0x80,0x8a, 0xfb,0x0d,0xb2,0xfd,
        0x4a,0xbf,0xf6,0xaf, 0x41,0x49,0xf5,0x1b
    };
    /* "Cryptographic Forum Research Group" (34 bytes) */
    static const uint8_t msg[34] = {
        0x43,0x72,0x79,0x70, 0x74,0x6f,0x67,0x72,
        0x61,0x70,0x68,0x69, 0x63,0x20,0x46,0x6f,
        0x72,0x75,0x6d,0x20, 0x52,0x65,0x73,0x65,
        0x61,0x72,0x63,0x68, 0x20,0x47,0x72,0x6f,
        0x75,0x70
    };
    static const uint8_t expected[16] = {
        0xa8,0x06,0x1d,0xc1, 0x30,0x51,0x36,0xc6,
        0xc2,0x2b,0x8b,0xaf, 0x0c,0x01,0x27,0xa9
    };

    uint8_t tag[16];
    poly1305_auth(tag, msg, sizeof msg, key);
    CHECK(memcmp(tag, expected, 16) == 0, "tag matches RFC vector");

    /* verify semantics */
    CHECK(poly1305_verify(tag, expected) == 1, "verify accepts match");
    uint8_t bad[16];
    memcpy(bad, expected, 16);
    bad[0] ^= 1;
    CHECK(poly1305_verify(tag, bad) == 0, "verify rejects 1-bit flip");
    bad[0] ^= 1;       /* restore */
    bad[15] ^= 0x80;
    CHECK(poly1305_verify(tag, bad) == 0, "verify rejects last-byte flip");

    /* streaming chunks produce the same tag */
    poly1305_ctx_t st;
    poly1305_init(&st, key);
    poly1305_update(&st, msg,       7);
    poly1305_update(&st, msg +  7, 11);
    poly1305_update(&st, msg + 18,  6);
    poly1305_update(&st, msg + 24, 10);
    uint8_t tag2[16];
    poly1305_final(&st, tag2);
    CHECK(memcmp(tag2, expected, 16) == 0, "streaming equivalent to one-shot");

    /* empty message produces the key's s component as the tag */
    static const uint8_t zero_msg[1] = {0};
    uint8_t tag_empty[16];
    poly1305_auth(tag_empty, zero_msg, 0, key);
    CHECK(tag_empty[0] == key[16],
          "empty-message tag low byte matches s[0]");

    printf("\n%d passed, %d failed\n", passes, fails);
    return fails ? 1 : 0;
}
