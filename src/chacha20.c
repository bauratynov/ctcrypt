/*
 * chacha20.c — constant-time reference implementation of RFC 8439.
 *
 * Every secret-dependent operation is one of {add, xor, rotate-left} on
 * uint32_t. No data-dependent branches, no secret-indexed memory access.
 * The only branch in the hot path is the fixed round counter.
 */

#include "chacha20.h"
#include <string.h>

#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))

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

/* The ChaCha20 quarter-round (RFC 8439 §2.1). */
#define QR(a, b, c, d)                       \
    do {                                     \
        (a) += (b); (d) ^= (a); (d) = ROTL32((d), 16); \
        (c) += (d); (b) ^= (c); (b) = ROTL32((b), 12); \
        (a) += (b); (d) ^= (a); (d) = ROTL32((d),  8); \
        (c) += (d); (b) ^= (c); (b) = ROTL32((b),  7); \
    } while (0)

void chacha20_init(chacha20_ctx_t *ctx,
                   const uint8_t   key  [CHACHA20_KEY_SIZE],
                   const uint8_t   nonce[CHACHA20_NONCE_SIZE],
                   uint32_t        counter)
{
    /* "expand 32-byte k" */
    ctx->state[0] = 0x61707865u;
    ctx->state[1] = 0x3320646eu;
    ctx->state[2] = 0x79622d32u;
    ctx->state[3] = 0x6b206574u;

    for (int i = 0; i < 8; i++) {
        ctx->state[4 + i] = load32_le(key + i * 4);
    }

    ctx->state[12] = counter;
    ctx->state[13] = load32_le(nonce + 0);
    ctx->state[14] = load32_le(nonce + 4);
    ctx->state[15] = load32_le(nonce + 8);
}

void chacha20_set_counter(chacha20_ctx_t *ctx, uint32_t counter)
{
    ctx->state[12] = counter;
}

void chacha20_block(const uint32_t state[16], uint8_t out[CHACHA20_BLOCK_SIZE])
{
    uint32_t x[16];
    memcpy(x, state, sizeof x);

    /* 20 rounds = 10 (column + diagonal) double rounds. */
    for (int i = 0; i < 10; i++) {
        /* column */
        QR(x[0], x[4], x[ 8], x[12]);
        QR(x[1], x[5], x[ 9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        /* diagonal */
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[ 8], x[13]);
        QR(x[3], x[4], x[ 9], x[14]);
    }

    for (int i = 0; i < 16; i++) {
        store32_le(out + i * 4, x[i] + state[i]);
    }
}

void chacha20_xor(chacha20_ctx_t *ctx,
                  const uint8_t  *in,
                  uint8_t        *out,
                  size_t          len)
{
    uint8_t stream[CHACHA20_BLOCK_SIZE];

    while (len >= CHACHA20_BLOCK_SIZE) {
        chacha20_block(ctx->state, stream);
        for (size_t i = 0; i < CHACHA20_BLOCK_SIZE; i++) {
            out[i] = in[i] ^ stream[i];
        }
        ctx->state[12]++;
        in  += CHACHA20_BLOCK_SIZE;
        out += CHACHA20_BLOCK_SIZE;
        len -= CHACHA20_BLOCK_SIZE;
    }

    if (len > 0) {
        chacha20_block(ctx->state, stream);
        for (size_t i = 0; i < len; i++) {
            out[i] = in[i] ^ stream[i];
        }
        ctx->state[12]++;
    }
}
