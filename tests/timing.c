/*
 * timing.c — cycle-level timing validator for the ChaCha20 core.
 *
 * Measures per-block rdtscp cycles for two key populations that differ
 * only in a specific bit pattern, and applies Welch's two-sample t-test
 * to the distributions. Constant-time code should produce
 * distributions that are statistically indistinguishable (|t| small).
 *
 * Caveats:
 *   - Any timing experiment is noisy. For reliable numbers run on a
 *     quiet machine with a fixed CPU frequency and affinity pinned
 *     to an isolated core. CI runners do NOT satisfy these conditions;
 *     a "PASS" there is weak evidence, but a "FAIL" is a red flag.
 *   - This tool is inspired by dudect (Reparaz et al., 2017). It is
 *     NOT a certification tool — use it as a sanity check, not a
 *     substitute for formal verification.
 */

#define _POSIX_C_SOURCE 200809L

#include "chacha20.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdint.h>
#include <inttypes.h>
#include <time.h>

#if defined(__x86_64__)

static inline uint64_t rdtscp(void)
{
    uint32_t lo, hi, aux;
    __asm__ volatile ("rdtscp"
        : "=a"(lo), "=d"(hi), "=c"(aux)
        :
        : "memory");
    return ((uint64_t)hi << 32) | lo;
}

typedef struct {
    uint64_t *samples;
    size_t    n;
    size_t    kept;   /* after trimming outliers */
    double    mean;
    double    var;
    uint64_t  min, max;
} stats_t;

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* Trim the top 1% as outliers (interrupts, cache misses, migration)
 * and compute mean/variance of the rest. */
static void compute_stats(stats_t *s)
{
    qsort(s->samples, s->n, sizeof(uint64_t), cmp_u64);
    s->kept = (s->n * 99) / 100;
    if (s->kept < 2) s->kept = s->n;

    double m = 0.0;
    for (size_t i = 0; i < s->kept; i++) m += (double)s->samples[i];
    m /= (double)s->kept;

    double v = 0.0;
    for (size_t i = 0; i < s->kept; i++) {
        double d = (double)s->samples[i] - m;
        v += d * d;
    }
    v /= (double)(s->kept - 1);

    s->mean = m;
    s->var  = v;
    s->min  = s->samples[0];
    s->max  = s->samples[s->kept - 1];
}

static double welch_t(const stats_t *a, const stats_t *b)
{
    double na = (double)a->kept;
    double nb = (double)b->kept;
    double se = sqrt(a->var / na + b->var / nb);
    if (se == 0.0) return 0.0;
    return (a->mean - b->mean) / se;
}

/* Measure the average cycles per chacha20_block over a small inner loop. */
static uint64_t measure_one(const uint8_t key[32], const uint8_t nonce[12])
{
    chacha20_ctx_t ctx;
    chacha20_init(&ctx, key, nonce, 0);
    uint8_t block[CHACHA20_BLOCK_SIZE];

    /* warm the I-cache and branch predictors */
    for (int i = 0; i < 4; i++) chacha20_block(ctx.state, block);

    uint64_t t0 = rdtscp();
    for (int i = 0; i < 32; i++) {
        chacha20_block(ctx.state, block);
    }
    uint64_t t1 = rdtscp();
    return (t1 - t0) / 32;
}

int main(int argc, char **argv)
{
    size_t n = 50000;
    if (argc > 1) {
        char *end = NULL;
        unsigned long long v = strtoull(argv[1], &end, 10);
        if (end && *end == '\0' && v > 0) n = (size_t)v;
    }

    printf("ctcrypt timing validator — ChaCha20 block\n");
    printf("  samples per population: %zu (interleaved)\n", n);
    printf("  measuring cycle count via rdtscp\n");
    printf("\n");

    uint64_t *sa = calloc(n, sizeof(uint64_t));
    uint64_t *sb = calloc(n, sizeof(uint64_t));
    if (!sa || !sb) { perror("calloc"); return 1; }

    uint8_t key_a[32], key_b[32];
    uint8_t nonce[12] = {0};
    memset(key_a, 0x00, 32);
    memset(key_b, 0xff, 32);

    /* Interleave A and B measurements so drift cancels across populations. */
    for (size_t i = 0; i < n; i++) {
        sa[i] = measure_one(key_a, nonce);
        sb[i] = measure_one(key_b, nonce);
    }

    stats_t A = { sa, n, 0, 0, 0, 0, 0 };
    stats_t B = { sb, n, 0, 0, 0, 0, 0 };
    compute_stats(&A);
    compute_stats(&B);

    printf("  population A (key = 0x00...):\n");
    printf("    mean %.2f cycles  stddev %.2f  min %" PRIu64
           "  max %" PRIu64 "\n",
           A.mean, sqrt(A.var),
           (uint64_t)A.min, (uint64_t)A.max);
    printf("  population B (key = 0xff...):\n");
    printf("    mean %.2f cycles  stddev %.2f  min %" PRIu64
           "  max %" PRIu64 "\n",
           B.mean, sqrt(B.var),
           (uint64_t)B.min, (uint64_t)B.max);

    double t = welch_t(&A, &B);
    const double threshold = 5.0;
    int pass = fabs(t) < threshold;

    printf("\n  Welch's two-sample t-statistic: %+.3f\n", t);
    printf("  threshold: |t| < %.1f\n", threshold);
    printf("  VERDICT: %s\n", pass ? "PASS (distributions indistinguishable)"
                                   : "FAIL (key-dependent timing detected)");

    free(sa); free(sb);
    return pass ? 0 : 1;
}

#else  /* !x86_64 */

int main(void)
{
    puts("timing validator is x86-64 only (needs rdtscp). skipping.");
    return 0;
}

#endif
