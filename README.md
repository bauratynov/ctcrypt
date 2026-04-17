# ctcrypt

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Language: C99](https://img.shields.io/badge/Language-C99-blue.svg)](https://en.wikipedia.org/wiki/C99)
[![RFC 8439](https://img.shields.io/badge/spec-RFC%208439-green.svg)](https://datatracker.ietf.org/doc/html/rfc8439)

Constant-time ChaCha20-Poly1305 AEAD in portable C99, with a timing
side-channel validator. Zero dependencies, freestanding-friendly,
RFC‑vector correct.

> **Status:** Sprint 1 complete — ChaCha20 core + RFC 8439 vectors.
> Sprints 2–3 add Poly1305, ChaCha20-Poly1305 AEAD, and the timing
> harness.

---

## Why

Constant-time crypto is the kind of code every serious system depends on
and almost nobody reads. Writing it from scratch is a sharpening
exercise: every branch, every memory access, every compiler hint matters.

`ctcrypt` is a clean-room implementation of ChaCha20-Poly1305 (IETF
variant, RFC 8439), together with a tool that actually measures — using
`rdtsc` — whether its own constant-time claims hold.

## Design

- **C99, no libc dependencies beyond `<string.h>` and `<stdio.h>`.**
  The cipher core uses only `uint32_t` arithmetic (`+`, `^`,
  rotate-left). No table lookups indexed by secret data. No branches
  on secret data. No `memcmp` on tags (Sprint 2 adds a
  constant-time compare helper).

- **Testable.** Sprint 1 matches RFC 8439 §2.3.2 (block function) and
  §2.4.2 (encryption) byte-for-byte. Future sprints add the Poly1305
  and AEAD vectors from §2.5.2 and §2.8.2.

- **Measurable.** The timing harness (Sprint 3) records per-operation
  cycle counts with `rdtscp`, computes per-byte variance across a
  large input population, and runs a simple attack that tries to
  recover a key bit from the histogram. The attack is expected to fail.

## Layout

```
ctcrypt/
├── LICENSE
├── Makefile
├── README.md
├── include/
│   └── chacha20.h            # public API
├── src/
│   └── chacha20.c            # constant-time reference
└── tests/
    ├── Makefile
    └── test_chacha20.c       # RFC 8439 vectors
```

## Build

```bash
make test          # RFC 8439 unit tests
```

## API sketch

```c
#include "chacha20.h"

uint8_t key[32]   = {...};
uint8_t nonce[12] = {...};

chacha20_ctx_t ctx;
chacha20_init(&ctx, key, nonce, /* counter = */ 1);

/* in-place or out-of-place; same op for encrypt/decrypt (XOR is involutive) */
chacha20_xor(&ctx, plaintext, ciphertext, len);
```

## Roadmap

- [x] Sprint 1: ChaCha20 core + RFC 8439 §2.3.2 & §2.4.2 vectors
- [ ] Sprint 2: Poly1305 + ChaCha20-Poly1305 AEAD + RFC 8439 §2.5.2 & §2.8.2
- [ ] Sprint 3: `rdtsc` timing harness + CI (gcc/clang, ASan/UBSan)
- [ ] Sprint 4: x86-64 SSSE3 ChaCha20 asm variant (v0.2.0)

## References

- RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols.
- D. Bernstein, _ChaCha, a variant of Salsa20_ (2008).
- D. Bernstein, _The Poly1305-AES message-authentication code_ (2005).
- Supercop timing methodology — cr.yp.to/bench.html.

## License

MIT — see [LICENSE](LICENSE).

## Author

**Baurzhan Atynov** — [bauratynov@gmail.com](mailto:bauratynov@gmail.com)
