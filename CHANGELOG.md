# Changelog

All notable changes to `ctcrypt` are listed here. This project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-04-17

Initial public release.

### Added
- **ChaCha20 core** (`src/chacha20.c`). Constant-time C99 reference.
  `uint32_t` add / xor / rotate-left only; no table lookups; no
  secret-dependent branches. In-place aliasing safe.
- **Poly1305 MAC** (`src/poly1305.c`). Bernstein-style 5×26-bit limb
  representation with uniform carry chain. Includes streaming API
  and constant-time `poly1305_verify`.
- **ChaCha20-Poly1305 AEAD** (`src/aead.c`). RFC 8439 §2.8 construction
  with fail-closed `aead_open` that wipes the output buffer on tag
  mismatch.
- **RFC 8439 test vectors**. Byte-exact matches for §2.3.2 block
  function, §2.4.2 sunscreen encryption, §2.5.2 Poly1305 tag, and
  §2.8.2 AEAD ciphertext + tag.
- **Timing validator** (`tests/timing.c`). Welch's two-sample t-test
  over rdtscp cycle counts for two key populations.
  inspired by dudect (Reparaz et al., 2017).
- **CI**. GitHub Actions: gcc + clang on ubuntu-22.04 / 24.04,
  cppcheck static analysis, AddressSanitizer + UBSan.

### Known limitations
- **Reference implementation.** No SIMD, no AVX2. A 3–5x speedup is
  achievable with a vectorised block function and is tracked for
  v0.2.0.
- **Timing validator is not a certification tool.** Real constant-time
  verification needs a quiet machine with fixed frequency and core
  affinity. CI runners are too noisy for definitive results.
- **No streaming AEAD API.** `aead_seal` / `aead_open` operate on
  full buffers. A streaming variant is planned for v0.3.0.

### Next
- 0.2.0: x86-64 SSSE3 ChaCha20 block function (assembly), ~3x speedup.
- 0.2.0: AVX2 4-way block parallelism, ~8x on large messages.
- 0.3.0: streaming AEAD with intermediate tags.
- 0.3.0: XChaCha20-Poly1305 (extended nonce) as a sibling construction.
