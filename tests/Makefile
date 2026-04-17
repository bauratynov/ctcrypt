CC       ?= cc
CSTD     ?= -std=c99
WARN     ?= -Wall -Wextra -Wshadow -Wpedantic -Wstrict-prototypes -Wmissing-prototypes
OPT      ?= -O0 -g
CFLAGS   += $(CSTD) $(WARN) $(OPT) -I../include

# Sprint 1: ChaCha20 only. Sprint 2 adds Poly1305 + AEAD tests.
TESTS := test_chacha20

.PHONY: all run clean
all: $(TESTS)

test_chacha20: test_chacha20.c ../src/chacha20.c
	$(CC) $(CFLAGS) -o $@ $^

run: $(TESTS)
	@set -e; for t in $(TESTS); do echo "==> $$t"; ./$$t; done

clean:
	rm -f $(TESTS) timing *.csv
