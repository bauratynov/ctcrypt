# ctcrypt — constant-time ChaCha20-Poly1305 + timing validator
# Targets:
#   make test       run unit tests against RFC 8439 vectors
#   make clean

CC       ?= cc
CSTD     ?= -std=c99
WARN     ?= -Wall -Wextra -Wshadow -Wpedantic -Wstrict-prototypes -Wmissing-prototypes
OPT      ?= -O2
CFLAGS   += $(CSTD) $(WARN) $(OPT) -Iinclude

# Sprint 1 only ships the ChaCha20 core + tests. Sprint 2 adds Poly1305,
# AEAD, CLI, and the timing harness (and grows this Makefile).

CORE_SRC := src/chacha20.c
OBJ      := $(CORE_SRC:.c=.o)

.PHONY: all test clean

all: test

test:
	$(MAKE) -C tests run

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJ)
	$(MAKE) -C tests clean
