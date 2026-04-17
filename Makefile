# ctcrypt — constant-time ChaCha20-Poly1305 + timing validator
# Targets:
#   make test       run unit tests against RFC 8439 vectors
#   make clean

CC       ?= cc
CSTD     ?= -std=c99
WARN     ?= -Wall -Wextra -Wshadow -Wpedantic -Wstrict-prototypes -Wmissing-prototypes
OPT      ?= -O2
CFLAGS   += $(CSTD) $(WARN) $(OPT) -Iinclude

CORE_SRC := src/chacha20.c src/poly1305.c src/aead.c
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
