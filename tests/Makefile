CC       ?= cc
CSTD     ?= -std=c99
WARN     ?= -Wall -Wextra -Wshadow -Wpedantic -Wstrict-prototypes -Wmissing-prototypes
OPT      ?= -O0 -g
CFLAGS   += $(CSTD) $(WARN) $(OPT) -I../include

TESTS := test_chacha20 test_poly1305 test_aead

.PHONY: all run clean
all: $(TESTS)

test_chacha20: test_chacha20.c ../src/chacha20.c
	$(CC) $(CFLAGS) -o $@ $^

test_poly1305: test_poly1305.c ../src/poly1305.c
	$(CC) $(CFLAGS) -o $@ $^

test_aead: test_aead.c ../src/chacha20.c ../src/poly1305.c ../src/aead.c
	$(CC) $(CFLAGS) -o $@ $^

run: $(TESTS)
	@set -e; for t in $(TESTS); do echo "==> $$t"; ./$$t; done

clean:
	rm -f $(TESTS) timing *.csv
