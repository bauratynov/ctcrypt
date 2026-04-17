CC       ?= cc
CSTD     ?= -std=c99
WARN     ?= -Wall -Wextra -Wshadow -Wpedantic -Wstrict-prototypes -Wmissing-prototypes
OPT      ?= -O0 -g
CFLAGS   += $(CSTD) $(WARN) $(OPT) -I../include
LDLIBS   += -lm

TESTS := test_chacha20 test_poly1305 test_aead

.PHONY: all run clean timing timing-run
all: $(TESTS)

test_chacha20: test_chacha20.c ../src/chacha20.c
	$(CC) $(CFLAGS) -o $@ $^

test_poly1305: test_poly1305.c ../src/poly1305.c
	$(CC) $(CFLAGS) -o $@ $^

test_aead: test_aead.c ../src/chacha20.c ../src/poly1305.c ../src/aead.c
	$(CC) $(CFLAGS) -o $@ $^

run: $(TESTS)
	@set -e; for t in $(TESTS); do echo "==> $$t"; ./$$t; done

# Build the timing validator with -O2 so it reflects release-like behaviour.
timing: timing.c ../src/chacha20.c ../src/poly1305.c
	$(CC) -std=c99 -Wall -Wextra -O2 -I../include -o $@ $^ $(LDLIBS)

timing-run: timing
	./timing

clean:
	rm -f $(TESTS) timing *.csv
