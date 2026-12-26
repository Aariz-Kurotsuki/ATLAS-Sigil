# ATLAS-Sigil - from-scratch cryptography node (foundation)
CC ?= cc
PKG_CONFIG ?= pkg-config
PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin

VERSION := 0.1.0

WARN := -Wall -Wextra -Wshadow -Wformat=2 -Wstrict-prototypes \
        -Wmissing-prototypes -Wpointer-arith -Wcast-qual -Wwrite-strings -Wundef
BASEFLAGS := -std=c99 -D_POSIX_C_SOURCE=200809L -D_FILE_OFFSET_BITS=64 -O2 -g
CFLAGS ?=

all: atlas-sigil

atlas-sigil: src/main.c
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -DSIGIL_VERSION=\"$(VERSION)\" -o $@ $< $(LDFLAGS)

test: atlas-sigil
	./tests/test_sigil.sh ./atlas-sigil

clean:
	rm -f atlas-sigil *.o

install: atlas-sigil
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 atlas-sigil "$(DESTDIR)$(BINDIR)/atlas-sigil"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/atlas-sigil"

.PHONY: all test clean install uninstall
