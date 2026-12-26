# ATLAS-Sigil - from-scratch cryptography node (foundation)
CC ?= cc
PKG_CONFIG ?= pkg-config
PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin

VERSION := 0.2.0

WARN := -Wall -Wextra -Wshadow -Wformat=2 -Wstrict-prototypes \
        -Wmissing-prototypes -Wpointer-arith -Wcast-qual -Wwrite-strings -Wundef
BASEFLAGS := -std=c99 -D_POSIX_C_SOURCE=200809L -D_FILE_OFFSET_BITS=64 -O2 -g
CFLAGS ?=

all: atlas-sigil

CORE_SRC := src/core.c
ENGINE_SRC := src/engine.c src/codec.c $(CORE_SRC)

atlas-sigil: src/main.c $(ENGINE_SRC) src/core.h src/codec.h src/engine.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -DSIGIL_VERSION=\"$(VERSION)\" -o $@ src/main.c $(ENGINE_SRC) $(LDFLAGS)

tests/test_core: tests/test_core.c $(CORE_SRC) src/core.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_core.c $(CORE_SRC) $(LDFLAGS)

tests/test_codec: tests/test_codec.c src/codec.c src/codec.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_codec.c src/codec.c $(LDFLAGS)

tests/test_engine: tests/test_engine.c $(ENGINE_SRC) src/core.h src/codec.h src/engine.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_engine.c $(ENGINE_SRC) $(LDFLAGS)

test: atlas-sigil tests/test_core tests/test_codec tests/test_engine
	./tests/test_core
	./tests/test_codec
	./tests/test_engine
	./tests/test_cli.sh ./atlas-sigil
	./tests/test_sigil.sh ./atlas-sigil

clean:
	rm -f atlas-sigil tests/test_core tests/test_codec tests/test_engine *.o

install: atlas-sigil
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 atlas-sigil "$(DESTDIR)$(BINDIR)/atlas-sigil"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/atlas-sigil"

.PHONY: all test clean install uninstall
