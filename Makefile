# ATLAS-Sigil - from-scratch cryptography node
CC ?= cc
PKG_CONFIG ?= pkg-config
PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin
DATADIR ?= $(PREFIX)/share
APPDIR ?= $(DATADIR)/applications
ICONDIR ?= $(DATADIR)/icons/hicolor/scalable/apps

VERSION := 0.9.0

WARN := -Wall -Wextra -Wshadow -Wformat=2 -Wstrict-prototypes \
        -Wmissing-prototypes -Wpointer-arith -Wcast-qual -Wwrite-strings -Wundef
BASEFLAGS := -std=c99 -D_POSIX_C_SOURCE=200809L -D_FILE_OFFSET_BITS=64 -O2 -g
CFLAGS ?=

GTK_CFLAGS := $(shell $(PKG_CONFIG) --cflags gtk+-3.0 2>/dev/null)
GTK_LIBS := $(shell $(PKG_CONFIG) --libs gtk+-3.0 2>/dev/null)
HAVE_GTK3 := $(shell $(PKG_CONFIG) --exists gtk+-3.0 2>/dev/null && echo 1)

CORE_SRC := src/core.c
ENGINE_SRC := src/engine.c src/codec.c $(CORE_SRC)
ENGINE_HDR := src/core.h src/codec.h src/engine.h
MESSAGE_SRC := src/message.c
MESSAGE_HDR := src/message.h

# From-scratch cryptographic primitives + v2 envelope (no external crypto libs).
CRYPTO_SRC := src/sha2.c src/keccak.c src/chacha.c src/blake2b.c src/argon2.c \
              src/curve25519.c src/mlkem.c src/mldsa.c src/sigil2.c
CRYPTO_HDR := src/sha2.h src/keccak.h src/chacha.h src/blake2b.h src/argon2.h \
              src/curve25519.h src/mlkem.h src/mldsa.h src/sigil2.h

ifeq ($(HAVE_GTK3),1)
all: atlas-sigil atlas-sigil-gui
INSTALL_GUI_DEPS := atlas-sigil-gui
else
all: atlas-sigil
INSTALL_GUI_DEPS :=
endif

atlas-sigil: src/main.c $(ENGINE_SRC) $(ENGINE_HDR) $(CRYPTO_SRC) $(CRYPTO_HDR)
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -DSIGIL_VERSION=\"$(VERSION)\" -o $@ src/main.c $(ENGINE_SRC) $(CRYPTO_SRC) $(LDFLAGS)

atlas-sigil-gui: src/gui.c src/gui_v2.c src/gui.h $(MESSAGE_SRC) $(ENGINE_SRC) $(MESSAGE_HDR) $(ENGINE_HDR) $(CRYPTO_SRC) $(CRYPTO_HDR)
ifeq ($(HAVE_GTK3),1)
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) $(GTK_CFLAGS) -DSIGIL_VERSION=\"$(VERSION)\" -o $@ src/gui.c src/gui_v2.c $(MESSAGE_SRC) $(ENGINE_SRC) $(CRYPTO_SRC) $(GTK_LIBS) -lm $(LDFLAGS)
else
	@echo "atlas-sigil-gui needs GTK3 development files (pkg-config gtk+-3.0)." >&2; exit 1
endif

gui: atlas-sigil-gui

tests/test_core: tests/test_core.c $(CORE_SRC) src/core.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_core.c $(CORE_SRC) $(LDFLAGS)

tests/test_codec: tests/test_codec.c src/codec.c src/codec.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_codec.c src/codec.c $(LDFLAGS)

tests/test_engine: tests/test_engine.c $(ENGINE_SRC) $(ENGINE_HDR)
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_engine.c $(ENGINE_SRC) $(LDFLAGS)

tests/test_message: tests/test_message.c $(MESSAGE_SRC) $(ENGINE_SRC) $(MESSAGE_HDR) $(ENGINE_HDR)
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_message.c $(MESSAGE_SRC) $(ENGINE_SRC) $(LDFLAGS)

tests/test_sha2: tests/test_sha2.c src/sha2.c src/sha2.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_sha2.c src/sha2.c $(LDFLAGS)

tests/test_keccak: tests/test_keccak.c src/keccak.c src/keccak.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_keccak.c src/keccak.c $(LDFLAGS)

tests/test_chacha: tests/test_chacha.c src/chacha.c src/chacha.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_chacha.c src/chacha.c $(LDFLAGS)

tests/test_blake2b: tests/test_blake2b.c src/blake2b.c src/blake2b.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_blake2b.c src/blake2b.c $(LDFLAGS)

tests/test_argon2: tests/test_argon2.c src/argon2.c src/argon2.h src/blake2b.c src/blake2b.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_argon2.c src/argon2.c src/blake2b.c $(LDFLAGS)

tests/test_mlkem: tests/test_mlkem.c src/mlkem.c src/mlkem.h src/keccak.c src/keccak.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_mlkem.c src/mlkem.c src/keccak.c $(LDFLAGS)

tests/test_mldsa: tests/test_mldsa.c src/mldsa.c src/mldsa.h src/keccak.c src/keccak.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_mldsa.c src/mldsa.c src/keccak.c $(LDFLAGS)

tests/test_curve: tests/test_curve.c src/curve25519.c src/curve25519.h src/sha2.c src/sha2.h
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_curve.c src/curve25519.c src/sha2.c $(LDFLAGS)

tests/test_sigil2: tests/test_sigil2.c $(CRYPTO_SRC) $(CRYPTO_HDR)
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_sigil2.c $(CRYPTO_SRC) $(LDFLAGS)

tests/test_sigil2_fuzz: tests/test_sigil2_fuzz.c $(CRYPTO_SRC) $(CRYPTO_HDR)
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -o $@ tests/test_sigil2_fuzz.c $(CRYPTO_SRC) $(LDFLAGS)

test: atlas-sigil tests/test_core tests/test_codec tests/test_engine tests/test_message \
      tests/test_sha2 tests/test_keccak tests/test_chacha tests/test_blake2b tests/test_argon2 \
      tests/test_mlkem tests/test_mldsa tests/test_curve tests/test_sigil2 tests/test_sigil2_fuzz
	./tests/test_core
	./tests/test_codec
	./tests/test_engine
	./tests/test_message
	./tests/test_sha2
	./tests/test_keccak
	./tests/test_chacha
	./tests/test_blake2b
	./tests/test_argon2
	./tests/test_mlkem
	./tests/test_mldsa
	./tests/test_curve
	./tests/test_sigil2
	./tests/test_sigil2_fuzz
	./tests/test_cli.sh ./atlas-sigil
	./tests/test_sigil.sh ./atlas-sigil
	./tests/test_v2_cli.sh ./atlas-sigil
	@if [ -x ./atlas-sigil-gui ]; then ./tests/test_gui.sh ./atlas-sigil-gui; \
	else echo "atlas-sigil GUI argument tests: skipped (GUI not built)"; fi

# --- Optional evidence harnesses (test-only; never required to build/use) ---
# Differential harness: compares our primitives and v2 envelopes against
# Python cryptography/PyNaCl.  Skips cleanly (exit 0) if they are absent.
tests/diff_runner: tests/diff_runner.c $(CRYPTO_SRC) $(CRYPTO_HDR)
	$(CC) $(BASEFLAGS) $(WARN) $(CFLAGS) -Isrc -o $@ tests/diff_runner.c $(CRYPTO_SRC) $(LDFLAGS)

differential: tests/diff_runner
	@python3 -c 'import cryptography, nacl' >/dev/null 2>&1 || { \
	  echo "differential: skipped (python3 + cryptography + PyNaCl not installed; optional)"; exit 0; }
	python3 tests/differential.py --rounds $(if $(ROUNDS),$(ROUNDS),1)

# Coverage-guided fuzzing via clang/libFuzzer; tests/run_fuzz.sh skips if absent.
FUZZ_SECONDS ?= 60
fuzz:
	./tests/run_fuzz.sh $(FUZZ_SECONDS)

# Compiler/flag matrix (gcc/clang x optimisation levels); optional.
matrix:
	./tests/run_matrix.sh

# AddressSanitizer + UndefinedBehaviorSanitizer run of the whole suite.
# Leaves sanitizer-built binaries; run "make clean" before a normal build.
SAN_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g
sanitize:
	$(MAKE) clean
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
	UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
	$(MAKE) test CFLAGS="$(SAN_FLAGS)" LDFLAGS="-fsanitize=address,undefined"

clean:
	rm -f atlas-sigil atlas-sigil-gui tests/test_core tests/test_codec \
	      tests/test_engine tests/test_message tests/test_sha2 \
	      tests/test_keccak tests/test_chacha tests/test_blake2b \
	      tests/test_argon2 tests/test_curve tests/test_mlkem tests/test_mldsa \
	      tests/test_sigil2 tests/test_sigil2_fuzz tests/diff_runner \
	      tests/fuzz_sigil2 tests/fuzz_seed_gen crash-* leak-* timeout-* oom-* *.o

install: atlas-sigil $(INSTALL_GUI_DEPS)
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 atlas-sigil "$(DESTDIR)$(BINDIR)/atlas-sigil"
ifeq ($(HAVE_GTK3),1)
	install -m 0755 atlas-sigil-gui "$(DESTDIR)$(BINDIR)/atlas-sigil-gui"
	install -d "$(DESTDIR)$(APPDIR)" "$(DESTDIR)$(ICONDIR)"
	@tmp="$(DESTDIR)$(APPDIR)/.atlas-sigil.desktop.tmp.$$"; \
	sed 's|@EXEC@|$(BINDIR)/atlas-sigil-gui|g' data/atlas-sigil.desktop > "$$tmp" && \
	chmod 0644 "$$tmp" && \
	mv -f "$$tmp" "$(DESTDIR)$(APPDIR)/atlas-sigil.desktop" || { rm -f "$$tmp"; exit 1; }
	install -m 0644 data/atlas-sigil.svg "$(DESTDIR)$(ICONDIR)/atlas-sigil.svg"
	@if [ -z "$(DESTDIR)" ]; then \
	  if command -v update-desktop-database >/dev/null 2>&1; then \
	    update-desktop-database "$(APPDIR)" >/dev/null 2>&1 || true; \
	  fi; \
	  if command -v gtk-update-icon-cache >/dev/null 2>&1; then \
	    gtk-update-icon-cache -f -t "$(DATADIR)/icons/hicolor" >/dev/null 2>&1 || true; \
	  fi; \
	fi
else
	@echo "Skipping GUI install: GTK3 development files not found."
endif

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/atlas-sigil" \
	      "$(DESTDIR)$(BINDIR)/atlas-sigil-gui" \
	      "$(DESTDIR)$(APPDIR)/atlas-sigil.desktop" \
	      "$(DESTDIR)$(ICONDIR)/atlas-sigil.svg"
	@if [ -z "$(DESTDIR)" ]; then \
	  if command -v update-desktop-database >/dev/null 2>&1; then \
	    update-desktop-database "$(APPDIR)" >/dev/null 2>&1 || true; \
	  fi; \
	  if command -v gtk-update-icon-cache >/dev/null 2>&1; then \
	    gtk-update-icon-cache -f -t "$(DATADIR)/icons/hicolor" >/dev/null 2>&1 || true; \
	  fi; \
	fi

.PHONY: all gui test sanitize clean install uninstall differential fuzz matrix
