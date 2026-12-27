#define _XOPEN_SOURCE 700
#include "codec.h"
#include "engine.h"
#include "sigil2.h"
#include "sha2.h"
#include "keccak.h"
#include "blake2b.h"
#include "chacha.h"
#include "curve25519.h"
#include "mlkem.h"
#include "mldsa.h"
#include "argon2.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef SIGIL_VERSION
#define SIGIL_VERSION "0.9.0"
#endif

#define SIGIL_NODE "atlas-sigil"
#define SIGIL_CONTRACT 1
#define SIGIL_CIPHER "sigil-core-v0.1"

/* Staging paths that hold plaintext or private keys; a fatal signal unlinks
 * them before exiting so an interrupted command cannot leave secrets behind. */
#define SIGIL_TMP_SLOTS 4
#define SIGIL_TMP_PATH_MAX 4096
static char g_tmp_paths[SIGIL_TMP_SLOTS][SIGIL_TMP_PATH_MAX];

static void tmp_track(const char *path) {
    if (!path) return;
    for (int i = 0; i < SIGIL_TMP_SLOTS; i++) {
        if (g_tmp_paths[i][0] == '\0') {
            if (strlen(path) < SIGIL_TMP_PATH_MAX) {
                memcpy(g_tmp_paths[i], path, strlen(path) + 1u);
            }
            return;
        }
    }
}

static void tmp_untrack(const char *path) {
    if (!path) return;
    for (int i = 0; i < SIGIL_TMP_SLOTS; i++) {
        if (g_tmp_paths[i][0] != '\0' && strcmp(g_tmp_paths[i], path) == 0) {
            g_tmp_paths[i][0] = '\0';
            return;
        }
    }
}

static void tmp_signal_handler(int sig) {
    for (int i = 0; i < SIGIL_TMP_SLOTS; i++) {
        if (g_tmp_paths[i][0] != '\0') (void)unlink(g_tmp_paths[i]);
    }
    _exit(128 + sig);
}

static void install_tmp_signal_handlers(void) {
    static const int sigs[] = { SIGINT, SIGTERM, SIGHUP };
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = tmp_signal_handler;
    sigemptyset(&sa.sa_mask);
    for (size_t i = 0; i < sizeof sigs / sizeof sigs[0]; i++)
        (void)sigaction(sigs[i], &sa, NULL);
}

static void print_usage(FILE *out) {
    fprintf(out,
            "ATLAS-Sigil %s - from-scratch cryptography node (prototype)\n"
            "\n"
            "Usage:\n"
            "  atlas-sigil encrypt --seed-file FILE [--in FILE] [--out FILE]\n"
            "  atlas-sigil decrypt --seed-file FILE [--in FILE] [--out FILE]\n"
            "      Legacy v0/v0.1 text envelopes (pair-encoded, 8-32 char seed).\n"
            "      WARNING: the legacy format is cryptographically broken; 32 known\n"
            "      plaintext bytes recover the key.  Use seal/open for real data.\n"
            "  atlas-sigil keygen --out PRIVATE --pub PUBLIC [--force]\n"
            "                   [--passphrase-file FILE] [--argon2-mem KiB]\n"
            "                   [--argon2-time N] [--argon2-lanes N]\n"
            "      Generate an identity (Ed25519 + X25519 + ML-KEM-768 + ML-DSA-65).\n"
            "      --force allows replacing existing key files.\n"
            "      --passphrase-file encrypts the private key file with Argon2id +\n"
            "      XChaCha20-Poly1305 (ASKE; --argon2-* apply only with it).\n"
            "  atlas-sigil keywrap --key PRIVATE --passphrase-file NEWPASS\n"
            "                      --out ENCRYPTED [--key-passphrase-file OLDPASS]\n"
            "                      [--argon2-mem KiB] [--argon2-time N] [--argon2-lanes N]\n"
            "      Encrypt an existing v2 private key, or change an encrypted key's\n"
            "      passphrase (--key-passphrase-file unlocks the old ASKE input).\n"
            "      Writes ASKE (2574 bytes); --key and --out may be the same path.\n"
            "  atlas-sigil seal (--seed-file FILE | --pub PUBLIC [--pub PUBLIC ...]\n"
            "                   [--sign-key PRIVATE [--key-passphrase-file FILE]])\n"
            "                   [--in FILE] [--out FILE]\n"
            "      Write a v2 binary envelope (passphrase/Argon2id or recipient/hybrid).\n"
            "      One --pub uses recipient mode; two or more use multi-recipient mode\n"
            "      (up to 16; any listed recipient can open).  --sign-key signs with\n"
            "      hybrid Ed25519 + ML-DSA-65 (legacy v1 keys produce an Ed25519-only\n"
            "      trailer); --key-passphrase-file unlocks an encrypted signing key.\n"
            "      Optional: --argon2-mem KiB (default 65536), --argon2-time N (3),\n"
            "      --argon2-lanes N (1).\n"
            "  atlas-sigil open (--seed-file FILE | --key PRIVATE [--pub SIGNER]\n"
            "                   [--key-passphrase-file FILE]\n"
            "                   [--allow-legacy-signature]) [--in FILE] [--out FILE]\n"
            "      Verify and decrypt a v2 binary envelope.  A v2 public identity\n"
            "      requires a hybrid Ed25519 + ML-DSA-65 trailer; legacy Ed25519-only\n"
            "      trailers are accepted with a v1 public key or --allow-legacy-signature.\n"
            "      --key-passphrase-file unlocks an encrypted private key.\n"
            "  atlas-sigil sign --key PRIVATE [--key-passphrase-file FILE]\n"
            "                   [--in FILE] [--out FILE]\n"
            "      Detached hybrid Ed25519 + ML-DSA-65 signature (legacy v1 keys\n"
            "      produce an Ed25519-only signature); --key-passphrase-file unlocks\n"
            "      an encrypted key.\n"
            "  atlas-sigil verify --pub PUBLIC --sig SIG [--in FILE]\n"
            "                     [--allow-legacy-signature]\n"
            "      Verify a detached signature (exit 0 valid, 1 invalid).  A v2 public\n"
            "      identity requires a hybrid signature unless --allow-legacy-signature.\n"
            "  atlas-sigil inspect [--in FILE]\n"
            "      Print v2 header metadata (mode, signed flag, recipient count, header\n"
            "      size) without decrypting; the payload is not authenticated.\n"
            "  atlas-sigil hash [--in FILE]    SHA-256, SHA3-256, SHA-512, BLAKE2b-512\n"
            "  atlas-sigil bench               Measure primitives and Argon2id default\n"
            "  atlas-sigil --status [--json]   Publish status and print it\n"
            "  atlas-sigil --version           Print version\n"
            "  atlas-sigil --help              Show this help\n"
            "\n"
            "  --in -  (or omitted)  read stdin\n"
            "  --out - (or omitted)  write stdout\n"
            "\n"
            "Encrypt/decrypt keep the legacy text format (two characters A-Z a-z 0-9\n"
            "per byte, seed alphabet, 8-32 chars).  keygen/seal/open/sign/verify use\n"
            "the v2 binary envelope (format 0x02, modes 0x01-0x03): Argon2id (v2 passphrase >= 16 bytes)\n"
            "or hybrid X25519 + ML-KEM-768, HKDF-SHA512, 1 MiB XChaCha20-Poly1305 chunks,\n"
            "with hybrid Ed25519 + ML-DSA-65 sender signatures.\n"
            "Private keys are written atomically with mode 0600 and never printed.\n"
            "Encrypted private keys (ASKE) require --key-passphrase-file to use.\n"
            "\n"
            "Experimental: standards implemented from scratch, not audited, not for\n"
            "real secrets yet.\n",
            SIGIL_VERSION);
}

static int build_status_json(char *buf, size_t n) {
    long long now = (long long)time(NULL);
    int r = snprintf(buf, n,
                     "{\"node\":\"%s\",\"contract\":%d,"
                     "\"version\":\"%s\",\"present\":true,"
                     "\"updated\":%lld,"
                     "\"stage\":\"prototype\",\"cipher\":\"%s\","
                     "\"envelope\":\"constellation-0x02\"}",
                     SIGIL_NODE, SIGIL_CONTRACT, SIGIL_VERSION, now, SIGIL_CIPHER);
    return (r >= 0 && (size_t)r < n) ? 0 : -1;
}

static bool status_dir_path(char *out, size_t n) {
    const char *root = getenv("ATLAS_CACHE_DIR");
    if (!root || !*root) root = getenv("XDG_CACHE_HOME");
    static char home_cache[PATH_MAX];
    if (!root || !*root) {
        const char *home = getenv("HOME");
        if (!home || !*home) return false;
        int r = snprintf(home_cache, sizeof home_cache, "%s/.cache", home);
        if (r < 0 || (size_t)r >= sizeof home_cache) return false;
        root = home_cache;
    }
    int r = snprintf(out, n, "%s/%s", root, SIGIL_NODE);
    return r >= 0 && (size_t)r < n;
}

static int mkdir_p(const char *path) {
    char tmp[PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof tmp) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(tmp, path, len + 1);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return -1;
        *p = '/';
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return -1;
    return 0;
}

/* Resolve the parent directory of a target path so two not-yet-created
 * outputs such as "dir/new.key" and "dir/./new.key" (or a symlinked parent
 * directory) compare equal.  The final component is kept verbatim because
 * the output itself does not exist yet. */
static int canonical_target_path(const char *path, char *out, size_t out_n) {
    if (!path || !*path) return -1;
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    if (!*base) return -1;
    char dir[PATH_MAX];
    if (!slash) {
        snprintf(dir, sizeof dir, ".");
    } else if (slash == path) {
        snprintf(dir, sizeof dir, "/");
    } else {
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof dir) return -1;
        memcpy(dir, path, dlen);
        dir[dlen] = '\0';
    }
    char resolved[PATH_MAX];
    if (!realpath(dir, resolved)) return -1;
    int r;
    if (strcmp(resolved, "/") == 0) r = snprintf(out, out_n, "/%s", base);
    else r = snprintf(out, out_n, "%s/%s", resolved, base);
    return (r >= 0 && (size_t)r < out_n) ? 0 : -1;
}

/* True when two path arguments can name the same file.  Uses string equality
 * first, then device/inode comparison for existing files (covering aliases
 * such as "./key", hard links and symlinks), and finally canonical parent
 * directories for outputs that do not exist yet.  "-" (stdout/stdin) never
 * collides here. */
static int paths_collide(const char *a, const char *b) {
    if (!a || !b || strcmp(a, "-") == 0 || strcmp(b, "-") == 0) return 0;
    if (strcmp(a, b) == 0) return 1;
    struct stat sa, sb;
    if (stat(a, &sa) == 0 && stat(b, &sb) == 0)
        return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
    char ca[PATH_MAX], cb[PATH_MAX];
    if (canonical_target_path(a, ca, sizeof ca) == 0 &&
        canonical_target_path(b, cb, sizeof cb) == 0 &&
        strcmp(ca, cb) == 0)
        return 1;
    return 0;
}

static int write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static ssize_t read_some(int fd, void *buf, size_t n) {
    for (;;) {
        ssize_t r = read(fd, buf, n);
        if (r < 0 && errno == EINTR) continue;
        return r;
    }
}

/* Atomically publish <cache>/atlas-sigil/status.json. Never fatal. */
static bool publish_status(char *path_out, size_t path_n) {
    char dir[PATH_MAX];
    if (!status_dir_path(dir, sizeof dir)) return false;
    if (mkdir_p(dir) != 0) return false;

    char file[PATH_MAX];
    int r = snprintf(file, sizeof file, "%s/status.json", dir);
    if (r < 0 || (size_t)r >= sizeof file) return false;
    if (path_out && path_n) snprintf(path_out, path_n, "%s", file);

    char json[512];
    if (build_status_json(json, sizeof json) != 0) return false;
    size_t jlen = strlen(json);

    char tmp[PATH_MAX];
    r = snprintf(tmp, sizeof tmp, "%s.tmp.%ld", file, (long)getpid());
    if (r < 0 || (size_t)r >= sizeof tmp) return false;

    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    bool ok = write_all(fd, json, jlen) == 0 && write_all(fd, "\n", 1) == 0;
    int saved = errno;
    if (close(fd) != 0) ok = false;
    if (ok) {
        if (rename(tmp, file) != 0) ok = false;
    }
    if (!ok) {
        (void)unlink(tmp);
        errno = saved;
    }
    return ok;
}

/* ---------- seed input ---------- */

static int read_seed_file(const char *path, uint8_t seed[SIGIL_SEED_MAX],
                          size_t *len_out) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "atlas-sigil: cannot open seed file: %s\n",
                strerror(errno));
        return -1;
    }
    uint8_t buf[64];
    size_t got = 0;
    int rc = 0;
    while (got < sizeof buf) {
        ssize_t r = read_some(fd, buf + got, sizeof buf - got);
        if (r < 0) {
            fprintf(stderr, "atlas-sigil: cannot read seed file: %s\n",
                    strerror(errno));
            rc = -1;
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (close(fd) != 0 && rc == 0) {
        fprintf(stderr, "atlas-sigil: cannot close seed file: %s\n",
                strerror(errno));
        rc = -1;
    }
    if (rc == 0) {
        if (got > 0 && buf[got - 1] == '\n') {
            got--;
            if (got > 0 && buf[got - 1] == '\r') got--;
        }
        if (!sigil_seed_valid(buf, got)) {
            fprintf(stderr,
                    "atlas-sigil: seed must be 8-32 characters from the allowed alphabet\n");
            rc = -1;
        } else {
            memcpy(seed, buf, got);
            *len_out = got;
        }
    }
    sigil_wipe(buf, sizeof buf);
    return rc;
}

/* ---------- output sink ---------- */

typedef struct {
    int fd;
    int kind; /* 0 = stdout direct, 1 = temp beside target, 2 = unlinked temp for stdout */
    char *tmp_path;
    char *target_path;
} sigil_output;

static void output_reset(sigil_output *o) {
    o->fd = -1;
    o->kind = 0;
    o->tmp_path = NULL;
    o->target_path = NULL;
}

static int output_open(sigil_output *o, const char *path, int decrypt_stdio) {
    output_reset(o);
    if (!path || strcmp(path, "-") == 0) {
        if (!decrypt_stdio) {
            o->fd = STDOUT_FILENO;
            o->kind = 0;
            return 0;
        }
        const char *tmpdir = getenv("TMPDIR");
        if (!tmpdir || !*tmpdir) tmpdir = "/tmp";
        size_t dl = strlen(tmpdir);
        size_t need = dl + sizeof("/atlas-sigil.XXXXXX") + 1;
        char *tmpl = malloc(need);
        if (!tmpl) {
            fprintf(stderr, "atlas-sigil: out of memory\n");
            return -1;
        }
        int wr = snprintf(tmpl, need, "%s/atlas-sigil.XXXXXX", tmpdir);
        if (wr < 0 || (size_t)wr >= need) {
            free(tmpl);
            fprintf(stderr, "atlas-sigil: temporary path too long\n");
            return -1;
        }
        int fd = mkstemp(tmpl);
        if (fd < 0) {
            fprintf(stderr, "atlas-sigil: cannot create temporary file: %s\n",
                    strerror(errno));
            free(tmpl);
            return -1;
        }
        (void)unlink(tmpl);
        free(tmpl);
        o->fd = fd;
        o->kind = 2;
        return 0;
    }

    size_t pl = strlen(path);
    size_t need = pl + sizeof(".tmp.XXXXXX") + 1;
    char *tmpl = malloc(need);
    if (!tmpl) {
        fprintf(stderr, "atlas-sigil: out of memory\n");
        return -1;
    }
    int wr = snprintf(tmpl, need, "%s.tmp.XXXXXX", path);
    if (wr < 0 || (size_t)wr >= need) {
        free(tmpl);
        fprintf(stderr, "atlas-sigil: output path too long\n");
        return -1;
    }
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        fprintf(stderr, "atlas-sigil: cannot create output temp: %s\n",
                strerror(errno));
        free(tmpl);
        return -1;
    }
    char *target = strdup(path);
    if (!target) {
        (void)close(fd);
        (void)unlink(tmpl);
        free(tmpl);
        fprintf(stderr, "atlas-sigil: out of memory\n");
        return -1;
    }
    o->fd = fd;
    o->kind = 1;
    o->tmp_path = tmpl;
    o->target_path = target;
    tmp_track(o->tmp_path);
    return 0;
}

static void output_abort(sigil_output *o) {
    if (o->kind != 0 && o->fd >= 0) (void)close(o->fd);
    if (o->tmp_path) {
        tmp_untrack(o->tmp_path);
        (void)unlink(o->tmp_path);
        free(o->tmp_path);
    }
    free(o->target_path);
    output_reset(o);
}

static int output_commit(sigil_output *o) {
    if (o->kind == 0) {
        o->fd = -1;
        return 0;
    }
    if (o->kind == 2) {
        int rc = 0;
        if (lseek(o->fd, 0, SEEK_SET) == (off_t)-1) {
            fprintf(stderr, "atlas-sigil: cannot rewind temporary file: %s\n",
                    strerror(errno));
            rc = -1;
        } else {
            uint8_t buf[8192];
            for (;;) {
                ssize_t r = read_some(o->fd, buf, sizeof buf);
                if (r < 0) {
                    fprintf(stderr, "atlas-sigil: cannot read temporary file: %s\n",
                            strerror(errno));
                    rc = -1;
                    break;
                }
                if (r == 0) break;
                if (write_all(STDOUT_FILENO, buf, (size_t)r) != 0) {
                    fprintf(stderr, "atlas-sigil: output write failed: %s\n",
                            strerror(errno));
                    rc = -1;
                    break;
                }
            }
            sigil_wipe(buf, sizeof buf);
        }
        (void)close(o->fd);
        o->fd = -1;
        return rc;
    }

    int fd = o->fd;
    o->fd = -1;
    int rc = 0;
    if (close(fd) != 0) {
        fprintf(stderr, "atlas-sigil: output close failed: %s\n",
                strerror(errno));
        rc = -1;
    }
    if (rc == 0 && rename(o->tmp_path, o->target_path) != 0) {
        fprintf(stderr, "atlas-sigil: cannot replace output file: %s\n",
                strerror(errno));
        rc = -1;
    }
    if (rc != 0) (void)unlink(o->tmp_path);
    tmp_untrack(o->tmp_path);
    free(o->tmp_path);
    free(o->target_path);
    o->tmp_path = NULL;
    o->target_path = NULL;
    return rc;
}

/* Always return an owned descriptor >= 3, including for stdin ("-" or omitted).
 * This keeps input_close() unambiguous even when the process starts with fd 0
 * closed and open()/dup() hands out low descriptor numbers. */
static int input_open(const char *path) {
    int fd;
    if (!path || strcmp(path, "-") == 0) {
        fd = fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
    } else {
        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0 && fd <= STDERR_FILENO) {
            int moved = fcntl(fd, F_DUPFD_CLOEXEC, 3);
            int saved = errno;
            (void)close(fd);
            fd = moved;
            if (fd < 0) errno = saved;
        }
    }
    if (fd < 0) {
        fprintf(stderr, "atlas-sigil: cannot open input: %s\n",
                strerror(errno));
    }
    return fd;
}

static void input_close(int fd) {
    if (fd >= 0) (void)close(fd);
}

static int write_pair_bytes(int fd, const uint8_t *bytes, size_t n) {
    char text[2048];
    while (n > 0) {
        size_t chunk = n > 1024 ? 1024 : n;
        for (size_t i = 0; i < chunk; i++) {
            sigil_pair_encode(bytes[i], text + 2 * i);
        }
        if (write_all(fd, text, chunk * 2) != 0) return -1;
        bytes += chunk;
        n -= chunk;
    }
    return 0;
}

static int ascii_ws(unsigned char c) {
    return c == ' ' || c == '\n' || c == '\r' || c == '\t' ||
           c == '\v' || c == '\f';
}

/* ---------- encrypt / decrypt ---------- */

static int cmd_encrypt(const char *seed_path, const char *in_path,
                       const char *out_path) {
    if (paths_collide(out_path, seed_path)) {
        fprintf(stderr, "atlas-sigil: --out must not overwrite the seed file\n");
        return 2;
    }
    uint8_t seed[SIGIL_SEED_MAX];
    size_t seed_len = 0;
    fprintf(stderr, "atlas-sigil: WARNING: the legacy format is cryptographically broken; 32 bytes of known plaintext recover its key and allow forgery. Use seal/open for real data.\n");
    if (read_seed_file(seed_path, seed, &seed_len) != 0) return 1;

    uint8_t k_enc[SIGIL_KEY_SIZE];
    uint8_t k_mac[SIGIL_KEY_SIZE];
    uint8_t nonce[SIGIL_NONCE_SIZE];
    int rc = 1;

    if (sigil_derive_keys(seed, seed_len, k_enc, k_mac) != 0) {
        fprintf(stderr, "atlas-sigil: seed rejected\n");
        goto done_seed;
    }
    sigil_wipe(seed, sizeof seed);

    if (sigil_random_bytes(nonce, sizeof nonce) != 0) {
        fprintf(stderr, "atlas-sigil: cannot read OS random source\n");
        goto done_keys;
    }

    int in_fd = input_open(in_path);
    if (in_fd < 0) goto done_keys;

    sigil_output out;
    if (output_open(&out, out_path, 0) != 0) {
        input_close(in_fd);
        goto done_keys;
    }

    sigil_stream st;
    sigil_stream_init(&st, k_enc, k_mac, nonce);

    uint8_t header[SIGIL_HEADER_SIZE];
    header[0] = 'A';
    header[1] = 'S';
    header[2] = SIGIL_FORMAT_CURRENT;
    memcpy(header + 3, nonce, SIGIL_NONCE_SIZE);

    int ok = (write_pair_bytes(out.fd, header, sizeof header) == 0);
    if (!ok) {
        fprintf(stderr, "atlas-sigil: output write failed: %s\n",
                strerror(errno));
    }

    uint8_t inbuf[4096];
    uint8_t outbuf[4096];
    while (ok) {
        ssize_t r = read_some(in_fd, inbuf, sizeof inbuf);
        if (r < 0) {
            fprintf(stderr, "atlas-sigil: input read failed: %s\n",
                    strerror(errno));
            ok = 0;
            break;
        }
        if (r == 0) break;
        if (sigil_stream_encrypt(&st, inbuf, (size_t)r, outbuf) != 0) {
            fprintf(stderr, "atlas-sigil: message too long\n");
            ok = 0;
            break;
        }
        if (write_pair_bytes(out.fd, outbuf, (size_t)r) != 0) {
            fprintf(stderr, "atlas-sigil: output write failed: %s\n",
                    strerror(errno));
            ok = 0;
            break;
        }
    }

    if (ok) {
        uint8_t tag[SIGIL_TAG_SIZE];
        sigil_stream_tag(&st, tag);
        if (write_pair_bytes(out.fd, tag, sizeof tag) != 0 ||
            write_all(out.fd, "\n", 1) != 0) {
            fprintf(stderr, "atlas-sigil: output write failed: %s\n",
                    strerror(errno));
            ok = 0;
        }
    }

    if (ok) {
        if (output_commit(&out) != 0) ok = 0;
    } else {
        output_abort(&out);
    }

    input_close(in_fd);
    sigil_wipe(&st, sizeof st);
    sigil_wipe(inbuf, sizeof inbuf);
    sigil_wipe(outbuf, sizeof outbuf);
    rc = ok ? 0 : 1;

done_keys:
    sigil_wipe(k_enc, sizeof k_enc);
    sigil_wipe(k_mac, sizeof k_mac);
    sigil_wipe(nonce, sizeof nonce);
done_seed:
    sigil_wipe(seed, sizeof seed);
    return rc;
}

static int cmd_decrypt(const char *seed_path, const char *in_path,
                       const char *out_path) {
    if (paths_collide(out_path, seed_path)) {
        fprintf(stderr, "atlas-sigil: --out must not overwrite the seed file\n");
        return 2;
    }
    uint8_t seed[SIGIL_SEED_MAX];
    size_t seed_len = 0;
    if (read_seed_file(seed_path, seed, &seed_len) != 0) return 1;

    uint8_t k_enc[SIGIL_KEY_SIZE];
    uint8_t k_mac[SIGIL_KEY_SIZE];
    memset(k_enc, 0, sizeof k_enc);
    memset(k_mac, 0, sizeof k_mac);
    int rc = 1;

    if (!sigil_seed_valid(seed, seed_len)) {
        fprintf(stderr, "atlas-sigil: seed rejected\n");
        goto done_seed;
    }

    int in_fd = input_open(in_path);
    if (in_fd < 0) goto done_keys;

    sigil_output out;
    if (output_open(&out, out_path, 1) != 0) {
        input_close(in_fd);
        goto done_keys;
    }

    uint8_t header[SIGIL_HEADER_SIZE];
    size_t header_len = 0;
    uint8_t pending[SIGIL_TAG_SIZE];
    size_t pending_len = 0;
    uint8_t nonce[SIGIL_NONCE_SIZE];
    uint8_t plainbuf[4096];
    size_t plainlen = 0;
    unsigned char textbuf[4096];
    int have_first = 0;
    unsigned char first = 0;
    sigil_stream st;
    memset(&st, 0, sizeof st);
    int have_stream = 0;
    int ok = 1;

    while (ok) {
        ssize_t r = read_some(in_fd, textbuf, sizeof textbuf);
        if (r < 0) {
            fprintf(stderr, "atlas-sigil: input read failed: %s\n",
                    strerror(errno));
            ok = 0;
            break;
        }
        if (r == 0) break;
        for (ssize_t i = 0; i < r && ok; i++) {
            unsigned char ch = textbuf[i];
            if (ascii_ws(ch)) continue;
            if (sigil_alpha_index(ch) < 0) {
                fprintf(stderr,
                        "atlas-sigil: invalid character in ciphertext\n");
                ok = 0;
                break;
            }
            if (!have_first) {
                first = ch;
                have_first = 1;
                continue;
            }
            uint8_t b;
            if (sigil_pair_decode(first, ch, &b) != 0) {
                fprintf(stderr,
                        "atlas-sigil: invalid ciphertext pair\n");
                ok = 0;
                break;
            }
            have_first = 0;

            if (header_len < SIGIL_HEADER_SIZE) {
                header[header_len++] = b;
                if (header_len == SIGIL_HEADER_SIZE) {
                    uint8_t version = header[2];
                    if (header[0] != 'A' || header[1] != 'S' ||
                        (version != SIGIL_FORMAT_V0 &&
                         version != SIGIL_FORMAT_V01)) {
                        fprintf(stderr,
                                "atlas-sigil: unsupported ciphertext format\n");
                        ok = 0;
                        break;
                    }
                    if (sigil_derive_keys_version(seed, seed_len, version,
                                                  k_enc, k_mac) != 0) {
                        fprintf(stderr, "atlas-sigil: seed rejected\n");
                        ok = 0;
                        break;
                    }
                    sigil_wipe(seed, sizeof seed);
                    memcpy(nonce, header + 3, SIGIL_NONCE_SIZE);
                    sigil_stream_init(&st, k_enc, k_mac, nonce);
                    have_stream = 1;
                }
                continue;
            }

            if (pending_len < SIGIL_TAG_SIZE) {
                pending[pending_len++] = b;
                continue;
            }

            uint8_t ct = pending[0];
            memmove(pending, pending + 1, SIGIL_TAG_SIZE - 1);
            pending[SIGIL_TAG_SIZE - 1] = b;
            uint8_t pt;
            if (sigil_stream_decrypt(&st, &ct, 1, &pt) != 0) {
                fprintf(stderr, "atlas-sigil: message too long\n");
                ok = 0;
                break;
            }
            plainbuf[plainlen++] = pt;
            if (plainlen == sizeof plainbuf) {
                if (write_all(out.fd, plainbuf, plainlen) != 0) {
                    fprintf(stderr, "atlas-sigil: output write failed: %s\n",
                            strerror(errno));
                    ok = 0;
                    break;
                }
                sigil_wipe(plainbuf, sizeof plainbuf);
                plainlen = 0;
            }
        }
    }

    if (ok) {
        if (have_first) {
            fprintf(stderr, "atlas-sigil: truncated ciphertext\n");
            ok = 0;
        } else if (header_len < SIGIL_HEADER_SIZE) {
            fprintf(stderr, "atlas-sigil: truncated ciphertext\n");
            ok = 0;
        } else if (pending_len != SIGIL_TAG_SIZE || !have_stream) {
            fprintf(stderr, "atlas-sigil: truncated ciphertext\n");
            ok = 0;
        } else {
            uint8_t computed[SIGIL_TAG_SIZE];
            sigil_stream_tag(&st, computed);
            if (!sigil_tag_equal(computed, pending)) {
                fprintf(stderr,
                        "atlas-sigil: decryption failed (wrong seed or corrupted data)\n");
                ok = 0;
            } else if (plainlen > 0) {
                if (write_all(out.fd, plainbuf, plainlen) != 0) {
                    fprintf(stderr, "atlas-sigil: output write failed: %s\n",
                            strerror(errno));
                    ok = 0;
                }
            }
            sigil_wipe(computed, sizeof computed);
        }
    }

    if (ok) {
        if (output_commit(&out) != 0) ok = 0;
    } else {
        output_abort(&out);
    }

    input_close(in_fd);
    sigil_wipe(&st, sizeof st);
    sigil_wipe(plainbuf, sizeof plainbuf);
    sigil_wipe(textbuf, sizeof textbuf);
    sigil_wipe(pending, sizeof pending);
    sigil_wipe(nonce, sizeof nonce);
    sigil_wipe(header, sizeof header);
    rc = ok ? 0 : 1;

done_keys:
    sigil_wipe(k_enc, sizeof k_enc);
    sigil_wipe(k_mac, sizeof k_mac);
done_seed:
    sigil_wipe(seed, sizeof seed);
    return rc;
}

/* ---------- v2 CLI (keygen / seal / open / sign / verify / hash / bench) ---------- */

static int read_small_file(const char *what, const char *path, uint8_t *buf,
                           size_t cap, size_t *len_out) {
    if (!what || !path || !buf || !len_out || cap == 0) {
        fprintf(stderr, "atlas-sigil: invalid file read request\n");
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "atlas-sigil: cannot open %s: %s\n", what, strerror(errno));
        return -1;
    }
    size_t got = 0;
    int rc = 0;
    while (got < cap) {
        ssize_t r = read_some(fd, buf + got, cap - got);
        if (r < 0) {
            fprintf(stderr, "atlas-sigil: cannot read %s: %s\n", what, strerror(errno));
            rc = -1;
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (rc == 0) {
        uint8_t extra;
        ssize_t r = read_some(fd, &extra, 1);
        if (r > 0) {
            fprintf(stderr, "atlas-sigil: %s is malformed (too large)\n", what);
            rc = -1;
        } else if (r < 0) {
            fprintf(stderr, "atlas-sigil: cannot read %s: %s\n", what, strerror(errno));
            rc = -1;
        }
    }
    if (close(fd) != 0 && rc == 0) {
        fprintf(stderr, "atlas-sigil: cannot close %s: %s\n", what, strerror(errno));
        rc = -1;
    }
    if (rc == 0) *len_out = got;
    return rc;
}

static int read_key_passphrase_file(const char *path, uint8_t out[SG2_PASSPHRASE_MAX],
                                    size_t *len_out);

/* Load a secret identity from path: plain ASK1/ASK2, or an encrypted ASKE
 * file unlocked with pass_path (required only for encrypted keys).  The
 * decoded secret is zeroed on failure.  A passphrase file supplied with a
 * plaintext key is rejected so users cannot believe a key is protected when
 * it is not. */
static int load_secret_id(const char *what, const char *path,
                          const char *pass_path, sg2_secret_id *sec) {
    uint8_t buf[SG2_KEYFILE_SIZE];
    uint8_t kp[SG2_PASSPHRASE_MAX];
    char err[160];
    size_t len = 0, kpl = 0;
    int rc = read_small_file(what, path, buf, sizeof buf, &len);
    memset(kp, 0, sizeof kp);
    if (rc == 0) {
        if (sg2_keyfile_is_encrypted(buf, len)) {
            if (!pass_path) {
                fprintf(stderr, "atlas-sigil: %s is encrypted; pass --key-passphrase-file FILE\n", what);
                rc = -1;
            } else if (read_key_passphrase_file(pass_path, kp, &kpl) != 0) {
                rc = -1;
            } else {
                err[0] = '\0';
                if (sg2_keyfile_unwrap(sec, buf, len, kp, kpl, err, sizeof err) != 0) {
                    fprintf(stderr, "atlas-sigil: cannot unlock %s: %s\n",
                            what, err[0] ? err : "invalid encrypted key file");
                    rc = -1;
                }
            }
        } else if (pass_path) {
            fprintf(stderr, "atlas-sigil: %s is not encrypted; --key-passphrase-file is not needed\n", what);
            rc = -1;
        } else if (sg2_secret_id_decode(sec, buf, len) != 0) {
            fprintf(stderr, "atlas-sigil: %s is not a valid private key file\n", what);
            rc = -1;
        }
    }
    if (rc != 0) sigil_wipe(sec, sizeof *sec);
    sigil_wipe(kp, sizeof kp);
    sigil_wipe(buf, sizeof buf);
    return rc;
}

static int load_public_id(const char *what, const char *path, sg2_public_id *pub) {
    uint8_t buf[SG2_ID_PUBLIC_SIZE];
    size_t len = 0;
    int rc = read_small_file(what, path, buf, sizeof buf, &len);
    if (rc == 0 && sg2_public_id_decode(pub, buf, len) != 0) {
        fprintf(stderr, "atlas-sigil: %s is not a valid public identity file\n", what);
        rc = -1;
    }
    return rc;
}

/* Passphrase file: 16-256 bytes, one trailing newline (and CR) ignored. */
static int read_passphrase_common(const char *what, const char *label,
                                  const char *path, uint8_t out[SG2_PASSPHRASE_MAX],
                                  size_t *len_out) {
    uint8_t buf[SG2_PASSPHRASE_MAX + 2];
    size_t got = 0;
    int rc = read_small_file(what, path, buf, sizeof buf, &got);
    if (rc != 0) {
        sigil_wipe(buf, sizeof buf);
        return -1;
    }
    if (got > 0 && buf[got - 1] == '\n') {
        got--;
        if (got > 0 && buf[got - 1] == '\r') got--;
    }
    if (got < SG2_PASSPHRASE_MIN || got > SG2_PASSPHRASE_MAX) {
        fprintf(stderr, "atlas-sigil: %s must be 16-256 bytes\n", label);
        sigil_wipe(buf, sizeof buf);
        return -1;
    }
    for (size_t i = 0; i < got; i++) {
        if (buf[i] == 0) {
            fprintf(stderr, "atlas-sigil: %s contains a NUL byte\n", label);
            sigil_wipe(buf, sizeof buf);
            return -1;
        }
    }
    memcpy(out, buf, got);
    sigil_wipe(buf, sizeof buf);
    *len_out = got;
    return 0;
}

static int read_passphrase_file(const char *path, uint8_t out[SG2_PASSPHRASE_MAX],
                                size_t *len_out) {
    return read_passphrase_common("passphrase file", "v2 passphrase", path,
                                  out, len_out);
}

static int read_key_passphrase_file(const char *path, uint8_t out[SG2_PASSPHRASE_MAX],
                                    size_t *len_out) {
    return read_passphrase_common("key passphrase file", "key passphrase", path,
                                  out, len_out);
}

static int parse_u32_opt(const char *s, uint32_t *out) {
    char *end = NULL;
    unsigned long v;
    if (!s || !*s) return -1;
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v > 0xffffffffUL) return -1;
    *out = (uint32_t)v;
    return 0;
}

/* ---- keygen ---- */
static int cmd_keygen(int argc, char **argv) {
    const char *out_path = NULL, *pub_path = NULL, *pass_file = NULL;
    int have_m = 0, have_t = 0, have_p = 0, force = 0;
    uint32_t m_val = 0, t_val = 0, p_val = 0;
    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        const char **slot = NULL;
        if (strcmp(arg, "--out") == 0) slot = &out_path;
        else if (strcmp(arg, "--pub") == 0) slot = &pub_path;
        else if (strcmp(arg, "--passphrase-file") == 0) slot = &pass_file;
        else if (strcmp(arg, "--force") == 0) { force = 1; continue; }
        else if (strcmp(arg, "--argon2-mem") == 0 || strcmp(arg, "--argon2-time") == 0 ||
                 strcmp(arg, "--argon2-lanes") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "atlas-sigil: %s needs a value\n", arg);
                return 2;
            }
            uint32_t v;
            if (parse_u32_opt(argv[++i], &v) != 0) {
                fprintf(stderr, "atlas-sigil: invalid number for %s\n", arg);
                return 2;
            }
            if (strcmp(arg, "--argon2-mem") == 0) { have_m = 1; m_val = v; }
            else if (strcmp(arg, "--argon2-time") == 0) { have_t = 1; t_val = v; }
            else { have_p = 1; p_val = v; }
            continue;
        } else {
            fprintf(stderr, "atlas-sigil: unknown keygen option '%s'\n", arg);
            return 2;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "atlas-sigil: %s needs a value\n", arg);
            return 2;
        }
        *slot = argv[++i];
    }
    if (!out_path || !pub_path) {
        fprintf(stderr, "atlas-sigil: keygen needs --out PRIVATE and --pub PUBLIC\n");
        return 2;
    }
    if (strcmp(out_path, "-") == 0 || strcmp(pub_path, "-") == 0) {
        fprintf(stderr, "atlas-sigil: keygen writes key files, not stdout\n");
        return 2;
    }
    if (paths_collide(out_path, pub_path)) {
        fprintf(stderr, "atlas-sigil: --out and --pub must be different files\n");
        return 2;
    }
    if (pass_file && (paths_collide(out_path, pass_file) ||
                      paths_collide(pub_path, pass_file))) {
        fprintf(stderr, "atlas-sigil: keygen outputs must not overwrite the passphrase file\n");
        return 2;
    }
    if (!pass_file && (have_m || have_t || have_p)) {
        fprintf(stderr, "atlas-sigil: --argon2-* options require --passphrase-file\n");
        return 2;
    }
    if (!force) {
        struct stat st;
        if (lstat(out_path, &st) == 0 || lstat(pub_path, &st) == 0) {
            fprintf(stderr, "atlas-sigil: keygen refuses to overwrite an existing key file (pass --force to replace it)\n");
            return 2;
        }
    }
    uint8_t rnd[SG2_ID_RANDOM_SIZE], krnd[SG2_KEYFILE_RANDOM_SIZE];
    uint8_t priv_buf[SG2_KEYFILE_SIZE], pub_buf[SG2_ID_PUBLIC_SIZE];
    uint8_t pass[SG2_PASSPHRASE_MAX];
    size_t pass_len = 0, priv_len = 0;
    sg2_secret_id sec;
    sg2_public_id pub;
    sigil_output so, po;
    char err[160];
    int rc = 1;
    memset(&sec, 0, sizeof sec);
    memset(&pub, 0, sizeof pub);
    memset(krnd, 0, sizeof krnd);
    memset(pass, 0, sizeof pass);
    if (sigil_random_bytes(rnd, sizeof rnd) != 0) {
        fprintf(stderr, "atlas-sigil: cannot read OS random source\n");
        goto done;
    }
    if (sg2_id_generate(&sec, &pub, rnd) != 0) {
        fprintf(stderr, "atlas-sigil: key generation failed\n");
        goto done;
    }
    sigil_wipe(rnd, sizeof rnd);
    if (pass_file) {
        uint32_t km = have_m ? m_val : SG2_ARGON_M_DEFAULT_KIB;
        uint32_t kt = have_t ? t_val : SG2_ARGON_T_DEFAULT;
        uint32_t kp = have_p ? p_val : SG2_ARGON_P_DEFAULT;
        if (read_key_passphrase_file(pass_file, pass, &pass_len) != 0) goto done;
        if (sigil_random_bytes(krnd, sizeof krnd) != 0) {
            fprintf(stderr, "atlas-sigil: cannot read OS random source\n");
            goto done;
        }
        err[0] = '\0';
        if (sg2_keyfile_wrap(priv_buf, &sec, pass, pass_len, km, kt, kp,
                             krnd, err, sizeof err) != 0) {
            fprintf(stderr, "atlas-sigil: key encryption failed: %s\n",
                    err[0] ? err : "invalid parameters");
            goto done;
        }
        priv_len = SG2_KEYFILE_SIZE;
    } else {
        priv_len = sg2_secret_id_encode(priv_buf, &sec);
        if (priv_len == 0) {
            fprintf(stderr, "atlas-sigil: key encoding failed\n");
            goto done;
        }
    }
    sg2_public_id_encode(pub_buf, &pub);
    if (output_open(&so, out_path, 0) != 0) goto done;
    if (output_open(&po, pub_path, 0) != 0) {
        output_abort(&so);
        goto done;
    }
    if (write_all(so.fd, priv_buf, priv_len) != 0 ||
        write_all(po.fd, pub_buf, sizeof pub_buf) != 0) {
        fprintf(stderr, "atlas-sigil: cannot write key files: %s\n", strerror(errno));
        output_abort(&so);
        output_abort(&po);
        goto done;
    }
    if (output_commit(&po) != 0) {
        output_abort(&so);
        goto done;
    }
    if (output_commit(&so) != 0) {
        (void)unlink(pub_path);
        goto done;
    }
    printf("keygen: wrote %s private key and public identity (hybrid Ed25519 + ML-DSA-65 signatures)\n",
           pass_file ? "passphrase-protected" : "plain");
    rc = 0;
done:
    sigil_wipe(rnd, sizeof rnd);
    sigil_wipe(krnd, sizeof krnd);
    sigil_wipe(pass, sizeof pass);
    sigil_wipe(priv_buf, sizeof priv_buf);
    sigil_wipe(&sec, sizeof sec);
    return rc;
}

/* ---- keywrap: encrypt an existing v2 key or change an encrypted key's passphrase ---- */
static int cmd_keywrap(int argc, char **argv) {
    const char *key_path = NULL, *out_path = NULL, *pass_file = NULL;
    const char *key_pass_file = NULL;
    int have_m = 0, have_t = 0, have_p = 0;
    uint32_t m_val = 0, t_val = 0, p_val = 0;
    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        const char **slot = NULL;
        if (strcmp(arg, "--key") == 0) slot = &key_path;
        else if (strcmp(arg, "--out") == 0) slot = &out_path;
        else if (strcmp(arg, "--passphrase-file") == 0) slot = &pass_file;
        else if (strcmp(arg, "--key-passphrase-file") == 0) slot = &key_pass_file;
        else if (strcmp(arg, "--argon2-mem") == 0 || strcmp(arg, "--argon2-time") == 0 ||
                 strcmp(arg, "--argon2-lanes") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "atlas-sigil: %s needs a value\n", arg);
                return 2;
            }
            uint32_t v;
            if (parse_u32_opt(argv[++i], &v) != 0) {
                fprintf(stderr, "atlas-sigil: invalid number for %s\n", arg);
                return 2;
            }
            if (strcmp(arg, "--argon2-mem") == 0) { have_m = 1; m_val = v; }
            else if (strcmp(arg, "--argon2-time") == 0) { have_t = 1; t_val = v; }
            else { have_p = 1; p_val = v; }
            continue;
        } else {
            fprintf(stderr, "atlas-sigil: unknown keywrap option '%s'\n", arg);
            return 2;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "atlas-sigil: %s needs a value\n", arg);
            return 2;
        }
        *slot = argv[++i];
    }
    if (!key_path || !out_path || !pass_file) {
        fprintf(stderr, "atlas-sigil: keywrap needs --key PRIVATE, --passphrase-file NEWPASS and --out ENCRYPTED\n");
        return 2;
    }
    if (strcmp(out_path, "-") == 0) {
        fprintf(stderr, "atlas-sigil: keywrap writes a key file, not stdout\n");
        return 2;
    }
    if (paths_collide(out_path, pass_file) ||
        (key_pass_file && paths_collide(out_path, key_pass_file))) {
        fprintf(stderr, "atlas-sigil: keywrap --out must not overwrite a passphrase file\n");
        return 2;
    }
    uint8_t pass[SG2_PASSPHRASE_MAX], krnd[SG2_KEYFILE_RANDOM_SIZE];
    uint8_t buf[SG2_KEYFILE_SIZE];
    size_t pass_len = 0;
    sg2_secret_id sec;
    sigil_output out;
    char err[160];
    int have_out = 0, rc = 1;
    memset(pass, 0, sizeof pass);
    memset(krnd, 0, sizeof krnd);
    memset(&sec, 0, sizeof sec);
    if (load_secret_id("key to encrypt", key_path, key_pass_file, &sec) != 0) goto cleanup;
    if (sec.has_mldsa != 1) {
        fprintf(stderr, "atlas-sigil: only v2 keys can be encrypted (legacy ASK1 keys have no ML-DSA-65 key)\n");
        goto cleanup;
    }
    if (read_key_passphrase_file(pass_file, pass, &pass_len) != 0) goto cleanup;
    if (sigil_random_bytes(krnd, sizeof krnd) != 0) {
        fprintf(stderr, "atlas-sigil: cannot read OS random source\n");
        goto cleanup;
    }
    uint32_t km = have_m ? m_val : SG2_ARGON_M_DEFAULT_KIB;
    uint32_t kt = have_t ? t_val : SG2_ARGON_T_DEFAULT;
    uint32_t kp = have_p ? p_val : SG2_ARGON_P_DEFAULT;
    err[0] = '\0';
    if (sg2_keyfile_wrap(buf, &sec, pass, pass_len, km, kt, kp,
                         krnd, err, sizeof err) != 0) {
        fprintf(stderr, "atlas-sigil: keywrap failed: %s\n",
                err[0] ? err : "invalid parameters");
        goto cleanup;
    }
    if (output_open(&out, out_path, 0) != 0) goto cleanup;
    have_out = 1;
    if (write_all(out.fd, buf, sizeof buf) != 0) {
        fprintf(stderr, "atlas-sigil: cannot write encrypted key: %s\n", strerror(errno));
        goto cleanup;
    }
    if (output_commit(&out) != 0) goto cleanup;
    have_out = 0;
    printf("keywrap: wrote encrypted private key (ASKE, %u bytes)\n",
           (unsigned)SG2_KEYFILE_SIZE);
    rc = 0;
cleanup:
    if (have_out) output_abort(&out);
    sigil_wipe(pass, sizeof pass);
    sigil_wipe(krnd, sizeof krnd);
    sigil_wipe(buf, sizeof buf);
    sigil_wipe(&sec, sizeof sec);
    return rc;
}

/* ---- seal ---- */
static int cmd_seal(int argc, char **argv) {
    const char *seed_file = NULL, *sign_key = NULL;
    const char *pub_paths[SG2_MULTI_MAX_RECIPIENTS];
    size_t n_pubs = 0;
    const char *key_pass_file = NULL;
    const char *in_path = NULL, *out_path = NULL;
    int have_m = 0, have_t = 0, have_p = 0;
    uint32_t m_val = 0, t_val = 0, p_val = 0;
    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        const char **slot = NULL;
        if (strcmp(arg, "--seed-file") == 0) slot = &seed_file;
        else if (strcmp(arg, "--pub") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "atlas-sigil: --pub needs a value\n");
                return 2;
            }
            if (n_pubs >= SG2_MULTI_MAX_RECIPIENTS) {
                fprintf(stderr, "atlas-sigil: too many --pub recipients (max %u)\n",
                        (unsigned)SG2_MULTI_MAX_RECIPIENTS);
                return 2;
            }
            pub_paths[n_pubs++] = argv[++i];
            continue;
        }
        else if (strcmp(arg, "--sign-key") == 0) slot = &sign_key;
        else if (strcmp(arg, "--key-passphrase-file") == 0) slot = &key_pass_file;
        else if (strcmp(arg, "--in") == 0) slot = &in_path;
        else if (strcmp(arg, "--out") == 0) slot = &out_path;
        else if (strcmp(arg, "--argon2-mem") == 0 || strcmp(arg, "--argon2-time") == 0 ||
                 strcmp(arg, "--argon2-lanes") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "atlas-sigil: %s needs a value\n", arg);
                return 2;
            }
            uint32_t v;
            if (parse_u32_opt(argv[++i], &v) != 0) {
                fprintf(stderr, "atlas-sigil: invalid number for %s\n", arg);
                return 2;
            }
            if (strcmp(arg, "--argon2-mem") == 0) { have_m = 1; m_val = v; }
            else if (strcmp(arg, "--argon2-time") == 0) { have_t = 1; t_val = v; }
            else { have_p = 1; p_val = v; }
            continue;
        } else {
            fprintf(stderr, "atlas-sigil: unknown seal option '%s'\n", arg);
            return 2;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "atlas-sigil: %s needs a value\n", arg);
            return 2;
        }
        *slot = argv[++i];
    }
    if ((seed_file != NULL) == (n_pubs != 0)) {
        fprintf(stderr, "atlas-sigil: seal needs exactly one of --seed-file or --pub\n");
        return 2;
    }
    if (seed_file && sign_key) {
        fprintf(stderr, "atlas-sigil: --sign-key requires --pub (recipient mode)\n");
        return 2;
    }
    if (key_pass_file && !sign_key) {
        fprintf(stderr, "atlas-sigil: --key-passphrase-file requires --sign-key\n");
        return 2;
    }
    if (n_pubs && (have_m || have_t || have_p)) {
        fprintf(stderr, "atlas-sigil: --argon2-* options only apply to --seed-file\n");
        return 2;
    }
    if (paths_collide(out_path, seed_file) || paths_collide(out_path, sign_key) ||
        paths_collide(out_path, key_pass_file)) {
        fprintf(stderr, "atlas-sigil: seal --out must not overwrite a key or passphrase file\n");
        return 2;
    }
    for (size_t pi = 0; pi < n_pubs; pi++) {
        if (paths_collide(out_path, pub_paths[pi])) {
            fprintf(stderr, "atlas-sigil: seal --out must not overwrite a recipient public key\n");
            return 2;
        }
    }

    uint8_t pass[SG2_PASSPHRASE_MAX];
    size_t pass_len = 0;
    sg2_secret_id signer;
    sg2_public_id *recips = NULL;
    sg2_options opt;
    uint8_t rnd[32 + 64 * SG2_MULTI_MAX_RECIPIENTS];
    uint8_t sign_rnd[SG_MLDSA65_RND_BYTES];
    size_t rnd_len = 0, k;
    int in_fd = -1, rc = 1;
    int have_out = 0;
    sigil_output out;
    char err[160];
    memset(&signer, 0, sizeof signer);
    memset(sign_rnd, 0, sizeof sign_rnd);
    sg2_options_init(&opt);

    if (seed_file) {
        if (read_passphrase_file(seed_file, pass, &pass_len) != 0) goto cleanup;
        opt.mode = SG2_MODE_SEED;
        opt.passphrase = pass;
        opt.passphrase_len = pass_len;
        if (have_m) opt.argon_m_kib = m_val;
        if (have_t) opt.argon_t = t_val;
        if (have_p) opt.argon_p = p_val;
        rnd_len = SG2_SALT_SIZE;
    } else {
        recips = calloc(n_pubs, sizeof *recips);
        if (!recips) {
            fprintf(stderr, "atlas-sigil: out of memory\n");
            goto cleanup;
        }
        for (k = 0; k < n_pubs; k++) {
            if (load_public_id("recipient public key", pub_paths[k], &recips[k]) != 0)
                goto cleanup;
        }
        if (n_pubs == 1) {
            opt.mode = SG2_MODE_RECIPIENT;
            opt.recipient = &recips[0];
            rnd_len = 64;
        } else {
            opt.mode = SG2_MODE_MULTI;
            opt.recipients = recips;
            opt.recipient_count = n_pubs;
            rnd_len = 32u + 64u * n_pubs;
        }
        if (sign_key) {
            if (load_secret_id("signing key", sign_key, key_pass_file, &signer) != 0) goto cleanup;
            opt.sign_seed = signer.ed_seed;
            if (signer.has_mldsa) {
                if (sigil_random_bytes(sign_rnd, sizeof sign_rnd) != 0) {
                    fprintf(stderr, "atlas-sigil: cannot read OS random source\n");
                    goto cleanup;
                }
                opt.sign_mldsa_seed = signer.mldsa_seed;
                opt.sign_mldsa_rnd = sign_rnd;
            } else {
                fprintf(stderr, "atlas-sigil: note: legacy signing key has no ML-DSA-65 key; writing an Ed25519-only signature trailer\n");
            }
        }
    }
    if (sigil_random_bytes(rnd, rnd_len) != 0) {
        fprintf(stderr, "atlas-sigil: cannot read OS random source\n");
        goto cleanup;
    }
    in_fd = input_open(in_path);
    if (in_fd < 0) goto cleanup;
    if (output_open(&out, out_path, 0) != 0) goto cleanup;
    have_out = 1;
    err[0] = '\0';
    if (sg2_seal_fd(in_fd, out.fd, &opt, rnd, rnd_len, err, sizeof err) != 0) {
        fprintf(stderr, "atlas-sigil: seal failed: %s\n", err[0] ? err : "I/O error");
        goto cleanup;
    }
    if (output_commit(&out) != 0) goto cleanup;
    have_out = 0;
    rc = 0;
cleanup:
    if (have_out) output_abort(&out);
    if (in_fd >= 0) input_close(in_fd);
    if (recips) {
        sigil_wipe(recips, n_pubs * sizeof *recips);
        free(recips);
    }
    sigil_wipe(pass, sizeof pass);
    sigil_wipe(&signer, sizeof signer);
    sigil_wipe(rnd, sizeof rnd);
    sigil_wipe(sign_rnd, sizeof sign_rnd);
    return rc;
}

/* ---- open ---- */
static int cmd_open(int argc, char **argv) {
    const char *seed_file = NULL, *key_path = NULL, *pub_path = NULL;
    const char *key_pass_file = NULL;
    const char *in_path = NULL, *out_path = NULL;
    int allow_legacy_sig = 0;
    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        const char **slot = NULL;
        if (strcmp(arg, "--allow-legacy-signature") == 0) { allow_legacy_sig = 1; continue; }
        if (strcmp(arg, "--seed-file") == 0) slot = &seed_file;
        else if (strcmp(arg, "--key") == 0) slot = &key_path;
        else if (strcmp(arg, "--key-passphrase-file") == 0) slot = &key_pass_file;
        else if (strcmp(arg, "--pub") == 0) slot = &pub_path;
        else if (strcmp(arg, "--in") == 0) slot = &in_path;
        else if (strcmp(arg, "--out") == 0) slot = &out_path;
        else {
            fprintf(stderr, "atlas-sigil: unknown open option '%s'\n", arg);
            return 2;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "atlas-sigil: %s needs a value\n", arg);
            return 2;
        }
        *slot = argv[++i];
    }
    if ((seed_file != NULL) == (key_path != NULL)) {
        fprintf(stderr, "atlas-sigil: open needs exactly one of --seed-file or --key\n");
        return 2;
    }
    if (seed_file && pub_path) {
        fprintf(stderr, "atlas-sigil: --pub is only valid with --key\n");
        return 2;
    }
    if (key_pass_file && !key_path) {
        fprintf(stderr, "atlas-sigil: --key-passphrase-file requires --key\n");
        return 2;
    }
    if (paths_collide(out_path, seed_file) || paths_collide(out_path, key_path) ||
        paths_collide(out_path, key_pass_file) || paths_collide(out_path, pub_path)) {
        fprintf(stderr, "atlas-sigil: open --out must not overwrite a key or passphrase file\n");
        return 2;
    }

    uint8_t pass[SG2_PASSPHRASE_MAX];
    size_t pass_len = 0;
    sg2_secret_id sec;
    sg2_public_id signer_pub;
    sg2_options opt;
    int in_fd = -1, rc = 1, have_out = 0;
    sigil_output out;
    char err[160];
    memset(&sec, 0, sizeof sec);
    memset(&signer_pub, 0, sizeof signer_pub);
    sg2_options_init(&opt);

    if (seed_file) {
        if (read_passphrase_file(seed_file, pass, &pass_len) != 0) goto cleanup;
        opt.mode = SG2_MODE_SEED;
        opt.passphrase = pass;
        opt.passphrase_len = pass_len;
    } else {
        if (load_secret_id("recipient private key", key_path, key_pass_file, &sec) != 0) goto cleanup;
        opt.mode = SG2_MODE_RECIPIENT;
        opt.recipient_sk = &sec;
        if (pub_path) {
            if (load_public_id("expected signer public key", pub_path, &signer_pub) != 0) goto cleanup;
            opt.expected_signer = signer_pub.ed_pub;
            if (signer_pub.has_mldsa) {
                opt.expected_hybrid_signer = &signer_pub;
                if (allow_legacy_sig) {
                    opt.allow_legacy_signature = 1;
                    fprintf(stderr, "atlas-sigil: warning: accepting legacy Ed25519-only signatures for a v2 public identity (--allow-legacy-signature)\n");
                }
            }
        }
    }
    in_fd = input_open(in_path);
    if (in_fd < 0) goto cleanup;
    /* Always stage plaintext in a temporary file: nothing is released until
     * every chunk and the optional sender signature verify. */
    if (output_open(&out, out_path, 1) != 0) goto cleanup;
    have_out = 1;
    err[0] = '\0';
    if (sg2_open_fd(in_fd, out.fd, &opt, err, sizeof err) != 0) {
        fprintf(stderr, "atlas-sigil: open failed: %s\n", err[0] ? err : "I/O error");
        goto cleanup;
    }
    /* output_commit either publishes the staged plaintext or cleans it up
     * itself; a later output_abort from cleanup is a safe no-op. */
    if (output_commit(&out) != 0) goto cleanup;
    have_out = 0;
    rc = 0;
cleanup:
    if (have_out) output_abort(&out);
    if (in_fd >= 0) input_close(in_fd);
    sigil_wipe(pass, sizeof pass);
    sigil_wipe(&sec, sizeof sec);
    return rc;
}

/* ---- sign / verify ---- */
static int hash_stream_domain(int fd, uint8_t digest[64]) {
    sg_sha512_ctx ctx;
    uint8_t buf[8192];
    sg_sha512_init(&ctx);
    sg_sha512_update(&ctx, SG2_SIG_DOMAIN_DETACHED,
                     sizeof(SG2_SIG_DOMAIN_DETACHED) - 1u);
    for (;;) {
        ssize_t r = read_some(fd, buf, sizeof buf);
        if (r < 0) {
            fprintf(stderr, "atlas-sigil: input read failed: %s\n", strerror(errno));
            sigil_wipe(buf, sizeof buf);
            return -1;
        }
        if (r == 0) break;
        sg_sha512_update(&ctx, buf, (size_t)r);
    }
    sg_sha512_final(&ctx, digest);
    sigil_wipe(buf, sizeof buf);
    return 0;
}

/* Hybrid detached signature over the 64-byte domain-separated digest.
 * Deterministic ML-DSA-65 (rnd = 0) with the detached-signature context. */
static int cli_hybrid_sign_digest(uint8_t ed_sig[64],
                                  uint8_t pq_pub[SG_MLDSA65_PK_BYTES],
                                  uint8_t pq_sig[SG_MLDSA65_SIG_BYTES],
                                  const uint8_t ed_seed[32],
                                  const uint8_t pq_seed[SG_MLDSA65_SEED_BYTES],
                                  const uint8_t pq_rnd[SG_MLDSA65_RND_BYTES],
                                  const uint8_t digest[64]) {
    uint8_t sk[SG_MLDSA65_SK_BYTES];
    int rc = -1;
    if (sg_mldsa65_keygen(pq_pub, sk, pq_seed) != 0) goto done;
    if (sg_mldsa65_sign(pq_sig, sk, digest, 64,
                        (const uint8_t *)SG2_SIG_CTX_DETACHED,
                        sizeof(SG2_SIG_CTX_DETACHED) - 1u, pq_rnd) != 0) goto done;
    if (sg_ed25519_sign(ed_sig, digest, 64, ed_seed) != 0) goto done;
    rc = 0;
done:
    sigil_wipe(sk, sizeof sk);
    return rc;
}

static int cmd_sign(int argc, char **argv) {
    const char *key_path = NULL, *key_pass_file = NULL;
    const char *in_path = NULL, *out_path = NULL;
    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        const char **slot = NULL;
        if (strcmp(arg, "--key") == 0) slot = &key_path;
        else if (strcmp(arg, "--key-passphrase-file") == 0) slot = &key_pass_file;
        else if (strcmp(arg, "--in") == 0) slot = &in_path;
        else if (strcmp(arg, "--out") == 0) slot = &out_path;
        else {
            fprintf(stderr, "atlas-sigil: unknown sign option '%s'\n", arg);
            return 2;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "atlas-sigil: %s needs a value\n", arg);
            return 2;
        }
        *slot = argv[++i];
    }
    if (!key_path) {
        fprintf(stderr, "atlas-sigil: sign needs --key PRIVATE\n");
        return 2;
    }
    if (paths_collide(out_path, key_path) || paths_collide(out_path, key_pass_file) ||
        paths_collide(out_path, in_path)) {
        fprintf(stderr, "atlas-sigil: sign --out must not overwrite the signing key, passphrase file, or input\n");
        return 2;
    }
    sg2_secret_id sec;
    uint8_t digest[64], sigfile[SG2_DETACHED_SIG_SIZE];
    uint8_t pq_rnd[SG_MLDSA65_RND_BYTES];
    size_t sig_len;
    int in_fd = -1, rc = 1, have_out = 0;
    sigil_output out;
    memset(&sec, 0, sizeof sec);
    memset(pq_rnd, 0, sizeof pq_rnd);
    if (load_secret_id("signing key", key_path, key_pass_file, &sec) != 0) goto cleanup;
    in_fd = input_open(in_path);
    if (in_fd < 0) goto cleanup;
    if (hash_stream_domain(in_fd, digest) != 0) goto cleanup;
    sigfile[0] = (uint8_t)SG2_DETACHED_SIG_MAGIC0;
    sigfile[1] = (uint8_t)SG2_DETACHED_SIG_MAGIC1;
    sigfile[2] = (uint8_t)SG2_DETACHED_SIG_MAGIC2;
    sigfile[3] = (uint8_t)SG2_DETACHED_SIG_MAGIC3;
    if (sec.has_mldsa) {
        uint8_t ed_sig[64], pq_sig[SG_MLDSA65_SIG_BYTES];
        uint8_t pq_pub[SG_MLDSA65_PK_BYTES], ed_pub[32];
        if (sigil_random_bytes(pq_rnd, sizeof pq_rnd) != 0) {
            fprintf(stderr, "atlas-sigil: cannot read OS random source\n");
            goto cleanup;
        }
        if (cli_hybrid_sign_digest(ed_sig, pq_pub, pq_sig, sec.ed_seed,
                                   sec.mldsa_seed, pq_rnd, digest) != 0) {
            fprintf(stderr, "atlas-sigil: signing failed\n");
            goto cleanup;
        }
        sg_ed25519_public_key(ed_pub, sec.ed_seed);
        sigfile[SG2_SIG_OFF_VERSION] = 2u;
        sigfile[SG2_SIG_OFF_ALG] = (uint8_t)SG2_SIG_ALG_HYBRID;
        memcpy(sigfile + SG2_SIG_OFF_ED_PUB, ed_pub, 32);
        memcpy(sigfile + SG2_SIG_OFF_PQ_PUB, pq_pub, SG_MLDSA65_PK_BYTES);
        memcpy(sigfile + SG2_SIG_OFF_ED_SIG, ed_sig, 64);
        memcpy(sigfile + SG2_SIG_OFF_PQ_SIG, pq_sig, SG_MLDSA65_SIG_BYTES);
        sig_len = SG2_DETACHED_SIG_SIZE;
        sigil_wipe(ed_sig, sizeof ed_sig);
        sigil_wipe(pq_sig, sizeof pq_sig);
    } else {
        uint8_t sig[64], pk[32];
        if (sg_ed25519_sign(sig, digest, sizeof digest, sec.ed_seed) != 0) {
            fprintf(stderr, "atlas-sigil: signing failed\n");
            goto cleanup;
        }
        sg_ed25519_public_key(pk, sec.ed_seed);
        sigfile[SG2_SIG_OFF_VERSION] = 1u;
        sigfile[SG2_SIG_OFF_ALG] = (uint8_t)SG2_SIG_ALG_ED25519;
        memcpy(sigfile + SG2_SIG_OFF_ED_PUB, pk, 32);
        memcpy(sigfile + SG2_SIG_OFF_V1_SIG, sig, 64);
        sig_len = SG2_DETACHED_SIG_V1_SIZE;
        fprintf(stderr, "atlas-sigil: note: legacy signing key has no ML-DSA-65 key; writing an Ed25519-only signature\n");
        sigil_wipe(sig, sizeof sig);
    }
    if (output_open(&out, out_path, 0) != 0) goto cleanup;
    have_out = 1;
    if (write_all(out.fd, sigfile, sig_len) != 0) {
        fprintf(stderr, "atlas-sigil: output write failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if (output_commit(&out) != 0) goto cleanup;
    have_out = 0;
    rc = 0;
cleanup:
    if (have_out) output_abort(&out);
    if (in_fd >= 0) input_close(in_fd);
    sigil_wipe(&sec, sizeof sec);
    sigil_wipe(digest, sizeof digest);
    sigil_wipe(sigfile, sizeof sigfile);
    sigil_wipe(pq_rnd, sizeof pq_rnd);
    return rc;
}

static int cmd_verify(int argc, char **argv) {
    const char *pub_path = NULL, *sig_path = NULL, *in_path = NULL;
    int allow_legacy_sig = 0;
    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        const char **slot = NULL;
        if (strcmp(arg, "--allow-legacy-signature") == 0) { allow_legacy_sig = 1; continue; }
        if (strcmp(arg, "--pub") == 0) slot = &pub_path;
        else if (strcmp(arg, "--sig") == 0) slot = &sig_path;
        else if (strcmp(arg, "--in") == 0) slot = &in_path;
        else {
            fprintf(stderr, "atlas-sigil: unknown verify option '%s'\n", arg);
            return 2;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "atlas-sigil: %s needs a value\n", arg);
            return 2;
        }
        *slot = argv[++i];
    }
    if (!pub_path || !sig_path) {
        fprintf(stderr, "atlas-sigil: verify needs --pub PUBLIC and --sig SIG\n");
        return 2;
    }
    sg2_public_id pub;
    uint8_t sigfile[SG2_DETACHED_SIG_SIZE], digest[64];
    size_t sig_len = 0;
    int in_fd = -1, rc = 1, legacy = 0;
    if (load_public_id("public key", pub_path, &pub) != 0) return 1;
    if (read_small_file("signature file", sig_path, sigfile, sizeof sigfile, &sig_len) != 0)
        return 1;
    if (sig_len < 6 ||
        sigfile[0] != (uint8_t)SG2_DETACHED_SIG_MAGIC0 ||
        sigfile[1] != (uint8_t)SG2_DETACHED_SIG_MAGIC1 ||
        sigfile[2] != (uint8_t)SG2_DETACHED_SIG_MAGIC2 ||
        sigfile[3] != (uint8_t)SG2_DETACHED_SIG_MAGIC3) {
        fprintf(stderr, "atlas-sigil: malformed signature file\n");
        return 1;
    }
    if (sig_len == SG2_DETACHED_SIG_V1_SIZE &&
        sigfile[SG2_SIG_OFF_VERSION] == 1u &&
        sigfile[SG2_SIG_OFF_ALG] == (uint8_t)SG2_SIG_ALG_ED25519) {
        legacy = 1;
        if (pub.has_mldsa && !allow_legacy_sig) {
            fprintf(stderr, "atlas-sigil: legacy Ed25519-only signature refused for a v2 public identity (downgrade protection; pass --allow-legacy-signature to accept)\n");
            return 1;
        }
        if (pub.has_mldsa) {
            fprintf(stderr, "atlas-sigil: warning: accepting legacy Ed25519-only signature for a v2 public identity\n");
        }
        if (sg_ct_equal(sigfile + SG2_SIG_OFF_ED_PUB, pub.ed_pub, 32) != 0) {
            fprintf(stderr, "atlas-sigil: signature was made by a different key\n");
            return 1;
        }
    } else if (sig_len == SG2_DETACHED_SIG_SIZE &&
               sigfile[SG2_SIG_OFF_VERSION] == 2u &&
               sigfile[SG2_SIG_OFF_ALG] == (uint8_t)SG2_SIG_ALG_HYBRID) {
        if (!pub.has_mldsa) {
            fprintf(stderr, "atlas-sigil: hybrid signature requires a version 2 public identity (with ML-DSA-65)\n");
            return 1;
        }
        if (sg_ct_equal(sigfile + SG2_SIG_OFF_ED_PUB, pub.ed_pub, 32) != 0 ||
            sg_ct_equal(sigfile + SG2_SIG_OFF_PQ_PUB, pub.mldsa_pk,
                        SG_MLDSA65_PK_BYTES) != 0) {
            fprintf(stderr, "atlas-sigil: signature was made by a different key\n");
            return 1;
        }
    } else {
        fprintf(stderr, "atlas-sigil: malformed signature file\n");
        return 1;
    }
    in_fd = input_open(in_path);
    if (in_fd < 0) return 1;
    if (hash_stream_domain(in_fd, digest) == 0) {
        int valid;
        if (legacy) {
            valid = sg_ed25519_verify(sigfile + SG2_SIG_OFF_V1_SIG, digest,
                                      sizeof digest, pub.ed_pub) == 1;
        } else {
            int ve = sg_ed25519_verify(sigfile + SG2_SIG_OFF_ED_SIG, digest,
                                       sizeof digest, pub.ed_pub);
            int vp = sg_mldsa65_verify(pub.mldsa_pk, digest, sizeof digest,
                                       sigfile + SG2_SIG_OFF_PQ_SIG,
                                       (const uint8_t *)SG2_SIG_CTX_DETACHED,
                                       sizeof(SG2_SIG_CTX_DETACHED) - 1u);
            valid = (ve == 1 && vp == 1);
        }
        if (valid) {
            printf("signature valid\n");
            rc = 0;
        } else {
            fprintf(stderr, "atlas-sigil: signature invalid\n");
        }
    }
    input_close(in_fd);
    return rc;
}

/* ---- inspect ---- */
static uint32_t inspect_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int inspect_read(int fd, uint8_t *buf, size_t need, size_t *have) {
    while (*have < need) {
        ssize_t r = read_some(fd, buf + *have, need - *have);
        if (r < 0) {
            fprintf(stderr, "atlas-sigil: input read failed: %s\n", strerror(errno));
            return -1;
        }
        if (r == 0) break;
        *have += (size_t)r;
    }
    return 0;
}

static int cmd_inspect(int argc, char **argv) {
    const char *in_path = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "atlas-sigil: --in needs a value\n");
                return 2;
            }
            in_path = argv[++i];
        } else {
            fprintf(stderr, "atlas-sigil: unknown inspect option '%s'\n", argv[i]);
            return 2;
        }
    }
    uint8_t hdr[SG2_MAX_HDR_SIZE];
    size_t have = 0, hdr_len = 0;
    unsigned recipients = 0;
    const char *mode_name = NULL;
    int fd = input_open(in_path);
    if (fd < 0) return 1;
    int rc = 1;
    if (inspect_read(fd, hdr, SG2_FIXED_HDR_SIZE, &have) != 0) goto done;
    if (have < SG2_FIXED_HDR_SIZE) {
        fprintf(stderr, "atlas-sigil: inspect failed: truncated v2 header\n");
        goto done;
    }
    if (hdr[0] != 'A' || hdr[1] != 'S') {
        fprintf(stderr, "atlas-sigil: inspect failed: not a v2 envelope\n");
        goto done;
    }
    if (hdr[2] != SG2_VERSION) {
        fprintf(stderr, "atlas-sigil: inspect failed: unsupported envelope version (legacy v0/v0.1? use decrypt)\n");
        goto done;
    }
    if (hdr[3] != SG2_SUITE_XCHACHA_POLY1305) {
        fprintf(stderr, "atlas-sigil: inspect failed: unsupported v2 suite\n");
        goto done;
    }
    if (hdr[4] == SG2_MODE_SEED) {
        mode_name = "seed";
        hdr_len = SG2_SEED_HDR_SIZE;
    } else if (hdr[4] == SG2_MODE_RECIPIENT) {
        mode_name = "recipient";
        hdr_len = SG2_RECIPIENT_HDR_SIZE;
        recipients = 1;
    } else if (hdr[4] == SG2_MODE_MULTI) {
        mode_name = "multi";
        if (inspect_read(fd, hdr, SG2_MULTI_PREFIX_SIZE, &have) != 0) goto done;
        if (have < SG2_MULTI_PREFIX_SIZE) {
            fprintf(stderr, "atlas-sigil: inspect failed: truncated v2 header\n");
            goto done;
        }
        uint32_t n = inspect_le32(hdr + SG2_FIXED_HDR_SIZE);
        if (n < 1u || n > SG2_MULTI_MAX_RECIPIENTS) {
            fprintf(stderr, "atlas-sigil: inspect failed: invalid multi-recipient count in header\n");
            goto done;
        }
        recipients = (unsigned)n;
        hdr_len = SG2_MULTI_HDR_SIZE(n);
    } else {
        fprintf(stderr, "atlas-sigil: inspect failed: unsupported v2 mode\n");
        goto done;
    }
    if ((hdr[5] & (uint8_t)~SG2_FLAG_SIGNED) != 0) {
        fprintf(stderr, "atlas-sigil: inspect failed: unsupported v2 flags\n");
        goto done;
    }
    if ((hdr[5] & SG2_FLAG_SIGNED) && hdr[4] == SG2_MODE_SEED) {
        fprintf(stderr, "atlas-sigil: inspect failed: signed flag invalid in seed mode\n");
        goto done;
    }
    if (inspect_le32(hdr + 6) != SG2_CHUNK_SIZE || inspect_le32(hdr + 10) != 0) {
        fprintf(stderr, "atlas-sigil: inspect failed: invalid v2 header (chunk size/reserved)\n");
        goto done;
    }
    if (inspect_read(fd, hdr, hdr_len, &have) != 0) goto done;
    if (have < hdr_len) {
        fprintf(stderr, "atlas-sigil: inspect failed: truncated v2 header\n");
        goto done;
    }
    printf("envelope: v2\n");
    printf("mode: %s\n", mode_name);
    printf("signed: %s\n", (hdr[5] & SG2_FLAG_SIGNED) ? "yes" : "no");
    if (recipients != 0) printf("recipients: %u\n", recipients);
    printf("header-bytes: %zu\n", hdr_len);
    rc = 0;
done:
    input_close(fd);
    return rc;
}

/* ---- hash ---- */
static void print_hex_line(const char *label, const uint8_t *d, size_t n) {
    printf("%-12s ", label);
    for (size_t i = 0; i < n; i++) printf("%02x", d[i]);
    printf("\n");
}

static int cmd_hash(int argc, char **argv) {
    const char *in_path = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--in") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "atlas-sigil: --in needs a value\n");
                return 2;
            }
            in_path = argv[++i];
        } else {
            fprintf(stderr, "atlas-sigil: unknown hash option '%s'\n", argv[i]);
            return 2;
        }
    }
    int in_fd = input_open(in_path);
    if (in_fd < 0) return 1;
    sg_sha256_ctx s256;
    sg_sha512_ctx s512;
    sg_keccak k3;
    sg_blake2b_ctx b2;
    uint8_t buf[8192], d256[32], d3[32], d512[64], db2[64];
    sg_sha256_init(&s256);
    sg_sha512_init(&s512);
    sg_keccak_init(&k3, SG_SHA3_256_RATE);
    if (sg_blake2b_init(&b2, 64, NULL, 0) != 0) {
        fprintf(stderr, "atlas-sigil: hash init failed\n");
        input_close(in_fd);
        return 1;
    }
    for (;;) {
        ssize_t r = read_some(in_fd, buf, sizeof buf);
        if (r < 0) {
            fprintf(stderr, "atlas-sigil: input read failed: %s\n", strerror(errno));
            input_close(in_fd);
            return 1;
        }
        if (r == 0) break;
        sg_sha256_update(&s256, buf, (size_t)r);
        sg_sha512_update(&s512, buf, (size_t)r);
        sg_keccak_absorb(&k3, buf, (size_t)r);
        sg_blake2b_update(&b2, buf, (size_t)r);
    }
    input_close(in_fd);
    sg_sha256_final(&s256, d256);
    sg_sha512_final(&s512, d512);
    sg_keccak_finalize(&k3, SG_SHA3_DOMAIN);
    sg_keccak_squeeze(&k3, d3, sizeof d3);
    if (sg_blake2b_final(&b2, db2) != 0) {
        fprintf(stderr, "atlas-sigil: BLAKE2b failed\n");
        return 1;
    }
    print_hex_line("sha256:", d256, sizeof d256);
    print_hex_line("sha3-256:", d3, sizeof d3);
    print_hex_line("sha512:", d512, sizeof d512);
    print_hex_line("blake2b-512:", db2, sizeof db2);
    return 0;
}

/* ---- bench ---- */
static double monotonic_s(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0.0;
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int cmd_bench(int argc, char **argv) {
    (void)argv;
    if (argc != 0) {
        fprintf(stderr, "atlas-sigil: bench takes no options\n");
        return 2;
    }
    volatile uint32_t sink = 0;
    uint8_t d[32], z[32], m[32], sk[32], pk[32], sig[64], nonce24[24], nonce12[12];
    uint8_t ek[SG_MLKEM768_EK_BYTES], dk[SG_MLKEM768_DK_BYTES];
    uint8_t ct[SG_MLKEM768_CT_BYTES], ss[32];
    uint8_t *buf1 = NULL, *buf2 = NULL, *work = NULL;
    int rc = 1;
    for (int i = 0; i < 32; i++) {
        d[i] = (uint8_t)(i + 1); z[i] = (uint8_t)(i + 33); m[i] = (uint8_t)(i + 65);
        sk[i] = (uint8_t)(i * 3 + 7);
    }
    memset(nonce24, 0x5a, sizeof nonce24);
    memset(nonce12, 0x3c, sizeof nonce12);
    printf("atlas-sigil %s bench (portable C99)\n", SIGIL_VERSION);

    /* ML-KEM-768 */
    {
        const int n = 50;
        double t0;
        if (sg_mlkem768_keygen(ek, dk, d, z) != 0) goto fail;
        t0 = monotonic_s();
        for (int i = 0; i < n; i++) {
            d[0] = (uint8_t)i;
            if (sg_mlkem768_keygen(ek, dk, d, z) != 0) goto fail;
            sink ^= ek[i % SG_MLKEM768_EK_BYTES];
        }
        printf("ML-KEM-768 keygen : %8.3f ms/op\n", (monotonic_s() - t0) * 1000.0 / n);
        t0 = monotonic_s();
        for (int i = 0; i < n; i++) {
            m[0] = (uint8_t)i;
            if (sg_mlkem768_encaps(ct, ss, ek, m) != 0) goto fail;
            sink ^= ss[i % 32];
        }
        printf("ML-KEM-768 encaps : %8.3f ms/op\n", (monotonic_s() - t0) * 1000.0 / n);
        t0 = monotonic_s();
        for (int i = 0; i < n; i++) {
            if (sg_mlkem768_decaps(ss, ct, dk) != 0) goto fail;
            sink ^= ss[i % 32];
        }
        printf("ML-KEM-768 decaps : %8.3f ms/op\n", (monotonic_s() - t0) * 1000.0 / n);
    }
    /* X25519 */
    {
        const int n = 100;
        double t0 = monotonic_s();
        for (int i = 0; i < n; i++) {
            sk[0] = (uint8_t)i;
            sg_x25519_base(pk, sk);
            sink ^= pk[i % 32];
        }
        printf("X25519 scalarmult : %8.3f ms/op\n", (monotonic_s() - t0) * 1000.0 / n);
    }
    /* Ed25519 */
    {
        const int n = 40;
        double t0;
        static const uint8_t msg[64] = { 1, 2, 3, 4, 5 };
        sg_ed25519_public_key(pk, sk);
        t0 = monotonic_s();
        for (int i = 0; i < n; i++) {
            sk[0] = (uint8_t)(i + 1);
            sg_ed25519_public_key(pk, sk);
            sink ^= pk[i % 32];
        }
        printf("Ed25519 keygen    : %8.3f ms/op\n", (monotonic_s() - t0) * 1000.0 / n);
        sg_ed25519_public_key(pk, sk);
        t0 = monotonic_s();
        for (int i = 0; i < n; i++) {
            if (sg_ed25519_sign(sig, msg, sizeof msg, sk) != 0) goto fail;
            sink ^= sig[i % 64];
        }
        printf("Ed25519 sign      : %8.3f ms/op\n", (monotonic_s() - t0) * 1000.0 / n);
        {
            const int vn = 20;
            t0 = monotonic_s();
            for (int i = 0; i < vn; i++) {
                int vr = sg_ed25519_verify(sig, msg, sizeof msg, pk);
                if (vr != 1) goto fail;
                sink ^= (uint32_t)vr;
            }
            printf("Ed25519 verify    : %8.3f ms/op\n", (monotonic_s() - t0) * 1000.0 / vn);
        }
    }
    /* ML-DSA-65 (deterministic rnd = 0) */
    {
        uint8_t pqpk[SG_MLDSA65_PK_BYTES], pqsk[SG_MLDSA65_SK_BYTES];
        uint8_t pqsig[SG_MLDSA65_SIG_BYTES];
        uint8_t pqrnd[SG_MLDSA65_RND_BYTES] = {0};
        static const uint8_t pmsg[64] = { 9, 8, 7, 6, 5 };
        const int kn = 20, sn = 20, vn = 10;
        double t0;
        if (sg_mldsa65_keygen(pqpk, pqsk, d) != 0) goto fail;
        t0 = monotonic_s();
        for (int i = 0; i < kn; i++) {
            d[0] = (uint8_t)i;
            if (sg_mldsa65_keygen(pqpk, pqsk, d) != 0) goto fail;
            sink ^= pqpk[i % SG_MLDSA65_PK_BYTES];
        }
        printf("ML-DSA-65 keygen  : %8.3f ms/op\n", (monotonic_s() - t0) * 1000.0 / kn);
        if (sg_mldsa65_keygen(pqpk, pqsk, d) != 0) goto fail;
        t0 = monotonic_s();
        for (int i = 0; i < sn; i++) {
            if (sg_mldsa65_sign(pqsig, pqsk, pmsg, sizeof pmsg, NULL, 0, pqrnd) != 0) goto fail;
            sink ^= pqsig[i % SG_MLDSA65_SIG_BYTES];
        }
        printf("ML-DSA-65 sign    : %8.3f ms/op\n", (monotonic_s() - t0) * 1000.0 / sn);
        t0 = monotonic_s();
        for (int i = 0; i < vn; i++) {
            int vr = sg_mldsa65_verify(pqpk, pmsg, sizeof pmsg, pqsig, NULL, 0);
            if (vr != 1) goto fail;
            sink ^= (uint32_t)vr;
        }
        printf("ML-DSA-65 verify  : %8.3f ms/op\n", (monotonic_s() - t0) * 1000.0 / vn);
    }
    /* AEAD + hash throughput on 1 MiB */
    buf1 = malloc(SG2_CHUNK_SIZE);
    buf2 = malloc(SG2_CHUNK_SIZE);
    if (!buf1 || !buf2) {
        fprintf(stderr, "atlas-sigil: out of memory\n");
        goto done;
    }
    for (size_t i = 0; i < SG2_CHUNK_SIZE; i++) buf1[i] = (uint8_t)(i * 13 + 7);
    {
        const int n = 16;
        uint8_t tag[16];
        double t0 = monotonic_s();
        for (int i = 0; i < n; i++) {
            if (sg_xchacha20_poly1305_seal(sk, nonce24, NULL, 0, buf1, SG2_CHUNK_SIZE, buf2, tag) != 0) goto fail;
            sink ^= tag[i % 16];
        }
        {
            double el = monotonic_s() - t0;
            printf("XChaCha20-Poly1305 : %8.1f MiB/s (seal, 1 MiB chunks)\n",
                   (double)n * (double)SG2_CHUNK_SIZE / (1024.0 * 1024.0) / el);
        }
    }
    {
        const int n = 8;
        uint8_t dig[32];
        sg_sha256_ctx c256;
        double t0 = monotonic_s(), el;
        for (int i = 0; i < n; i++) {
            sg_sha256_init(&c256);
            sg_sha256_update(&c256, buf1, SG2_CHUNK_SIZE);
            sg_sha256_final(&c256, dig);
            sink ^= dig[i % 32];
        }
        {
            el = monotonic_s() - t0;
            printf("SHA-256           : %8.1f MiB/s\n",
                   (double)n * (double)SG2_CHUNK_SIZE / (1024.0 * 1024.0) / el);
        }
        {
            sg_keccak k3;
            uint8_t d3[32];
            t0 = monotonic_s();
            for (int i = 0; i < n; i++) {
                sg_keccak_init(&k3, SG_SHA3_256_RATE);
                sg_keccak_absorb(&k3, buf1, SG2_CHUNK_SIZE);
                sg_keccak_finalize(&k3, SG_SHA3_DOMAIN);
                sg_keccak_squeeze(&k3, d3, sizeof d3);
                sink ^= d3[i % 32];
            }
            el = monotonic_s() - t0;
            printf("SHA3-256          : %8.1f MiB/s\n",
                   (double)n * (double)SG2_CHUNK_SIZE / (1024.0 * 1024.0) / el);
        }
    }
    /* Argon2id default parameters (64 MiB, t=3, p=1) */
    {
        uint8_t out[32];
        uint8_t salt[16];
        static const uint8_t pw[] = "benchmark passphrase";
        size_t wb = (size_t)SG2_ARGON_M_DEFAULT_KIB * 1024u;
        double t0;
        for (int i = 0; i < 16; i++) salt[i] = (uint8_t)i;
        work = malloc(wb);
        if (!work) {
            fprintf(stderr, "atlas-sigil: out of memory for Argon2id\n");
            goto done;
        }
        t0 = monotonic_s();
        if (sg_argon2id(out, sizeof out, pw, sizeof pw - 1, salt, sizeof salt,
                        SG2_ARGON_T_DEFAULT, SG2_ARGON_M_DEFAULT_KIB,
                        SG2_ARGON_P_DEFAULT, work, wb) != 0) goto fail;
        {
            double el = monotonic_s() - t0;
            printf("Argon2id default  : %8.1f ms (m=%u KiB, t=%u, p=%u)\n",
                   el * 1000.0, (unsigned)SG2_ARGON_M_DEFAULT_KIB,
                   (unsigned)SG2_ARGON_T_DEFAULT, (unsigned)SG2_ARGON_P_DEFAULT);
        }
        sink ^= out[0];
    }
    rc = 0;
    goto done;
fail:
    fprintf(stderr, "atlas-sigil: bench failed\n");
done:
    (void)sink;
    if (buf2) sigil_wipe(buf2, SG2_CHUNK_SIZE);
    if (buf1) sigil_wipe(buf1, SG2_CHUNK_SIZE);
    free(buf1); free(buf2);
    if (work) { sigil_wipe(work, (size_t)SG2_ARGON_M_DEFAULT_KIB * 1024u); free(work); }
    return rc;
}

/* ---------- CLI ---------- */

typedef struct {
    const char *seed_file;
    const char *in_path;
    const char *out_path;
} crypt_args;

static int parse_crypt_args(int argc, char **argv, crypt_args *a) {
    memset(a, 0, sizeof *a);
    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        const char **slot = NULL;
        if (strcmp(arg, "--seed-file") == 0) slot = &a->seed_file;
        else if (strcmp(arg, "--in") == 0) slot = &a->in_path;
        else if (strcmp(arg, "--out") == 0) slot = &a->out_path;
        else {
            fprintf(stderr, "atlas-sigil: unknown option '%s'\n", arg);
            return -1;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "atlas-sigil: %s needs a value\n", arg);
            return -1;
        }
        *slot = argv[++i];
    }
    if (!a->seed_file) {
        fprintf(stderr, "atlas-sigil: --seed-file is required\n");
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    install_tmp_signal_handlers();
    bool want_status = false;
    bool want_json = false;
    bool want_version = false;
    bool want_help = false;

    /* v2 subcommands own their argument parsing and must come first. */
    if (argc >= 2) {
        const char *cmd = argv[1];
        if (strcmp(cmd, "keygen") == 0) return cmd_keygen(argc - 2, argv + 2);
        if (strcmp(cmd, "keywrap") == 0) return cmd_keywrap(argc - 2, argv + 2);
        if (strcmp(cmd, "seal") == 0) return cmd_seal(argc - 2, argv + 2);
        if (strcmp(cmd, "open") == 0) return cmd_open(argc - 2, argv + 2);
        if (strcmp(cmd, "sign") == 0) return cmd_sign(argc - 2, argv + 2);
        if (strcmp(cmd, "verify") == 0) return cmd_verify(argc - 2, argv + 2);
        if (strcmp(cmd, "inspect") == 0) return cmd_inspect(argc - 2, argv + 2);
        if (strcmp(cmd, "hash") == 0) return cmd_hash(argc - 2, argv + 2);
        if (strcmp(cmd, "bench") == 0) return cmd_bench(argc - 2, argv + 2);
    }

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--status") == 0) {
            want_status = true;
        } else if (strcmp(a, "--json") == 0) {
            want_json = true;
        } else if (strcmp(a, "--version") == 0 || strcmp(a, "-v") == 0) {
            want_version = true;
        } else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            want_help = true;
        } else if (strcmp(a, "encrypt") == 0 || strcmp(a, "decrypt") == 0) {
            if (i != 1) {
                fprintf(stderr, "atlas-sigil: subcommand must be first\n");
                return 2;
            }
            crypt_args ca;
            if (parse_crypt_args(argc - 2, argv + 2, &ca) != 0) {
                print_usage(stderr);
                return 2;
            }
            if (strcmp(a, "encrypt") == 0) {
                return cmd_encrypt(ca.seed_file, ca.in_path, ca.out_path);
            }
            return cmd_decrypt(ca.seed_file, ca.in_path, ca.out_path);
        } else {
            fprintf(stderr, "atlas-sigil: unknown option '%s'\n", a);
            print_usage(stderr);
            return 2;
        }
    }

    if (want_help) {
        print_usage(stdout);
        return 0;
    }
    if (want_version) {
        printf("atlas-sigil %s\n", SIGIL_VERSION);
        return 0;
    }
    if (want_json && !want_status) {
        fprintf(stderr, "atlas-sigil: --json requires --status\n");
        return 2;
    }
    if (!want_status) {
        print_usage(stderr);
        return 2;
    }

    char state[PATH_MAX] = "";
    bool published = publish_status(state, sizeof state);

    if (want_json) {
        char json[512];
        if (build_status_json(json, sizeof json) != 0) {
            fprintf(stderr, "atlas-sigil: cannot build status\n");
            return 1;
        }
        printf("%s\n", json);
        return 0;
    }

    printf("node: %s\n"
           "contract: %d\n"
           "version: %s\n"
           "stage: prototype\n"
           "cipher: %s\n"
           "envelope: constellation-0x02\n"
           "state: %s\n",
           SIGIL_NODE, SIGIL_CONTRACT, SIGIL_VERSION, SIGIL_CIPHER,
           published ? state : "unavailable");
    return 0;
}
