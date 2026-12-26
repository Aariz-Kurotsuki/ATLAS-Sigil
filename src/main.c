#define _POSIX_C_SOURCE 200809L
#include "codec.h"
#include "engine.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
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
#define SIGIL_VERSION "0.3.1"
#endif

#define SIGIL_NODE "atlas-sigil"
#define SIGIL_CONTRACT 1
#define SIGIL_CIPHER "sigil-core-v0.1"

static void print_usage(FILE *out) {
    fprintf(out,
            "ATLAS-Sigil %s - from-scratch cryptography node (prototype)\n"
            "\n"
            "Usage:\n"
            "  atlas-sigil encrypt --seed-file FILE [--in FILE] [--out FILE]\n"
            "  atlas-sigil decrypt --seed-file FILE [--in FILE] [--out FILE]\n"
            "  atlas-sigil --status [--json]   Publish status and print it\n"
            "  atlas-sigil --version           Print version\n"
            "  atlas-sigil --help              Show this help\n"
            "\n"
            "  --in -  (or omitted)  read stdin\n"
            "  --out - (or omitted)  write stdout\n"
            "\n"
            "Seed file contains 8-32 characters from the 84-character seed alphabet;\n"
            "one trailing newline is ignored. Ciphertext is text: two characters from\n"
            "A-Z a-z 0-9 per byte. Decryption writes plaintext only after the\n"
            "authentication tag verifies.\n"
            "\n"
            "Prototype only: not audited and not for real secrets.\n",
            SIGIL_VERSION);
}

static int build_status_json(char *buf, size_t n) {
    long long now = (long long)time(NULL);
    int r = snprintf(buf, n,
                     "{\"node\":\"%s\",\"contract\":%d,"
                     "\"version\":\"%s\",\"present\":true,"
                     "\"updated\":%lld,"
                     "\"stage\":\"prototype\",\"cipher\":\"%s\"}",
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
    return 0;
}

static void output_abort(sigil_output *o) {
    if (o->fd >= 0 && o->fd != STDOUT_FILENO) (void)close(o->fd);
    if (o->tmp_path) {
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
    free(o->tmp_path);
    free(o->target_path);
    o->tmp_path = NULL;
    o->target_path = NULL;
    return rc;
}

static int input_open(const char *path) {
    if (!path || strcmp(path, "-") == 0) return STDIN_FILENO;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "atlas-sigil: cannot open input: %s\n",
                strerror(errno));
    }
    return fd;
}

static void input_close(int fd) {
    if (fd >= 0 && fd != STDIN_FILENO) (void)close(fd);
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
    uint8_t seed[SIGIL_SEED_MAX];
    size_t seed_len = 0;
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
    bool want_status = false;
    bool want_json = false;
    bool want_version = false;
    bool want_help = false;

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
           "state: %s\n",
           SIGIL_NODE, SIGIL_CONTRACT, SIGIL_VERSION, SIGIL_CIPHER,
           published ? state : "unavailable");
    return 0;
}
