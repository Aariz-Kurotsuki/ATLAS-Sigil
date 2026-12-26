#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef SIGIL_VERSION
#define SIGIL_VERSION "0.1.0"
#endif

#define SIGIL_NODE "atlas-sigil"
#define SIGIL_CONTRACT 1

static void print_usage(FILE *out) {
    fprintf(out,
            "ATLAS-Sigil %s - from-scratch cryptography node (foundation)\n"
            "\n"
            "Usage:\n"
            "  atlas-sigil --status [--json]   Publish status and print it\n"
            "  atlas-sigil --version           Print version\n"
            "  atlas-sigil --help              Show this help\n"
            "\n"
            "No cipher is implemented yet. This release is the foundation:\n"
            "build, status contract and test harness only.\n",
            SIGIL_VERSION);
}

static int build_status_json(char *buf, size_t n) {
    long long now = (long long)time(NULL);
    int r = snprintf(buf, n,
                     "{\"node\":\"%s\",\"contract\":%d,"
                     "\"version\":\"%s\",\"present\":true,"
                     "\"updated\":%lld,"
                     "\"stage\":\"foundation\",\"cipher\":null}",
                     SIGIL_NODE, SIGIL_CONTRACT, SIGIL_VERSION, now);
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

static bool write_all(int fd, const char *buf, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, buf, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        buf += (size_t)w;
        n -= (size_t)w;
    }
    return true;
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
    bool ok = write_all(fd, json, jlen) && write_all(fd, "\n", 1);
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
           "stage: foundation\n"
           "cipher: none (not implemented)\n"
           "state: %s\n",
           SIGIL_NODE, SIGIL_CONTRACT, SIGIL_VERSION,
           published ? state : "unavailable");
    return 0;
}
