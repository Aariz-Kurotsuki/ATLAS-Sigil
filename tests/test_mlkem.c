/* test_mlkem.c — ML-KEM-768 (FIPS 203) tests.
 * Official NIST ACVP sample vectors are read from tests/vectors_mlkem768_acvp.txt
 * (extracted from usnistgov/ACVP-Server ML-KEM-keyGen-FIPS203 and
 * ML-KEM-encapDecap-FIPS203; see the header of that file for URLs/provenance).
 * Plus roundtrip, implicit-rejection, modulus-check and argument tests. */
#include "../src/mlkem.h"
#include "../src/keccak.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int unhex(const char *s, unsigned char *out, size_t cap, size_t *outlen) {
    size_t n = 0;
    while (*s) {
        int hi, lo;
        while (*s == ' ' || *s == '\n' || *s == '\r' || *s == '\t') s++;
        if (!*s) break;
        hi = hexval((unsigned char)s[0]);
        lo = s[1] ? hexval((unsigned char)s[1]) : -1;
        if (hi < 0 || lo < 0 || n >= cap) return -1;
        out[n++] = (unsigned char)((hi << 4) | lo);
        s += 2;
    }
    *outlen = n;
    return 0;
}

typedef struct {
    char kind[16];
    char note[16];
    int tc;
    unsigned char d[32], z[32], ek[SG_MLKEM768_EK_BYTES], dk[SG_MLKEM768_DK_BYTES];
    unsigned char m[32], c[SG_MLKEM768_CT_BYTES], k[32];
    int have_dk, have_ek;
} vector;

static void run_vector(const vector *v) {
    char name[64];
    if (strcmp(v->kind, "KEYGEN") == 0) {
        unsigned char ek[SG_MLKEM768_EK_BYTES], dk[SG_MLKEM768_DK_BYTES];
        snprintf(name, sizeof(name), "ACVP keygen tc=%d", v->tc);
        if (sg_mlkem768_keygen(ek, dk, v->d, v->z) == 0 &&
            memcmp(ek, v->ek, sizeof(ek)) == 0 &&
            memcmp(dk, v->dk, sizeof(dk)) == 0) {
            g_pass++;
        } else {
            g_fail++;
            printf("  FAIL %s (ek match=%d dk match=%d)\n", name,
                   memcmp(ek, v->ek, sizeof(ek)) == 0,
                   memcmp(dk, v->dk, sizeof(dk)) == 0);
        }
    } else if (strcmp(v->kind, "ENCAP") == 0) {
        unsigned char ct[SG_MLKEM768_CT_BYTES], ss[32];
        snprintf(name, sizeof(name), "ACVP encap tc=%d", v->tc);
        if (sg_mlkem768_encaps(ct, ss, v->ek, v->m) == 0 &&
            memcmp(ct, v->c, sizeof(ct)) == 0 &&
            memcmp(ss, v->k, 32) == 0) {
            g_pass++;
        } else {
            g_fail++;
            printf("  FAIL %s (ct match=%d k match=%d)\n", name,
                   memcmp(ct, v->c, sizeof(ct)) == 0,
                   memcmp(ss, v->k, 32) == 0);
        }
    } else if (strcmp(v->kind, "DECAP") == 0) {
        unsigned char ss[32];
        snprintf(name, sizeof(name), "ACVP decap tc=%d (%s)", v->tc, v->note);
        if (sg_mlkem768_decaps(ss, v->c, v->dk) == 0 &&
            memcmp(ss, v->k, 32) == 0) {
            g_pass++;
        } else {
            g_fail++;
            printf("  FAIL %s (k match=%d)\n", name, memcmp(ss, v->k, 32) == 0);
        }
    }
}

static int load_vectors(const char *path) {
    FILE *f = fopen(path, "r");
    char line[6000];
    vector cur;
    int have = 0, count = 0;
    if (!f) { printf("  FAIL cannot open %s\n", path); return -1; }
    memset(&cur, 0, sizeof(cur));
    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
        if (line[0] == '#' || line[0] == 0) continue;
        if (strncmp(line, "KEYGEN", 6) == 0 || strncmp(line, "ENCAP", 5) == 0 ||
            strncmp(line, "DECAP", 5) == 0) {
            if (have) { run_vector(&cur); count++; }
            memset(&cur, 0, sizeof(cur));
            if (sscanf(line, "%15s tc=%d %15s", cur.kind, &cur.tc, cur.note) < 2) {
                printf("  FAIL bad vector header: %s\n", line);
                fclose(f);
                return -1;
            }
            have = 1;
            continue;
        }
        if (strncmp(line, "d=", 2) == 0) {
            size_t n; if (unhex(line + 2, cur.d, 32, &n) || n != 32) { printf("  FAIL bad d\n"); fclose(f); return -1; }
        } else if (strncmp(line, "z=", 2) == 0) {
            size_t n; if (unhex(line + 2, cur.z, 32, &n) || n != 32) { printf("  FAIL bad z\n"); fclose(f); return -1; }
        } else if (strncmp(line, "ek=", 3) == 0) {
            size_t n; if (unhex(line + 3, cur.ek, sizeof(cur.ek), &n) || n != sizeof(cur.ek)) { printf("  FAIL bad ek\n"); fclose(f); return -1; }
            cur.have_ek = 1;
        } else if (strncmp(line, "dk=", 3) == 0) {
            size_t n; if (unhex(line + 3, cur.dk, sizeof(cur.dk), &n) || n != sizeof(cur.dk)) { printf("  FAIL bad dk\n"); fclose(f); return -1; }
            cur.have_dk = 1;
        } else if (strncmp(line, "m=", 2) == 0) {
            size_t n; if (unhex(line + 2, cur.m, 32, &n) || n != 32) { printf("  FAIL bad m\n"); fclose(f); return -1; }
        } else if (strncmp(line, "c=", 2) == 0) {
            size_t n; if (unhex(line + 2, cur.c, sizeof(cur.c), &n) || n != sizeof(cur.c)) { printf("  FAIL bad c\n"); fclose(f); return -1; }
        } else if (strncmp(line, "k=", 2) == 0) {
            size_t n; if (unhex(line + 2, cur.k, 32, &n) || n != 32) { printf("  FAIL bad k\n"); fclose(f); return -1; }
        }
    }
    if (have) { run_vector(&cur); count++; }
    fclose(f);
    return count;
}

int main(void) {
    int nvec;
    unsigned char d[32], z[32], m[32], ek[SG_MLKEM768_EK_BYTES], dk[SG_MLKEM768_DK_BYTES];
    unsigned char ct[SG_MLKEM768_CT_BYTES], ss1[32], ss2[32], ss_bad[32], kbar[32];
    int i;
    const char *path = "tests/vectors_mlkem768_acvp.txt";
    FILE *probe = fopen(path, "r");
    if (!probe) path = "vectors_mlkem768_acvp.txt";
    else fclose(probe);
    nvec = load_vectors(path);
    if (nvec < 7) { printf("  FAIL expected >= 7 official vectors, loaded %d\n", nvec); g_fail++; }
    else if (nvec >= 0) g_pass++;

    for (i = 0; i < 32; i++) { d[i] = (unsigned char)(i * 3 + 1); z[i] = (unsigned char)(i * 5 + 2); m[i] = (unsigned char)(i * 7 + 3); }

    /* Roundtrip: keygen -> encaps -> decaps -> same shared secret. */
    if (sg_mlkem768_keygen(ek, dk, d, z) == 0 &&
        sg_mlkem768_encaps(ct, ss1, ek, m) == 0 &&
        sg_mlkem768_decaps(ss2, ct, dk) == 0 &&
        memcmp(ss1, ss2, 32) == 0 &&
        memcmp(ss1, ss_bad, 32) != 0) g_pass++;
    else { g_fail++; printf("  FAIL roundtrip\n"); }

    /* Implicit rejection: corrupt ciphertext, expect SHAKE256(z||ct') and != ss1. */
    {
        unsigned char bad[SG_MLKEM768_CT_BYTES], inbuf[32 + SG_MLKEM768_CT_BYTES];
        memcpy(bad, ct, sizeof(bad));
        bad[100] ^= 0x01;
        if (sg_mlkem768_decaps(ss_bad, bad, dk) == 0) {
            memcpy(inbuf, dk + SG_MLKEM768_DK_BYTES - 32, 32);
            memcpy(inbuf + 32, bad, sizeof(bad));
            sg_shake256(inbuf, sizeof(inbuf), kbar, 32);
            if (memcmp(ss_bad, kbar, 32) == 0 && memcmp(ss_bad, ss1, 32) != 0) g_pass++;
            else { g_fail++; printf("  FAIL implicit rejection value\n"); }
        } else { g_fail++; printf("  FAIL implicit rejection rc\n"); }
    }

    /* Modulus check: non-canonical 12-bit coefficient in ek must be rejected. */
    {
        unsigned char ek_bad[SG_MLKEM768_EK_BYTES], ct2[SG_MLKEM768_CT_BYTES], s2[32];
        memcpy(ek_bad, ek, sizeof(ek_bad));
        ek_bad[0] = 0xff;
        ek_bad[1] = (unsigned char)((ek_bad[1] & 0xf0) | 0x0f); /* first 12-bit coeff = 0xfff */
        if (sg_mlkem768_encaps(ct2, s2, ek_bad, m) == -1) g_pass++;
        else { g_fail++; printf("  FAIL modulus check\n"); }
        /* boundary: 3328 (< q) must be accepted, 3329 rejected */
        ek_bad[0] = (unsigned char)(3328 & 0xff);
        ek_bad[1] = (unsigned char)((ek_bad[1] & 0xf0) | ((3328 >> 8) & 0x0f));
        if (sg_mlkem768_encaps(ct2, s2, ek_bad, m) == 0) g_pass++;
        else { g_fail++; printf("  FAIL modulus boundary 3328\n"); }
        ek_bad[0] = (unsigned char)(3329 & 0xff);
        ek_bad[1] = (unsigned char)((ek_bad[1] & 0xf0) | ((3329 >> 8) & 0x0f));
        if (sg_mlkem768_encaps(ct2, s2, ek_bad, m) == -1) g_pass++;
        else { g_fail++; printf("  FAIL modulus boundary 3329\n"); }
    }

    /* Different random m gives different ciphertext and shared secret. */
    {
        unsigned char ct2[SG_MLKEM768_CT_BYTES], s2[32], m2[32], ss3[32];
        memcpy(m2, m, 32); m2[0] ^= 0x80;
        if (sg_mlkem768_encaps(ct2, s2, ek, m2) == 0 &&
            memcmp(ct, ct2, sizeof(ct)) != 0 && memcmp(ss1, s2, 32) != 0 &&
            sg_mlkem768_decaps(ss3, ct2, dk) == 0 && memcmp(s2, ss3, 32) == 0) g_pass++;
        else { g_fail++; printf("  FAIL different m\n"); }
    }

    /* Bad arguments. */
    if (sg_mlkem768_keygen(NULL, dk, d, z) == -1) g_pass++; else g_fail++;
    if (sg_mlkem768_encaps(ct, ss1, NULL, m) == -1) g_pass++; else g_fail++;
    if (sg_mlkem768_decaps(NULL, ct, dk) == -1) g_pass++; else g_fail++;

    printf("mlkem768 tests: %d passed, %d failed (official ACVP vectors: %d)\n", g_pass, g_fail, nvec);
    return g_fail ? 1 : 0;
}
