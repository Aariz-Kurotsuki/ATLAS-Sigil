/* test_curve.c — self-contained tests for Curve25519 (X25519 + Ed25519).
 * Vectors are transcribed from the RFC texts:
 *   X25519: RFC 7748 §5.2 (vectors 1-2; iterative 1 and 1,000) and §6.1 (Alice/Bob DH).
 *   Ed25519: RFC 8032 §7.1 (TEST 1, TEST 2, TEST 3, TEST SHA(abc), TEST 1024).
 * Prints "curve tests: N passed, M failed" and exits nonzero on failure. */
#include "../src/curve25519.h"
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode a hex string (whitespace ignored). Returns byte count or -1. */
static int fromhex(unsigned char *out, size_t cap, const char *s) {
    size_t n = 0;
    int hi = -1;
    while (*s) {
        int d = hexval(*s++);
        if (d < 0) continue;
        if (hi < 0) hi = d;
        else {
            if (n >= cap) return -1;
            out[n++] = (unsigned char)((hi << 4) | d);
            hi = -1;
        }
    }
    return hi < 0 ? (int)n : -1;
}

static void tohex(const unsigned char *b, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[2 * i] = hx[b[i] >> 4];
        out[2 * i + 1] = hx[b[i] & 15];
    }
    out[2 * n] = 0;
}

static void check_flag(const char *name, int ok) {
    if (ok) g_pass++;
    else { g_fail++; printf("  FAIL %s\n", name); }
}

static void check_hex(const char *name, const unsigned char *got,
                      const unsigned char *want, size_t n) {
    if (memcmp(got, want, n) == 0) { g_pass++; return; }
    g_fail++;
    {
        char a[256], b[256];
        tohex(got, n, a);
        tohex(want, n, b);
        printf("  FAIL %s\n    got  %s\n    want %s\n", name, a, b);
    }
}

static void x25519_hex(const char *name, const char *sc, const char *uh,
                       const char *want_h) {
    unsigned char scb[32], u[32], want[32], out[32];
    fromhex(scb, 32, sc);
    fromhex(u, 32, uh);
    fromhex(want, 32, want_h);
    sg_x25519(out, scb, u);
    check_hex(name, out, want, 32);
}

static void ed_vector(const char *name, const char *sk_h, const char *pk_h,
                      const char *msg_h, const char *sig_h) {
    unsigned char sk[32], pk[32], sig[64], want_pk[32], want_sig[64], msg[2048];
    char label[128];
    int mlen, rc;
    fromhex(sk, 32, sk_h);
    fromhex(want_pk, 32, pk_h);
    fromhex(want_sig, 64, sig_h);
    mlen = fromhex(msg, sizeof(msg), msg_h);
    if (mlen < 0) { check_flag(name, 0); return; }

    sg_ed25519_public_key(pk, sk);
    snprintf(label, sizeof(label), "%s public key", name);
    check_hex(label, pk, want_pk, 32);

    rc = sg_ed25519_sign(sig, msg, (size_t)mlen, sk);
    snprintf(label, sizeof(label), "%s sign rc", name);
    check_flag(label, rc == 0);
    snprintf(label, sizeof(label), "%s signature", name);
    check_hex(label, sig, want_sig, 64);

    rc = sg_ed25519_verify(sig, msg, (size_t)mlen, pk);
    snprintf(label, sizeof(label), "%s verify valid", name);
    check_flag(label, rc == 1);

    /* tampered message (append one byte) must be invalid (0) */
    {
        unsigned char bad[2049];
        memcpy(bad, msg, (size_t)mlen);
        bad[mlen] = 0x5a;
        rc = sg_ed25519_verify(sig, bad, (size_t)mlen + 1, pk);
        snprintf(label, sizeof(label), "%s tampered msg rejected", name);
        check_flag(label, rc == 0);
    }
    /* tampered S (low bit flipped, still < L) must be invalid (0) */
    {
        unsigned char badsig[64];
        memcpy(badsig, sig, 64);
        badsig[32] ^= 0x01;
        rc = sg_ed25519_verify(badsig, msg, (size_t)mlen, pk);
        snprintf(label, sizeof(label), "%s tampered S rejected", name);
        check_flag(label, rc == 0);
    }
    /* tampered R must not verify (0 or malformed -1) */
    {
        unsigned char badsig[64];
        memcpy(badsig, sig, 64);
        badsig[0] ^= 0x01;
        rc = sg_ed25519_verify(badsig, msg, (size_t)mlen, pk);
        snprintf(label, sizeof(label), "%s tampered R rejected", name);
        check_flag(label, rc != 1);
    }
    /* tampered public key must not verify */
    {
        unsigned char badpk[32];
        memcpy(badpk, pk, 32);
        badpk[0] ^= 0x01;
        rc = sg_ed25519_verify(sig, msg, (size_t)mlen, badpk);
        snprintf(label, sizeof(label), "%s tampered pk rejected", name);
        check_flag(label, rc != 1);
    }
}

int main(void) {
    /* ---- RFC 7748 §5.2 X25519 vectors 1 and 2 ---- */
    x25519_hex("RFC7748 5.2 X25519 vector 1",
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    x25519_hex("RFC7748 5.2 X25519 vector 2",
        "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");

    /* ---- RFC 7748 §5.2 iterative X25519: 1 and 1,000 iterations ---- */
    {
        unsigned char k[32], u[32], out[32], want1[32], want1000[32];
        int i;
        memset(k, 0, sizeof(k));
        k[0] = 9;
        memcpy(u, k, 32);
        fromhex(want1, 32, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
        fromhex(want1000, 32, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
        for (i = 1; i <= 1000; i++) {
            unsigned char prev[32];
            memcpy(prev, k, 32);
            sg_x25519(out, k, u);
            memcpy(k, out, 32);
            memcpy(u, prev, 32);
            if (i == 1) check_hex("RFC7748 5.2 iterative 1", k, want1, 32);
        }
        check_hex("RFC7748 5.2 iterative 1000", k, want1000, 32);
    }

    /* ---- RFC 7748 §6.1 Alice/Bob Diffie-Hellman ---- */
    {
        unsigned char a[32], b[32], ka[32], kb[32], k1[32], k2[32], want[32], w[32];
        unsigned char nine[32], k3[32];
        fromhex(a, 32, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        fromhex(b, 32, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        fromhex(want, 32, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        sg_x25519_base(ka, a);
        sg_x25519_base(kb, b);
        fromhex(w, 32, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        check_hex("RFC7748 6.1 Alice pub", ka, w, 32);
        fromhex(w, 32, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        check_hex("RFC7748 6.1 Bob pub", kb, w, 32);
        check_flag("RFC7748 6.1 shared Alice rc", sg_x25519_shared(k1, a, kb) == 0);
        check_flag("RFC7748 6.1 shared Bob rc", sg_x25519_shared(k2, b, ka) == 0);
        check_hex("RFC7748 6.1 shared Alice", k1, want, 32);
        check_hex("RFC7748 6.1 shared Bob", k2, want, 32);
        check_flag("X25519 pairing equal", memcmp(k1, k2, 32) == 0);
        /* x25519_base(secret) == x25519(secret, 9) */
        memset(nine, 0, sizeof(nine));
        nine[0] = 9;
        sg_x25519(k3, a, nine);
        check_hex("x25519_base == x25519(.,9) Alice", ka, k3, 32);
        sg_x25519_base(k3, b);
        check_hex("x25519_base Bob matches", kb, k3, 32);
        sg_x25519(k3, b, nine);
        check_hex("x25519_base == x25519(.,9) Bob", kb, k3, 32);
    }

    /* ---- Low-order peer rejection (RFC 7748 §6.1 all-zero check) ---- */
    {
        static const char *const low[] = {
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "0100000000000000000000000000000000000000000000000000000000000080",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        };
        unsigned char sc[32], peer[32], out[32];
        size_t i, j;
        memset(sc, 0x42, sizeof(sc));
        sg_x25519_base(out, sc);
        check_flag("low-order sanity base non-zero",
                   (out[0] | out[1] | out[2] | out[3]) != 0);
        for (i = 0; i < sizeof(low) / sizeof(low[0]); i++) {
            char name[64];
            fromhex(peer, 32, low[i]);
            memset(out, 0xaa, sizeof(out));
            snprintf(name, sizeof(name), "low-order peer %lu rejected", (unsigned long)i);
            check_flag(name, sg_x25519_shared(out, sc, peer) == -1);
            for (j = 0; j < 32; j++) if (out[j] != 0) break;
            snprintf(name, sizeof(name), "low-order peer %lu zeroed", (unsigned long)i);
            check_flag(name, j == 32);
        }
        check_flag("x25519_shared NULL peer", sg_x25519_shared(out, sc, NULL) == -1);
        check_flag("x25519_shared NULL out", sg_x25519_shared(NULL, sc, peer) == -1);
    }

    /* ---- RFC 8032 §7.1 Ed25519 test vectors ---- */
    ed_vector("RFC8032 7.1 TEST 1",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    ed_vector("RFC8032 7.1 TEST 2",
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    ed_vector("RFC8032 7.1 TEST 3",
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
    ed_vector("RFC8032 7.1 TEST SHA(abc)",
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
        "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704");
    ed_vector("RFC8032 7.1 TEST 1024",
        "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
        "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
        "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98"
        "fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8"
        "79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d"
        "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc"
        "1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4fe"
        "ba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e"
        "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbef"
        "efd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7"
        "aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1"
        "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2"
        "d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24"
        "554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270"
        "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc"
        "2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b07"
        "07e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba"
        "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51a"
        "ddd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429e"
        "c96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7"
        "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c"
        "42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8"
        "ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df"
        "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08"
        "d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649"
        "de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4"
        "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a3"
        "2ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e"
        "6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f"
        "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b5"
        "0d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1"
        "369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d"
        "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c"
        "0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0",
        "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350"
        "aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03");

    /* ---- Ed25519 negative / malformed tests (using TEST 1) ---- */
    {
        unsigned char sk[32], pk[32], sig[64], badsig[64], badpk[32], msg[8];
        unsigned char L[32], S[32], t[32];
        fromhex(L, 32, "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        fromhex(sk, 32, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        fromhex(sig, 64, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        sg_ed25519_public_key(pk, sk);
        check_flag("empty msg verify ok", sg_ed25519_verify(sig, msg, 0, pk) == 1);

        /* S = L (non-canonical) must be rejected as malformed */
        memcpy(badsig, sig, 64);
        memcpy(badsig + 32, L, 32);
        check_flag("S == L rejected", sg_ed25519_verify(badsig, msg, 0, pk) == -1);

        /* S = S_valid + L (>= L) must be rejected as malformed */
        {
            unsigned int carry = 0;
            int i;
            memcpy(S, sig + 32, 32);
            for (i = 0; i < 32; i++) {
                unsigned int s = (unsigned int)S[i] + (unsigned int)L[i] + carry;
                t[i] = (unsigned char)s;
                carry = s >> 8;
            }
            check_flag("S+L fits 32 bytes", carry == 0);
            memcpy(badsig, sig, 64);
            memcpy(badsig + 32, t, 32);
            check_flag("S = valid+L rejected",
                       sg_ed25519_verify(badsig, msg, 0, pk) == -1);
        }

        /* S = L + 1 rejected */
        memcpy(badsig, sig, 64);
        memcpy(badsig + 32, L, 32);
        badsig[32] = (unsigned char)(badsig[32] + 1);
        check_flag("S = L+1 rejected", sg_ed25519_verify(badsig, msg, 0, pk) == -1);

        /* non-canonical public key y >= p rejected */
        fromhex(badpk, 32, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        check_flag("pk y == p rejected", sg_ed25519_verify(sig, msg, 0, badpk) == -1);
        fromhex(badpk, 32, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        check_flag("pk y == p+1 rejected", sg_ed25519_verify(sig, msg, 0, badpk) == -1);

        /* non-canonical R y = p rejected */
        memcpy(badsig, sig, 64);
        fromhex(badsig, 32, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        check_flag("R y == p rejected", sg_ed25519_verify(badsig, msg, 0, pk) == -1);

        /* pk y=2: either malformed or simply not the signer */
        fromhex(badpk, 32, "0200000000000000000000000000000000000000000000000000000000000000");
        {
            int rc = sg_ed25519_verify(sig, msg, 0, badpk);
            check_flag("pk y=2 malformed or invalid", rc == 0 || rc == -1);
        }

        /* small-order keys/points must be rejected, including the trivial
         * identity-key / identity-R / S=0 signature. */
        {
            unsigned char ident_pk[32], tsig[64];
            memset(ident_pk, 0, sizeof(ident_pk));
            ident_pk[0] = 1;
            memset(tsig, 0, sizeof(tsig));
            tsig[0] = 1;
            check_flag("identity key trivial sig rejected",
                       sg_ed25519_verify(tsig, msg, 0, ident_pk) == -1);
            memcpy(badsig, sig, 64);
            fromhex(badsig, 32, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
            check_flag("small-order R rejected",
                       sg_ed25519_verify(badsig, msg, 0, pk) == -1);
            fromhex(badpk, 32, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
            check_flag("small-order pk rejected",
                       sg_ed25519_verify(sig, msg, 0, badpk) == -1);
        }

        /* NULL arguments */
        check_flag("sign NULL sig", sg_ed25519_sign(NULL, msg, 0, sk) == -2);
        check_flag("sign NULL msg", sg_ed25519_sign(badsig, NULL, 0, sk) == -2);
        check_flag("sign NULL seed", sg_ed25519_sign(badsig, msg, 0, NULL) == -2);
        check_flag("verify NULL sig", sg_ed25519_verify(NULL, msg, 0, pk) == -1);
        check_flag("verify NULL msg", sg_ed25519_verify(sig, NULL, 0, pk) == -1);
        check_flag("verify NULL pk", sg_ed25519_verify(sig, msg, 0, NULL) == -1);
    }

    /* ---- Ed25519 determinism + long-message roundtrip ---- */
    {
        unsigned char seed[32], pk1[32], pk2[32], sig[64], msg[300];
        size_t i;
        for (i = 0; i < sizeof(seed); i++) seed[i] = (unsigned char)(i * 7 + 3);
        for (i = 0; i < sizeof(msg); i++) msg[i] = (unsigned char)(i * 13 + 1);
        sg_ed25519_public_key(pk1, seed);
        sg_ed25519_public_key(pk2, seed);
        check_flag("ed25519 keygen deterministic", memcmp(pk1, pk2, 32) == 0);
        check_flag("ed25519 sign long msg",
                   sg_ed25519_sign(sig, msg, sizeof(msg), seed) == 0);
        check_flag("ed25519 verify long msg",
                   sg_ed25519_verify(sig, msg, sizeof(msg), pk1) == 1);
        msg[299] ^= 0x80;
        check_flag("ed25519 long msg tamper",
                   sg_ed25519_verify(sig, msg, sizeof(msg), pk1) == 0);
        msg[299] ^= 0x80;
        check_flag("ed25519 truncated msg fails",
                   sg_ed25519_verify(sig, msg, sizeof(msg) - 1, pk1) == 0);
    }

    printf("curve tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
