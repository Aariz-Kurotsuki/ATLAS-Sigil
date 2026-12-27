#!/usr/bin/env python3
"""differential.py - independent cross-implementation checks for ATLAS-Sigil.

Test-only.  Every C operation is recomputed in Python from independent
libraries (hashlib, hmac, cryptography, PyNaCl) or small pure-Python
reference code.  The envelope formats are constructed and opened here from
the documented byte layout, so C seal -> Python open and Python seal -> C open
are checked in both directions.

Usage:
    python3 tests/differential.py [--rounds N] [--runner PATH] [--seed N]

Exit code 0 only if every check passed.
"""
import argparse
import hashlib
import hmac as hmac_mod
import os
import struct
import subprocess
import sys

from cryptography.hazmat.primitives import hashes, poly1305, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519, mlkem, mldsa
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidSignature
import nacl.bindings as nb

CHUNK = 1024 * 1024
FIXED = 14
SEED_HDR = 46
RECIP_HDR = 1134
MULTI_PREFIX = 18
MULTI_ENTRY = 1168
WRAP_OFF = 1120
WRAP_SIZE = 48
SIG_TRAILER_V1 = 102
SIG_TRAILER = 5363
KEYFILE = 2574
KEY_HDR = 57
ASK2 = 2501
ASP2 = 3205
NONCE_PREFIX = b"ATLAS-V2-CHUNK!!"
DOMAIN_ENV = b"ATLAS-SIGIL-V2-SIGN-ENVELOPE"
DOMAIN_DET = b"ATLAS-SIGIL-V2-SIGN-DETACHED"
CTX_ENV = b"ATLAS-SIGIL-V2-ENVELOPE"
CTX_DET = b"ATLAS-SIGIL-V2-DETACHED"
INFO_SEED = b"ATLAS-SIGIL-V2 seed"
INFO_RECIP = b"ATLAS-SIGIL-V2 recipient"
INFO_MULTI = b"ATLAS-SIGIL-V2 multi-wrap"


def le32(v):
    return struct.pack("<I", v)


def le64(v):
    return struct.pack("<Q", v)


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


# --- pure-Python ChaCha20 reference (RFC 8439) --------------------------------

def _rotl(v, c):
    return ((v << c) & 0xffffffff) | (v >> (32 - c))


def _qr(w, a, b, c, d):
    w[a] = (w[a] + w[b]) & 0xffffffff
    w[d] = _rotl(w[d] ^ w[a], 16)
    w[c] = (w[c] + w[d]) & 0xffffffff
    w[b] = _rotl(w[b] ^ w[c], 12)
    w[a] = (w[a] + w[b]) & 0xffffffff
    w[d] = _rotl(w[d] ^ w[a], 8)
    w[c] = (w[c] + w[d]) & 0xffffffff
    w[b] = _rotl(w[b] ^ w[c], 7)


def _chacha_state(key, counter, nonce12):
    return (list(struct.unpack("<4I", b"expand 32-byte k")) +
            list(struct.unpack("<8I", key)) + [counter] +
            list(struct.unpack("<3I", nonce12)))


def _chacha_rounds(state):
    w = state[:]
    for _ in range(10):
        _qr(w, 0, 4, 8, 12)
        _qr(w, 1, 5, 9, 13)
        _qr(w, 2, 6, 10, 14)
        _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15)
        _qr(w, 1, 6, 11, 12)
        _qr(w, 2, 7, 8, 13)
        _qr(w, 3, 4, 9, 14)
    return w


def py_chacha_block(key, counter, nonce12):
    st = _chacha_state(key, counter, nonce12)
    w = _chacha_rounds(st)
    return struct.pack("<16I", *[(w[i] + st[i]) & 0xffffffff for i in range(16)])


def py_chacha_xor(key, counter, nonce12, data):
    out = bytearray()
    for off in range(0, len(data), 64):
        ks = py_chacha_block(key, (counter + off // 64) & 0xffffffff, nonce12)
        blk = data[off:off + 64]
        out += bytes(a ^ b for a, b in zip(blk, ks))
    return bytes(out)


def py_hchacha20(key, nonce16):
    st = (list(struct.unpack("<4I", b"expand 32-byte k")) +
          list(struct.unpack("<8I", key)) +
          list(struct.unpack("<4I", nonce16)))
    w = _chacha_rounds(st)
    return struct.pack("<8I", w[0], w[1], w[2], w[3], w[12], w[13], w[14], w[15])


# --- crypto helpers -----------------------------------------------------------

def xchacha_seal(key, nonce24, aad, pt):
    return nb.crypto_aead_xchacha20poly1305_ietf_encrypt(pt, aad, nonce24, key)


def xchacha_open(key, nonce24, aad, ct_tag):
    return nb.crypto_aead_xchacha20poly1305_ietf_decrypt(ct_tag, aad, nonce24, key)


def hkdf512(salt, ikm, info, outlen):
    return HKDF(algorithm=hashes.SHA512(), length=outlen, salt=salt, info=info).derive(ikm)


def argon(passwd, salt, m, t, p, outlen=32):
    return Argon2id(salt=salt, length=outlen, iterations=t, lanes=p, memory_cost=m).derive(passwd)


def mlkem_pub_from_seed(d, z):
    key = mlkem.MLKEM768PrivateKey.from_seed_bytes(d + z)
    return key.public_key().public_bytes_raw()


def mldsa_pub_from_seed(xi):
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(xi).public_key().public_bytes_raw()


def ed_pub(seed):
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def x_pub(secret):
    return x25519.X25519PrivateKey.from_private_bytes(secret).public_key().public_bytes_raw()


def x_dh(secret, peer):
    return x25519.X25519PrivateKey.from_private_bytes(secret).exchange(
        x25519.X25519PublicKey.from_public_bytes(peer))


def make_ask2(ed_seed, x_secret, dk_expanded, xi):
    return b"ASK2" + bytes([2]) + ed_seed + x_secret + dk_expanded + xi


def make_asp2(ed_pub, x_pub_b, ek, mldsa_pk):
    return b"ASP2" + bytes([2]) + ed_pub + x_pub_b + ek + mldsa_pk


def parse_asp2(asp):
    assert len(asp) == ASP2 and asp[:5] == b"ASP2" + bytes([2])
    return {"ed_pub": asp[5:37], "x_pub": asp[37:69],
            "ek": asp[69:1253], "mldsa_pk": asp[1253:3205]}


def parse_ask2(ask):
    assert len(ask) == ASK2 and ask[:5] == b"ASK2" + bytes([2])
    return {"ed_seed": ask[5:37], "x_secret": ask[37:69],
            "dk": ask[69:2469], "xi": ask[2469:2501]}


def fixed_hdr(mode, flags):
    return b"AS" + bytes([2, 1, mode, flags]) + le32(CHUNK) + le32(0)


def chunk_nonce(idx, final):
    return NONCE_PREFIX + bytes([1 if final else 0]) + b"\x00\x00\x00" + le32(idx)


def chunk_aad(hdr, idx, final):
    return hdr + le64(idx) + bytes([1 if final else 0])


def seal_stream(key, hdr, pt):
    out = bytearray()
    idx = 0
    pos = 0
    while True:
        remaining = len(pt) - pos
        if remaining >= CHUNK:
            have = pt[pos:pos + CHUNK]
            pos += CHUNK
            final = False
        else:
            have = pt[pos:pos + remaining]
            pos = len(pt)
            final = True
        nonce = chunk_nonce(idx, final)
        aad = chunk_aad(hdr, idx, final)
        ct_tag = xchacha_seal(key, nonce, aad, have)
        out += le32(len(have)) + ct_tag
        if final:
            break
        idx += 1
    return bytes(out)


def open_stream(key, hdr, data):
    """Returns (plaintext, trailer_bytes)."""
    pt = bytearray()
    off = 0
    idx = 0
    while True:
        if off + 4 > len(data):
            raise ValueError("truncated chunk length")
        ct_len = u32(data, off)
        off += 4
        if ct_len > CHUNK:
            raise ValueError("invalid chunk length")
        final = ct_len < CHUNK
        if off + ct_len + 16 > len(data):
            raise ValueError("truncated chunk")
        ct_tag = data[off:off + ct_len + 16]
        off += ct_len + 16
        nonce = chunk_nonce(idx, final)
        aad = chunk_aad(hdr, idx, final)
        pt += xchacha_open(key, nonce, aad, ct_tag)
        if final:
            break
        idx += 1
    return bytes(pt), data[off:]


def build_trailer(signer, digest, legacy=False):
    ask = parse_ask2(signer["ask"])
    ed_seed = ask["ed_seed"]
    pub = ed_pub(ed_seed)
    sig_ed = ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed).sign(digest)
    if legacy:
        return b"ASG2" + bytes([1, 1]) + pub + sig_ed
    pq = mldsa.MLDSA65PrivateKey.from_seed_bytes(ask["xi"])
    pq_pub = pq.public_key().public_bytes_raw()
    assert pq_pub == parse_asp2(signer["asp"])["mldsa_pk"]
    sig_pq = pq.sign(digest, context=CTX_ENV)
    return b"ASG2" + bytes([2, 2]) + pub + pq_pub + sig_ed + sig_pq


def verify_trailer(trailer, digest, expected_signer=None, allow_legacy=False):
    if len(trailer) < 6 or trailer[:4] != b"ASG2":
        raise ValueError("bad trailer magic")
    ver, alg = trailer[4], trailer[5]
    if ver == 1 and alg == 1 and len(trailer) == SIG_TRAILER_V1:
        if expected_signer is not None and not allow_legacy:
            raise ValueError("legacy trailer refused for v2 identity")
        pub = trailer[6:38]
        sig = trailer[38:102]
        ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, digest)
        if expected_signer is not None:
            assert pub == parse_asp2(expected_signer["asp"])["ed_pub"]
        return
    if ver == 2 and alg == 2 and len(trailer) == SIG_TRAILER:
        if expected_signer is None:
            raise ValueError("hybrid trailer needs expected identity")
        pub = trailer[6:38]
        pq_pub = trailer[38:1990]
        sig_ed = trailer[1990:2054]
        sig_pq = trailer[2054:5363]
        ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig_ed, digest)
        mldsa.MLDSA65PublicKey.from_public_bytes(pq_pub).verify(sig_pq, digest, context=CTX_ENV)
        exp = parse_asp2(expected_signer["asp"])
        assert pub == exp["ed_pub"] and pq_pub == exp["mldsa_pk"]
        return
    raise ValueError("bad trailer version/algorithm")


def sign_digest(hdr, records, trailer_len=0):
    h = hashlib.sha512()
    h.update(DOMAIN_ENV)
    h.update(hdr)
    h.update(records)
    return h.digest()


# --- envelope builders/openers ------------------------------------------------

def seed_seal(passwd, salt, m, t, p, pt):
    hdr = fixed_hdr(1, 0) + salt + le64(m) + le32(t) + le32(p)
    master = argon(passwd, salt, m, t, p, 32)
    key = hkdf512(hdr, master, INFO_SEED, 32)
    return hdr + seal_stream(key, hdr, pt)


def seed_open(passwd, data):
    if len(data) < SEED_HDR:
        raise ValueError("short seed header")
    hdr = data[:SEED_HDR]
    if hdr[:6] != b"AS" + bytes([2, 1, 1, 0]) or u32(hdr, 6) != CHUNK or u32(hdr, 10) != 0:
        raise ValueError("bad seed fixed header")
    salt = hdr[14:30]
    m, t, p = u64(hdr, 30), u32(hdr, 38), u32(hdr, 42)
    master = argon(passwd, salt, m, t, p, 32)
    key = hkdf512(hdr, master, INFO_SEED, 32)
    pt, rest = open_stream(key, hdr, data[SEED_HDR:])
    if rest:
        raise ValueError("trailing data")
    return pt


def recipient_seal(recipient_asp, pt, eph, mlkem_encaps, signer=None, legacy=False):
    """mlkem_encaps(ek) -> (ss_kem, ct_kem). eph is 32-byte X25519 secret."""
    r = parse_asp2(recipient_asp)
    flags = 1 if signer else 0
    epk = x_pub(eph)
    ss_kem, ct_kem = mlkem_encaps(r["ek"])
    ss_ec = x_dh(eph, r["x_pub"])
    hdr = fixed_hdr(2, flags) + epk + ct_kem
    key = hkdf512(hdr, ss_ec + ss_kem, INFO_RECIP, 32)
    records = seal_stream(key, hdr, pt)
    if not signer:
        return hdr + records
    digest = sign_digest(hdr, records)
    return hdr + records + build_trailer(signer, digest, legacy=legacy)


def recipient_open(data, x_secret, d_seed, z_seed, expected_signer=None, allow_legacy=False):
    if len(data) < RECIP_HDR:
        raise ValueError("short recipient header")
    hdr = data[:RECIP_HDR]
    if hdr[:6] != b"AS" + bytes([2, 1, 2, hdr[5]]) or u32(hdr, 6) != CHUNK or u32(hdr, 10) != 0:
        raise ValueError("bad recipient fixed header")
    if hdr[5] & ~1:
        raise ValueError("bad flags")
    epk, ct_kem = hdr[14:46], hdr[46:1134]
    ss_ec = x_dh(x_secret, epk)
    priv = mlkem.MLKEM768PrivateKey.from_seed_bytes(d_seed + z_seed)
    ss_kem = priv.decapsulate(ct_kem)
    key = hkdf512(hdr, ss_ec + ss_kem, INFO_RECIP, 32)
    pt, rest = open_stream(key, hdr, data[RECIP_HDR:])
    if hdr[5] & 1:
        if not rest:
            raise ValueError("missing trailer")
        digest = sign_digest(hdr, data[RECIP_HDR:len(data) - len(rest)])
        expected = expected_signer["asp"] if expected_signer else None
        if len(rest) not in (SIG_TRAILER_V1, SIG_TRAILER):
            raise ValueError("bad trailer length")
        # require expected signer for hybrid; legacy optional
        if len(rest) == SIG_TRAILER:
            if expected_signer is None:
                raise ValueError("hybrid needs expected signer")
            verify_trailer(rest, digest, expected_signer, allow_legacy)
        else:
            verify_trailer(rest, digest, expected_signer, allow_legacy)
    else:
        if expected_signer is not None:
            raise ValueError("unsigned envelope but signer expected")
        if rest:
            raise ValueError("trailing data")
    return pt


def multi_seal(recipient_asps, pt, signer=None, legacy=False):
    n = len(recipient_asps)
    ck = os.urandom(32)
    flags = 1 if signer else 0
    prefix = fixed_hdr(3, flags) + le32(n)
    entries = []
    aes = []
    for asp in recipient_asps:
        r = parse_asp2(asp)
        eph = os.urandom(32)
        epk = x_pub(eph)
        ss_kem, ct_kem = mlkem_public_encaps(r["ek"])
        ss_ec = x_dh(eph, r["x_pub"])
        entries.append([epk + ct_kem + b"\x00" * WRAP_SIZE, ss_ec + ss_kem])
    # AAD = final header with all wrap fields zeroed
    aad_zero = prefix + b"".join(e[0] for e in entries)
    for e in entries:
        okm = hkdf512(aad_zero, e[1], INFO_MULTI, 56)
        kek, nonce = okm[:32], okm[32:56]
        wrap = xchacha_seal(kek, nonce, aad_zero, ck)
        e[0] = e[0][:WRAP_OFF] + wrap
    hdr = prefix + b"".join(e[0] for e in entries)
    records = seal_stream(ck, hdr, pt)
    if not signer:
        return hdr + records
    digest = sign_digest(hdr, records)
    return hdr + records + build_trailer(signer, digest, legacy=legacy)


def mlkem_public_encaps(ek):
    pub = mlkem.MLKEM768PublicKey.from_public_bytes(ek)
    ss, ct = pub.encapsulate()
    return ss, ct


def multi_open(data, x_secret, d_seed, z_seed, expected_signer=None, allow_legacy=False):
    if len(data) < MULTI_PREFIX:
        raise ValueError("short multi header")
    n = u32(data, 14)
    if n < 1 or n > 16:
        raise ValueError("bad count")
    hdrlen = MULTI_PREFIX + n * MULTI_ENTRY
    if len(data) < hdrlen:
        raise ValueError("short multi entries")
    hdr = data[:hdrlen]
    if hdr[:6] != b"AS" + bytes([2, 1, 3, hdr[5]]) or u32(hdr, 6) != CHUNK or u32(hdr, 10) != 0:
        raise ValueError("bad multi fixed header")
    if hdr[5] & ~1:
        raise ValueError("bad flags")
    aad = bytearray(hdr)
    for i in range(n):
        base = MULTI_PREFIX + i * MULTI_ENTRY
        aad[base + WRAP_OFF:base + WRAP_OFF + WRAP_SIZE] = b"\x00" * WRAP_SIZE
    aad = bytes(aad)
    priv = mlkem.MLKEM768PrivateKey.from_seed_bytes(d_seed + z_seed)
    ck = None
    for i in range(n):
        base = MULTI_PREFIX + i * MULTI_ENTRY
        epk = hdr[base:base + 32]
        ct_kem = hdr[base + 32:base + WRAP_OFF]
        wrap = hdr[base + WRAP_OFF:base + MULTI_ENTRY]
        try:
            ss_ec = x_dh(x_secret, epk)
            ss_kem = priv.decapsulate(ct_kem)
            okm = hkdf512(aad, ss_ec + ss_kem, INFO_MULTI, 56)
            ck = xchacha_open(okm[:32], okm[32:56], aad, wrap)
            break
        except Exception:
            continue
    if ck is None:
        raise ValueError("no recipient slot matched")
    pt, rest = open_stream(ck, hdr, data[hdrlen:])
    if hdr[5] & 1:
        if not rest:
            raise ValueError("missing trailer")
        digest = sign_digest(hdr, data[hdrlen:len(data) - len(rest)])
        expected = expected_signer["asp"] if expected_signer else None
        if len(rest) == SIG_TRAILER and expected_signer is None:
            raise ValueError("hybrid needs expected signer")
        verify_trailer(rest, digest, expected_signer, allow_legacy)
    else:
        if expected_signer is not None:
            raise ValueError("unsigned envelope but signer expected")
        if rest:
            raise ValueError("trailing data")
    return pt


def keyfile_wrap(passwd, salt, nonce, m, t, p, ask):
    hdr = b"ASKE" + bytes([1]) + le32(m) + le32(t) + le32(p) + salt + nonce
    assert len(hdr) == KEY_HDR
    key = argon(passwd, salt, m, t, p, 32)
    ct_tag = xchacha_seal(key, nonce, hdr, ask)
    return hdr + ct_tag


def keyfile_unwrap(passwd, kf):
    if len(kf) != KEYFILE or kf[:4] != b"ASKE" or kf[4] != 1:
        raise ValueError("bad keyfile")
    m, t, p = u32(kf, 5), u32(kf, 9), u32(kf, 13)
    salt, nonce = kf[17:33], kf[33:57]
    key = argon(passwd, salt, m, t, p, 32)
    return xchacha_open(key, nonce, kf[:KEY_HDR], kf[KEY_HDR:])


# --- test runner --------------------------------------------------------------

class Checker:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.failures = []

    def check(self, name, cond, detail=""):
        if cond:
            self.passed += 1
        else:
            self.failed += 1
            if len(self.failures) < 40:
                self.failures.append(name + ((": " + str(detail)) if detail else ""))

    def section(self, name):
        print("  -", name, flush=True)


class Runner:
    ARG_LIMIT = 16384

    def __init__(self, path):
        self.path = path

    def _prep(self, args):
        import tempfile
        tmps = []
        out = []
        for v in args:
            if isinstance(v, (bytes, bytearray)):
                if len(v) <= self.ARG_LIMIT:
                    out.append(bytes(v).hex())
                else:
                    fd, path = tempfile.mkstemp(prefix="sigildiff-")
                    try:
                        os.write(fd, bytes(v))
                    finally:
                        os.close(fd)
                    tmps.append(path)
                    out.append("@" + path)
            else:
                out.append(str(v))
        return out, tmps

    def _unlink(self, tmps):
        for p in tmps:
            try:
                os.unlink(p)
            except OSError:
                pass

    def call(self, *args):
        argv, tmps = self._prep(args)
        try:
            p = subprocess.run([self.path, *argv], capture_output=True, text=True)
        finally:
            self._unlink(tmps)
        if p.returncode != 0:
            raise RuntimeError(f"diff_runner {args[0]} rc={p.returncode}: {p.stderr.strip()}")
        return p.stdout.strip()

    def call_fail(self, *args):
        argv, tmps = self._prep(args)
        try:
            p = subprocess.run([self.path, *argv], capture_output=True, text=True)
        finally:
            self._unlink(tmps)
        return p.returncode != 0

    def h(self, *args):
        out = self.call(*args)
        return bytes.fromhex(out) if out else b""


def keypair(rng):
    ed_seed = rng.randbytes(32)
    x_secret = rng.randbytes(32)
    d = rng.randbytes(32)
    z = rng.randbytes(32)
    xi = rng.randbytes(32)
    return {"ed_seed": ed_seed, "x_secret": x_secret, "d": d, "z": z, "xi": xi}


class Differential:
    def __init__(self, runner, seed):
        self.r = runner
        self.c = Checker()
        import random
        self.rng = random.Random(seed)
        self.seed = seed

    def test_hashes(self):
        r, c, rng = self.r, self.c, self.rng
        c.section("hash/hmac/hkdf")
        lengths = [0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 1000]
        for n in lengths:
            msg = rng.randbytes(n)
            c.check(f"sha256 len {n}", r.h("sha256", msg.hex()) == hashlib.sha256(msg).digest())
            c.check(f"sha512 len {n}", r.h("sha512", msg.hex()) == hashlib.sha512(msg).digest())
            c.check(f"sha3_256 len {n}", r.h("sha3_256", msg.hex()) == hashlib.sha3_256(msg).digest())
            c.check(f"sha3_512 len {n}", r.h("sha3_512", msg.hex()) == hashlib.sha3_512(msg).digest())
            for ol in (32, 64, 137):
                c.check(f"shake128 len {n} out {ol}",
                        r.h("shake128", msg.hex(), str(ol)) == hashlib.shake_128(msg).digest(ol))
                c.check(f"shake256 len {n} out {ol}",
                        r.h("shake256", msg.hex(), str(ol)) == hashlib.shake_256(msg).digest(ol))
            for ol in (64, 48, 32, 1):
                c.check(f"blake2b len {n} out {ol}",
                        r.h("blake2b", msg.hex(), str(ol)) ==
                        hashlib.blake2b(msg, digest_size=ol).digest())
            key = rng.randbytes(32)
            c.check(f"blake2b_keyed len {n}",
                    r.h("blake2b_keyed", msg.hex(), key.hex(), "64") ==
                    hashlib.blake2b(msg, digest_size=64, key=key).digest())
            c.check(f"hmac_sha256 len {n}",
                    r.h("hmac_sha256", key.hex(), msg.hex()) ==
                    hmac_mod.new(key, msg, hashlib.sha256).digest())
            c.check(f"hmac_sha512 len {n}",
                    r.h("hmac_sha512", key.hex(), msg.hex()) ==
                    hmac_mod.new(key, msg, hashlib.sha512).digest())
            for name, hf in (("hkdf_sha256", hashes.SHA256), ("hkdf_sha512", hashes.SHA512)):
                salt = rng.randbytes(16)
                info = rng.randbytes(23)
                for ol in (32, 64, 100):
                    want = HKDF(algorithm=hf(), length=ol, salt=salt, info=info).derive(msg).hex()
                    got = r.call(name, salt.hex(), msg.hex(), info.hex(), str(ol))
                    c.check(f"{name} len {n} out {ol}", got == want)

    def test_chacha(self):
        r, c, rng = self.r, self.c, self.rng
        c.section("ChaCha20 / HChaCha20 / Poly1305 / AEAD")
        for n in (0, 1, 63, 64, 65, 255, 513):
            key = rng.randbytes(32)
            nonce = rng.randbytes(12)
            ctr = rng.choice([0, 1, 7, 0xffffffff - 2])
            data = rng.randbytes(n)
            c.check(f"chacha_block n={n}",
                    r.h("chacha_block", key.hex(), str(ctr), nonce.hex()) ==
                    py_chacha_block(key, ctr, nonce))
            blocks = (n + 63) // 64
            wraps = blocks > (0xffffffff - ctr + 1)
            if wraps:
                c.check(f"chacha_xor counter-wrap rejected n={n}",
                        r.call_fail("chacha_xor", key.hex(), str(ctr),
                                    nonce.hex(), data.hex()))
            else:
                c.check(f"chacha_xor n={n}",
                        r.h("chacha_xor", key.hex(), str(ctr), nonce.hex(), data.hex()) ==
                        py_chacha_xor(key, ctr, nonce, data))
            n16 = rng.randbytes(16)
            c.check(f"hchacha20 n={n}",
                    r.h("hchacha20", key.hex(), n16.hex()) == py_hchacha20(key, n16))
            pk = rng.randbytes(32)
            p = poly1305.Poly1305(pk)
            p.update(data)
            c.check(f"poly1305 n={n}", r.h("poly1305", pk.hex(), data.hex()) == p.finalize())
            aad = rng.randbytes(n % 37)
            ccheck = r.h("aead_chacha_seal", key.hex(), nonce.hex(), aad.hex(), data.hex())
            want = ChaCha20Poly1305(key).encrypt(nonce, data, aad)
            c.check(f"aead_chacha_seal n={n} aad={len(aad)}", ccheck == want)
            n24 = rng.randbytes(24)
            xcheck = r.h("aead_xchacha_seal", key.hex(), n24.hex(), aad.hex(), data.hex())
            c.check(f"aead_xchacha_seal n={n} aad={len(aad)}",
                    xcheck == xchacha_seal(key, n24, aad, data))

    def test_argon2(self):
        r, c, rng = self.r, self.c, self.rng
        c.section("Argon2id")
        cases = [
            (b"correct horse battery staple", b"0123456789abcdef", 8192, 1, 1, 32),
            (b"another passphrase value", rng.randbytes(16), 8192, 2, 1, 32),
            (b"x" * 16, rng.randbytes(16), 16384, 1, 2, 48),
            (b"", rng.randbytes(8), 8192, 1, 1, 32),
        ]
        for pw, salt, m, t, p, ol in cases:
            got = r.h("argon2id", pw.hex(), salt.hex(), str(m), str(t), str(p), str(ol))
            want = argon(pw, salt, m, t, p, ol)
            c.check(f"argon2id m={m} t={t} p={p} out={ol}", got == want)

    def test_curve(self):
        r, c, rng = self.r, self.c, self.rng
        c.section("X25519 / Ed25519")
        for i in range(3):
            a = rng.randbytes(32)
            b = rng.randbytes(32)
            c.check(f"x25519_base {i}", r.h("x25519_base", a.hex()) == x_pub(a))
            c.check(f"x25519 {i}", r.h("x25519", a.hex(), x_pub(b).hex()) == x_dh(a, x_pub(b)))
            seed = rng.randbytes(32)
            c.check(f"ed25519_pub {i}", r.h("ed25519_pub", seed.hex()) == ed_pub(seed))
            msg = rng.randbytes(rng.randrange(0, 300))
            want_sig = ed25519.Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
            got_sig = r.h("ed25519_sign", seed.hex(), msg.hex())
            c.check(f"ed25519_sign exact {i}", got_sig == want_sig)
            c.check(f"ed25519_verify C on py sig {i}",
                    r.call("ed25519_verify", ed_pub(seed).hex(), msg.hex(), want_sig.hex()) == "1")
            bad = bytearray(want_sig)
            bad[0] ^= 1
            c.check(f"ed25519_verify rejects tampered {i}",
                    r.call("ed25519_verify", ed_pub(seed).hex(), msg.hex(), bytes(bad).hex()) == "0")

    def test_mlkem(self):
        r, c, rng = self.r, self.c, self.rng
        c.section("ML-KEM-768")
        for i in range(2):
            d, z = rng.randbytes(32), rng.randbytes(32)
            out = r.call("mlkem_keygen", d.hex(), z.hex()).split()
            ek_c, dk_c = bytes.fromhex(out[0]), bytes.fromhex(out[1])
            pykey = mlkem.MLKEM768PrivateKey.from_seed_bytes(d + z)
            py_pub = pykey.public_key().public_bytes_raw()
            c.check(f"mlkem ek matches py {i}", ek_c == py_pub)
            c.check(f"mlkem dk embeds ek {i}", dk_c[1152:2336] == py_pub)
            c.check(f"mlkem py raw seed equals d||z {i}", pykey.private_bytes_raw() == d + z)
            ss_py, ct_py = pykey.public_key().encapsulate()
            ss_c = r.h("mlkem_decaps", dk_c.hex(), ct_py.hex())
            c.check(f"mlkem C decaps of Python ct matches {i}", ss_c == ss_py)
            m = rng.randbytes(32)
            ct_c, ss_c2 = [bytes.fromhex(x) for x in
                           r.call("mlkem_encaps", ek_c.hex(), m.hex()).split()]
            c.check(f"mlkem Python decaps of C ct matches {i}", pykey.decapsulate(ct_c) == ss_c2)
            c.check(f"mlkem ss gc {i}", isinstance(ss_c2, bytes) and len(ss_c2) == 32)

    def test_mldsa(self):
        r, c, rng = self.r, self.c, self.rng
        c.section("ML-DSA-65")
        for i, ctx in enumerate((b"ATLAS-SIGIL-V2-ENVELOPE", b"ctx", b"")):
            xi = rng.randbytes(32)
            pk_c, sk_c = [bytes.fromhex(x) for x in r.call("mldsa_keygen", xi.hex()).split()]
            py = mldsa.MLDSA65PrivateKey.from_seed_bytes(xi)
            pk_py = py.public_key().public_bytes_raw()
            c.check(f"mldsa pk matches py {i}", pk_c == pk_py)
            msg = rng.randbytes(rng.randrange(0, 130)) if i != 2 else b""
            # C deterministic signature verified by Python
            sig_c = r.h("mldsa_sign", sk_c.hex(), ctx.hex(), msg.hex())
            ok = True
            try:
                py.public_key().verify(sig_c, msg, context=ctx)
            except InvalidSignature:
                ok = False
            except TypeError:
                # Some builds reject empty context as None; try context=None fallback only for empty
                ok = False
            c.check(f"mldsa Python verifies C sig {i}", ok)
            # Python signature verified by C
            sig_py = py.sign(msg, context=ctx)
            c.check(f"mldsa C verifies Python sig {i}",
                    r.call("mldsa_verify", pk_c.hex(), ctx.hex(), msg.hex(), sig_py.hex()) == "1")
            bad = bytearray(sig_c)
            bad[rng.randrange(len(bad))] ^= 0x40
            c.check(f"mldsa C rejects tampered sig {i}",
                    r.call("mldsa_verify", pk_c.hex(), ctx.hex(), msg.hex(), bytes(bad).hex()) == "0")
            if ctx:
                other = b"other-context" if ctx != b"other-context" else b"ctx"
                c.check(f"mldsa C rejects wrong ctx {i}",
                        r.call("mldsa_verify", pk_c.hex(), other.hex(), msg.hex(), sig_c.hex()) == "0")

    def _derive_identity(self, kp):
        ask, asp = [bytes.fromhex(x) for x in self.r.call(
            "id_from_seeds", kp["ed_seed"].hex(), kp["x_secret"].hex(),
            kp["d"].hex(), kp["z"].hex(), kp["xi"].hex()).split()]
        ek_c, dk_c = [bytes.fromhex(x) for x in self.r.call(
            "mlkem_keygen", kp["d"].hex(), kp["z"].hex()).split()]
        ek = mlkem_pub_from_seed(kp["d"], kp["z"])
        self.c.check("mlkem ek agreement", ek == ek_c)
        exp_ask = make_ask2(kp["ed_seed"], kp["x_secret"], dk_c, kp["xi"])
        exp_asp = make_asp2(ed_pub(kp["ed_seed"]), x_pub(kp["x_secret"]), ek,
                            mldsa_pub_from_seed(kp["xi"]))
        self.c.check("ASK2 layout matches Python", ask == exp_ask)
        self.c.check("ASP2 layout matches Python", asp == exp_asp)
        kp = dict(kp, ask=ask, asp=asp, ek=ek, dk=dk_c)
        return kp

    def test_identities(self):
        self.c.section("identity encoding")
        for _ in range(2):
            self._derive_identity(keypair(self.rng))

    def test_seed_envelopes(self):
        r, c, rng = self.r, self.c, self.rng
        c.section("seed-mode envelopes (seal both ways, byte equality, boundaries)")
        passwd = b"differential-passphrase-2026"
        m, t, p = 8192, 1, 1
        for size in (0, 1, 1000, CHUNK - 1, CHUNK, CHUNK + 1):
            pt = rng.randbytes(size)
            salt = rng.randbytes(16)
            ct_c = r.h("seal_seed", passwd, salt, m, t, p, pt)
            ct_py = seed_seal(passwd, salt, m, t, p, pt)
            c.check(f"seed seal C==Python size={size}", ct_c == ct_py,
                    f"len C={len(ct_c)} py={len(ct_py)}")
            c.check(f"seed header bytes size={size}",
                    ct_c[:SEED_HDR] == fixed_hdr(1, 0) + salt + le64(m) + le32(t) + le32(p))
            c.check(f"seed open C->Python size={size}", seed_open(passwd, ct_c) == pt)
            pt2 = r.h("open_seed", passwd, ct_py)
            c.check(f"seed open Python->C size={size}", pt2 == pt)
        # negatives: wrong passphrase and tamper
        pt = rng.randbytes(333)
        salt = rng.randbytes(16)
        ct = r.h("seal_seed", passwd, salt, m, t, p, pt)
        c.check("seed wrong passphrase rejected",
                r.call_fail("open_seed", b"wrong-passphrase-xxxxxx", ct))
        bad = bytearray(ct)
        bad[-1] ^= 0x80
        c.check("seed tampered tag rejected", r.call_fail("open_seed", passwd, bytes(bad)))
        c.check("seed trailing byte rejected",
                r.call_fail("open_seed", passwd, ct + b"\x00"))

    def _make_signer(self):
        return self._derive_identity(keypair(self.rng))

    def test_recipient_envelopes(self):
        r, c, rng = self.r, self.c, self.rng
        c.section("recipient envelopes (unsigned, hybrid-signed, legacy trailer)")
        recip = self._derive_identity(keypair(rng))
        signer = self._make_signer()
        other = self._make_signer()
        for size in (0, 100, CHUNK - 1, CHUNK, CHUNK + 1):
            pt = rng.randbytes(size)
            # C seal unsigned -> Python open
            rnd = rng.randbytes(64)
            ct_c = r.h("seal_recipient", recip["asp"], rnd, pt)
            c.check(f"recipient C unsigned header size={size}",
                    ct_c[:5] == b"AS\x02\x01\x02" and ct_c[5] == 0)
            got = recipient_open(ct_c, recip["x_secret"], recip["d"], recip["z"])
            c.check(f"recipient C->Python unsigned size={size}", got == pt)
            # Python seal unsigned -> C open
            eph = rng.randbytes(32)
            ct_py = recipient_seal(recip["asp"], pt, eph, mlkem_public_encaps)
            got2 = r.h("open_recipient", recip["ask"], ct_py)
            c.check(f"recipient Python->C unsigned size={size}", got2 == pt)
        # signed hybrid (one size is enough for signatures + one 1MiB+1 boundary)
        for size in (0, 1234, CHUNK + 1):
            pt = rng.randbytes(size)
            rnd = rng.randbytes(64)
            rnd_sign = rng.randbytes(32)
            ct_c = r.h("seal_recipient", recip["asp"], rnd, pt,
                       signer["ask"], rnd_sign)
            c.check(f"signed C header flags size={size}", ct_c[5] == 1)
            c.check(f"signed C trailer len size={size}",
                    len(ct_c) >= RECIP_HDR + 5 + SIG_TRAILER)
            got = recipient_open(ct_c, recip["x_secret"], recip["d"], recip["z"],
                                 expected_signer=signer)
            c.check(f"recipient C hybrid->Python verify size={size}", got == pt)
            got_c = r.h("open_recipient", recip["ask"], ct_c, signer["asp"])
            c.check(f"recipient C hybrid->C verify size={size}", got_c == pt)
            c.check("signed C wrong signer rejected",
                    r.call_fail("open_recipient", recip["ask"], ct_c, other["asp"]))
            # Python hybrid-signed -> C open
            eph = rng.randbytes(32)
            ct_py = recipient_seal(recip["asp"], pt, eph, mlkem_public_encaps,
                                   signer=signer)
            got2 = r.h("open_recipient", recip["ask"], ct_py, signer["asp"])
            c.check(f"recipient Python hybrid->C verify size={size}", got2 == pt)
        # Legacy Ed25519-only trailer built by Python: accepted only with opt-in.
        pt = rng.randbytes(777)
        ct_legacy = recipient_seal(recip["asp"], pt, rng.randbytes(32),
                                   mlkem_public_encaps, signer=signer, legacy=True)
        c.check("legacy trailer refused for v2 identity by default",
                r.call_fail("open_recipient", recip["ask"], ct_legacy, signer["asp"]))
        c.check("legacy trailer accepted with explicit opt-in",
                r.h("open_recipient", recip["ask"], ct_legacy, signer["asp"], "1") == pt)
        # Tamper and wrong key negatives
        rnd = rng.randbytes(64)
        ct = r.h("seal_recipient", recip["asp"], rnd, pt)
        bad = bytearray(ct)
        bad[rng.randrange(RECIP_HDR, len(bad))] ^= 0x01
        c.check("recipient payload tamper rejected",
                r.call_fail("open_recipient", recip["ask"], bytes(bad)))
        c.check("recipient wrong key rejected",
                r.call_fail("open_recipient", other["ask"], ct))
        c.check("recipient trailing byte rejected",
                r.call_fail("open_recipient", recip["ask"], ct + b"\x99"))

    def test_multi_envelopes(self):
        r, c, rng = self.r, self.c, self.rng
        c.section("multi-recipient envelopes (2-3 recipients, signed/unsigned)")
        recips = [self._derive_identity(keypair(rng)) for _ in range(3)]
        signer = self._make_signer()
        other = self._make_signer()
        for n in (2, 3):
            rs = recips[:n]
            Pt = rng.randbytes(rng.choice([0, 55, CHUNK + 3]))
            rnd = rng.randbytes(32 + 64 * n)
            # C seal_multi -> Python open with each recipient key
            ct_c = r.h("seal_multi", rnd, Pt, *[x["asp"] for x in rs])
            c.check(f"multi n={n} C header count", u32(ct_c, 14) == n and ct_c[4] == 3)
            for i, rcpt in enumerate(rs):
                got = multi_open(ct_c, rcpt["x_secret"], rcpt["d"], rcpt["z"])
                c.check(f"multi n={n} C->Python recipient {i}", got == Pt)
            c.check(f"multi n={n} non-recipient rejected",
                    r.call_fail("open_recipient", other["ask"], ct_c))
            # Python seal_multi -> C open with each recipient key
            ct_py = multi_seal([x["asp"] for x in rs], Pt)
            for i, rcpt in enumerate(rs):
                got = r.h("open_recipient", rcpt["ask"], ct_py)
                c.check(f"multi n={n} Python->C recipient {i}", got == Pt)
            # signed multi both directions (Python builds signed multi; C opens/verifies)
            ct_pys = multi_seal([x["asp"] for x in rs], Pt, signer=signer)
            got = multi_open(ct_pys, rs[-1]["x_secret"], rs[-1]["d"], rs[-1]["z"],
                             expected_signer=signer)
            c.check(f"multi n={n} signed Python open verify", got == Pt)
            got_c = r.h("open_recipient", rs[0]["ask"], ct_pys, signer["asp"])
            c.check(f"multi n={n} signed Python->C verify", got_c == Pt)
            c.check(f"multi n={n} signed wrong signer rejected",
                    r.call_fail("open_recipient", rs[0]["ask"], ct_pys, other["asp"]))
            c.check(f"multi n={n} unsigned-with-signer rejected",
                    r.call_fail("open_recipient", rs[0]["ask"], ct_py, signer["asp"]))
            c.check(f"multi n={n} signed-missing-signer rejected",
                    r.call_fail("open_recipient", rs[0]["ask"], ct_pys))
            # tamper slot wrap of recipient 0 -> fails for everyone
            bad = bytearray(ct_py)
            bad[MULTI_PREFIX + WRAP_OFF + 3] ^= 0x10
            c.check(f"multi n={n} slot tamper rejected",
                    r.call_fail("open_recipient", rs[0]["ask"], bytes(bad)))

    def test_keyfiles(self):
        r, c, rng = self.r, self.c, self.rng
        c.section("ASKE encrypted private key files")
        kp = self._derive_identity(keypair(rng))
        passwd = b"keyfile-passphrase-2026"
        salt, nonce = rng.randbytes(16), rng.randbytes(24)
        m, t, p = 8192, 1, 1
        kf_c = r.h("keyfile_wrap", kp["ask"], passwd, salt + nonce, m, t, p)
        kf_py = keyfile_wrap(passwd, salt, nonce, m, t, p, kp["ask"])
        c.check("keyfile C wrap == Python wrap", kf_c == kf_py)
        c.check("keyfile size/layout", len(kf_c) == KEYFILE and
                kf_c[:5] == b"ASKE" + bytes([1]) and kf_c[17:57] == salt + nonce)
        c.check("keyfile Python unwrap", keyfile_unwrap(passwd, kf_c) == kp["ask"])
        c.check("keyfile C unwrap of Python wrap",
                r.h("keyfile_unwrap", kf_py, passwd) == kp["ask"])
        c.check("keyfile wrong passphrase rejected",
                r.call_fail("keyfile_unwrap", kf_c, b"wrong-keyfile-pass-xx"))
        bad = bytearray(kf_c)
        bad[-1] ^= 1
        c.check("keyfile tag tamper rejected",
                r.call_fail("keyfile_unwrap", bytes(bad), passwd))

    def run_round(self, rnd_num):
        print(f"round {rnd_num} (seed {self.seed + rnd_num})", flush=True)
        self.rng = __import__("random").Random(self.seed + rnd_num)
        self.test_hashes()
        self.test_chacha()
        self.test_argon2()
        self.test_curve()
        self.test_mlkem()
        self.test_mldsa()
        self.test_identities()
        self.test_seed_envelopes()
        self.test_recipient_envelopes()
        self.test_multi_envelopes()
        self.test_keyfiles()
        c = self.c
        print(f"round {rnd_num} cumulative: {c.passed} passed, {c.failed} failed", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--seed", type=int, default=20261227)
    ap.add_argument("--runner", default=os.path.join(os.path.dirname(__file__), "diff_runner"))
    args = ap.parse_args()
    if not os.path.exists(args.runner):
        print(f"missing runner: {args.runner} (run: make tests/diff_runner)", file=sys.stderr)
        return 2
    d = Differential(Runner(args.runner), args.seed)
    for i in range(args.rounds):
        d.run_round(i)
    c = d.c
    print()
    if c.failed:
        print(f"differential: {c.passed} passed, {c.failed} FAILED")
        for f in c.failures:
            print("  FAIL:", f)
        return 1
    print(f"differential: {c.passed} passed, 0 failed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
