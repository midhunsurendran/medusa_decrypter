#!/usr/bin/env python3
"""
medusa_decrypt.py -- recover plaintext from MedusaLocker-family encrypted files.

Scope
-----
This tool handles the **symmetric** half of the scheme only. MedusaLocker wraps
its AES session key with the operators' RSA public key and appends the wrapped
blob to every file. That blob cannot be unwrapped without the operators'
private key, and nothing here attempts to. What this tool does is:

  * parse the encrypted-file container and report its structure (`inspect`),
  * decrypt files given a symmetric key you already hold (`decrypt`),
  * recover that symmetric key from a guest/host memory image by sweeping every
    byte offset as a candidate key against a known ciphertext (`findkey`),
  * prove both paths work on synthetic data (`selftest`).

So it is useful in exactly one situation: the key was still resident in memory
and you captured that memory. For run 20261121-111812 of sample 19440d22… that
was the case, and all 65 encrypted files were recovered this way.

Container format (observed on the `.RS` variant)
------------------------------------------------
    [ body    ] ciphertext; plaintext zero-padded up to a multiple of 8192
    [ 512 B   ] RSA-wrapped session key -- identical in every file of a run,
                and published verbatim as the hex "personal ID" in the note
    [ 8 B     ] uint64 original file size (little-endian)
    [ 16 B    ] uint32 x4 = 3, 44, 512, 1   (the 512 is the key-blob length)
    total footer = 536 bytes

The footer is parsed defensively and its layout is configurable, because other
variants of this family are reported with different trailer sizes. `--footer
auto` validates the trailer quad and the size field before trusting them, and
falls back to treating the whole file as ciphertext.

Cryptographic weaknesses this exploits
--------------------------------------
1. **One session key per run, not per file.** Public reporting on the family
   generally describes a fresh AES key per file; this build does not do that.
   One recovered key decrypts every file the run touched.
2. **Fixed all-zero IV.** Identical plaintexts therefore encrypt to identical
   ciphertexts, which is visible in evidence as colliding SHA256s.

For `findkey`, the property that matters is different and holds for *any* CBC
implementation: plaintext block 2 onward is IV-independent, since
`P[i] = D(C[i]) XOR C[i-1]`. A candidate key can therefore be tested with a
single block decrypt and **no knowledge of the IV at all**.

Usage
-----
    # What am I looking at?
    medusa_decrypt.py inspect /path/to/file.RS

    # Decrypt with a key you already have
    medusa_decrypt.py decrypt -k <64-hex> -o out/ /path/to/*.RS
    medusa_decrypt.py decrypt -k <64-hex> -o out/ --recursive --ext .RS /path/

    # Recover the key from a memory image, verified against known plaintext
    medusa_decrypt.py findkey --dump mem.elf --ciphertext file.RS \
        --known-plaintext original_file
    # ...or with no known plaintext, if the file is text/JSON/XML: with
    # neither --known-plaintext nor --expect-hex, the oracle is "every byte of
    # the plaintext block is printable"
    medusa_decrypt.py findkey --dump mem.elf --ciphertext notes.json.RS

    # Validate the tool itself
    medusa_decrypt.py selftest

Safety
------
Inputs are never modified and never deleted. `decrypt` refuses to overwrite an
existing output file unless `--force` is given, and refuses to write into the
input file's own directory unless `--in-place-dir` is given.
"""
from __future__ import annotations

import argparse
import binascii
import ctypes
import ctypes.util
import hashlib
import json
import math
import mmap
import os
import struct
import sys
import time
from dataclasses import dataclass, field, asdict

BLOCK = 16
DEFAULT_FOOTER = 536
DEFAULT_KEYBLOB = 512
DEFAULT_PAD_TO = 8192
TRAILER_QUAD = (3, 44, 512, 1)


# ---------------------------------------------------------------------------
# Crypto backends
# ---------------------------------------------------------------------------
# Three are tried in order, so the tool runs on a stripped incident-response
# box as well as a workstation. All three are only ever used for *decryption*.

class Backend:
    name = "none"

    def decrypt(self, key: bytes, iv: bytes, data: bytes, mode: str) -> bytes:
        raise NotImplementedError


class CryptographyBackend(Backend):
    name = "cryptography"

    def __init__(self):
        from cryptography.hazmat.primitives.ciphers import (
            Cipher, algorithms, modes)
        self._Cipher, self._algos, self._modes = Cipher, algorithms, modes

    def decrypt(self, key, iv, data, mode):
        algo = self._algos.AES(key)
        if mode == "cbc":
            m = self._modes.CBC(iv)
        elif mode == "ecb":
            m = self._modes.ECB()
        elif mode == "ctr":
            m = self._modes.CTR(iv)
        elif mode == "cfb":
            m = self._modes.CFB(iv)
        elif mode == "ofb":
            m = self._modes.OFB(iv)
        else:
            raise ValueError(f"unsupported mode {mode}")
        d = self._Cipher(algo, m).decryptor()
        return d.update(data) + d.finalize()


class PycryptodomeBackend(Backend):
    name = "pycryptodome"

    def __init__(self):
        from Crypto.Cipher import AES
        self._AES = AES

    def decrypt(self, key, iv, data, mode):
        AES = self._AES
        if mode == "cbc":
            c = AES.new(key, AES.MODE_CBC, iv)
        elif mode == "ecb":
            c = AES.new(key, AES.MODE_ECB)
        elif mode == "ctr":
            from Crypto.Util import Counter
            c = AES.new(key, AES.MODE_CTR,
                        counter=Counter.new(128,
                                            initial_value=int.from_bytes(iv, "big")))
        elif mode == "cfb":
            c = AES.new(key, AES.MODE_CFB, iv, segment_size=128)
        elif mode == "ofb":
            c = AES.new(key, AES.MODE_OFB, iv)
        else:
            raise ValueError(f"unsupported mode {mode}")
        return c.decrypt(data)


class OpenSSLEVPBackend(Backend):
    """Last resort: libcrypto through ctypes, no Python crypto package needed."""
    name = "libcrypto-evp"

    def __init__(self):
        self.lib = _load_libcrypto()
        for sym in ("EVP_CIPHER_CTX_new", "EVP_DecryptInit_ex",
                    "EVP_DecryptUpdate", "EVP_CIPHER_CTX_free",
                    "EVP_CIPHER_CTX_set_padding"):
            if not hasattr(self.lib, sym):
                raise RuntimeError(f"libcrypto lacks {sym}")
        self.lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p

    def _cipher(self, key, mode):
        bits = len(key) * 8
        fn = f"EVP_aes_{bits}_{mode}"
        if not hasattr(self.lib, fn):
            raise ValueError(f"libcrypto lacks {fn}")
        f = getattr(self.lib, fn)
        f.restype = ctypes.c_void_p
        return f()

    def decrypt(self, key, iv, data, mode):
        lib = self.lib
        ctx = lib.EVP_CIPHER_CTX_new()
        if not ctx:
            raise RuntimeError("EVP_CIPHER_CTX_new failed")
        try:
            ivp = None if mode == "ecb" else ctypes.c_char_p(iv)
            if lib.EVP_DecryptInit_ex(ctypes.c_void_p(ctx),
                                      ctypes.c_void_p(self._cipher(key, mode)),
                                      None, ctypes.c_char_p(key), ivp) != 1:
                raise RuntimeError("EVP_DecryptInit_ex failed")
            lib.EVP_CIPHER_CTX_set_padding(ctypes.c_void_p(ctx), 0)
            out = ctypes.create_string_buffer(len(data) + BLOCK)
            outl = ctypes.c_int(0)
            if lib.EVP_DecryptUpdate(ctypes.c_void_p(ctx), out,
                                     ctypes.byref(outl),
                                     ctypes.c_char_p(data),
                                     ctypes.c_int(len(data))) != 1:
                raise RuntimeError("EVP_DecryptUpdate failed")
            return out.raw[:outl.value]
        finally:
            lib.EVP_CIPHER_CTX_free(ctypes.c_void_p(ctx))


def _load_libcrypto():
    for cand in (ctypes.util.find_library("crypto"), "libcrypto.so.3",
                 "libcrypto.so.1.1", "libcrypto.so", "libcrypto.dylib"):
        if not cand:
            continue
        try:
            return ctypes.CDLL(cand)
        except OSError:
            continue
    raise RuntimeError("could not load libcrypto")


_BACKEND = None


def backend() -> Backend:
    global _BACKEND
    if _BACKEND is None:
        errs = []
        for cls in (CryptographyBackend, PycryptodomeBackend, OpenSSLEVPBackend):
            try:
                _BACKEND = cls()
                break
            except Exception as e:                      # noqa: BLE001
                errs.append(f"{cls.name}: {e}")
        if _BACKEND is None:
            raise SystemExit("[!] no usable AES backend:\n  " + "\n  ".join(errs))
    return _BACKEND


# ---------------------------------------------------------------------------
# Container parsing
# ---------------------------------------------------------------------------

@dataclass
class Container:
    path: str
    file_size: int
    footer_size: int
    body_size: int
    original_size: int | None = None
    key_blob_sha256: str | None = None
    key_blob_len: int | None = None
    trailer: tuple | None = None
    trailer_ok: bool = False
    size_ok: bool = False
    padded_ok: bool = False
    notes: list = field(default_factory=list)

    @property
    def plausible(self) -> bool:
        return self.trailer_ok and self.size_ok


def parse_container(path, footer="auto", keyblob=DEFAULT_KEYBLOB,
                    pad_to=DEFAULT_PAD_TO, size_override=None) -> Container:
    """Read a file's trailer and work out what is ciphertext.

    `footer="auto"` only accepts the 536-byte layout when the trailer quad and
    the size field both check out. Anything else is reported as unrecognised and
    treated as all-ciphertext, because guessing a footer length silently
    truncates real plaintext.
    """
    fsz = os.path.getsize(path)

    if footer == "none":
        c = Container(path, fsz, 0, fsz)
        c.notes.append("footer parsing disabled; whole file treated as ciphertext")
        c.original_size = size_override
        c.size_ok = size_override is None or size_override <= fsz
        return c

    want = DEFAULT_FOOTER if footer == "auto" else int(footer)
    if fsz <= want:
        c = Container(path, fsz, 0, fsz)
        c.notes.append(f"file is {fsz} B, not larger than a {want} B footer; "
                       "treated as all-ciphertext")
        return c

    with open(path, "rb") as f:
        f.seek(fsz - want)
        trailer_bytes = f.read(want)

    c = Container(path, fsz, want, fsz - want)
    # Layout: [keyblob][uint64 size][uint32 x4]
    tail = trailer_bytes[-16:]
    quad = struct.unpack("<4I", tail)
    c.trailer = quad
    c.trailer_ok = quad == TRAILER_QUAD
    if not c.trailer_ok:
        c.notes.append(f"trailer quad {quad} != expected {TRAILER_QUAD}")

    if want >= keyblob + 24:
        c.key_blob_len = keyblob
        blob = trailer_bytes[:keyblob]
        c.key_blob_sha256 = hashlib.sha256(blob).hexdigest()
        (orig,) = struct.unpack("<Q", trailer_bytes[keyblob:keyblob + 8])
        c.original_size = orig
    else:
        c.notes.append("footer too small to hold the documented key blob + size")

    if size_override is not None:
        c.notes.append(f"original size overridden: {c.original_size} -> {size_override}")
        c.original_size = size_override

    if c.original_size is not None:
        c.size_ok = 0 <= c.original_size <= c.body_size
        if not c.size_ok:
            c.notes.append(f"size field {c.original_size} is outside the "
                           f"{c.body_size} B body -- footer layout is wrong")
    if pad_to:
        c.padded_ok = c.body_size % pad_to == 0
        if not c.padded_ok:
            c.notes.append(f"body {c.body_size} B is not a multiple of {pad_to}")

    if footer == "auto" and not c.plausible:
        c = Container(path, fsz, 0, fsz, notes=list(c.notes) +
                      ["auto: footer not recognised; whole file treated as "
                       "ciphertext and no size truncation applied"])
        c.original_size = size_override
    return c


# ---------------------------------------------------------------------------
# Plaintext plausibility -- used to pick between candidate keys and to report
# whether a decryption actually worked.
# ---------------------------------------------------------------------------

MAGICS = [
    (b"PK\x03\x04", "zip/office"), (b"PK\x05\x06", "empty zip"),
    (b"PK\x07\x08", "spanned zip"), (b"%PDF-", "pdf"),
    (b"SQLite format 3\x00", "sqlite3"), (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"), (b"GIF8", "gif"), (b"BM", "bmp"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2 (legacy office)"),
    (b"MZ", "pe/dos executable"), (b"\x7fELF", "elf"),
    (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"),
    (b"7z\xbc\xaf\x27\x1c", "7-zip"), (b"Rar!", "rar"),
    (b"{\\rtf", "rtf"), (b"\x25\x21PS", "postscript"),
    (b"ID3", "mp3"), (b"RIFF", "riff (wav/avi)"),
    (b"\x00\x00\x01\x00", "ico"), (b"<?xml", "xml"),
    (b"\xef\xbb\xbf", "utf-8 bom text"),
]
PRINTABLE = bytes(range(0x20, 0x7f)) + b"\t\r\n\x0b\x0c"
_PRINTSET = set(PRINTABLE)


def shannon(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    n = len(buf)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


MIN_ENTROPY_SAMPLE = 512


def plausibility(data: bytes) -> tuple[bool, str]:
    """Does this look like real plaintext? (verdict, reason)

    Deliberately conservative and explicit about *why*, because this is what
    decides whether a recovered key is reported as correct.

    The entropy test is normalised against the most entropy a buffer that short
    could possibly carry, and is not applied at all below a few hundred bytes.
    A raw threshold is wrong for small files and fails in the dangerous
    direction: 76 bytes of wrong-key garbage measures 6.04 bits/byte -- under
    any fixed "looks like ciphertext" line -- purely because 76 bytes cannot
    reach 8. That accepted a wrong key on real evidence before this was fixed.
    """
    if not data:
        return False, "empty"
    head = data[:4096]
    for magic, what in MAGICS:
        if data.startswith(magic):
            return True, f"magic: {what}"
    if data.lstrip()[:1] in (b"{", b"["):
        return True, "json-ish opening byte"
    printable = sum(1 for b in head if b in _PRINTSET) / len(head)
    if printable >= 0.90:
        return True, f"text: {printable:.1%} printable"

    # Normalised entropy: how much of the ceiling this buffer actually uses.
    # Wrong-key output is indistinguishable from random and sits at ~0.95-1.00
    # of the ceiling whatever its length; real structured data sits far below.
    # Short buffers get the stricter bar, because with few samples the estimate
    # is noisy and a false accept is worse than asking the analyst to confirm.
    n = len(head)
    ent = shannon(head)
    cap = math.log2(min(n, 256))          # ceiling for a buffer this size
    ratio = ent / cap if cap else 1.0
    bar = 0.80 if n >= MIN_ENTROPY_SAMPLE else 0.60
    if ratio <= bar:
        return True, (f"low entropy: {ent:.2f} of a possible {cap:.2f} "
                      f"bits/byte ({ratio:.0%} of ceiling, structured)")
    if n < MIN_ENTROPY_SAMPLE:
        return False, (f"only {n} B, no magic or text, and entropy at "
                       f"{ratio:.0%} of what {n} B can hold -- indistinguishable "
                       f"from wrong-key output; --no-verify to write it anyway")
    return False, (f"looks like ciphertext: {ent:.2f} of a possible {cap:.2f} "
                   f"bits/byte ({ratio:.0%} of ceiling), "
                   f"{printable:.1%} printable")


# ---------------------------------------------------------------------------
# Decryption
# ---------------------------------------------------------------------------

def resolve_iv(spec: str, data: bytes) -> tuple[bytes, bytes, str]:
    """Return (iv, ciphertext, description). `data` is the container body."""
    if spec == "zero":
        return b"\x00" * BLOCK, data, "all-zero (observed on this family)"
    if spec.startswith("header:"):
        n = int(spec.split(":", 1)[1])
        if len(data) < n:
            raise ValueError(f"body shorter than a {n} B IV header")
        return data[:n].ljust(BLOCK, b"\x00")[:BLOCK], data[n:], \
            f"first {n} B of the body"
    raw = binascii.unhexlify(spec.replace(" ", ""))
    if len(raw) != BLOCK:
        raise ValueError(f"IV must be {BLOCK} bytes, got {len(raw)}")
    return raw, data, "supplied"


def decrypt_file(path, keys, mode="cbc", iv_spec="zero", footer="auto",
                 keyblob=DEFAULT_KEYBLOB, pad_to=DEFAULT_PAD_TO,
                 size_override=None, keep_padding=False, require_plausible=True):
    """Decrypt one container, trying each key until the plaintext looks real.

    Returns (plaintext, info). Trying several keys is what makes this usable
    against variants that really do use a key per file: feed every key you
    recovered and let the plausibility check choose.
    """
    c = parse_container(path, footer=footer, keyblob=keyblob, pad_to=pad_to,
                        size_override=size_override)
    with open(path, "rb") as f:
        body = f.read(c.body_size) if c.footer_size else f.read()

    bk = backend()
    attempts = []
    for key in keys:
        iv, ct, ivdesc = resolve_iv(iv_spec, body)
        usable = len(ct) - (len(ct) % BLOCK) if mode in ("cbc", "ecb") else len(ct)
        if usable != len(ct):
            attempts.append((key, None, f"body not a multiple of {BLOCK}; "
                                        f"decrypting first {usable} B"))
        pt = bk.decrypt(key, iv, ct[:usable], mode)
        if not keep_padding and c.original_size is not None and c.size_ok:
            pt = pt[:c.original_size]
        ok, why = plausibility(pt)
        attempts.append((key, pt, why))
        if ok or not require_plausible:
            return pt, {"container": asdict(c), "key": key.hex(), "mode": mode,
                        "iv": ivdesc, "verified": ok, "reason": why,
                        "out_size": len(pt)}
    best = attempts[-1] if attempts else (None, None, "no keys supplied")
    return None, {"container": asdict(c), "verified": False,
                  "reason": best[2], "tried": len(keys)}


# ---------------------------------------------------------------------------
# Key recovery: per-byte-offset candidate sweep
# ---------------------------------------------------------------------------
# A key only turns up in a key-schedule scan (the aeskeyfind/Halderman method)
# if the implementation keeps the expanded schedule contiguous and in FIPS-197
# layout. On the dump this tool was written against, that scan found 38 distinct
# keys and none of them was the file key. The offset sweep assumes nothing
# beyond "the raw key bytes are somewhere in the image", so it strictly
# dominates -- and at ~0.9M candidates/s/core it is cheap enough that the
# schedule scan is not worth running first.

class _AESKEY(ctypes.Structure):
    _fields_ = [("rd_key", ctypes.c_uint * 60), ("rounds", ctypes.c_int)]


_SWEEP = {}


def _sweep_init(dump_path, keylen, oracle):
    lib = _load_libcrypto()
    for sym in ("AES_set_decrypt_key", "AES_decrypt"):
        if not hasattr(lib, sym):
            raise RuntimeError(
                "libcrypto does not export the low-level AES_* functions this "
                "sweep needs. Rebuild against OpenSSL with legacy AES exported, "
                "or use the bundled sweep.c.")
    lib.AES_set_decrypt_key.argtypes = [ctypes.c_char_p, ctypes.c_int,
                                        ctypes.POINTER(_AESKEY)]
    lib.AES_decrypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                                ctypes.POINTER(_AESKEY)]
    f = open(dump_path, "rb")
    mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

    # Fold the CBC chaining XOR into the expected value once, here, instead of
    # once per candidate key. Testing `P == expect` is the same as testing
    # `D(C) == expect XOR C_prev`, so the hot loop becomes a single 16-byte
    # comparison with no arithmetic. That is worth roughly 2x on this sweep.
    prev = oracle["c_prev"] if oracle["mode"] == "cbc" else b"\x00" * BLOCK
    target = allowed0 = allowed = None
    if oracle["kind"] in ("known", "prefix"):
        target = bytes(e ^ q for e, q in zip(oracle["expect"], prev))
    else:
        allowed = [frozenset(c ^ q for c in _PRINTSET) for q in prev]
        allowed0 = allowed[0]

    _SWEEP.update(lib=lib, f=f, mm=mm, view=memoryview(mm), keylen=keylen,
                  bits=keylen * 8, oracle=oracle,
                  target=target, tlen=len(target) if target else 0,
                  t0=target[0] if target else None,
                  allowed=allowed, allowed0=allowed0,
                  kind=oracle["kind"],
                  ks=_AESKEY(), out=ctypes.create_string_buffer(BLOCK))


def _flat_mask(buf: bytes, run: int):
    """Offsets whose next `run` bytes are all identical -- skip those.

    A memory image is mostly zero pages and repeated fill; this removes them in
    one vectorised pass instead of paying an AES key expansion for each.
    Returns None when numpy is unavailable (the sweep then tests every offset).
    """
    try:
        import numpy as np
    except ImportError:
        return None
    a = np.frombuffer(buf, dtype=np.uint8)
    if a.size < run + 2:
        return None
    same = (a[:-1] == a[1:]).astype(np.int32)
    cs = np.concatenate(([0], np.cumsum(same)))
    n = a.size - run
    if n <= 0:
        return None
    # Returned as bytes, not a numpy array: the sweep indexes this mask once
    # per offset, and indexing a numpy bool array from Python costs more than
    # the AES operation it is meant to save.
    return ((cs[run:run + n] - cs[:n]) == run).tobytes()


def _sweep_chunk(task):
    """Test every offset in [start, end) of the dump as a candidate key.

    Everything that can be hoisted out of the loop has been: the expected block
    is pre-XORed with the chaining block (see _sweep_init), the key-expansion
    struct and output buffer are reused, and the first byte is checked before
    the full comparison so most wrong keys cost one integer compare.
    """
    start, end, flat_run = task
    S = _SWEEP
    keylen, bits, lib = S["keylen"], S["bits"], S["lib"]
    ks, out, view = S["ks"], S["out"], S["view"]
    kind, target, tlen, t0 = S["kind"], S["target"], S["tlen"], S["t0"]
    allowed, allowed0 = S["allowed"], S["allowed0"]
    c_cur = S["oracle"]["c_cur"]

    setk, dec = lib.AES_set_decrypt_key, lib.AES_decrypt
    ref = ctypes.byref(ks)
    buf = bytes(view[start:min(end + keylen, len(view))])
    flat = _flat_mask(buf, flat_run) if flat_run else None
    flatlen = len(flat) if flat else 0

    hits, tested = [], 0
    limit = max(0, min(end, len(view) - keylen) - start)
    exact = kind == "known"
    for i in range(limit):
        if i < flatlen and flat[i]:
            continue
        tested += 1
        setk(buf[i:i + keylen], bits, ref)
        dec(c_cur, out, ref)
        d = out.raw
        if exact:
            if d != target:
                continue
        elif kind == "prefix":
            if d[0] != t0 or d[:tlen] != target:
                continue
        else:
            if d[0] not in allowed0:
                continue
            if any(b not in a for b, a in zip(d, allowed)):
                continue
        hits.append((start + i, buf[i:i + keylen].hex()))
    return start, tested, hits


def build_oracle(ct_path, mode="cbc", block_index=1, known_plaintext=None,
                 prefix_hex=None, footer="auto", keyblob=DEFAULT_KEYBLOB,
                 iv_spec="zero"):
    """Pick the ciphertext/plaintext block pair the sweep will test against.

    Defaults to block index 1 for CBC: `P[1] = D(C[1]) XOR C[0]` needs no IV, so
    a key can be confirmed even when the IV is unknown. That is the whole reason
    this works on a family whose IV handling you have not yet reverse-engineered.
    """
    c = parse_container(ct_path, footer=footer, keyblob=keyblob)
    with open(ct_path, "rb") as f:
        body = f.read(c.body_size) if c.footer_size else f.read()
    _, ct, _ = resolve_iv(iv_spec, body)

    if mode == "cbc" and block_index < 1:
        raise SystemExit("[!] CBC block index must be >= 1 so the oracle is "
                         "IV-independent; pass --block-index 1 or higher")
    need = (block_index + 1) * BLOCK
    if len(ct) < need:
        raise SystemExit(f"[!] ciphertext has fewer than {need} bytes")
    c_cur = ct[block_index * BLOCK:(block_index + 1) * BLOCK]
    c_prev = (ct[(block_index - 1) * BLOCK:block_index * BLOCK]
              if mode == "cbc" else b"\x00" * BLOCK)

    if known_plaintext:
        with open(known_plaintext, "rb") as f:
            f.seek(block_index * BLOCK)
            expect = f.read(BLOCK)
        if len(expect) != BLOCK:
            raise SystemExit("[!] known plaintext is too short for that block")
        kind, desc = "known", (f"exact match on plaintext block {block_index} "
                               f"from {os.path.basename(known_plaintext)}")
    elif prefix_hex:
        expect = binascii.unhexlify(prefix_hex.replace(" ", ""))
        if not 1 <= len(expect) <= BLOCK:
            raise SystemExit(f"[!] --expect-hex must be 1..{BLOCK} bytes")
        kind, desc = "prefix", f"plaintext block {block_index} starts with {prefix_hex}"
    else:
        expect = b""
        kind, desc = "printable", (f"all {BLOCK} bytes of plaintext block "
                                   f"{block_index} are printable")
    return {"c_prev": c_prev, "c_cur": c_cur, "expect": expect, "mode": mode,
            "kind": kind, "desc": desc, "block_index": block_index}


def false_positive_rate(oracle) -> float:
    if oracle["kind"] == "known":
        return 2.0 ** -128
    if oracle["kind"] == "prefix":
        return 2.0 ** (-8 * len(oracle["expect"]))
    return (len(_PRINTSET) / 256.0) ** BLOCK


def findkey(dump, oracle, keylen=32, jobs=None, flat_run=8, chunk_mb=64,
            limit_bytes=None, log=print):
    import multiprocessing as mp

    size = os.path.getsize(dump)
    if limit_bytes:
        size = min(size, limit_bytes)
    jobs = jobs or os.cpu_count() or 4
    # Aim for several chunks per worker. A fixed chunk size silently wastes
    # cores on a small image -- a 320 MB scan at 64 MB chunks is 5 tasks, so 27
    # of 32 workers sit idle and the sweep runs at a sixth of its real speed.
    chunk = chunk_mb * 1024 * 1024
    ideal = max(4 * 1024 * 1024, size // (jobs * 4) + 1)
    if chunk > ideal:
        chunk = ideal
    tasks = [(off, min(off + chunk, size), flat_run)
             for off in range(0, size, chunk)]

    log(f"[*] dump        : {dump} ({size/1e9:.2f} GB scanned)")
    log(f"[*] key length  : {keylen} B (AES-{keylen*8})")
    log(f"[*] oracle      : {oracle['desc']}")
    log(f"[*] false-pos   : ~{false_positive_rate(oracle):.1e} per candidate "
        f"-> ~{false_positive_rate(oracle)*size:.2e} expected over the image")
    log(f"[*] workers     : {jobs}, {len(tasks)} chunks of "
        f"{chunk/1024/1024:.0f} MB")
    if oracle["kind"] == "printable":
        log("[!] printable oracle: expect false positives on text-heavy images; "
            "every hit is reported and must be confirmed by decrypting a file")

    t0 = time.time()
    hits, tested, done = [], 0, 0
    with mp.Pool(jobs, initializer=_sweep_init,
                 initargs=(dump, keylen, oracle)) as pool:
        for start, n, h in pool.imap_unordered(_sweep_chunk, tasks):
            tested += n
            done += 1
            hits.extend(h)
            el = time.time() - t0
            frac = done / len(tasks)
            eta = el / frac - el if frac else 0
            log(f"    [{done}/{len(tasks)}] {tested/1e6:.0f}M tested, "
                f"{tested/el/1e6:.2f}M/s, {len(hits)} hit(s), ETA {eta/60:.1f} min",
                end="\r" if log is print else "\n")
            if log is print:
                sys.stdout.flush()
    if log is print:
        print()
    el = time.time() - t0
    log(f"[*] swept {tested/1e6:.0f}M candidates in {el:.1f}s "
        f"({tested/el/1e6:.2f}M/s), skipped "
        f"{(size-tested)/1e6:.0f}M flat/overlap offsets")

    by_key = {}
    for off, k in sorted(hits):
        by_key.setdefault(k, []).append(off)
    return by_key, {"tested": tested, "elapsed_sec": round(el, 1),
                    "scanned_bytes": size, "hits": len(hits),
                    "distinct_keys": len(by_key)}


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def collect_keys(args) -> list[bytes]:
    keys, seen = [], set()

    def add(h, src):
        h = h.strip().replace(" ", "").replace(":", "")
        if not h or h.startswith("#"):
            return
        try:
            raw = binascii.unhexlify(h)
        except binascii.Error as e:
            raise SystemExit(f"[!] bad hex key from {src}: {e}")
        if len(raw) not in (16, 24, 32):
            raise SystemExit(f"[!] key from {src} is {len(raw)} B; "
                             "AES needs 16, 24 or 32")
        if raw not in seen:
            seen.add(raw)
            keys.append(raw)

    for h in args.key or []:
        add(h, "--key")
    for p in args.key_file or []:
        with open(p) as f:
            for line in f:
                add(line, p)
    if not keys:
        raise SystemExit("[!] no key supplied; pass --key <hex> or --key-file, "
                         "or recover one first with the findkey command")
    return keys


def iter_inputs(paths, recursive, ext):
    for p in paths:
        if os.path.isdir(p):
            if not recursive:
                print(f"[!] {p} is a directory; pass --recursive to walk it",
                      file=sys.stderr)
                continue
            for root, _dirs, files in os.walk(p):
                for fn in sorted(files):
                    if not ext or fn.endswith(ext):
                        yield os.path.join(root, fn)
        else:
            yield p


def cmd_inspect(args):
    rows = []
    for p in iter_inputs(args.paths, args.recursive, args.ext):
        c = parse_container(p, footer=args.footer, keyblob=args.key_blob_size,
                            pad_to=args.pad_to)
        rows.append(c)
        print(f"\n{p}")
        print(f"  file size       : {c.file_size:,} B")
        print(f"  footer          : {c.footer_size} B"
              f"{'' if c.footer_size else '  (none recognised)'}")
        print(f"  ciphertext body : {c.body_size:,} B"
              f"{'  (multiple of %d)' % args.pad_to if c.padded_ok else ''}")
        if c.original_size is not None:
            print(f"  original size   : {c.original_size:,} B"
                  f"{'' if c.size_ok else '   <-- INCONSISTENT'}")
            if c.size_ok:
                print(f"  zero padding    : {c.body_size - c.original_size:,} B")
        if c.trailer:
            print(f"  trailer uint32s : {c.trailer}"
                  f"{'  (matches family)' if c.trailer_ok else '  <-- UNEXPECTED'}")
        if c.key_blob_sha256:
            print(f"  wrapped key blob: {c.key_blob_len} B, "
                  f"sha256 {c.key_blob_sha256}")
            print("                    (identical across a run; unwrapping it "
                  "needs the operators' RSA private key)")
        for n in c.notes:
            print(f"  note            : {n}")
        print(f"  verdict         : "
              f"{'recognised container' if c.plausible else 'NOT a recognised container'}")
    blobs = {c.key_blob_sha256 for c in rows if c.key_blob_sha256}
    if len(rows) > 1:
        print(f"\n{len(rows)} file(s); {len(blobs)} distinct wrapped-key blob(s)")
        if len(blobs) == 1:
            print("  -> one wrapped key for the whole set, consistent with a "
                 "single session key per run: one recovered key should decrypt "
                 "all of them")
        elif len(blobs) > 1:
            print("  -> multiple wrapped keys: this set may use a key per file "
                  "or span several runs; supply every key you have and the "
                  "decrypt command will match them per file")
    return 0


def cmd_decrypt(args):
    keys = collect_keys(args)
    print(f"[*] backend: {backend().name}; {len(keys)} key(s); "
          f"AES-{len(keys[0])*8}-{args.mode.upper()}")
    if args.outdir:
        os.makedirs(args.outdir, exist_ok=True)

    ok = fail = 0
    results = []
    for p in iter_inputs(args.paths, args.recursive, args.ext):
        base = os.path.basename(p)
        if args.ext and base.endswith(args.ext):
            base = base[:-len(args.ext)]
        elif base.endswith(".RS"):
            base = base[:-3]
        else:
            base = base + ".decrypted"

        if args.outdir:
            out = os.path.join(args.outdir, base)
        elif args.in_place_dir:
            out = os.path.join(os.path.dirname(os.path.abspath(p)), base)
        else:
            print("[!] no --outdir given. Refusing to write next to the "
                  "encrypted originals unless you pass --in-place-dir.",
                  file=sys.stderr)
            return 2
        if os.path.abspath(out) == os.path.abspath(p):
            print(f"[!] output would overwrite the input {p}; skipped",
                  file=sys.stderr)
            fail += 1
            continue
        if os.path.exists(out) and not args.force:
            print(f"[=] {base}: exists, skipped (--force to overwrite)")
            continue

        try:
            pt, info = decrypt_file(
                p, keys, mode=args.mode, iv_spec=args.iv, footer=args.footer,
                keyblob=args.key_blob_size, pad_to=args.pad_to,
                size_override=args.size, keep_padding=args.keep_padding,
                require_plausible=not args.no_verify)
        except Exception as e:                           # noqa: BLE001
            print(f"[!] {base}: {type(e).__name__}: {e}", file=sys.stderr)
            fail += 1
            continue

        if pt is None:
            print(f"[!] {base}: no key produced plausible plaintext "
                  f"({info['reason']})")
            fail += 1
            results.append({"input": p, "ok": False, **info})
            continue

        tmp = out + ".part"
        with open(tmp, "wb") as f:
            f.write(pt)
        os.replace(tmp, out)
        ok += 1
        print(f"[+] {base}: {len(pt):,} B  [{info['reason']}]"
              f"{'' if len(keys) == 1 else '  key ' + info['key'][:16] + '…'}")
        results.append({"input": p, "output": out, "ok": True,
                        "sha256": hashlib.sha256(pt).hexdigest(), **info})

    print(f"\n[*] {ok} decrypted, {fail} failed")
    if args.json:
        with open(args.json, "w") as f:
            json.dump(results, f, indent=1)
        print(f"[*] wrote {args.json}")
    return 0 if fail == 0 else 1


def cmd_findkey(args):
    oracle = build_oracle(args.ciphertext, mode=args.mode,
                          block_index=args.block_index,
                          known_plaintext=args.known_plaintext,
                          prefix_hex=args.expect_hex, footer=args.footer,
                          keyblob=args.key_blob_size, iv_spec=args.iv)
    by_key, stats = findkey(args.dump, oracle, keylen=args.key_length,
                            jobs=args.jobs, flat_run=args.flat_run,
                            chunk_mb=args.chunk_mb,
                            limit_bytes=args.limit_mb * 1024 * 1024
                            if args.limit_mb else None)
    print()
    if not by_key:
        print("[-] no candidate key matched.")
        print("    The key may not be resident, may be stored split or "
              "obfuscated, or the cipher/mode/key-length assumption is wrong.")
        print("    Try: --key-length 16, --mode ecb, a different "
              "--block-index, or a dump taken earlier in the run.")
        return 1
    print(f"[+] {len(by_key)} distinct key(s) from {stats['hits']} hit(s):")
    for k, offs in by_key.items():
        shown = ", ".join(f"0x{o:x}" for o in offs[:8])
        more = "" if len(offs) <= 8 else f" (+{len(offs)-8} more)"
        print(f"    {k}")
        print(f"      at {len(offs)} offset(s): {shown}{more}")
    if args.out:
        with open(args.out, "w") as f:
            json.dump({"keys": {k: v for k, v in by_key.items()},
                       "oracle": oracle["desc"], "stats": stats}, f, indent=1)
        print(f"[*] wrote {args.out}")
    print("\nNext: confirm by decrypting a file you can validate --")
    print(f"  {os.path.basename(sys.argv[0])} decrypt -k {next(iter(by_key))} "
          f"-o out/ {args.ciphertext}")
    return 0


def cmd_selftest(args):
    """Build containers with known keys and verify both paths end to end."""
    import tempfile
    bk = backend()
    print(f"[*] backend: {bk.name}")
    failures = []

    def check(name, cond, detail=""):
        print(f"  {'PASS' if cond else 'FAIL'}  {name}"
              f"{'  ' + detail if detail else ''}")
        if not cond:
            failures.append(name)

    with tempfile.TemporaryDirectory() as td:
        # A plaintext with a recognisable magic and real structure.
        plain = (b'{"run":"selftest","note":"' + b"A" * 300 + b'",'
                 + json.dumps({"k": list(range(400))}).encode() + b"}")
        for keylen in (16, 24, 32):
            key = bytes((i * 7 + keylen) % 256 for i in range(keylen))
            padded = plain + b"\x00" * ((-len(plain)) % DEFAULT_PAD_TO)
            ct = _encrypt(bk, key, b"\x00" * BLOCK, padded, "cbc")
            blob = bytes((i * 3) % 256 for i in range(DEFAULT_KEYBLOB))
            footer = blob + struct.pack("<Q", len(plain)) + struct.pack(
                "<4I", *TRAILER_QUAD)
            p = os.path.join(td, f"sample_{keylen}.json.RS")
            with open(p, "wb") as f:
                f.write(ct + footer)

            c = parse_container(p)
            check(f"AES-{keylen*8} container parsed", c.plausible,
                  f"body {c.body_size}, size {c.original_size}")
            pt, info = decrypt_file(p, [key])
            check(f"AES-{keylen*8} decrypt round-trip", pt == plain,
                  info.get("reason", ""))

            wrong = bytes((b + 1) % 256 for b in key)
            pt2, info2 = decrypt_file(p, [wrong])
            check(f"AES-{keylen*8} wrong key rejected", pt2 is None)

            pt3, _ = decrypt_file(p, [wrong, key])
            check(f"AES-{keylen*8} right key picked from a list", pt3 == plain)

        # ECB, and a container with no footer at all.
        key = b"\x11" * 32
        padded = plain + b"\x00" * ((-len(plain)) % BLOCK)
        p = os.path.join(td, "raw_ecb.bin")
        with open(p, "wb") as f:
            f.write(_encrypt(bk, key, b"\x00" * BLOCK, padded, "ecb"))
        pt, _ = decrypt_file(p, [key], mode="ecb", footer="none")
        check("ECB, footerless", pt.startswith(plain))

        # A non-zero IV, supplied as hex.
        iv = bytes(range(16))
        p = os.path.join(td, "raw_iv.bin")
        with open(p, "wb") as f:
            f.write(_encrypt(bk, key, iv, padded, "cbc"))
        pt, _ = decrypt_file(p, [key], footer="none", iv_spec=iv.hex())
        check("CBC with supplied IV", pt.startswith(plain))

        # findkey: plant a key in a synthetic image and recover it.
        try:
            key = bytes((i * 11 + 5) % 256 for i in range(32))
            padded = plain + b"\x00" * ((-len(plain)) % DEFAULT_PAD_TO)
            ct = _encrypt(bk, key, b"\x00" * BLOCK, padded, "cbc")
            ctp = os.path.join(td, "target.json.RS")
            blob = b"\x00" * DEFAULT_KEYBLOB
            with open(ctp, "wb") as f:
                f.write(ct + blob + struct.pack("<Q", len(plain))
                        + struct.pack("<4I", *TRAILER_QUAD))
            plainp = os.path.join(td, "target.json")
            with open(plainp, "wb") as f:
                f.write(plain)

            dump = os.path.join(td, "fake.dmp")
            with open(dump, "wb") as f:
                f.write(b"\x00" * 300_000)              # zero pages
                f.write(os.urandom(200_000))
                f.write(b"\xcc" * 100_000)
                f.write(key)                            # the needle
                f.write(os.urandom(200_000))
            planted = 600_000

            for kind, kw in (("known plaintext", {"known_plaintext": plainp}),
                             ("printable", {})):
                orc = build_oracle(ctp, **kw)
                by_key, _st = findkey(dump, orc, jobs=2, chunk_mb=1,
                                      log=lambda *a, **k: None)
                found = key.hex() in by_key
                at = by_key.get(key.hex(), [])
                check(f"findkey recovers a planted key ({kind})", found,
                      f"offset 0x{at[0]:x}" if at else "")
                if found and at:
                    check(f"findkey offset is exact ({kind})",
                          at[0] == planted, f"expected 0x{planted:x}")
        except RuntimeError as e:
            print(f"  SKIP  findkey: {e}")

    print()
    if failures:
        print(f"[!] {len(failures)} check(s) failed: {', '.join(failures)}")
        return 1
    print("[+] all checks passed")
    return 0


def _encrypt(bk, key, iv, data, mode):
    """Encrypt, for building self-test fixtures only."""
    try:
        from cryptography.hazmat.primitives.ciphers import (
            Cipher, algorithms, modes)
        m = modes.CBC(iv) if mode == "cbc" else modes.ECB()
        e = Cipher(algorithms.AES(key), m).encryptor()
        return e.update(data) + e.finalize()
    except ImportError:
        pass
    from Crypto.Cipher import AES
    c = (AES.new(key, AES.MODE_CBC, iv) if mode == "cbc"
         else AES.new(key, AES.MODE_ECB))
    return c.encrypt(data)


# ---------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        prog="medusa_decrypt.py",
        description="Decrypt MedusaLocker-family files with a symmetric key, "
                    "and recover that key from a memory image.",
        epilog="The RSA-wrapped key blob in each file cannot be unwrapped "
               "without the operators' private key. This tool needs the "
               "symmetric key -- supply it, or recover it from memory.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--footer", default="auto",
                        help="footer size in bytes, 'auto' (default) or 'none'")
        sp.add_argument("--key-blob-size", type=int, default=DEFAULT_KEYBLOB,
                        help=f"wrapped-key blob length (default {DEFAULT_KEYBLOB})")
        sp.add_argument("--pad-to", type=int, default=DEFAULT_PAD_TO,
                        help=f"plaintext padding granularity (default {DEFAULT_PAD_TO})")

    i = sub.add_parser("inspect", help="parse the container and report structure")
    i.add_argument("paths", nargs="+")
    i.add_argument("--recursive", action="store_true")
    i.add_argument("--ext", default=None, help="only files with this suffix")
    common(i)
    i.set_defaults(func=cmd_inspect)

    d = sub.add_parser("decrypt", help="decrypt files with a known key")
    d.add_argument("paths", nargs="+")
    d.add_argument("-k", "--key", action="append", metavar="HEX",
                   help="symmetric key in hex; repeat to try several")
    d.add_argument("--key-file", action="append", metavar="FILE",
                   help="file of hex keys, one per line ('#' comments ok)")
    d.add_argument("-o", "--outdir", help="write plaintext here")
    d.add_argument("--in-place-dir", action="store_true",
                   help="write beside the encrypted originals instead")
    d.add_argument("--mode", default="cbc",
                   choices=["cbc", "ecb", "ctr", "cfb", "ofb"])
    d.add_argument("--iv", default="zero",
                   help="'zero' (default, as observed), 'header:N' to take the "
                        "IV from the first N body bytes, or 32 hex chars")
    d.add_argument("--size", type=int, default=None,
                   help="override the original-size field")
    d.add_argument("--keep-padding", action="store_true",
                   help="do not truncate to the original size")
    d.add_argument("--no-verify", action="store_true",
                   help="write the output even if it does not look like "
                        "plaintext (use with --key when you are certain)")
    d.add_argument("--force", action="store_true", help="overwrite outputs")
    d.add_argument("--recursive", action="store_true")
    d.add_argument("--ext", default=".RS")
    d.add_argument("--json", help="write a per-file result manifest here")
    common(d)
    d.set_defaults(func=cmd_decrypt)

    f = sub.add_parser("findkey",
                       help="sweep a memory image for the symmetric key")
    f.add_argument("--dump", required=True, help="memory image (raw/ELF/dd)")
    f.add_argument("--ciphertext", required=True,
                   help="an encrypted file from the same run")
    f.add_argument("--known-plaintext",
                   help="the original of that file, if you have it -- gives an "
                        "exact oracle with no false positives")
    f.add_argument("--expect-hex",
                   help="expected plaintext bytes at the oracle block, hex")
    f.add_argument("--block-index", type=int, default=1,
                   help="plaintext block to test; >=1 keeps CBC IV-independent "
                        "(default 1)")
    f.add_argument("--key-length", type=int, default=32, choices=[16, 24, 32])
    f.add_argument("--mode", default="cbc", choices=["cbc", "ecb"])
    f.add_argument("--iv", default="zero", help="see decrypt --iv")
    f.add_argument("--jobs", type=int, default=None,
                   help="worker processes (default: all cores)")
    f.add_argument("--flat-run", type=int, default=8,
                   help="skip offsets whose next N bytes are identical, which "
                        "removes zero/fill pages (0 disables; default 8)")
    f.add_argument("--chunk-mb", type=int, default=64)
    f.add_argument("--limit-mb", type=int, default=None,
                   help="only scan the first N MB (for a timing trial)")
    f.add_argument("--out", help="write recovered keys to this JSON file")
    common(f)
    f.set_defaults(func=cmd_findkey)

    s = sub.add_parser("selftest", help="verify this tool against known data")
    s.set_defaults(func=cmd_selftest)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
