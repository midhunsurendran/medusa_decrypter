# medusa_decrypt

Recover plaintext from MedusaLocker-family encrypted files, and recover the
symmetric key those files were encrypted with from a memory image.

Written for, and validated against, run `20261121-111812` of sample
`19440d2263f4705c…` — the `.RS` variant. See
`19440d22_recovered/MedusaLocker_19440d22_full_report.md` §5 for the full
analysis this tool operationalises.

```
tools/medusa_decrypt/
├── medusa_decrypt.py   the tool (single file, no packaging)
└── README.md           this file
```

---

## 1. What it does, and what it cannot do

MedusaLocker is a hybrid scheme. Files are encrypted with AES; the AES session
key is wrapped with the **operators' RSA public key** and the wrapped blob is
appended to every encrypted file.

| | |
|---|---|
| **Can** parse the container and report its structure | `inspect` |
| **Can** decrypt files, given the symmetric key | `decrypt` |
| **Can** recover that symmetric key from a RAM image | `findkey` |
| **Cannot** unwrap the RSA blob | needs the operators' private key. Nothing here attempts it |

So the tool is useful in exactly one situation: **the key was still resident in
memory, and you captured that memory.** No memory image, no key, no decryption.
If you have only encrypted files and the ransom note, this tool can tell you
what you are looking at and nothing more.

### Why it worked on this build

Two weaknesses, both documented in §5.3 of the report:

1. **One AES-256 session key for the entire run**, not one per file. Public
   reporting on the family generally describes a fresh key per file; this build
   does not do that. One recovered key decrypted all 65 files.
2. **A fixed all-zero IV.** Identical plaintexts therefore produce identical
   ciphertexts, visible in the evidence as colliding SHA256s.

Neither is guaranteed in other variants. `inspect` across a file set will tell
you which case you are in: one distinct wrapped-key blob means one session key.

---

## 2. Requirements

* Python 3.9+ (developed on 3.14).
* For decryption, any **one** of: `cryptography`, `pycryptodome`, or a loadable
  `libcrypto`. The tool picks whichever it finds, in that order, and prints
  which one it used. Nothing to install on a typical box.
* For `findkey`: `libcrypto` must export the low-level `AES_set_decrypt_key`
  and `AES_decrypt`. Present in OpenSSL 1.1 and 3.x (deprecated in 3.x but
  still exported). `numpy` is optional and speeds up the zero-page prefilter.
* No network access, no API keys, no writes outside the output directory you
  name.

Verify the installation before trusting it on evidence:

```bash
python3 tools/medusa_decrypt/medusa_decrypt.py selftest
```

18 checks: round-trip at AES-128/192/256, wrong-key rejection, right-key-picked-
from-a-list, ECB, footerless input, non-zero IV, and a planted key recovered
from a synthetic dump at the exact expected offset.

---

## 3. How to run it

### 3.1 Identify what you have

```bash
python3 tools/medusa_decrypt/medusa_decrypt.py inspect /path/to/file.RS
```

```
  file size       : 2,744,856 B
  footer          : 536 B
  ciphertext body : 2,744,320 B  (multiple of 8192)
  original size   : 2,742,971 B
  zero padding    : 1,349 B
  trailer uint32s : (3, 44, 512, 1)  (matches family)
  wrapped key blob: 512 B, sha256 a2e769dc55e2f983…
  verdict         : recognised container
```

Point it at many files (`--recursive --ext .RS`) and it also reports how many
**distinct wrapped-key blobs** the set holds — which is how you tell a
one-key-per-run build from a one-key-per-file build before you waste a sweep.

### 3.2 Decrypt, with a key you already have

```bash
# one file
python3 tools/medusa_decrypt/medusa_decrypt.py decrypt \
    -k 0e44b631a93a1f07ddb63432ee5800e21ba9bdc77271cc355cee2bb2d7b53f9b \
    -o recovered/ /path/to/file.RS

# a whole tree, with a per-file manifest
python3 tools/medusa_decrypt/medusa_decrypt.py decrypt \
    -k <64-hex> -o recovered/ --recursive --ext .RS \
    --json recovered/manifest.json /path/to/encrypted/
```

Several keys at once, for a build that really does use a key per file — the tool
tries each and reports which one produced plausible plaintext:

```bash
python3 tools/medusa_decrypt/medusa_decrypt.py decrypt \
    -k <key1> -k <key2> --key-file more_keys.txt -o recovered/ --recursive /path/
```

Useful flags:

| Flag | Why |
|---|---|
| `--mode cbc\|ecb\|ctr\|cfb\|ofb` | CBC is what this family uses; the rest are there for variants |
| `--iv zero` (default) | the all-zero IV this build uses |
| `--iv header:16` | variant that stores a per-file IV at the head of the body |
| `--iv <32 hex>` | a specific IV you recovered |
| `--footer auto\|536\|none` | `auto` only accepts the 536-byte layout when the trailer quad *and* size field check out; otherwise treats the whole file as ciphertext rather than guessing |
| `--size N` | override the original-size field when it is damaged |
| `--keep-padding` | keep the zero padding instead of truncating |
| `--no-verify` | write the output even if it does not look like plaintext (see §5) |
| `--force` | overwrite existing outputs |

**Inputs are never modified or deleted.** Without `-o`, the tool refuses to
write next to the encrypted originals unless you pass `--in-place-dir`.

### 3.3 Recover the key from a memory image

Strongest form — you have the original of one encrypted file (from a backup, a
duplicate elsewhere, or a file the lab itself wrote):

```bash
python3 tools/medusa_decrypt/medusa_decrypt.py findkey \
    --dump /var/lib/dynsys/memory/20261121-111812.elf \
    --ciphertext /var/lib/dynsys/work/20261121-111812/result_20261121-111812.json.RS \
    --known-plaintext 19440d22_recovered/result_20261121-111812.json \
    --out keys.json
```

No known plaintext, but the file is text/JSON/XML:

```bash
# omit --known-plaintext and --expect-hex: the printable oracle is the
# default fallback, and the tool says so before it starts
python3 tools/medusa_decrypt/medusa_decrypt.py findkey \
    --dump mem.elf --ciphertext notes.json.RS
```

You know a plaintext prefix at a block boundary (e.g. a PDF or ZIP header):

```bash
    --expect-hex 255044462d312e        # "%PDF-1."
```

| Flag | Why |
|---|---|
| `--key-length 16\|24\|32` | AES-128/192/256; default 32 |
| `--block-index N` | which plaintext block the oracle tests; default 1 (see §4.2) |
| `--limit-mb N` | scan only the first N MB — use this for a timing trial first |
| `--jobs N` | worker processes; default every core |
| `--flat-run N` | skip offsets whose next N bytes are identical (zero pages); 0 disables |
| `--chunk-mb N` | upper bound on chunk size; the tool shrinks it to keep every worker fed |

Every hit is printed with its offset(s) and written to `--out` as JSON. Then
confirm it the only way that counts — decrypt a file you can validate.

---

## 4. How it works

### 4.1 The container

Observed layout of the `.RS` variant:

```
[ body    ] ciphertext; plaintext zero-padded up to a multiple of 8192
[ 512 B   ] RSA-wrapped session key — identical in every file of a run, and
            published verbatim as the hex "personal ID" in the ransom note
[ 8 B     ] uint64 original file size (little-endian)
[ 16 B    ] uint32 × 4 = 3, 44, 512, 1   (the 512 is the key-blob length)
                                          total footer = 536 bytes
```

Decryption is therefore: AES over `file[:-536]`, then truncate to the uint64.

The footer is parsed **defensively**, because other variants of this family are
reported with different trailer sizes. `--footer auto` validates the trailer quad
and checks the size field falls inside the body before trusting either; if
anything fails it reports the container as unrecognised and treats the whole
file as ciphertext with no truncation. Guessing a footer length silently
truncates real plaintext, which is worse than refusing.

### 4.2 The key sweep

Treat **every byte offset** in the memory image as a candidate 32-byte key and
test it against a known ciphertext block.

The property that makes this cheap is not specific to this family — it holds for
any CBC implementation:

```
P[i] = D(C[i]) XOR C[i-1]          for i >= 1
```

Plaintext block 1 onward is **IV-independent**. So a candidate key is confirmed
or rejected with a *single block decrypt* and **no knowledge of the IV at all** —
which is why this works before you have reverse-engineered the variant's IV
handling. That is what `--block-index` selects, and why it must be ≥ 1 for CBC.

Optimisations that matter, in order of effect:

* **The expected value is pre-XORed with the chaining block once**, at worker
  start. Testing `P == expect` is the same as testing `D(C) == expect XOR C_prev`,
  so the hot loop is a single 16-byte comparison with no arithmetic. Worth ~2×.
* **Chunks are sized to the worker count**, not fixed. A fixed 64 MB chunk over a
  320 MB scan is 5 tasks, leaving 27 of 32 cores idle — that cost 4× before it
  was fixed.
* **Zero and fill pages are skipped** in one vectorised numpy pass (any offset
  whose next 8 bytes are identical), returned as `bytes` rather than a numpy
  array because indexing numpy from Python costs more than the AES call it saves.
* The key schedule struct and output buffer are reused; the first byte is
  compared before the full block.

#### Why not a key-schedule scan?

The aeskeyfind/Halderman method only finds a key if the implementation keeps the
expanded schedule contiguous and in FIPS-197 layout. On this dump it found 54
AES-256 and 14 AES-128 valid schedules — **38 distinct keys, none of them the
file key** (they are Windows' own AES: TLS, BitLocker, Credential Guard). The
ransomware's key was resident the whole time, just not as a standard-layout
schedule. The offset sweep assumes nothing beyond "the raw key bytes are
somewhere in the image", so it strictly dominates, and it is cheap enough that
the schedule scan is not worth running first.

### 4.3 False positives

Reported per candidate, and per image, before the sweep starts:

| Oracle | Per candidate | Over a 4.36 GB image |
|---|---|---|
| `--known-plaintext` (exact 16-byte match) | 2⁻¹²⁸ ≈ 3e-39 | ~1e-30 — effectively zero |
| `--expect-hex` (n bytes) | 2⁻⁸ⁿ | 8 bytes → ~1e-10 |
| printable (default fallback) | (98/256)¹⁶ ≈ 1e-11 | ~0.05 |

Use known plaintext when you have it. With the printable oracle, expect
occasional hits on text-heavy images — the tool prints every one and tells you
to confirm by decrypting.

---

## 5. How it decides a decryption worked

After decrypting, the output is classified by, in order: **magic bytes** (23
formats), a **JSON-ish opening byte**, **printable ratio** ≥ 90%, then
**normalised entropy**.

The entropy test compares measured entropy against *the most a buffer that
length could carry* (`log2(min(n, 256))`), not a fixed threshold. Wrong-key
output is indistinguishable from random and sits at 95–100% of that ceiling
whatever its length; real structured data sits far below. Short buffers get a
stricter bar (0.60 of ceiling, versus 0.80 at ≥ 512 bytes) because the estimate
is noisier there.

Two bugs in this exact function were caught by testing against real evidence,
and both are worth knowing about because they bracket the problem:

1. **A wrong key was accepted.** A fixed threshold judged 76 bytes of garbage at
   6.04 bits/byte to be "structured" — but 76 bytes *cannot exceed* 6.25
   bits/byte, so every short file passed. This failed in the dangerous direction.
2. **Then five correct decryptions were rejected.** Over-correcting, the tool
   refused to judge anything under 512 bytes, which threw out five genuine files
   including two 22-byte empty ZIPs sitting at 24% of ceiling.

On this evidence the two populations separate cleanly — 0.22–0.42 of ceiling for
real plaintext, 0.95–0.98 for wrong-key output — so the current bar has room on
both sides. **It is still a heuristic.** Treat the verdict as a strong hint, not
proof: a correctly-decrypted file that is itself compressed or encrypted and has
no magic bytes will be rejected, and that is what `--no-verify` is for. For
anything that matters, confirm with a hash or by opening the file.

---

## 6. Validation

Against the real evidence, not only the self-test fixtures:

| Test | Result |
|---|---|
| `selftest` | **18/18 pass** |
| Decrypt `result_20261121-111812.json.RS` with the recovered key | **byte-identical** to the plaintext recovered in Nov 2026 (same SHA256) |
| Bulk decrypt all **29** `.RS` files of run 20261121-111812 | **29 decrypted, 0 failed** |
| Same key against **4** `.RS` files from run 20261125-054409 (a different session key) | **0 decrypted, 4 rejected** |
| `findkey` over the first 320 MB of the 4.36 GB dump | recovered `0e44b631…` at **0x12cddcbc** and **0x12cddce0** — the offsets §5.4 of the report documents in that range |

### Measured performance

* Sweep rate **7.9 M candidates/s** across 32 cores (260 M candidates in 33 s).
* Full 4.36 GB image therefore projects to **~9 minutes**. *Projected, not
  measured end to end* — only the 320 MB slice has been run.
* The C implementation alongside the evidence (`19440d22_recovered/sweep.c`) does
  the full image in 2m17s. This tool is ~4× slower; the tradeoff is that it runs
  anywhere Python does, with no compiler.

### Not yet exercised on real samples

Honest limits, so nobody over-reads the table above:

* **One variant, one run, one key.** The generic paths — AES-128/192, ECB/CTR/
  CFB/OFB, non-zero IVs, alternate footer sizes — are covered only by synthetic
  fixtures in `selftest`. They are correct AES, but no real sample of another
  variant has been through them.
* **The full-image sweep has not been run end to end**, only the 320 MB slice.
* **No static-analysis pass** — no linter was available on this host.

---

## 7. Troubleshooting

**`findkey` reports no candidate key.** The key may not be resident (dump taken
too late), may be stored split or obfuscated, or the cipher assumption is wrong.
Try `--key-length 16`, `--mode ecb`, a different `--block-index`, or a dump
taken earlier in the run. Confirm the sweep itself works first with `selftest`,
which plants a key and recovers it.

**`libcrypto does not export the low-level AES_* functions`.** `findkey` needs
`AES_set_decrypt_key`/`AES_decrypt`, which are deprecated in OpenSSL 3 and may
eventually be removed. Use `19440d22_recovered/sweep.c` instead. Decryption is
unaffected — it uses EVP or a Python crypto package.

**`no usable AES backend`.** Install `cryptography` or `pycryptodome`, or make a
`libcrypto` loadable.

**Decryption reports "looks like ciphertext" for every file.** Wrong key, wrong
mode, or wrong IV. Check `inspect` first: if the trailer quad does not match,
the footer layout differs and `--footer` needs setting, or the body offset is
wrong and every block after the first will be garbage.

**A file you know decrypted correctly is rejected.** §5 — pass `--no-verify`.

---

## 8. Handling note

Decrypted output from a ransomware run is evidence, and in this repository the
recovered trees are gitignored for that reason (`/*_recovered/`). Write output
somewhere deliberate, keep it off shared storage, and do not let a decrypted
tree become the copy of record without hashing it first.

The tool itself is inert: it reads files and writes plaintext. It does not
execute samples, reach the network, or modify its inputs.
