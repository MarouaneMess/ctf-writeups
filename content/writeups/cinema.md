# cinema — AlphaCTF 2026

**Category:** Cryptography  
**Points:** 396  
**Author:** b4k1r0u  
**Flag:** `Alphactf{4s_M4ch14v3ll1_s41d_Th3_3nd_just1f13s_th3_m34ns}`

> A weak password, two bitmap files, and a keystream reused twice.

`cinema` came as a small set of BMP files and an IV. The first phase was a
password-protected AES-CBC image; the second phase reused an AES-CTR keystream
between two bitmaps.

---

## 1. Files

```text
phase1/raouf_cbc.bmp
phase1/raouf_iv.txt
phase2/raouf_enc.bmp
phase2/p2_flag_enc.bmp
```

## 2. Phase 1 — weak password

The password derivation was effectively:

```text
password: raouf07
AES key:  72616f75663037000000000000000000
IV:       0978923e613a8304c6c39bef4e2dd373
```

The key is just the ASCII password (`raouf07`) padded with NUL bytes to 16
bytes. The password is in `rockyou.txt`, which is how it was recovered.

BMP files start with a 54-byte header. The pixel data after that header was
encrypted with AES-CBC:

```python
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from pathlib import Path

key = bytes.fromhex("72616f75663037000000000000000000")
iv  = bytes.fromhex("0978923e613a8304c6c39bef4e2dd373")

raw = Path("phase1/raouf_cbc.bmp").read_bytes()
plain_pixels = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(raw[54:]), 16)
```

The decrypted pixels revealed the first part of the story and the setup for
phase 2.

## 3. Phase 2 — CTR keystream reuse

`raouf_enc.bmp` and `p2_flag_enc.bmp` were encrypted with the same AES-CTR
keystream. Given a known plaintext `P1` aligned with the first ciphertext:

```text
C1 = P1 xor K
C2 = P2 xor K
P2 = C1 xor C2 xor P1
```

```python
recovered_p2 = bytes(a ^ b ^ c for a, b, c in zip(cipher1, cipher2, known_plain1))
```

No AES key was needed for this step. The known bitmap header and the recovered
phase-1 image supplied enough known plaintext.

## 4. Flag

```text
Alphactf{4s_M4ch14v3ll1_s41d_Th3_3nd_just1f13s_th3_m34ns}
```

## 5. Takeaway

Two independent mistakes:

- a password-derived key with no KDF (ASCII password + NUL padding, and the
  password was in RockYou);
- CTR encryption with a reused nonce/keystream.

Either one is fatal on its own. Together they made the challenge a two-step
exercise in known-plaintext recovery.
