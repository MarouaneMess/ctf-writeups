# Crazy Encryptor — AlphaCTF 2026

**Category:** Reverse Engineering  
**Points:** 500  
**Author:** —  
**Flag:** `Alphactf{simple_and_sweet}`

> The “crazy” encryptor was just AES with a key sitting in the binary.

## 1. First look

Running the program with a known input produced a block-aligned output. The
output length grew in 16-byte chunks and identical input blocks produced
identical output blocks — the classic signature of ECB mode.

## 2. Identifying AES

The binary contained the usual AES constants (S-box, Rcon, mix-columns
tables) and processed data in 16-byte blocks. There was no custom round
structure; it was a straightforward AES-128-ECB implementation.

The key was embedded as a 16-byte string:

```text
Sup3rS3cretK3y!!
```

## 3. Decrypting

```python
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from pathlib import Path

key = b"Sup3rS3cretK3y!!"
ct = Path("encrypted.bin").read_bytes()
pt = AES.new(key, AES.MODE_ECB).decrypt(ct)
try:
    pt = unpad(pt, 16)
except ValueError:
    pass
print(pt)
```

```text
Alphactf{simple_and_sweet}
```

## 4. Takeaway

“Crazy Encryptor” is the kind of name that makes you expect a custom cipher.
The giveaway was the block size and the AES tables. Once you identify a
standard primitive, the only remaining task is finding the key — and a static
key in the binary is the easiest possible case.

ECB also leaks structure: equal plaintext blocks produce equal ciphertext
blocks. That is worth checking before you spend time on the algorithm.
