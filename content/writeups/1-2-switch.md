# 1-2-Switch — AlphaCTF 2026

**Category:** Cryptography  
**Points:** 362  
**Author:** koyphshi  
**Flag:** `Alphactf{heeeeh_~~__~~__}`

> A pile of elliptic curves, a pile of point counts, and one AES key.

This challenge was not about attacking ECDLP. The curves were **singular**, and
the point counts could be computed directly by factoring the cubic. Those counts
were then joined into a string and hashed to derive the AES key.

---

## 1. The curves are singular

Each handout curve has the form

```text
y² = f(x)
```

where `f` is a cubic over a prime field. A curve is singular when `f` and its
derivative share a root, i.e. when

```text
g(x) = gcd(f(x), f'(x))
```

has positive degree.

For these instances the factorisation was especially nice:

```text
f(x) = g(x)² · h(x)
```

with `h` linear. That lets us count the affine points without doing anything
expensive: the curve is a singular cubic, and the number of solutions is
controlled by the quadratic character of `h` at the roots of `g`.

## 2. Counting the points

For a prime `p`, the count used in the solve was:

```text
N = p − Σ_{r : g(r)=0} χ(h(r))

χ(a) =  1   if a is a non-zero square
        0   if a = 0
       −1   otherwise
```

The equivalent code variant was `2*is_square(h(r))-1` when `h(r) != 0`.

In SageMath:

```python
p = ...
R.<x> = GF(p)[]
f = ...
g = gcd(f, f.derivative())
h = f // (g**2)

N = p
for r, _ in g.roots():
    a = h(r)
    if a == 0:
        chi = 0
    else:
        chi = 1 if a.is_square() else -1
    N -= chi

print(N)
```

Doing this for all 16 curves gave:

```text
[p-2, p+6, p, p-4, p+2, p+6, p, p,
 p+2, p, p+10, p+4, p+4, p-4, p-4, p-8]
```

## 3. From counts to the AES key

The 16 counts were concatenated with commas, encoded, and hashed with SHA-256.
The resulting key was:

```text
48b1cd290dd9ce282d71aa55aef161f0dd06420dec0db9ab07dd5afe9a79c42b
```

The ciphertext was AES-ECB. Decrypting with that key and removing PKCS#7
padding gave the flag:

```python
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from pathlib import Path

key = bytes.fromhex(
    "48b1cd290dd9ce282d71aa55aef161f0dd06420dec0db9ab07dd5afe9a79c42b"
)
ciphertext = Path("ciphertext.bin").read_bytes()
plaintext = unpad(AES.new(key, AES.MODE_ECB).decrypt(ciphertext), 16)
print(plaintext.decode())
```

```text
Alphactf{heeeeh_~~__~~__}
```

## 4. Takeaway

The “elliptic curve” label was a distraction. Once the discriminant vanishes,
the curve is no longer an elliptic curve, and point counting becomes a
quadratic-character exercise. Always check whether the curve is singular before
reaching for a generic point-counting routine.
