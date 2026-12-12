# La Casa de Cifrado — AlphaCTF 2026

**Category:** Cryptography  
**Points:** 415  
**Author:** b4k1r0u  
**Flag:** `Alphactf{Th3_m0st_1mp0rt4nt_m0m3nts_4r3_wh3n_y0u_r34l1z3_th3r3_1s_n0_turn1ng_b4ck_y0u_h4v3_cr0ss3d_th3_1in3_4nd_th3r3_1s_n0_r3turn}`

> Four missions, four classic crypto mistakes, one flag assembled from the
> fragments.

“La Casa de Cifrado” was a chain of four small crypto tasks. Each mission used a
different textbook weakness, and the recovered fragments were concatenated in
mission order.

---

## Mission Berlin — RSA common modulus

Two RSA ciphertexts used the same modulus `n` and different public exponents
`e1`, `e2` that were coprime. Bézout gives integers `a`, `b` such that

```text
a·e1 + b·e2 = 1
```

so the plaintext is:

```text
m = c1^a · c2^b mod n
```

Negative exponents are handled with modular inverses:

```python
from Crypto.Util.number import long_to_bytes
from sympy import gcdex

n, e1, e2, c1, c2 = ...

def modpow_signed(c, k, n):
    if k >= 0:
        return pow(c, k, n)
    return pow(pow(c, -1, n), -k, n)

a, b, g = map(int, gcdex(e1, e2))
assert g == 1
m = modpow_signed(c1, a, n) * modpow_signed(c2, b, n) % n
print(long_to_bytes(m))
```

## Mission Nairobi — AES-CTR nonce reuse

Two messages were encrypted with the same AES-CTR keystream:

```text
C1 = P1 xor K
C2 = P2 xor K
```

Therefore:

```text
P2 = C1 xor C2 xor P1
```

A known plaintext header or a recovered first fragment is enough to peel the
next message out of the keystream.

## Mission Tokyo — RSA with e = 3

The message was small enough that `m³ < n` and no padding was used. Then the
ciphertext is exactly the cube of the message:

```python
from gmpy2 import iroot
from Crypto.Util.number import long_to_bytes

m, exact = iroot(c, 3)
if exact:
    print(long_to_bytes(int(m)))
```

If `m³` is slightly larger than `n`, the same idea works with
`m³ = c + k·n` for a small `k`.

## Mission Professor — shared prime

Two RSA moduli shared a prime factor:

```python
from math import gcd

p = gcd(n1, n2)
assert 1 < p < n1
q = n1 // p
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)
m = pow(c, d, n1)
```

With `p` recovered, both moduli fall apart.

## Assembling the flag

The four fragments were joined in the order Berlin → Nairobi → Tokyo →
Professor. The recovered text was:

```text
Alphactf{Th3_m0st_1mp0rt4nt_m0m3nts_4r3_wh3n_y0u_r34l1z3_th3r3_1s_n0_turn1ng_b4ck_y0u_h4v3_cr0ss3d_th3_1in3_4nd_th3r3_1s_n0_r3turn}
```

## Takeaway

Every mission is a classic: common modulus, CTR nonce reuse, small-exponent
RSA, and shared primes. The challenge was a good reminder that these mistakes
still show up in real code, and that each one is a one-liner once you spot it.
