# talit — AlphaCTF 2026

**Category:** Cryptography  
**Points:** 458  
**Author:** b4k1r0u  
**Flag:** `Alphactf{1ts_b33333n_4_l0ng_d4y_w1th0ut_y0u_my_fr13nd_???????chall_sahl_khyii_roh_7al_la_casa_de_cifrado}`

> "One door, the other three are noise."

A Rabin cryptosystem with the factorisation handed to us. The ciphertext is
`c = m² mod n`, and because `n = p*q` was known, the message could be recovered
by taking square roots modulo `p` and `q` and combining them with CRT.

---

## 1. The setup

Rabin encryption is:

```text
c = m² mod n,   n = p*q
```

Decryption requires `p` and `q`. For each prime there are two square roots
(`r` and `-r`), so CRT gives up to four candidates. Only one of them is the
readable flag; the other three are noise. The challenge description hinted at
exactly this: one real door, three decoys.

## 2. The solve

```python
from itertools import product
from Crypto.Util.number import long_to_bytes
from sympy.ntheory.modular import crt

p = ...
q = ...
c = ...

rp = int(GF(p)(c).sqrt())
rq = int(GF(q)(c).sqrt())
n = p * q

for a, b in product((rp, (-rp) % p), (rq, (-rq) % q)):
    m = int(crt([p, q], [a, b])[0])
    assert pow(m, 2, n) == c % n
    out = long_to_bytes(m)
    if b"Alphactf{" in out:
        print(out)
```

The second candidate was the flag. The odd `???????` sequence is part of the
recovered plaintext and was kept exactly as it appeared.

```text
Alphactf{1ts_b33333n_4_l0ng_d4y_w1th0ut_y0u_my_fr13nd_???????chall_sahl_khyii_roh_7al_la_casa_de_cifrado}
```

## 3. Takeaway

Rabin is only hard when the factorisation is secret. Once `p` and `q` are known,
the four roots are a CRT exercise. The challenge was really about recognising
the scheme from `c = m² mod n` and filtering the candidates by looking for the
flag prefix.
