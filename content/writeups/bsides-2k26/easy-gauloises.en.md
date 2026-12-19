# Easy Gauloises — Crypto (500 pts, id 125)

Easy Gauloises is the easy version of Gauloises (id 49), meant for onsite players, with the terse prompt "This is just an easy version of the Gauloises challenges, mainly for onsite players". The author is `krypt00`, and the `dist.zip` archive contains two files: `chall.py` and `output.txt`.

Where the original challenge used `e = 17`, modular inverses `dp`/`dq` and a 5-second timeout, this variant sticks to a classic RSA with `e = 65537`. The weakness lies elsewhere: the generator publishes 16 32-bit words computed from the words of `p` and `q`.

## What the generator leaks

At first glance the provided script is doing nothing unusual:

```python
import secrets
from Crypto.Util.number import getPrime, bytes_to_long

p = getPrime(512)
q = getPrime(512)
n = p * q

m = open("flag.txt", "rb").read()
e = 65537
ct = pow(bytes_to_long(m), e, n)

with open("output.txt", "w") as f:
    f.write(f"n = {n}\n")
    f.write(f"e = {e}\n")
    f.write(f"ct = {ct}\n")

M = (1 << 32) - 1
A = [(p >> (32 * i)) & M for i in range(16)]
B = [(q >> (32 * i)) & M for i in range(16)]

a = [(A[i] * B[i]) & M for i in range(16)]
b = [(A[i] + B[(i + 3) % 16]) & M for i in range(16)]
c = [A[(i + 5) % 16] ^ B[i] for i in range(16)]

with open("output.txt", "a") as f:
    f.write(f"a = {a}\n")
    f.write(f"b = {b}\n")
    f.write(f"c = {c}\n")
```

So `output.txt` holds `n`, `e = 65537`, `ct`, followed by three lists `a`, `b` and `c`, each with 16 32-bit integers (leading zeros are simply not printed).

## The published equations, word by word

We split `p` and `q` into 16 32-bit words, from least significant to most significant:

```text
p = sum_{i=0}^{15} A[i] * 2^(32i)
q = sum_{i=0}^{15} B[i] * 2^(32i)
```

The published lists give, for every `i` from 0 to 15 (indices taken modulo 16):

```text
a[i] = A[i] * B[i]              mod 2^32
b[i] = A[i] + B[(i + 3) % 16]   mod 2^32
c[i] = A[(i + 5) % 16] XOR B[i]
```

That is 32 unknowns of 32 bits each (`A[0..15]` and `B[0..15]`) for 48 equations of 32 bits. The deliberate mess is the multiplication in `a`, the addition with carries in `b`, the XOR in `c`, and on top of that the cyclic shifts of 3 and 5.

Inverting this directly does not work. `c[i]` would give `B[i]` if we knew `A[(i+5)%16]`, but the index is shifted; `b[i]` ties `A[i]` to a different word `B[i+3]` through an addition modulo `2^32` whose carries are unknown; and `a[i]` is a product modulo `2^32`, which is not invertible in general since `A[i]` or `B[i]` may be even for `i > 0`. The cyclic shifts also couple everything together.

## Climbing up from the least significant bits

The idea that unlocks the problem is that all three operations are compatible with reduction modulo `2^k`. The product `(A[i] * B[i]) mod 2^k` only depends on the low `k` bits of `A[i]` and `B[i]`. The addition `(A[i] + B[j]) mod 2^k` also only depends on those low `k` bits, because the carry can be computed from bits we already know. XOR, finally, works bit by bit with no carry.

We therefore rebuild all 32 words bit by bit, starting at bit 0 and going up to bit 31. At step `k`, the low `k` bits of every `A[i]` and `B[i]` are already known; the only unknowns are the 32 new bits `A[0][k]...A[15][k]` and `B[0][k]...B[15][k]`.

For each `i`, we write three constraints on bit `k`.

For `c`, it is directly linear over GF(2):

```text
A[(i+5)%16][k] XOR B[i][k] = bit_k(c[i])
```

For `b`, the carry entering bit `k` of the addition `A[i] + B[i+3]` is fully determined by the lower bits we already know:

```text
carry_b = ((A_lo[i] + B_lo[(i+3)%16]) >> k) & 1
```

where `A_lo[i]` and `B_lo[j]` are the values reconstructed so far modulo `2^k`. The equation becomes linear:

```text
A[i][k] XOR B[(i+3)%16][k] = bit_k(b[i]) XOR carry_b
```

For `a`, write `A = A_lo + A[k] * 2^k + ...` and `B = B_lo + B[k] * 2^k + ...`. For `k >= 1`, bit `k` of the product is:

```text
bit_k(A * B) = ((A_lo * B_lo) >> k) & 1
               XOR ((B_lo & 1) & A[k])
               XOR ((A_lo & 1) & B[k])
```

The first term is constant, and the coefficients `(B_lo & 1)` and `(A_lo & 1)` are known bits. So this equation is linear over GF(2) in `A[k]` and `B[k]` as well. The only non-linear case is `k = 0`, where bit 0 of the product is simply `A[i][0] & B[i][0]`: we handle that level separately after solving the linear `b` and `c` equations, enumerating the few compatible solutions.

At each position `k`, we thus build a system of 48 linear equations over GF(2) in 32 variables and solve it with binary Gaussian elimination. We get one particular solution and a basis of the nullspace, then enumerate the corresponding affine solutions. In practice the nullity is very small thanks to the product equations `a`: the tree stays tiny, with **2 candidate states at every level** and 2 final states. The constraint `p * q == n`, kept for the end, eliminates the wrong candidate and leaves a single `(p, q)` pair.

## Building the bit-by-bit solver

The solver only relies on the Python standard library. The GF(2) solver lives in a `solve_gf2(rows, nvars=32)` function: each row is encoded as a coefficient mask with the right-hand side stored at bit `nvars`, then we run Gauss-Jordan elimination. The function returns the particular solution and the nullspace basis, or `None` if the system is inconsistent.

Enumerating affine solutions is done by simply doubling the list for each basis vector:

```python
def affine_solutions(partic, basis):
    sols = [partic]
    for vec in basis:
        sols = sols + [s ^ vec for s in sols]
    return sols
```

The main loop runs `k` from 0 to 31. For every already built state `(A_lo, B_lo)`, we add the 16 `c` equations, the 16 `b` equations with their carry, and, when `k > 0`, the 16 `a` equations. For `k == 0`, we filter the linear solutions using the non-linear condition `(A[i][0] & B[i][0]) == (a[i] & 1)`. The new bits are then OR-ed into `A_lo` and `B_lo` as `bit << k`.

After all 32 levels, each remaining state yields a candidate:

```python
p = sum(A[i] << (32 * i) for i in range(16))
q = sum(Bw[i] << (32 * i) for i in range(16))
if p * q == n:
    solutions.append((p, q))
```

Solving everything globally modulo `2^32`, or throwing an SMT solver directly at the 1024 bits, would be far heavier and pointless: splitting bit by bit turns a non-linear system into 32 small linear systems of 32 variables.

## The full script

```python
#!/usr/bin/env python3
"""
Easy Gauloises (crypto, id 125) — solveur complet.

On dispose de n=p*q, e=65537, ct, et de 16 mots de 32 bits :
    a[i] = A[i] * B[i]            mod 2^32
    b[i] = A[i] + B[(i+3) % 16]   mod 2^32
    c[i] = A[(i+5) % 16] ^ B[i]
où A[i], B[i] sont les mots de 32 bits de p et q.

On reconstruit tous les bits des 32 mots (16 pour p, 16 pour q) du bit de poids
faible vers le bit de poids fort. Pour chaque position k, les équations de b, c
et a sont linéaires sur GF(2) si l'on connaît déjà les bits < k (les retenues
de l'addition et de la multiplication sont alors connues). On résout le système
linéaire, on énumère les quelques solutions (nullité faible), et on poursuit.
À la fin, p*q == n sélectionne l'unique paire (p,q) correcte.
"""
import re
from math import gcd

B = 1 << 32
MASK = B - 1


def solve_gf2(rows, nvars=32):
    """Résout un système linéaire sur GF(2).

    rows: liste de (mask, rhs) où mask encode les coefficients des nvars
    variables dans ses bits 0..nvars-1. Retourne (particuliere, base_noyau)
    ou None si le système est incompatible.
    """
    mat = [mask | (rhs << nvars) for mask, rhs in rows]
    pivots = {}  # col -> index de ligne
    r = 0
    for col in range(nvars):
        piv = None
        for i in range(r, len(mat)):
            if (mat[i] >> col) & 1:
                piv = i
                break
        if piv is None:
            continue
        mat[r], mat[piv] = mat[piv], mat[r]
        for i in range(len(mat)):
            if i != r and ((mat[i] >> col) & 1):
                mat[i] ^= mat[r]
        pivots[col] = r
        r += 1

    full_mask = (1 << nvars) - 1
    for i in range(r, len(mat)):
        if (mat[i] & full_mask) == 0 and ((mat[i] >> nvars) & 1):
            return None

    # solution particulière : variables libres = 0
    partic = 0
    for col, row in pivots.items():
        if (mat[row] >> nvars) & 1:
            partic |= 1 << col

    # base du noyau : une vector par variable libre
    free = [col for col in range(nvars) if col not in pivots]
    basis = []
    for f in free:
        vec = 1 << f
        for col, row in pivots.items():
            if (mat[row] >> f) & 1:
                vec |= 1 << col
        basis.append(vec)
    return partic, basis


def affine_solutions(partic, basis):
    sols = [partic]
    for vec in basis:
        sols = sols + [s ^ vec for s in sols]
    return sols


def solve_words(n, a, b, c, verbose=True):
    """Retrouve p et q à partir des mots a, b, c."""
    # Variables à chaque position de bit k :
    #   bit i       (0..15)  : A_i[k]
    #   bit 16+i    (0..15)  : B_i[k]
    states = [([0] * 16, [0] * 16)]  # (A_low, B_low) : bits < k déjà fixés

    for k in range(32):
        new_states = []
        for A_lo, B_lo in states:
            rows = []

            # c[i] = A[i+5] XOR B[i]  ->  A_{i+5}[k] XOR B_i[k] = c_i[k]
            for i in range(16):
                ai5 = (i + 5) % 16
                rows.append(((1 << ai5) | (1 << (16 + i)), (c[i] >> k) & 1))

            # b[i] = A[i] + B[i+3] mod 2^32
            # bit k : A_i[k] XOR B_{i+3}[k] XOR retenue = b_i[k]
            for i in range(16):
                j = (i + 3) % 16
                carry = ((A_lo[i] + B_lo[j]) >> k) & 1
                rows.append(((1 << i) | (1 << (16 + j)),
                             ((b[i] >> k) & 1) ^ carry))

            if k > 0:
                # a[i] = A_i * B_i mod 2^32.
                # Pour k>=1, le bit k du produit vaut
                #   (A_lo*B_lo >> k) + A_i[k]*(B_lo&1) + B_i[k]*(A_lo&1)  (mod 2)
                # C'est linéaire en A_i[k], B_i[k].
                for i in range(16):
                    carry = ((A_lo[i] * B_lo[i]) >> k) & 1
                    rhs = ((a[i] >> k) & 1) ^ carry
                    A0 = A_lo[i] & 1
                    B0 = B_lo[i] & 1
                    mask = 0
                    if B0:
                        mask |= 1 << i
                    if A0:
                        mask |= 1 << (16 + i)
                    rows.append((mask, rhs))

            sol = solve_gf2(rows)
            if sol is None:
                continue
            partic, basis = sol
            sols = affine_solutions(partic, basis)

            if k == 0:
                # bit 0 du produit : A_i[0] & B_i[0] = a_i[0] (non linéaire)
                for s in sols:
                    ok = True
                    for i in range(16):
                        abit = (s >> i) & 1
                        bbit = (s >> (16 + i)) & 1
                        if (abit & bbit) != (a[i] & 1):
                            ok = False
                            break
                    if not ok:
                        continue
                    An = [x | (((s >> i) & 1) << 0) for i, x in enumerate(A_lo)]
                    Bn = [x | (((s >> (16 + i)) & 1) << 0) for i, x in enumerate(B_lo)]
                    new_states.append((An, Bn))
            else:
                # en pratique la nullité est très faible (0 ou 1) grâce aux équations a
                for s in sols:
                    An = [x | (((s >> i) & 1) << k) for i, x in enumerate(A_lo)]
                    Bn = [x | (((s >> (16 + i)) & 1) << k) for i, x in enumerate(B_lo)]
                    new_states.append((An, Bn))

        states = new_states
        if verbose:
            print(f"  bit {k:2d} : {len(states)} état(s)")
        assert states, "aucun candidat"

    solutions = []
    for A, Bw in states:
        p = sum(A[i] << (32 * i) for i in range(16))
        q = sum(Bw[i] << (32 * i) for i in range(16))
        if p * q == n:
            solutions.append((p, q))
    return solutions


def main():
    txt = open('output.txt').read()
    n = int(re.search(r'n = (\d+)', txt).group(1))
    e = int(re.search(r'e = (\d+)', txt).group(1))
    ct = int(re.search(r'ct = (\d+)', txt).group(1))
    a = eval(re.search(r'a = (\[.*?\])', txt).group(1))
    b = eval(re.search(r'b = (\[.*?\])', txt).group(1))
    c = eval(re.search(r'c = (\[.*?\])', txt).group(1))

    # Sanity check des données
    assert len(a) == len(b) == len(c) == 16

    sols = solve_words(n, a, b, c)
    print(f"[+] {len(sols)} paire(s) (p,q) vérifiant p*q == n")
    assert len(sols) == 1
    p, q = sols[0]
    print("p =", p)
    print("q =", q)

    # Vérification complète des équations sur les mots
    A = [(p >> (32 * i)) & MASK for i in range(16)]
    B = [(q >> (32 * i)) & MASK for i in range(16)]
    assert [(A[i] * B[i]) & MASK for i in range(16)] == a
    assert [(A[i] + B[(i + 3) % 16]) & MASK for i in range(16)] == b
    assert [A[(i + 5) % 16] ^ B[i] for i in range(16)] == c
    assert p * q == n

    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    m = pow(ct, d, n)
    raw = m.to_bytes((m.bit_length() + 7) // 8, 'big')
    flag = raw.strip().decode()
    print("FLAG =", flag)
    assert pow(m, e, n) == ct
    assert flag.startswith("shellmates{") and flag.endswith("}")
    print("Vérifications: mots a,b,c, p*q==n, RSA -> OK")


if __name__ == '__main__':
    main()
```

## Solver output and sanity checks

```text
$ cd challenges/crypto/easy-gauloises
$ python3 solve.py
  bit  0 : 2 état(s)
  bit  1 : 2 état(s)
  ...
  bit 31 : 2 état(s)
[+] 1 paire(s) (p,q) vérifiant p*q == n
p = 9593623481662741371563011373619524024956673171159755508450019194171527705865286567492214193329181961081799898538397521946014588109177202171469943749330703
q = 8993899686819224059607628718568815454346821093748048855373056716347854189987127570956480920143982287423274917549333691878686771286538796461391366502669493
FLAG = shellmates{bff803a2847d28a5dc3f3befcfc27f90}
Vérifications: mots a,b,c, p*q==n, RSA -> OK
```

Before printing the result, the solver checks six things: it reproduces the 16 equations `a[i] = (A[i] * B[i]) mod 2^32`, the 16 equations `b[i] = (A[i] + B[i+3]) mod 2^32` and the 16 equations `c[i] = A[i+5] XOR B[i]`, checks `p * q == n`, then decrypts using `phi = (p-1)(q-1)`, `d = e^{-1} mod phi` and `m = ct^d mod n`, making sure that `pow(m, e, n) == ct`. The resulting message is valid ASCII `shellmates{...}` once the trailing `\n` from `flag.txt` is stripped. The local solve takes less than a second, with no timing pressure at all.

## The flag

```text
shellmates{bff803a2847d28a5dc3f3befcfc27f90}
```
