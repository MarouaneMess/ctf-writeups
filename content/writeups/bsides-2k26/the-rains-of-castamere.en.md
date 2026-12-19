# The Rains of Castamere — Crypto (id 51, 500 pts)

The server generates a secret from four random integers `W = (W0, W1, W2, W3)` of respective sizes **43, 52, 61, and 70 bits**, then concatenates them into a 226-bit secret:

```python
secret = W[0] | (W[1] << 43) | (W[2] << 95) | (W[3] << 156)
```

That secret seeds an AES-256 key that encrypts the flag in AES-ECB. We are given `M`, a 4×4 upper-triangular matrix with ones on the diagonal and random coefficients in `1..6`, along with the ciphertext. The server also computes:

```python
T = M * W                # matrix-vector product, M upper triangular
b = secrets.randbelow(mod)   # random 127-bit mask
mod = 2**127 - 1
```

We then get at most **5 hints**. Each hint samples a random four-coefficient vector `a` modulo `p = 2^127 - 1` and returns:

```python
val  = (a · T + b) % p
hint = (val >> 31) & ((1 << 59) - 1)
```

In other words, we get **bits 31 through 89** of a linear combination of `T`, masked by `b`. The challenge statement sums it up in one sentence: *"The server hints a little bit too much but it is okay right?"*. The word "too much" is precisely the hint: those five samples carry more information than they appear to.

## Five hints and one shared mask

We know `T` through the relation `T = M * W`, so recovering `W` (226 bits) is enough. Each hint reveals 59 bits of a 127-bit number: the low bits 0..30 (31 bits) and the high bits 90..126 (37 bits) stay unknown. The naive count gives:

- unknowns: `W` (226 bits) + mask `b` (127 bits) = **353 bits**;
- information: 5 × 59 = **295 bits**.

So we appear to be 58 bits short. That count is wrong, because `b` is **the same for every hint**. Subtracting two hints removes the mask entirely.

## Eliminating the mask by subtracting two hints

For `i ≥ 1`, set:

```text
x_i = (a_i - a_0) · T mod p
    = (val_i - val_0) mod p
```

If we write `val_i = H_i·2^90 + h_i·2^31 + L_i`, where `h_i` is the hint value (59 known bits), `0 ≤ L_i < 2^31`, and `0 ≤ H_i < 2^37`, then bits 31..89 of `x_i` are related to `h_i - h_0` up to a borrow of 0 or 1 caused by subtracting the low bits:

```text
bits_31..89(x_i) = (h_i - h_0 + δ_i) mod 2^59,   δ_i ∈ {0, 1}
```

We therefore get **4 independent equations** (for `i = 1..4`) involving only `T`, roughly 236 bits of information about `W` (226 bits). The apparent shortfall vanishes: once `b` is eliminated, it costs us nothing.

## Turning the middle bits into an integer linear system

For each `i = 1..4`, write `x_i` as:

```text
x_i = H_i · 2^90 + c_i · 2^31 + L_i
```

where `c_i` is the known middle value (up to `δ_i`), while `H_i < 2^37` and `L_i < 2^31` are **small**. And since `x_i = (a_i - a_0)·T mod p` with `T = M·W`, there exists an integer quotient `q_i` such that:

```text
Σ_j (b_i M)_j W_j  −  H_i·2^90  −  L_i  −  p·q_i  =  c_i·2^31
```

with `b_i = a_i - a_0`. This is an **integer linear system** of 4 equations in 16 bounded unknowns:

| Unknown | Count | Size |
|---|---:|---:|
| `W_j` | 4 | 43, 52, 61, 70 bits |
| `H_i` | 4 | 37 bits |
| `L_i` | 4 | 31 bits |
| `q_i` | 4 | ~73 bits |

The system is overdetermined: 4 × 127 = 508 bits of equations for roughly 498 bits of unknowns. The solution is unique and "small" compared with the coefficients (both the modulus `p` and the `a_i` coefficients are 127-bit numbers). That is the textbook setup for a **lattice attack (LLL / CVP)**.

## Solving via CVP with fpylll

We center each variable (`W_j − 2^(D_j−1)`, `H_i − 2^36`, `L_i − 2^30`) so the unknowns are signed and bounded by powers of two. We then build a 20-dimensional lattice:

- one row per variable `k`: `[2^(S−b_k)·e_k | A_col_k · Wt]`, where `b_k` is the number of bits in the bound and `Wt` is a weight that makes any equation violation expensive;
- 4 padding rows `λ·e_r` with a huge `λ` to complete the lattice;
- the target is `[0,...,0 | t'·Wt]`, where `t'` is the right-hand side after centering.

We run LLL reduction, then look for the vector closest to the target with `CVP.closest_vector`. The vector found directly yields `W`. We try all 16 combinations of `δ_i ∈ {0,1}`; in practice the correct one is `(0,0,0,0)`, and we confirm it by re-encrypting the flag (or checking that the decrypted text starts with `shellmates{`).

The core of the solver boils down to this block:

```python
# For each i = 1..4:
# A[row][0..3]  = coefficients of W (b_i * M)
# A[row][4+r]   = -2^90     (H_i)
# A[row][8+r]   = -1        (L_i)
# A[row][12+r]  = -p        (q_i)
# t[row]        = c_i * 2^31

B[k, k] = 1 << (S - bbits[k])
B[k, n+row] = A[row][k] * Wt
...
LLL.reduction(B, delta=0.99)
v = CVP.closest_vector(B, target)
```

In practice, the run converges immediately and returns:

```text
W = [676422168451, 3339859926605182, 1606437915810705325, 1093160481172834153493]
déchiffré : shellmates{dcd4eac106f7ec1c93aebae019fe8068}
```

## Verifying the decryption

Verification is straightforward: we rebuild `secret` from `W` using the concatenation from the statement, derive `sha256(long_to_bytes(secret))`, and decrypt the AES-ECB ciphertext. We get `shellmates{dcd4eac106f7ec1c93aebae019fe8068}` followed by valid PKCS#7 padding (`\x04\x04\x04\x04`). Re-encrypting the block reproduces the server's ciphertext exactly, confirming that both the key and the secret are correct. No flag was submitted to the platform.

## The complete script

```python
#!/usr/bin/env python3
"""
Solveur pour The Rains of Castamere (crypto, id 51).

Idée clé : le masque b est commun aux 5 hints. En soustrayant le premier hint
aux quatre autres, b disparaît. On obtient 4 mesures des bits 31..89 de
x_i = (a_i - a_0).T mod p (p = 2^127 - 1), avec T = M.W.
Pour chaque x_i on écrit x_i = H_i*2^90 + c_i*2^31 + L_i où H_i < 2^37 et
L_i < 2^31 sont petits. Avec les bornes W = (43,52,61,70) bits, on obtient
un système linéaire entier sur-contraint (4 équations, 16 inconnues bornées)
que l'on résout par CVP/LLL (fpylll). Le flag est ensuite déchiffré avec la
clé AES dérivée de W.
"""
import socket, re, json, itertools, sys, time
from fpylll import IntegerMatrix, LLL, CVP
from hashlib import sha256
from Crypto.Cipher import AES
from Crypto.Util.number import long_to_bytes

HOST = "crypto-the-rains-of-castamere.challenges.bsides.shellmates.club"
PORT = 11102
P = 2**127 - 1
MOD2 = 1 << 59
D = [43, 52, 61, 70]

def collect():
    s = socket.create_connection((HOST, PORT), timeout=15)
    buf = b""
    def read_prompt():
        nonlocal buf
        while b"> " not in buf:
            d = s.recv(4096)
            if not d: break
            buf += d
        if b"> " not in buf:
            out = buf; buf = b""; return out.decode(errors="replace")
        idx = buf.index(b"> ") + 2
        out, buf = buf[:idx], buf[idx:]
        return out.decode(errors="replace")
    def cmd(c):
        s.sendall((c + "\n").encode())
        return read_prompt()
    read_prompt()
    out1 = cmd("1")
    M = json.loads(re.search(r"M = (\[\[.*?\]\])", out1).group(1))
    ct = bytes.fromhex(re.search(r"ciphertext = ([0-9a-f]+)", out1).group(1))
    hints = []
    for _ in range(5):
        out = cmd("2")
        a = [int(x) for x in re.search(r"a = \[([^\]]+)\]", out).group(1).split(",")]
        h = int(re.search(r"hint = (\d+)", out).group(1))
        hints.append((a, h))
    s.close()
    return M, ct, hints

def solve_lattice(M, hints, deltas):
    n, r = 16, 4
    a0, h0 = hints[0]
    A = [[0]*n for _ in range(r)]
    t = [0]*r
    for row in range(4):
        ai, hi = hints[row+1]
        diff = [ai[k] - a0[k] for k in range(4)]
        for j in range(4):
            A[row][j] = sum(diff[k] * M[k][j] for k in range(4))
        A[row][4+row] = -(1 << 90)   # H_i
        A[row][8+row] = -1           # L_i
        A[row][12+row] = -P          # quotient q_i
        c = (hi - h0 + deltas[row]) % MOD2
        t[row] = c * (1 << 31)
    centers = [1 << (D[j]-1) for j in range(4)] + [1 << 36]*4 + [1 << 30]*4 + [0]*4
    tp = [t[row] - sum(A[row][k]*centers[k] for k in range(n)) for row in range(r)]
    bbits = [D[j]-1 for j in range(4)] + [36]*4 + [30]*4
    qbits = 0
    for row in range(4):
        maxnum = sum(abs(A[row][j]) * (1 << D[j]) for j in range(4))
        qbits = max(qbits, (maxnum // P + 2).bit_length())
    bbits += [qbits]*4
    S = max(bbits) + 1
    Wt = 1 << (S + 5)
    dim = n + r
    B = IntegerMatrix(dim, dim)
    for k in range(n):
        B[k, k] = 1 << (S - bbits[k])
        for row in range(r):
            B[k, n+row] = A[row][k] * Wt
    lam = 1 << (Wt.bit_length() + 400)
    for row in range(r):
        B[n+row, n+row] = lam
    target = [0]*n + [tp[row]*Wt for row in range(r)]
    LLL.reduction(B, delta=0.99)
    v = CVP.closest_vector(B, target)
    xs = []
    for k in range(n):
        scale = 1 << (S - bbits[k])
        if v[k] % scale:
            return None
        xs.append(v[k] // scale)
    for row in range(r):
        if sum(A[row][k]*xs[k] for k in range(n)) != tp[row]:
            return None
    W = [xs[j] + centers[j] for j in range(4)]
    if any(not (0 <= W[j] < (1 << D[j])) for j in range(4)):
        return None
    secret = sum(W[i] << sum(D[:i]) for i in range(4))
    key = sha256(long_to_bytes(secret)).digest()
    return W, secret, key

def main():
    M, ct, hints = collect()
    print("[*] paramètres et 5 hints collectés")
    for deltas in itertools.product([0, 1], repeat=4):
        res = solve_lattice(M, hints, deltas)
        if res is None:
            continue
        W, secret, key = res
        pt = AES.new(key, AES.MODE_ECB).decrypt(ct)
        try:
            txt = pt.decode()
        except Exception:
            txt = repr(pt)
        print("[*] candidat deltas", deltas, "W =", W)
        print("[*] déchiffré :", txt)
        if "shellmates{" in txt:
            flag = re.search(r"shellmates\{[^}]+\}", txt).group(0)
            print("[+] FLAG :", flag)
            # vérification par re-chiffrement
            assert AES.new(key, AES.MODE_ECB).encrypt(pt) == ct
            return flag
    print("[-] échec")

if __name__ == "__main__":
    main()
```

## The flag

```text
shellmates{dcd4eac106f7ec1c93aebae019fe8068}
```
