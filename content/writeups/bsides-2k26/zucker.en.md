# Zucker — Crypto (500 pts)

Zucker is a slightly unusual asymmetric crypto challenge: we are given a `dist.zip` archive containing a generator `chall.py` and an `output.txt` file with two pairs `(n, c)`. The statement itself is just a Latin quote, *Aegroto dum anima est, spes est* ("while there is life, there is hope"), credited to author sp1n0z4. There is no directly usable technical hint, so everything comes down to reading the code and comparing the message size to the modulus.

## What the encryption script builds

The provided script is short:

```python
import os
from Crypto.Util.number import getPrime, bytes_to_long

FLAG = os.environ.get("FLAG", "shellmates{dummy_flag_dummy_flag_dummy_flag}").encode()
assert 44 <= len(FLAG) <= 46


def cup():
    while True:
        p, q = getPrime(512), getPrime(512)
        if (p - 1) % 3 and (q - 1) % 3:
            return p * q


m = bytes_to_long(FLAG)
for _ in range(2):
    n = cup()
    print(f"{n = }\nc = {pow((m << 64) | bytes_to_long(os.urandom(8)), 3, n)}")
```

Two things stand out immediately. First, the generation of `n` requires `(p - 1) % 3 != 0` and `(q - 1) % 3 != 0`, i.e. `p ≡ 2 (mod 3)` and `q ≡ 2 (mod 3)`. This guarantees `gcd(3, phi(n)) = 1`, so the cubing map `x -> x^3 mod n` is a bijection on `Z/nZ`. Encryption is therefore invertible... provided you know the factorization of `n`, which you do not.

Second, the encrypted value is not directly the flag. We first build

```text
x = (m << 64) | r
```

where `r = bytes_to_long(os.urandom(8))` is a random 64-bit integer, then compute `c = x^3 mod n`. The 64-bit shift and the random tail add 64 bits of uncertainty. The challenge performs two rounds with two different moduli `n` and two different random values.

The published values in `output.txt` are:

```text
n = 123214315831012148595827379614770693446591546527968333509253499664824749361919740660861853872690803489162110577636260611828657409243086963197744090569610114027540071770440168947144399977428139801635811671879836850023851836677154307677739389624582741560174675947364947081887212956241037555377162068552589215587
c = 101723580839658189751474425677492886434423599628577908183503687312564045338402945946690334135007258414111888991472733161589710122168347905428364834010760696617951947312705563834320008159946485926224275478971372175703091049045852961816451388899663512291968379094038241576325032639986168403712205091747970829858

n = 53431694506474719331249857319501157899784009493086624879371793191073293145004130422495451899256845905604467814440016154188107884244940127879101858578831152818423963299539878456942414192755956003500440710824514342662707737326880500198249489685562841864061004429109862119849310657297304542441774482113591817043
c = 2368015650290427280302689510104322683312109835454822242929267614956710378485179778623228788162457723931097442804694940677740703701508873224235572347171017163692157098383157529155247962967911001589565534641451926692033270393815949461523293694179419410486358347244554643834179615058252372395133852847638379026
```

## Why the cube alone is not enough

We know `c = x^3 mod n`. Taking a cube root modulo `n` would require inverting 3 modulo `phi(n)`, hence factoring `n`. Both factors `p` and `q` are random 512-bit primes, so there is no hope of factoring.

The other angle is that `x` is small compared to `n`. The flag is between 44 and 46 bytes according to the assertion, so `x = m * 2^64 + r` is about `8 * 44 + 64 = 416` bits, against a 1024-bit modulus. That is still above the classical Coppersmith bound for a degree-3 polynomial, which is around `n^(1/3) ≈ 2^341`. With a 415-bit `x` we sit at `n^0.406`, too high for a direct attack.

This is where the known flag format becomes decisive. We know it starts with `shellmates{` (11 bytes) and ends with `}`. If we denote its length by `L` (44, 45 or 46), we can write

```text
m = P * 256^(L-11) + W * 256 + 0x7d
```

with `P = int.from_bytes(b"shellmates{", "big")` and `W < 256^(L-12)` the unknown inner part. Substituting into `x`:

```text
x = m * 2^64 + r
  = (P * 256^(L-11) + 0x7d) * 2^64 + W * 2^72 + r
  = A + y
```

The constant `A = (P * 256^(L-11) + 0x7d) * 2^64` is fully known. Everything unknown is

```text
y = W * 2^72 + r < 2^(8L - 24)
```

For `L = 44`, this gives `y < 2^328`, which is back below `n^(1/3) ≈ 2^341`. We are reduced to finding a small root `y` of the polynomial

```text
f(y) = (A + y)^3 - c  mod n.
```

Once `y` is found, we recover `x = A + y` and then `m = x >> 64`.

## Building the Coppersmith attack step by step

We use the standard Howgrave-Graham construction for a monic degree `d = 3` polynomial modulo `N`, with a root bound `X = 2^328`. We pick two parameters `m` and `t` (the lattice `m` has nothing to do with the message) and form the polynomials:

- `x^j * N^(m-i) * f(x)^i` for `i = 0..m-1` and `j = 0..d-1`;
- `x^j * f(x)^m` for `j = 0..t-1`.

Every one of these polynomials evaluates at the unknown root `y0` to a multiple of `N^m`. We put the coefficients in a matrix, scaling the column of monomial `x^k` by `X^k`, then reduce the basis with LLL. A short vector yields a polynomial `h` satisfying

```text
|h(y0)| <= sqrt(w) * ||h|| < N^m
```

where `w` is the lattice dimension. Since `h(y0)` is an integer with absolute value strictly below `N^m`, it must be zero: `h(y0) = 0` over the integers. Taking the GCD of several short polynomials isolates the factor `(x - y0)` and exposes the root.

In practice, for `d = 3`, a 1024-bit modulus and `X = 2^328`, a good trade-off sits near `t ≈ 0.06 m`. With `m = 18` and `t = 2`, the dimension is `w = 3*18 + 2 = 56` and there is enough margin: several vectors fall below the bound and supply enough short polynomials for the GCD to have degree 1.

One implementation detail matters: in the solver, polynomial coefficients are stored from lowest to highest degree, while SymPy expects the reverse order. The list must be reversed (`p[::-1]`) when creating the `Poly` objects, otherwise you get a nonsensical rational root even though the LLL reduction is perfectly fine.

## The solving script

The complete solver, `challenges/crypto/zucker/solve_zucker.py`, reads `output.txt`, tries lengths 44 and 45 with several `(m, t)` pairs, reduces the lattice with `fpylll`, extracts the short polynomials and checks each candidate by recomputing `pow(xval, 3, N) == C`:

```python
#!/usr/bin/env python3
import re, math, sys
from fpylll import IntegerMatrix, LLL

txt = open('output.txt').read()
ns = [int(a) for a in re.findall(r'n = (\d+)', txt)]
cs = [int(a) for a in re.findall(r'c = (\d+)', txt)]
N, C = ns[0], cs[0]

def poly_mul(a, b, mod=None):
    res = [0]*(len(a)+len(b)-1)
    for i,x in enumerate(a):
        if x:
            for j,y in enumerate(b):
                res[i+j] += x*y
    if mod:
        res = [z % mod for z in res]
    return res

def poly_shift(a, j):
    return [0]*j + a

def build_lattice(m, t, X, f, N):
    d = len(f)-1
    w = d*m + t
    MOD = N**m
    fpows = [[1]]
    for i in range(1, m+1):
        fpows.append(poly_mul(fpows[-1], f, None))
    B = IntegerMatrix(w, w)
    row = 0
    for i in range(m):
        base = [coef * (N ** (m-i)) for coef in fpows[i]]
        for j in range(d):
            p = poly_shift(base, j)
            for k, coef in enumerate(p):
                B[row, k] = coef * (X**k)
            row += 1
    for j in range(t):
        p = poly_shift(fpows[m], j)
        for k, coef in enumerate(p):
            B[row, k] = coef * (X**k)
        row += 1
    assert row == w
    return B, w, MOD

def row_poly(B, r, X, mod=None):
    w = B.ncols
    poly = []
    xp = 1
    for k in range(w):
        val = int(B[r, k])
        if val % xp:
            return None
        coef = val // xp
        poly.append(coef)
        xp *= X
    while len(poly) > 1 and poly[-1] == 0:
        poly.pop()
    return poly

def try_len(L, m, t):
    prefix = b"shellmates{"
    P = int.from_bytes(prefix, 'big')
    A = (P * (256 ** (L - 11)) + 0x7d) * (2**64)
    f = [ (pow(A,3,N) - C) % N, (3*A*A) % N, (3*A) % N, 1 ]
    xbits = 8*L - 24
    X = 1 << xbits
    B, w, MOD = build_lattice(m, t, X, f, N)
    print(f'[L={L} m={m} t={t}] dim={w} entries~{(MOD.bit_length())} bits, running LLL...', flush=True)
    LLL.reduction(B, delta=0.99)
    print('  LLL done', flush=True)
    bound = MOD // int(math.isqrt(w)) - 1
    bestbits = min((sum(int(B[r,k])**2 for k in range(w))).bit_length()//2 for r in range(w))
    print(f'  target norm bits ~ {bound.bit_length()} ; shortest norm bits ~ {bestbits}', flush=True)
    polys = []
    for r in range(w):
        norm2 = sum(int(B[r,k])**2 for k in range(w))
        if norm2 == 0:
            continue
        if norm2 < bound*bound:
            p = row_poly(B, r, X, MOD)
            if p and len(p) > 1:
                polys.append(p)
                if len(polys) >= 8:
                    break
    print(f'  short polys: {len(polys)}', flush=True)
    if not polys:
        return None
    from sympy import Poly, symbols, gcd as sgcd
    x = symbols('x')
    spolys = [Poly(p[::-1], x, domain='QQ') for p in polys]
    g = spolys[0]
    for p in spolys[1:]:
        g = sgcd(g, p)
    print('  gcd degree:', g.degree(), flush=True)
    cands = set()
    from sympy import Rational
    def add_roots(poly):
        try:
            deg = poly.degree()
            if deg == 1:
                a, b = poly.all_coeffs()  # a*x + b
                rr = Rational(-b, a)
                if rr.q == 1:
                    cands.add(int(rr.p))
                return
            for rr, mult in Poly(poly, x, domain='QQ').ground_roots().items():
                rr = Rational(rr)
                if rr.q == 1:
                    cands.add(int(rr.p))
        except Exception as e:
            print('  root find err', e)
    if g.degree() >= 1:
        add_roots(g)
    if not cands:
        for p in spolys[:3]:
            add_roots(p)
    print('  candidates:', len(cands), flush=True)
    for y in cands:
        if y < 0 or y >= X:
            continue
        xval = A + y
        mflag = xval >> 64
        try:
            fb = mflag.to_bytes(L, 'big')
        except OverflowError:
            continue
        if fb.startswith(prefix) and fb.endswith(b'}'):
            if pow(xval, 3, N) == C:
                print('  FOUND', fb)
                return fb
    return None

if __name__ == '__main__':
    configs = {
        44: [(18,2), (18,3), (20,3)],
        45: [(47,2), (47,3)],
    }
    argv = sys.argv[1:]
    lengths = [int(argv[0])] if argv else [44, 45]
    for L in lengths:
        for (m,t) in configs[L]:
            res = try_len(L, m, t)
            if res:
                print('FLAG:', res.decode())
                sys.exit(0)
    print('not found')
```

Run from the directory containing `output.txt`, it first tries `L = 44` with `m = 18, t = 2` and finds the root right away:

```text
[L=44 m=18 t=2] dim=56 entries~18423 bits, running LLL...
  LLL done
  target norm bits ~ 18420 ; shortest norm bits ~ 18396
  short polys: 8
  gcd degree: 1
  candidates: 1
  FOUND b'shellmates{h1dd3n_h4rm0ny_b34ts_th3_0bv10us}'
FLAG: shellmates{h1dd3n_h4rm0ny_b34ts_th3_0bv10us}
```

## Checking against both ciphertexts

The challenge ships two ciphertexts with two moduli and two distinct random values: a perfect chance to confirm the result without trusting the format alone. For the first modulus, the solver already checked `pow(A + y, 3, N1) == C1`. For the second, we do not know `r2` in advance, but there must exist `r2 < 2^64` such that `(m * 2^64 + r2)^3 ≡ c2 (mod n2)`. That is a much easier small-root problem: we rerun Coppersmith with `f(r) = (m * 2^64 + r)^3 - c2 mod n2`, bound `2^64` and parameters `m_param = 2`, `t = 0`, which gives a lattice of dimension only 6.

The `verify_zucker.py` script takes the flag as an argument and recovers both random tails:

```bash
python3 verify_zucker.py 'shellmates{h1dd3n_h4rm0ny_b34ts_th3_0bv10us}'
```

```text
flag: b'shellmates{h1dd3n_h4rm0ny_b34ts_th3_0bv10us}' len 44 m bits 351
cipher 1: r = 9065242261599948970 ; verified = True
cipher 2: r = 16434273967391026985 ; verified = True
BOTH CIPHERTEXTS VERIFIED
```

Both cubic equations hold with 64-bit `r` values, which independently confirms the flag.

## The flag

```text
shellmates{h1dd3n_h4rm0ny_b34ts_th3_0bv10us}
```
