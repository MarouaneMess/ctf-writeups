# Trails (id 123) — Crypto (500 pts)

> "x, y and z are gone, there is no way to find p and q now"  
> **Author:** krypt00

This challenge is the fixed and relaunched version of Trails (id 52). This time the archive no longer leaks the real `flag.txt` by mistake: it only contains `chall.py` and `output.txt`, with `g`, `t`, `n`, `e` and `ct`. So we genuinely have to recover `x, y, z`, rebuild `p` and `q`, and decrypt the RSA.

## What chall.py and output.txt give us

The provided generator is:

```python
import random
import secrets
from hashlib import sha256
from Crypto.Util.number import bytes_to_long
from sympy import nextprime

g = 340282366920938463463374607431768211841
e = 65537
LOW, HIGH = 2**78, 2**80

def getPrime(label, x, y, z, bits=512):
    seed = int.from_bytes(sha256(f"{label}_{x}_{y}_{z}".encode()).digest(), "big")
    return nextprime(random.Random(seed).getrandbits(bits))

with open("flag.txt", "rb") as f:
    m = bytes_to_long(f.read().strip())

x, y, z = (secrets.randbelow(HIGH - LOW) + LOW for _ in range(3))

t = [
    (3 * x) % g,
    (3 * x**2 + 6 * y * z) % g,
    (3 * x**3 + 18 * x * y * z + 3 * y**3 + 3 * z**3) % g,
]

p = getPrime("p", x, y, z)
q = getPrime("q", x, y, z)
n = p * q
ct = pow(m, e, n)
```

And the values published in `output.txt`:

```text
g = 340282366920938463463374607431768211841
t = [1573774622753281292798223, 208489083042661493832810407294868647962, 162298418763932843645562192717655660118]
n = 61448171081179270546059219264325625746683433375261331831808630898170447816727883320094491165562454408811714300208624065104843281864177166441793831037005240087547802352397754162571973003783870077216849073024882751103549639972101671738289822124850677842029455765418393214719079937589692557055570797078464665289
e = 65537
ct = 2193313983829099201212733989366472237624025663360618426640410520363775122179953454535169215376291053916951298888850216765788169457757673541739986210151790315922670260178208486912592241284329400980767337863139875253951713527491060374426580857383813192819923625686832130482833125400826556115981512102512985585
```

The key point is that `p` and `q` are not drawn independently at random. They are generated deterministically from `x, y, z` through `random.Random(seed)` where the seed is the SHA-256 digest of `f"{label}_{x}_{y}_{z}"` as a big integer. If we recover `x, y, z`, we recover `p` and `q`, and therefore the RSA private key. The three `t` values are there to let us recover those unknowns.

## An x that falls out on its own

We work modulo `g = 2^128 + 385 = 340282366920938463463374607431768211841`. This number is prime, which will matter later for modular square roots and for solving the cubic in the finite field. Each of `x, y, z` lies in `[2^78, 2^80)`.

The first equation is `t[0] = 3x mod g`. Since `0 < x < 2^80`, we have `3x < 3 × 2^80 ≈ 2^81.6`, far below `g ≈ 2^128`. No reduction modulo `g` happens at all: `t[0] = 3x` exactly, and `t[0]` is even divisible by 3.

```python
x = t[0] // 3
# x = 524591540917760430932741  (79 bits, well inside [2^78, 2^80))
```

## Going through yz and y³+z³

The second equation, `t[1] = 3x^2 + 6yz mod g`, lets us isolate the product `yz`. Since `g` is odd and not divisible by 3, `6` is invertible modulo `g`:

```python
A = ((t[1] - 3 * x * x) * pow(6, -1, g)) % g
# A = 196700529653159478502853702857738061678
```

So `yz ≡ A mod g`. Note that `y` and `z` are small enough for `yz` to fit in about 160 bits, so `A` is actually the exact product `yz`, not just its residue; but we do not need that yet.

The third equation is `t[2] = 3x^3 + 18xyz + 3y^3 + 3z^3 mod g`. Dividing by 3, invertible modulo `g`, gives:

```text
t[2] / 3 ≡ x^3 + 6x(yz) + y^3 + z^3  (mod g)
```

Substituting `A` for `yz` yields the sum of cubes:

```python
B = (t[2] * pow(3, -1, g) - pow(x, 3, g) - 6 * x * A) % g
# B = 4344659042579102404438978474016915545
```

so `y^3 + z^3 ≡ B mod g`.

## Solving the cubic modulo g

Let `s = y + z` and `p_yz = yz`. The classic identity gives:

```text
y^3 + z^3 = (y + z)^3 - 3yz(y + z) = s^3 - 3 p_yz s
```

Modulo `g`, with `p_yz ≡ A` and `y^3 + z^3 ≡ B`, this becomes:

```text
s^3 - 3A s - B ≡ 0  (mod g)
```

This is a degree-3 polynomial over the prime field `F_g`. We cannot scan all values of `s` since `g` is a 128-bit number, so we use the standard method without depending on Sage:

1. compute `X^g - X mod f(X)` by fast polynomial exponentiation modulo `f`;
2. take the GCD of `f(X)` and `X^g - X`: by Fermat's little theorem this is the product of the linear factors of `f`, i.e. the roots of `f` in `F_g`;
3. split that product, of degree at most 3, into linear factors with Cantor–Zassenhaus: pick a random polynomial `a` and compute `GCD(h, a^{(g-1)/2} - 1)` to separate roots.

The script `solve.py` implements all of this polynomial arithmetic by hand (multiplication, Euclidean division, GCD, modular exponentiation) without requiring Sage. One implementation detail matters there: in `poly_divmod` you must trim leading zero coefficients after each subtraction, otherwise the `while len(a) >= len(b)` loop may never make progress.

A single root lands in the expected range:

```text
s = 721836643226565293702312
```

It is 80 bits and sits inside `[2^79, 2^81)`, which matches the sum of two numbers in `[2^78, 2^80)`. Since `0 < s < g`, this root modulo `g` coincides with the true integer `s = y + z`. Any other roots modulo `g` fall outside the expected size range.

## Picking the right square root

We know that `y` and `z` are the roots of `T^2 - sT + p_yz = 0`, so the discriminant is:

```text
d^2 = (y - z)^2 = s^2 - 4yz
```

Modulo `g`:

```text
d^2 ≡ s^2 - 4A  (mod g)
```

We compute the square root modulo the prime `g` with general Tonelli–Shanks, needed because `g % 4 = 1`. The script obtains two opposite roots modulo `g`:

```text
d1 = 340282366920938366331313819981223692141  (≈ 128 bits)
d2 = g - d1 = 97132060787450544519700          (77 bits)
```

Which one to keep? `y` and `z` are in `[2^78, 2^80)`, so `|y - z| < 2^80`, tiny compared to `g ≈ 2^128`. We also need `y = (s + d)/2` and `z = (s - d)/2` to be integers: `s^2 - d^2` must be divisible by 4, and `p_yz = (s^2 - d^2)/4` must be positive and congruent to `A` modulo `g`. Only the small root `d = 97132060787450544519700` passes all checks, giving:

```text
y = (s + d) / 2 = 409484352007007919111006   (79 bits)
z = (s - d) / 2 = 312352291219557374591306   (79 bits)
p_yz = yz = 127903375567944680852346249979818716476096513836
```

We immediately check that `y, z ∈ [2^78, 2^80)`, that `y + z = s`, that `yz ≡ A mod g` and `y^3 + z^3 ≡ B mod g`, so all three `t` values are reproduced exactly.

## Rebuilding p and q from the SHA-256 seed

The challenge generator is:

```python
def getPrime(label, x, y, z, bits=512):
    seed = int.from_bytes(sha256(f"{label}_{x}_{y}_{z}".encode()).digest(), "big")
    return nextprime(random.Random(seed).getrandbits(bits))
```

So we compute `getPrime("p", x, y, z)` and `getPrime("q", x, y, z)`. The order of `(x, y, z)` matters because it goes into the hash string; since `y` and `z` are symmetric in the equations, the solver tries `(y, z)` then `(z, y)` and checks `p*q == n`, which confirms the order and values:

```text
p = 11201528414094558542140374817707752417586301602972907293298841970850381817444772957379928516957126098141218617891883361228319829930067200295681835314066409  (512 bits)
q = 5485695238148110026453175564931732681599859872266185280509326134972409165543480433209157529475378135432710690437571017131832512156785871296369036003172321  (511 bits)
p * q == n  →  OK
```

## The complete script

Once `p` and `q` are recovered, RSA decryption is standard: `phi = (p - 1)(q - 1)`, `d = e^{-1} mod phi`, `m = ct^d mod n`, then conversion to bytes. The `solve.py` script does all of it end to end and checks each step:

```python
#!/usr/bin/env python3
"""
Trails (id 123) — solveur complet.

1. x est directement t[0]/3 (pas de réduction mod g).
2. t[1] donne yz mod g ; t[2] donne y^3+z^3 mod g.
3. Avec s=y+z, on obtient le polynôme cubique s^3 - 3*(yz)*s - (y^3+z^3) = 0 mod g.
4. On trouve ses racines modulo le premier g, on sélectionne s dans la plage attendue.
5. d=y-z vérifie d^2 = s^2 - 4yz mod g ; on prend la racine carrée modulaire (Tonelli-Shanks).
6. On reconstruit y,z, puis p,q via les graines SHA-256 du chall.py, et on déchiffre RSA.
"""
import re, random
from hashlib import sha256
from sympy import nextprime


# ---------- Arithmétique polynômiale modulo un nombre premier p ----------
def poly_trim(a, p):
    a = [x % p for x in a]
    while len(a) > 1 and a[-1] == 0:
        a.pop()
    return a


def poly_mul(a, b, p):
    r = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                r[i + j] = (r[i + j] + x * y) % p
    return poly_trim(r, p)


def poly_divmod(a, b, p):
    a = poly_trim(a[:], p)
    b = poly_trim(b[:], p)
    inv_lc = pow(b[-1], -1, p)
    q = [0] * max(1, len(a) - len(b) + 1)
    while len(a) >= len(b) and not (len(a) == 1 and a[0] == 0):
        d = len(a) - len(b)
        c = a[-1] * inv_lc % p
        q[d] = c
        for i, bi in enumerate(b):
            a[d + i] = (a[d + i] - c * bi) % p
        a = poly_trim(a, p)
    return poly_trim(q, p), poly_trim(a, p)


def poly_gcd(a, b, p):
    a, b = poly_trim(a, p), poly_trim(b, p)
    while not (len(b) == 1 and b[0] == 0):
        a, b = b, poly_divmod(a, b, p)[1]
    inv_lc = pow(a[-1], -1, p)
    return [(x * inv_lc) % p for x in a]


def poly_powmod(base, exp, f, p):
    res = [1]
    base = poly_divmod(base, f, p)[1]
    while exp:
        if exp & 1:
            res = poly_divmod(poly_mul(res, base, p), f, p)[1]
        base = poly_divmod(poly_mul(base, base, p), f, p)[1]
        exp >>= 1
    return res


def roots_mod_prime(f, p):
    """Racines dans F_p d'un polynôme de bas degré (Cantor-Zassenhaus)."""
    f = poly_trim(f, p)
    # g = gcd(f, X^p - X) : produit des facteurs linéaires (racines dans F_p)
    xp = poly_powmod([0, 1], p, f, p)
    xm = [(-c) % p for c in xp]
    if len(xm) < 2:
        xm += [0] * (2 - len(xm))
    xm[1] = (xm[1] + 1) % p
    linear = poly_gcd(f, xm, p)

    roots = []
    rng = random.Random(0x7EA115)

    def split(h):
        h = poly_trim(h, p)
        if len(h) == 2:  # a*X + b
            roots.append((-h[0] * pow(h[1], -1, p)) % p)
            return
        if len(h) <= 1:
            return
        while True:
            a = poly_trim([rng.randrange(p) for _ in range(len(h) - 1)], p)
            if len(a) <= 1:
                continue
            pw = poly_powmod(a, (p - 1) // 2, h, p)
            if len(pw) < 2:
                pw += [0] * (2 - len(pw))
            pw[0] = (pw[0] - 1) % p
            d = poly_gcd(h, pw, p)
            if 1 < len(d) < len(h):
                split(d)
                split(poly_divmod(h, d, p)[0])
                return

    split(linear)
    return sorted(set(roots))


# ---------- Racine carrée modulaire (Tonelli-Shanks) ----------
def sqrt_mod_prime(a, p):
    a %= p
    if a == 0:
        return 0
    if pow(a, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(a, q, p), pow(a, (q + 1) // 2, p)
    while t != 1:
        i, tt = 1, t * t % p
        while tt != 1:
            tt = tt * tt % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c, t, r = i, b * b % p, t * b * b % p, r * b % p
    return r


# ---------- Reconstruction des nombres premiers du challenge ----------
def getPrime(label, x, y, z, bits=512):
    seed = int.from_bytes(sha256(f"{label}_{x}_{y}_{z}".encode()).digest(), "big")
    return nextprime(random.Random(seed).getrandbits(bits))


def main():
    txt = open('output.txt').read()
    g = int(re.search(r'g = (\d+)', txt).group(1))
    t = eval(re.search(r't = (\[[^\]]*\])', txt).group(1))
    n = int(re.search(r'n = (\d+)', txt).group(1))
    e = int(re.search(r'e = (\d+)', txt).group(1))
    ct = int(re.search(r'ct = (\d+)', txt).group(1))

    # 1) x : 3x < g donc pas de modulo
    assert t[0] % 3 == 0
    x = t[0] // 3
    assert 2**78 <= x < 2**80
    print(f"x = {x}   ({x.bit_length()} bits)")

    # 2) A = yz mod g ; B = y^3 + z^3 mod g
    inv6 = pow(6, -1, g)
    A = ((t[1] - 3 * x * x) * inv6) % g
    inv3 = pow(3, -1, g)
    B = (t[2] * inv3 - pow(x, 3, g) - 6 * x * A) % g
    print(f"yz mod g     = {A}")
    print(f"y^3+z^3 mod g= {B}")

    # 3) s=y+z : s^3 - 3*A*s - B = 0 mod g
    f = [(-B) % g, (-3 * A) % g, 0, 1]
    roots = roots_mod_prime(f, g)
    print("Racines cubiques mod g :", roots)
    candidates_s = [s for s in roots if 2**79 <= s < 2**81]
    assert len(candidates_s) == 1, candidates_s
    s = candidates_s[0]

    # 4) d=y-z : d^2 = s^2 - 4*yz = s^2 - 4*A mod g
    disc = (s * s - 4 * A) % g
    d0 = sqrt_mod_prime(disc, g)
    assert d0 is not None
    y = z = None
    for d in {d0, (-d0) % g}:
        if d.bit_length() > 81:
            continue
        if (s * s - d * d) % 4:
            continue
        p_yz = (s * s - d * d) // 4
        if p_yz <= 0 or (p_yz - A) % g:
            continue
        yc, zc = (s + d) // 2, (s - d) // 2
        if 2**78 <= yc < 2**80 and 2**78 <= zc < 2**80:
            y, z = yc, zc
            break
    assert y is not None
    print(f"s = y+z = {s}")
    print(f"d = y-z = {y - z}")
    print(f"y = {y}   ({y.bit_length()} bits)")
    print(f"z = {z}   ({z.bit_length()} bits)")
    print(f"p_yz = yz = {(s*s - (y-z)**2)//4}")

    # 5) Retrouver p,q par les graines déterministes (essayer l'ordre y,z puis z,y)
    p = q = None
    for yy, zz in [(y, z), (z, y)]:
        P = getPrime("p", x, yy, zz)
        Q = getPrime("q", x, yy, zz)
        if P * Q == n:
            p, q = P, Q
            print(f"Ordre confirmé : (x, y, z) = ({x}, {yy}, {zz})")
            break
    assert p is not None, "facteurs non retrouvés"
    print(f"p = {p}   ({p.bit_length()} bits)")
    print(f"q = {q}   ({q.bit_length()} bits)")
    assert p * q == n

    # 6) Déchiffrement RSA
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    m = pow(ct, d, n)
    flag = m.to_bytes((m.bit_length() + 7) // 8, 'big')
    print("FLAG =", flag.decode())
    assert pow(m, e, n) == ct
    assert flag.startswith(b"shellmates{") and flag.endswith(b"}")
    # Vérification finale des équations t
    tt = [
        (3 * x) % g,
        (3 * x * x + 6 * y * z) % g,
        (3 * x**3 + 18 * x * y * z + 3 * y**3 + 3 * z**3) % g,
    ]
    assert tt == t
    print("Vérifications: p*q==n, RSA ok, t reproduit -> OK")


if __name__ == '__main__':
    main()
```

Along the way the script checks that `x, y, z` are within bounds, that the three `t` equations are reproduced exactly, that `p*q == n`, and that the decrypted message is valid ASCII `shellmates{...}`. Everything passes, and `pow(m, e, n) == ct` confirms the decryption is correct.

## The flag

```text
shellmates{f3272c9f33b998f0c8b270486ef2cd46}
```
