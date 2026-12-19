# Camel — Crypto (500 pts)

We are given two files: a short `chall.py` and an `output.txt` holding fifteen large integers, each about 527 bits long. The generation script is only a few lines and immediately frames the problem:

```python
from Crypto.Util.number import bytes_to_long, getPrime

flag = b"shellmates{REDACTED}"
a = bytes_to_long(flag)
for _ in range(15):
    b = getPrime(256)
    c = getPrime(128)
    print(a * b + c)
```

Each line `y_i` of `output.txt` is therefore of the form `y_i = a * b_i + c_i`, where `b_i` is a 256-bit prime and `c_i` a 128-bit prime. The value `a` is the flag converted to an integer, roughly 271 bits (the flag is 34 bytes, so 272 bits at most). The `b_i` and `c_i` are regenerated for every line, but `a` stays the same.

## Multiples with a tiny bit of noise

The natural first reflex is to take the GCD of two lines, or divide one by the other. That fails: the `y_i` are not exactly divisible by `a`, each has a remainder `c_i`. But that remainder is small — 128 bits against 256 bits for `b_i` and 271 bits for `a`. In other words, every `y_i` is a multiple of `a` up to an error far smaller than the factors themselves.

Looking at the ratio of two lines gives

```
y_i / y_0 ≈ b_i / b_0
```

with a relative error on the order of `2^-399`. This is an extraordinarily accurate simultaneous rational approximation with a common denominator `b_0` of 256 bits. That is exactly the setting for an approximate common divisor / hidden number lattice attack.

## The lattice that reveals `b_0`

The idea is to look for integers `b_0, b_1, ..., b_14` such that the combinations

```
e_i = b_0 * y_i - b_i * y_0
```

are all small. Substituting the expressions for `y_i` and `y_0`, the `a` terms cancel out:

```
e_i = b_0 (a b_i + c_i) - b_i (a b_0 + c_0)
    = b_0 c_i - b_i c_0
```

So `|e_i| ≈ 2^(256 + 128) = 2^384`, while `b_0` and the `b_i` are of size `2^256`. The vector

```
(b_0, e_1, e_2, ..., e_14)
```

is abnormally short compared to the generic vectors of the network we are about to build.

The following 15×15 matrix does the job:

```
[ 1   y_1   y_2  ...  y_14 ]
[ 0   y_0    0   ...   0   ]
[ 0    0    y_0  ...   0   ]
[ ...                     ]
[ 0    0     0   ...  y_0  ]
```

Taking the integer combination with coefficients `(b_0, -b_1, ..., -b_14)` yields exactly

```
(b_0, b_0 y_1 - b_1 y_0, ..., b_0 y_14 - b_14 y_0) = (b_0, e_1, ..., e_14).
```

Its determinant is `y_0^14`, so the expected Gaussian norm of a generic vector is `det^(1/15) ≈ y_0^(14/15) ≈ 2^492`. Our target vector has a norm around `2^384`, more than 100 bits below that: LLL has no trouble pulling it out of the reduced basis.

## Recovering `a` from the short vector

Once LLL has reduced the basis, we loop over its rows `v`. For each one we set `q = |v[0]|`, which should be `b_0`. We check that `q * y_i - v_i` is divisible by `y_0` for every `i`, which gives `b_i = (q * y_i - v_i) / y_0`. Since `y_0 = a * b_0 + c_0` with `0 <= c_0 < b_0 = q`, the integer division `a = y_0 // q` directly recovers `a`.

All that remains is to validate the candidate: recompute `c_i = y_i - a * b_i` for all fifteen lines, require `0 < c_i < 2^128`, and check that the `b_i` and `c_i` really are primes of the expected sizes. These checks rule out any accidental false positive from LLL.

## The complete script

The challenge solver is `challenges/crypto/camel/solve_camel.py`. It uses `fpylll` for lattice reduction and `sympy` for primality testing.

```python
#!/usr/bin/env python3
from fpylll import IntegerMatrix, LLL
from Crypto.Util.number import long_to_bytes

ys = [int(x) for x in open('output.txt').read().split()]
assert len(ys) == 15
d = len(ys) - 1
y0 = ys[0]

# Lattice of vectors (q, q*y1 - b1*y0, ..., q*y14 - b14*y0)
B = IntegerMatrix(d + 1, d + 1)
B[0, 0] = 1
for i in range(1, d + 1):
    B[0, i] = ys[i]
    B[i, i] = y0
LLL.reduction(B)

found = None
for r in range(d + 1):
    v = [int(B[r, j]) for j in range(d + 1)]
    q = v[0]
    if q == 0:
        continue
    if q < 0:
        q = -q
        v = [-x for x in v]
    # b_i = (q*y_i - v_i) / y0 must be exact
    if any((q * ys[i] - v[i]) % y0 != 0 for i in range(1, d + 1)):
        continue
    bs = [q] + [(q * ys[i] - v[i]) // y0 for i in range(1, d + 1)]
    if any(b <= 0 or b.bit_length() < 200 for b in bs):
        continue
    a = y0 // q
    cs = [ys[i] - a * bs[i] for i in range(len(ys))]
    if all(0 < c < 2**128 for c in cs) and all(ys[i] == a*bs[i]+cs[i] for i in range(len(ys))):
        found = (a, bs, cs)
        break

assert found, "lattice attack failed"
a, bs, cs = found
print("a =", a)
print("flag =", long_to_bytes(a).decode())
print("check all:", all(ys[i] == a*bs[i]+cs[i] for i in range(15)))
print("b bit lengths:", [b.bit_length() for b in bs])
print("c bit lengths:", [c.bit_length() for c in cs])
from sympy import isprime
print("c primes:", all(isprime(c) for c in cs), "b primes:", all(isprime(b) for b in bs))
```

Running it produces:

```
a = 3421007359592797086379764437502728624926678632723221823366982300271756754268286077
flag = shellmates{b4by_LLL_3ich_ya_galil}
check all: True
b bit lengths: [256, 256, ...]
c bit lengths: [128, 128, ...]
c primes: True b primes: True
```

## The flag

The verification is twofold. All fifteen equations `y_i = a * b_i + c_i` hold with the recovered `b_i` and `c_i`; every `b_i` is a 256-bit prime and every `c_i` a positive 128-bit prime; and `long_to_bytes(a)` gives back a complete ASCII string shaped like `shellmates{...}` and ending with `}`. Everything matches, so the flag is:

**`shellmates{b4by_LLL_3ich_ya_galil}`**
