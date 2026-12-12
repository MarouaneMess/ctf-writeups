# mekri's revenge — AlphaCTF 2026

**Category:** Cryptography  
**Points:** 458  
**Author:** derrm  
**Flag:** `Alphactf{lifting_cords_to_the_limit}`

> Projective coordinates, a double eigenvalue, and another Jordan block.

This is the companion to *messabihi's dillema*. The transformation was a
projective linear map given by a 3×3 matrix, and the exponent `n` had to be
recovered from the normalised output coordinates.

---

## 1. The matrix

```text
M = [ 2  1  1 ]
    [ 0  3  1 ]
    [-2  2  3 ]
```

The characteristic polynomial factors as:

```text
χ_M(λ) = (λ−2)(λ−3)²
```

The eigenvalue `3` has algebraic multiplicity 2 and a Jordan block of size 2.
As in the previous challenge, the `3^n` factor is not the whole story:

```text
J = 3I + N,   N² = 0
J^n = 3^n I + n · 3^(n−1) · N
```

The extra term is proportional to `n`.

## 2. Recovering n

After normalising the projective coordinates, the scalar factor cancels and the
ratios give a linear equation in `n`. For the handout coefficients the formula
was:

```text
n = 3(2x_n − y_n) / (−2x_n + 2y_n + 1)   mod p
```

Implementation:

```python
from Crypto.Util.number import long_to_bytes

p = ...
x_n = ...
y_n = ...

num = 3 * (2 * x_n - y_n)
den = -2 * x_n + 2 * y_n + 1
n = num * pow(den % p, -1, p) % p

print(long_to_bytes(n))
```

The result was ASCII and decoded to the flag.

## 3. Flag

```text
Alphactf{lifting_cords_to_the_limit}
```

“Lifting coords to the limit” is a fitting description: the solve is pure
linear algebra on projective coordinates, not a brute-force search.

## 4. Takeaway

When a projective transformation has a repeated eigenvalue, the normalised
coordinates carry a term linear in the iteration count. That leak is usually
enough to solve for `n` with one modular inverse.
