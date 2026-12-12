# messabihi's dillema — AlphaCTF 2026

**Category:** Cryptography  
**Points:** 458  
**Author:** derrm  
**Flag:** `Alphactf{whos_jacob_anyways}`

> A matrix, a repeated eigenvalue, and a counter that does not need a discrete
> logarithm.

The transformation had an eigenvalue with multiplicity, so the matrix was not
diagonalisable. That is exactly what makes the counter recoverable: a Jordan
block grows linearly in `n`.

---

## 1. The matrix and its characteristic polynomial

Write the linear transformation as a matrix `M` and compute

```text
χ_M(λ) = det(λI − M)
```

The handout had a repeated eigenvalue `7`, with a Jordan block

```text
J = 7I + N,   N² = 0
```

## 2. The key identity

For a Jordan block with `N² = 0`:

```text
J^n = 7^n I + n · 7^(n−1) · N
```

The first term is scalar and the second is linear in `n`. After normalising the
published coordinates, the scalar `7^n` factor cancels out of the ratios, and
what remains is a **linear equation in `n`** over the prime field. No discrete
log required.

The solve was:

1. build the matrix and its characteristic polynomial;
2. put it in Jordan form (or isolate the nilpotent part);
3. express the published coordinates as `J^n` applied to a known vector;
4. divide out the scalar factor and solve for `n`;
5. convert `n` to bytes and verify that the transformation reproduces the
   published coordinates.

```python
from Crypto.Util.number import long_to_bytes

p = ...
n = ...          # recovered linearly from the coordinate ratios
print(long_to_bytes(n))
```

## 3. Flag

```text
Alphactf{whos_jacob_anyways}
```

The name is a Jordan-form joke: “who's Jacob?” — Jacobi, Jordan, same family of
linear-algebra pain.

## 4. Takeaway

Repeated eigenvalues are not a dead end. If the matrix has a non-trivial Jordan
block, exponentiation produces an `n·λ^(n−1)` term, and that linear dependence
often leaks the exponent directly.
