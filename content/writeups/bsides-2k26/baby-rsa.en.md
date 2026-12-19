# Baby RSA — Warmup (id 66, 250 pts)

"Let's warm up for crypto" — that is the whole prompt for Baby RSA. The author is `0xy4c1n3`, and the provided file is a `dist.zip` archive containing the generation script `chall.py` and the public values `output.txt`.

```text
$ unzip -l dist.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
      513  2026-12-14 12:16   chall.py
      637  2026-12-14 12:19   output.txt
```

So we are dealing with a classic RSA setup: `n`, `e` and the ciphertext `c`. The clue hides in the way `q` is built.

## A lazy key generation

The generation script immediately exposes the issue:

```python
from Crypto.Util.number import getPrime, GCD, isPrime, bytes_to_long
from secrets import randbelow

flag = open("flag.txt", "rb").read().strip()
m = bytes_to_long(flag)
e = 65537

while True:
    p = getPrime(512)
    q = p + 2 * randbelow(2**20)
    while not isPrime(q):
        q += 2

    n = p * q
    phi = (p - 1) * (q - 1)
    if p != q and GCD(e, phi) == 1:
        break

c = pow(m, e, n)
```

The public values are:

```text
n = 108386938383674273713120221465355085952650988132477638117722329588533973954396176820144854307773863246508768543349050276248346871442880349430155689280392214573468936154261530520046819415182284713076148811164038845078988301757090546806664411523913964459305863150123937733463451959479159408634753324097501762251
e = 65537
c = 43043588010288931118399840738036553188690111562459172504711410100561169890182710102181912082601412086883540249469943182231623675536271643237973492284392451151399812180892087822099683826928398458082031020729871371312845456744724313094654883755447034748158813199449970372952037928050175768287763025521386856758
```

`p` is a large 512-bit prime, but `q` is chosen **very close to `p`**: the initial gap is at most `2 * (2**20 - 1)`, about 2 million. The loop that adds 2 until it hits a prime only adds a few hundred at most. In short:

```text
|q - p| < 2^21   (about 20 bits)
```

While `p` and `q` are both 512 bits. In a properly generated RSA key the two primes are independent and `q - p` is on the order of `2^511`; here they are nearly identical.

## Why Fermat hits it right away

When the two factors are that close, Fermat's factorization method becomes remarkably efficient. We write:

```text
n = p * q = ((p + q) / 2)^2 - ((p - q) / 2)^2
```

Setting `a = (p + q) / 2` and `b = (q - p) / 2` gives `n = a^2 - b^2`. We start at `a = ceil(sqrt(n))` and increment `a` by 1 until `a^2 - n` is a perfect square `b^2`; at that point, `p = a - b` and `q = a + b`.

The number of iterations depends directly on the gap `q - p`. Here, `q - p` is only 544,170: `sqrt(n)` is already extremely close to `(p + q) / 2`, so much so that `a = floor(sqrt(n)) + 1` gives the right `a` on the very first try.

We can check this in a few lines of Python:

```python
import math

a = math.isqrt(n) + 1
b2 = a*a - n
b = math.isqrt(b2)
print(b*b == b2)   # True
```

`a^2 - n` is immediately a perfect square. We recover `p = a - b` and `q = a + b`, then derive the private key:

```python
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)
m = pow(c, d, n)
flag = long_to_bytes(m)
```

The size of `n` (1024 bits) is not the point: what matters is the tiny gap between `p` and `q`. Classic attacks against a small `e` or a small `d` (Wiener) do not apply here, since `e = 65537` and `d` has nothing special about it.

## The solving script

The complete script `challenges/warmup/baby-rsa/solve.py` reads `output.txt` directly, or pulls it from `dist.zip` if it has not been extracted, then applies Fermat and decrypts:

```python
#!/usr/bin/env python3
"""Baby RSA (id 66) — factorisation de Fermat car p et q sont tres proches."""
import math
import re
import zipfile
from pathlib import Path

from Crypto.Util.number import long_to_bytes


def load_output(base: Path) -> str:
    txt = base / "output.txt"
    if txt.exists():
        return txt.read_text()
    with zipfile.ZipFile(base / "dist.zip") as zf:
        return zf.read("output.txt").decode()


def main() -> None:
    base = Path(__file__).resolve().parent
    text = load_output(base)
    n = int(re.search(r"n = (\d+)", text).group(1))
    e = int(re.search(r"e = (\d+)", text).group(1))
    c = int(re.search(r"c = (\d+)", text).group(1))

    if math.isqrt(n) ** 2 == n:
        raise SystemExit("n est un carre parfait, cas inattendu")

    a = math.isqrt(n) + 1
    for step in range(1_000_000):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p * q == n:
                break
        a += 1
    else:
        raise SystemExit("Fermat n'a rien trouve")

    print(f"[+] Fermat : trouve en {step} iteration(s)")
    print(f"[+] p = {p}")
    print(f"[+] q = {q}")
    print(f"[+] q - p = {q - p} (environ {abs(q - p).bit_length()} bits)")

    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    m = pow(c, d, n)
    flag = long_to_bytes(m).decode()
    print(f"[+] FLAG = {flag}")


if __name__ == "__main__":
    main()
```

When run, the output confirms that the very first value of `a` is enough:

```text
$ python3 solve.py
[+] Fermat : trouve en 0 iteration(s)
[+] p = 10410904782182683746933478010651227898061032257372598125151785516853381028580185547866017786628552505446935630882415581762645586835641155521056671450888489
[+] q = 10410904782182683746933478010651227898061032257372598125151785516853381028580185547866017786628552505446935630882415581762645586835641155521056671451432659
[+] q - p = 544170 (environ 20 bits)
[+] FLAG = shellmates{4a530388554fdd65e793139981cdd4fb}
```

## Checking the factorization and reading the flag

The script checks `p * q == n` before leaving the loop, and the computed gap `q - p = 544170` fits in 20 bits next to the 512-bit `p` and `q`. Decryption yields a readable `shellmates{...}` message, which confirms both the factorization and the reconstructed private key.

## The flag

```text
shellmates{4a530388554fdd65e793139981cdd4fb}
```
