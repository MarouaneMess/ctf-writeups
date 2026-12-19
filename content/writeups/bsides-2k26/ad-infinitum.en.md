# Ad Infinitum (crypto — 500 pts, id 93)

*Ad Infinitum*, by sp1n0z4, gives us only a cryptic line in the description: "even a toddler can solve this". We get `chall.py` and an `output.txt` (packed together in `challenges/crypto/ad-infinitum/dist.zip`). The script derives a value from the flag bytes and prints a huge expression involving a square root. The whole trick is spotting the mathematical structure hidden behind those numbers that are hundreds of digits long.

The generator is very short:

```python
import os
from secrets import randbelow

FLAG = os.environ.get("FLAG", "shellmates{dummy_flag}").encode()

p, P, q, Q = 1, 0, 0, 1
for b in FLAG:
    p, P, q, Q = b * p + P, p, b * q + Q, q

k = 2**19 + randbelow(2**19)
print(f"k*x = ({k * (p - Q)} + sqrt({k * k * ((p - Q) ** 2 + 4 * P * q)})) / {2 * q}")
```

And the output we have to work with is:

```
k*x = (22993305040496212199564251251573930464567674964013546756728123073588512993022890 + sqrt(528839188471066188227542804370988365759087220331191080206978715915846347139240578943759960784661257541235863795329623797791163245679374361601756155950431149300)) / 706011670521438915259813557152980065292957205939401745313997755293994406
```

## The loop that hides a continued fraction

The first thing that stands out is the update `p, P = b*p + P, p` (and its twin for `q, Q`). That is exactly the recurrence for the numerators and denominators of continued-fraction convergents. For a sequence of partial quotients `b0, b1, ..., bn`, the convergents `p_i / q_i` satisfy:

```
p_i = b_i * p_{i-1} + p_{i-2}
q_i = b_i * q_{i-1} + q_{i-2}
```

with initial conditions `p_{-1}=1, p_{-2}=0, q_{-1}=0, q_{-2}=1`. The loop starts from precisely `p, P, q, Q = 1, 0, 0, 1`, and after each flag byte `b`, `p/q` becomes the current convergent while `P/Q` keeps the previous one. So the partial quotients `b` are just the ASCII bytes of the flag, read in order.

## Why the printed expression is a quadratic irrational

After the loop, `p/q` is the final convergent and `P/Q` the previous one. The value `x` printed by the script is the **purely periodic** continued fraction with period `[b0, b1, ..., bn]`:

```
x = [b0; b1, ..., bn, b0, b1, ..., bn, ...]
```

We can check this by stating that the fraction equals itself one period later:

```
x = (p*x + P) / (q*x + Q)
=> q*x^2 + Q*x = p*x + P
=> q*x^2 - (p - Q)*x - P = 0
```

The positive root of this quadratic is:

```
x = ((p - Q) + sqrt((p - Q)^2 + 4*P*q)) / (2*q)
```

The script does not print `x` directly, though — it prints `k*x`. Since `sqrt(k*k*T) = k*sqrt(T)` for `k > 0`, we get exactly the form that is printed:

```
k*x = (k*(p - Q) + k*sqrt((p - Q)^2 + 4*P*q)) / (2*q)
```

The integer `k` is chosen at random in `[2^19, 2^20)`: it is just a 20-bit scaling factor meant to hide the value of `x`.

## Recovering the flag from the output

Once we know `k`, we compute `x = V / k` (where `V` is the numeric value of the expression) and expand `x` as a continued fraction with the usual algorithm:

```
a0 = floor(x)
x1 = 1 / (x - a0)
a1 = floor(x1)
...
```

The resulting sequence has to start with the ASCII codes of `shellmates{`:

```
115, 104, 101, 108, 108, 109, 97, 116, 101, 115, 123, ...
```

and then repeat with a period equal to the flag length.

The easiest way to find `k` is to sweep all `2^19` possible values (about 524,000): that takes no time at all. We can narrow it down further by noting that the flag starts with `'s'` (115), so `floor(V/k) = 115`; this only leaves a small window of `k` around `V/115`. For each candidate, we expand the continued fraction and check that the successive terms stay in the printable ASCII range (32..126).

One practical detail is critical: `V` must be computed with **high precision**. `V` is a large quadratic irrational, and each continued-fraction step amplifies rounding errors. With `Decimal` set to 300 significant digits, the terms go wrong after a few dozen partial quotients. Raising it to `getcontext().prec = 1000` easily gives more than 120 exact terms, which is plenty to see two complete periods of the flag.

## The solution script

The script below, available at `challenges/crypto/ad-infinitum/solve.py`, reads the three integers from `output.txt`, computes `V`, sweeps `k`, extracts the partial quotients, detects the period and rebuilds the string:

```python
#!/usr/bin/env python3
"""Solveur pour Ad Infinitum (crypto, id 93)."""
import re, time
from decimal import Decimal, getcontext
from pathlib import Path

def solve(path='output.txt'):
    s = Path(path).read_text()
    A_s, B_s, C_s = re.findall(r'\d+', s)
    A, B, C = int(A_s), int(B_s), int(C_s)
    getcontext().prec = 1000
    V = (Decimal(A) + Decimal(B).sqrt()) / Decimal(C)  # V = k * x

    for k in range(2**19, 2**20):
        x = V / k
        if int(x) != ord('s'):
            continue
        y = x
        terms = []
        ok = True
        for _ in range(120):
            ai = int(y)
            if not (32 <= ai <= 126):
                ok = False
                break
            terms.append(ai)
            y = 1 / (y - ai)
        if not ok:
            continue
        # vérifie que la suite de termes est périodique (x est un irrationnel
        # quadratique purement périodique dont la période est le flag)
        for period in range(1, len(terms) // 2):
            if all(terms[i] == terms[i + period] for i in range(len(terms) - period)):
                flag = ''.join(chr(c) for c in terms[:period])
                if flag.startswith('shellmates{') and flag.endswith('}'):
                    return k, flag
    return None, None

if __name__ == '__main__':
    import sys
    t0 = time.time()
    path = sys.argv[1] if len(sys.argv) > 1 else 'output.txt'
    k, flag = solve(path)
    print(f'k = {k}')
    print(f'flag = {flag}')
    print(f'({time.time()-t0:.2f}s)')
```

We run it against the decompressed output file:

```
$ cd challenges/crypto/ad-infinitum
$ python3 solve.py /tmp/opencode/agents/agent_d/adinf/output.txt
k = 566390
flag = shellmates{n0th1ng_n3w_und3r_th3_sun}
(0.46s)
```

For `k = 566390`, the first partial quotients are:

```
[115, 104, 101, 108, 108, 109, 97, 116, 101, 115, 123, 110, 48, 116, 104, 49, 110,
 103, 95, 110, 51, 119, 95, 117, 110, 100, 51, 114, 95, 116, 104, 51, 95, 115, 117,
 110, 125, 115, 104, 101, ...]
```

We can clearly read `shellmates{` at the start, `}` at the 37th term, and then the sequence starts over at `115, 104, 101, ...`: the period of length 37 repeats exactly as expected.

The final flag is:

```
shellmates{n0th1ng_n3w_und3r_th3_sun}
```
