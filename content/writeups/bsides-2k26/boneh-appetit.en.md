# Boneh Appetit (crypto — 500 pts, id 94)

**Author:** sp1n0z4  
**Description:** "well, that's on you"  
**Connection:** `nc crypto-boneh-appetit.challenges.bsides.shellmates.club 11101`  
**Provided file:** `server.py` (inside `challenges/crypto/boneh-appetit/dist.zip`)

We are given a service that never returns the flag. It starts by generating a 1024-bit RSA modulus, a generator `g = 4`, a Diffie-Hellman secret `a`, and four random coefficients `f[0..3]`, then computes a value `lucky` from the flag:

```python
FLAG = os.environ.get("FLAG", "shellmates{dummy_flag}").encode()
assert len(FLAG) <= 36
N = getPrime(512) * getPrime(512)
g, a = 4, randbelow(N)
f = [randbelow(N) for _ in range(4)]
lucky = sum(c * bytes_to_long(FLAG) ** i for i, c in enumerate(f)) % N
print(f"{N = }\n{g = }\nA = {pow(g, a, N)}\n{f = }")

print("Alice hides her lucky number f(flag) behind our Diffie-Hellman secret. Try your luck!")
for _ in range(32):
    X = int(input("your public key > "))
    assert 1 < X < N - 1
    print(f"ticket = {lucky * pow(X, a, N) % N / N}")
```

So there are two steps: first recover `lucky = f(flag) mod N` from the 32 oracle answers, then invert the polynomial `f` at the integer `m = bytes_to_long(FLAG)`, knowing that `len(FLAG) <= 36`, hence `m < 2^288`. The challenge name already gives it away: we are going to do Boneh–Venkatesan (Hidden Number Problem solved with LLL), followed by Coppersmith for the root of a cubic.

## An oracle that divides by N

For each query we pick a public key `X` between 2 and `N - 2`, and the server replies:

```text
ticket = (lucky * X^a mod N) / N
```

What matters here is Python 3's `/` operator on two integers. The residue `lucky * X^a mod N` is a 1024-bit integer, but `residue / N` is converted to an IEEE 754 double-precision float, with roughly 53 bits of mantissa. The ticket therefore reveals the most significant bits of the residue, with a relative error around `2^-53`. Concretely, if we set `u = round(ticket * N)`, then `u` is very close to the true residue modulo `N`.

The immediate problem is that `X^a mod N` depends on `a`, which we do not know. If `X` were chosen arbitrarily, the residue would be useless. This is where the Diffie-Hellman trick comes in: we know `A = g^a mod N`. By choosing `X = g^r mod N` for a random `r` that we pick ourselves, we get:

```text
X^a = (g^r)^a = g^(a*r) = (g^a)^r = A^r  (mod N)
```

`alpha = A^r mod N` can be computed locally. For each query we send `X_i = g^{r_i} mod N` and store `alpha_i = A^{r_i} mod N`. The oracle then returns an approximation of the most significant bits of `lucky * alpha_i mod N`, where everything is known except `lucky`. This is exactly the Hidden Number Problem with most-significant-bit leakage, the classic Boneh–Venkatesan setup.

Why 32 queries? `N` is 1024 bits and each ticket leaks about 53 bits of information about the modular product. With `m = 32` samples we accumulate `32 × 53 = 1696` bits, more than enough to determine the 1024 bits of `lucky`.

## The HNP lattice that recovers lucky

Set `u_i = round(ticket_i * N)`. The rounding error from the float is bounded by `E ≈ N / 2^52`:

```text
lucky * alpha_i - k_i * N - u_i = e_i,   with |e_i| <= E
```

To recover `lucky` through lattice reduction we build a matrix of dimension `m + 2 = 34`. The first `m` rows have `N` on the sample diagonal; the second-to-last row holds the `alpha_i * S` values and a `1` in the `lucky` column; the last row holds the `u_i * S` values and `N` in the last column:

```text
[ N*S   0   ...   0       0   0 ]
[  0   N*S  ...   0       0   0 ]
[ ...                          ]
[ alpha_0*S ... alpha_{m-1}*S   1   0 ]
[ u_0*S     ... u_{m-1}*S       0   N ]
```

The scaling factor `S = 2^54` balances the coordinates. The linear combination `lucky × (alpha row) - (u row) - Σ k_i × (row i)` yields the vector:

```text
( e_0*S, e_1*S, ..., e_{m-1}*S,  lucky,  -N )
```

Each `e_i * S` is on the order of `N` since `E ≈ N / 2^52` and `S = 2^54`, the second-to-last coordinate equals `lucky`, and the last one equals `N`. That vector is unusually short compared to generic lattice vectors, so LLL brings it out. In practice we use `fpylll` with `IntegerMatrix` and `LLL.reduction`. We read `lucky` from the second-to-last column of the short vector (up to sign, hence the check on both `val` and `N - val`), then validate the candidate by verifying that `alpha_i * lucky mod N` stays within `8*E + 16` of `u_i` for all 32 samples. That check avoids running Coppersmith on a wrong candidate.

## Recovering the flag with Coppersmith

Once `lucky` is known, we have:

```text
f[0] + f[1]*m + f[2]*m^2 + f[3]*m^3 ≡ lucky  (mod N)
```

where `m = bytes_to_long(flag)`. The flag is at most 36 bytes, so `m < 2^288`. The modulus `N` is a product of two 512-bit primes, roughly 1024 bits, and `288 < 1024/3`, so `m < N^(1/3)`. This is exactly the bound of Coppersmith's theorem for a small root of a monic degree-3 polynomial modulo `N`. We first make the polynomial monic by multiplying by `f[3]^{-1} mod N`:

```text
F(x) = f[3]^{-1} * (f[0] - lucky + f[1]*x + f[2]*x^2 + f[3]*x^3) mod N
```

For `d = deg F = 3`, we build the standard Coppersmith lattice with `m = 4` and `t = 1`: the polynomials `x^j * N^{m-i} * F(x)^i` for `i = 0..m-1`, `j = 0..d-1`, then `x^j * F(x)^m` for `j = 0..t-1`. Every coefficient of `x^k` is multiplied by `X^k` with `X = 2^288`, the root bound, before LLL. The dimension is `m*d + t = 13`, and reduction is nearly instant, around 0.07 seconds.

After LLL we scan the rows of the reduced matrix. For each row whose coefficients are all divisible by `X^k`, we divide by `X^k` to recover the integer coefficients of a polynomial `h(x)`, then ask `flint.fmpz_poly(coeffs).roots()` for its integer roots. We keep roots `cand` with `0 < cand < X` and `F(cand) ≡ 0 mod N`, and convert them to bytes with `long_to_bytes`. Avoid `sympy.nroots` on polynomials with huge coefficients, as it can be very slow; `python-flint` handles this instantaneously.

## The complete script

The script below, stored in `challenges/crypto/boneh-appetit/solve.py`, handles the connection, the 32 queries, the HNP lattice reduction, Coppersmith and the flag output.

```python
#!/usr/bin/env python3
import socket, re, random, time, sys
from fpylll import IntegerMatrix, LLL
from flint import fmpz_poly
from Crypto.Util.number import long_to_bytes

HOST = 'crypto-boneh-appetit.challenges.bsides.shellmates.club'
PORT = 11101
M_SAMPLES = 32

def polymul(a, b):
    r = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                r[i + j] += x * y
    return r

def coppersmith(f, N, X, m=4, t=1):
    d = len(f) - 1
    fpows = [[1]]
    for _ in range(m):
        fpows.append(polymul(fpows[-1], f))
    polys = []
    for i in range(m):
        Ni = pow(N, m - i)
        for j in range(d):
            polys.append([0] * j + [Ni * c for c in fpows[i]])
    for j in range(t):
        polys.append([0] * j + fpows[m])
    D = max(len(p) for p in polys)
    dim = len(polys)
    M = IntegerMatrix(dim, D)
    for r, p in enumerate(polys):
        for c, coef in enumerate(p):
            M[r, c] = coef * pow(X, c)
    LLL.reduction(M)
    sols = set()
    for r in range(dim):
        row = [M[r, c] for c in range(D)]
        coeffs = []
        xp = 1
        ok = True
        for val in row:
            if val % xp != 0:
                ok = False
                break
            coeffs.append(val // xp)
            xp *= X
        if not ok:
            continue
        while coeffs and coeffs[-1] == 0:
            coeffs.pop()
        if len(coeffs) <= 1:
            continue
        try:
            roots = fmpz_poly(coeffs).roots()
        except Exception:
            continue
        for rt, mult in roots:
            cand = int(rt)
            if 0 < cand < X and sum(c * pow(cand, i, N) for i, c in enumerate(f)) % N == 0:
                sols.add(cand)
    return sols

def solve_hnp(N, alphas, tickets):
    m = len(alphas)
    u = [round(t * N) for t in tickets]
    E = N // (1 << 52)
    S = 1 << 54
    d = m + 2
    M = IntegerMatrix(d, d)
    for i in range(m):
        M[i, i] = N * S
    for i in range(m):
        M[m, i] = alphas[i] * S
    M[m, m] = 1
    for i in range(m):
        M[m + 1, i] = u[i] * S
    M[m + 1, m + 1] = N
    LLL.reduction(M)
    for r in range(d):
        val = abs(M[r, m]) % N
        for cand in {val, (N - val) % N}:
            if cand == 0:
                continue
            good = True
            for i in range(m):
                t = alphas[i] * cand % N
                e = abs(t - u[i])
                e = min(e, N - e)
                if e > 8 * E + 16:
                    good = False
                    break
            if good:
                return cand
    return None

class Conn:
    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=15)
        self.s.settimeout(10)
        self.buf = b''
    def recvuntil(self, tok):
        while tok not in self.buf:
            chunk = self.s.recv(8192)
            if not chunk:
                break
            self.buf += chunk
        i = self.buf.find(tok) + len(tok)
        out = self.buf[:i]
        self.buf = self.buf[i:]
        return out
    def send(self, b):
        self.s.sendall(b)

def main():
    c = Conn()
    head = c.recvuntil(b'your public key > ').decode(errors='replace')
    N = int(re.search(r'N = (\d+)', head).group(1))
    g = int(re.search(r'g = (\d+)', head).group(1))
    A = int(re.search(r'A = (\d+)', head).group(1))
    f = [int(x) for x in re.search(r'f = \[([^\]]+)\]', head).group(1).split(',')]
    print(f'[+] N bits={N.bit_length()}, g={g}, f={f}', file=sys.stderr)
    alphas = []
    tickets = []
    for i in range(M_SAMPLES):
        while True:
            r = random.randrange(1, N)
            X = pow(g, r, N)
            if 1 < X < N - 1:
                break
        alpha = pow(A, r, N)
        c.send(f'{X}\n'.encode())
        resp = c.recvuntil(b'your public key > ' if i < M_SAMPLES - 1 else b'\n').decode(errors='replace')
        # If last response includes prompt-less line; recvuntil(b'\n') might stop at prompt? handle robustly
        if i == M_SAMPLES - 1 and 'ticket =' not in resp:
            # read more
            while 'ticket =' not in resp:
                ch = c.s.recv(8192)
                if not ch: break
                resp += ch.decode(errors='replace')
        mt = re.search(r'ticket = ([0-9.eE+-]+)', resp)
        if not mt:
            # try reading raw more from socket
            data = resp.encode(errors='replace')
            while b'ticket =' not in data:
                ch = c.s.recv(8192)
                if not ch: break
                data += ch
            mt = re.search(r'ticket = ([0-9.eE+-]+)', data.decode(errors='replace'))
        ticket = float(mt.group(1))
        alphas.append(alpha)
        tickets.append(ticket)
    c.s.close()
    print('[+] collected 32 tickets', file=sys.stderr)
    lucky = solve_hnp(N, alphas, tickets)
    print(f'[+] lucky recovered: {lucky is not None}', file=sys.stderr)
    assert lucky is not None
    # f(m) - lucky = 0 mod N, monic degree 3
    cinv = pow(f[3], -1, N)
    poly = [(f[0] - lucky) * cinv % N, f[1] * cinv % N, f[2] * cinv % N, 1]
    X_bound = 1 << (8 * 36)
    roots = coppersmith(poly, N, X_bound, m=4, t=1)
    for rt in roots:
        b = long_to_bytes(rt)
        if b.startswith(b'shellmates{') and b.endswith(b'}'):
            print(b.decode())
            return
    print('[!] roots:', roots, file=sys.stderr)
    for rt in roots:
        print(long_to_bytes(rt))

if __name__ == '__main__':
    main()
```

You need the `fpylll`, `cysignals`, `python-flint` and `pycryptodome` packages. A run produces the following output:

```text
$ cd challenges/crypto/boneh-appetit
$ python3 solve.py
[+] N bits=1024, g=4, f=[92350220524765105789062880190649878956338858158181052184743365586934871932028542779673883498370406324035099587307550993855565271236966826865897684292169446137567901013327272051241695603204608754398043314999250388794851810533002870455773686050406835410200019462591793747071104973442874733894343640113126862037, ...]
[+] collected 32 tickets
[+] lucky recovered: True
shellmates{3v3n_th3_w4lls_h4v3_34rs}
```

The candidate `lucky` is checked against all 32 congruences before we touch the polynomial, and the recovered root is checked again against `f(cand) ≡ lucky mod N`. Both steps agree: the resulting flag is the one that produced `lucky`.

## The flag

```text
shellmates{3v3n_th3_w4lls_h4v3_34rs}
```
