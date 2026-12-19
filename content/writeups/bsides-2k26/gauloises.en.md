# Gauloises (crypto — 500 pts, id 49)

Gauloises is a cryptography challenge by krypt00 whose entire description is one line: "Izouss would have loved this challenge". We are given a connection to `nc crypto-gauloises.challenges.bsides.shellmates.club 11104` and a `dist.zip` archive containing a single `server.py`. The server generates a slightly unusual RSA instance, prints `n = p*q`, the exponent `e = 17`, and sixteen integers `w[i]`, and then asks us for `p` and `q`. What makes this tricky is the timer: once the parameters are printed, we have less than five seconds to answer. There is no way to launch a generic SMT solver on 512-bit numbers in that window; we need a direct, structured, fast reconstruction.

## What the server builds

The provided code starts by drawing two 512-bit primes, `p` and `q`, requiring that neither `p - 1` nor `q - 1` is divisible by `e = 17`:

```python
e = 17
while True:
    p, q = getPrime(512), getPrime(512)
    if (p - 1) % e and (q - 1) % e:
        break

n = p * q
dp, dq = pow(e, -1, p - 1), pow(e, -1, q - 1)

M = (1 << 32) - 1
P = [(p >> (32 * i)) & M for i in range(16)]
Q = [(q >> (32 * i)) & M for i in range(16)]
DP = [(dp >> (32 * i)) & M for i in range(16)]
DQ = [(dq >> (32 * i)) & M for i in range(16)]

w = [
    (P[i] ^ (DP[i] >> 3)) + ((Q[i] ^ DQ[i]) << 8) + (P[i] & Q[i])
    for i in range(16)
]

print(f"n = {n}")
print(f"e = {e}")
print(f"w = {w}", flush=True)
```

In other words, `p`, `q`, `dp` and `dq` are split into sixteen 32-bit limbs in base `B = 2^32`, and each index `i` yields a word `w[i]` computed from the limbs at the same rank:

```text
w[i] = (P[i] XOR (DP[i] >> 3)) + ((Q[i] XOR DQ[i]) << 8) + (P[i] AND Q[i])
```

Each `w[i]` grows up to about 41 bits: the `(Q ^ DQ) << 8` term already spans 40 bits, and adding the other two terms can produce a carry. Across all sixteen words we therefore have roughly 16 × 41 = 656 bits of information to recover a 512-bit secret (`p`, since `q = n / p`). That is plenty, but the information is thoroughly mixed by XORs, ANDs and additions with carries.

The service then asks:

```python
start = time.time()
ans_p = int(input("p = ").strip())
ans_q = int(input("q = ").strip())
if time.time() - start > 5:
    print("Too slow")
elif {ans_p, ans_q} == {p, q}:
    print(f"Well done here is your flag: {flag}")
else:
    print("Wrong")
```

## Linking `dp` back to `p` through the small exponent

The first key insight is that `e = 17` is tiny and that `dp = 17^{-1} mod (p - 1)`. By the definition of the modular inverse, there is an integer `kp` such that:

```text
17 * dp = kp * (p - 1) + 1 = kp * p - kp + 1
```

with `1 <= kp <= 16`, because `dp < p - 1` and `17 * dp` is still strictly less than `17 * (p - 1)`. The same holds for `q` and `dq`, with an integer `kq` also between 1 and 16. There are only `16 × 16 = 256` possible pairs `(kp, kq)`. And crucially, for a fixed pair, the limb `DP[i]` is fully determined by `P[i]` and a small carry, while `DQ[i]` is determined by `Q[i]` and a small carry.

Let us write down the recurrence. Set `c_0 = kp - 1`. After processing limbs `0..i-1`, we maintain a carry `c_i` such that:

```text
17 * (sum of DP[0..i-1] * B^j) - kp * (sum of P[0..i-1] * B^j) - (1 - kp) = c_i * B^i
```

For the final equality to hold exactly, `DP[i]` must cancel the current term modulo `B`:

```text
c_i + 17*DP[i] - kp*P[i] ≡ 0  (mod B)
```

Since 17 is invertible modulo `2^32`, we get directly:

```text
DP[i] = 17^{-1} * (kp * P[i] - c_i)  mod 2^32
c_{i+1} = (c_i + 17*DP[i] - kp*P[i]) / 2^32
```

The carry `c_i` stays tiny, roughly between -16 and 17, and at the very end we need `c_16 = 0`. The exact same formula applies to `q` and `dq`, with `kq` and a carry `d_i`. This local relation between `P[i]` and `DP[i]` (and between `Q[i]` and `DQ[i]`) is what makes a limb-by-limb reconstruction possible without ever handling `p` or `dp` as full integers.

## The product `p * q = n` as a per-limb constraint

The remaining piece is linking `Q[i]` to `P[i]`. Let `n_i` be the 32-bit limbs of `n = p * q`. When multiplying `p` and `q` in base `B`, the limb at position `i` of the product is:

```text
S_i = carry_i + sum_{a+b=i} P[a]*Q[b]
```

and we need `S_i ≡ n_i (mod B)`, with outgoing carry `carry_{i+1} = S_i // B`. If all limbs of `p` and `q` with weight less than `i` are already known, the congruence at rank `i` becomes:

```text
P[0]*Q[i] + P[i]*Q[0] + middle(i) + carry_i ≡ n_i (mod B)
```

where `middle(i)` collects the terms `P[a]*Q[b]` with `a + b = i` and `a, b >= 1`. Since `p` is an odd prime, `P[0]` is odd and therefore invertible modulo `2^32`. For a given `P[i]` we immediately obtain:

```text
Q[i] = P[0]^{-1} * (n_i - carry_i - middle(i) - P[i]*Q[0])  mod 2^32
```

So, for a pair `(kp, kq)` and known previous limbs, `Q[i]` is an affine function of `P[i]` modulo `2^32`, and so are `DP[i]` and `DQ[i]`. Only one 32-bit unknown per rank remains, `P[i]`, constrained by an approximately 41-bit `w[i]`.

## Bit-by-bit reconstruction

The final trick is to recover `P[i]` with a DFS over its bits, least significant first. The operations `XOR`, `AND`, addition and multiplication by constants modulo `2^k` all behave nicely under this truncation: knowing `P[i] mod 2^k` determines `Q[i] mod 2^k`, `DP[i] mod 2^k` and `DQ[i] mod 2^k`. We can therefore check the low bits of `w[i]` as we go.

One subtlety is the shift `DP[i] >> 3`: to check the `m` low bits of `w[i]`, we need to know `DP[i]` on `m + 3` bits, hence `P[i]` on `m + 3` bits. Concretely, after fixing `k + 1` bits of `P[i]`, we can verify `m = (k + 1) - 3` bits of `w[i]`. The top twelve bits of `w[i]`, beyond the 29 verified bits, are only checked once all 32 bits of `P[i]` are known, by computing the full formula.

The starting conditions matter too. Bit 0 of `P[0]` is forced to 1 because `p` is odd. For `i = 0`, the product congruence directly gives `Q[0] = n_0 * P[0]^{-1} mod 2^32`: the 2-adic inverse can also be computed bit by bit, which filters branches right from the first bits. At each bit, the `w` constraint eliminates roughly half of the branches, keeping the candidate set tiny. We try the 256 pairs `(kp, kq)`, reconstruct limb 0, then limbs 1 to 15 while propagating the carries `c_i`, `d_i` and `carry_i`, and finally check `p * q == n`.

In practice, the whole solve runs in 0.1 to 0.2 seconds, far below the five-second limit enforced by the server.

## The full script

The script `challenges/crypto/gauloises/solve.py` implements the entire attack. `find_candidates_word(...)` performs the bit-by-bit DFS for the current limb, handling limb 0 separately (`Q[0] = n_0 / P[0] mod 2^32`) and the following limbs through the affine relation coming from the product. `solve(n, w)` loops over the `kp, kq` pairs and then over the sixteen limbs; `local_test()` generates a random instance to check the solver offline, and `remote()` connects to the service, parses `n` and `w`, solves, and sends `p` then `q`.

```python
#!/usr/bin/env python3
"""Solveur pour Gauloises (crypto, id 49).

Le service imprime n = p*q, e = 17 et 16 mots de 32 bits w[i] construits a
partir des mots de p, q, dp et dq. On reconstruit p et q mot par mot, du poids
faible vers le poids fort, en resolvant les contraintes bit par bit.

Usage:
  python3 solve.py test          # auto-test local avec un p,q aleatoire
  python3 solve.py               # attaque le service distant
"""
import sys, time, re, socket, random

B = 1 << 32
MASK = B - 1
INV17 = pow(17, -1, B)
E = 17
HOST = 'crypto-gauloises.challenges.bsides.shellmates.club'
PORT = 11104


def find_candidates_word(i, P_prev, Q_prev, kp, kq, c, d, prod_carry, w_i, n_chunks):
    """Genere les valeurs possibles du mot i verifiant w_i.

    Les mots DP_i/DQ_i sont lies a P_i/Q_i par les retenues de la division
    exacte 17*dp = kp*p - kp + 1 (et idem pour q/dq). Le mot Q_i est lie a P_i
    par la multiplication p*q = n. On choisit donc les bits de P_i de poids
    faible a fort, et on verifie a chaque etape les bits de w_i deja fixes.
    """
    if i == 0:
        n0 = n_chunks[0]
        c0, d0 = kp - 1, kq - 1

        def rec_bits(k, P):
            if k == 32:
                P0 = P
                Q0 = (n0 * pow(P0, -1, B)) % B
                DP0 = (INV17 * (kp * P0 - c0)) % B
                DQ0 = (INV17 * (kq * Q0 - d0)) % B
                calc = (P0 ^ (DP0 >> 3)) + ((Q0 ^ DQ0) << 8) + (P0 & Q0)
                if calc == w_i:
                    cn = (c0 + 17 * DP0 - kp * P0) // B
                    dn = (d0 + 17 * DQ0 - kq * Q0) // B
                    pc = (P0 * Q0) // B
                    yield (P0, Q0, DP0, DQ0, cn, dn, pc)
                return
            modk1 = 1 << (k + 1)
            for bit in (0, 1):
                if k == 0 and bit == 0:
                    continue  # p est impair
                Pn = P | (bit << k)
                kk = k + 1
                if kk >= 3:
                    m = kk - 3
                    modm = 1 << m
                    Pmod = Pn % modm
                    invP = pow(Pn, -1, modk1)
                    Qmod = (n0 * invP) % modk1
                    DPmod = (INV17 * (kp * Pn - c0)) % modk1
                    DQmod = (INV17 * (kq * Qmod - d0)) % modk1
                    DPm = DPmod % (1 << (m + 3))
                    X = Pmod ^ (DPm >> 3)
                    Zm = Pmod & (Qmod % modm)
                    Ym = ((Qmod ^ DQmod) << 8) % modm if m > 8 else 0
                    if ((X + Ym + Zm) % modm) != (w_i % modm):
                        continue
                yield from rec_bits(kk, Pn)

        yield from rec_bits(0, 0)
    else:
        P0, Q0 = P_prev[0], Q_prev[0]
        invP0 = pow(P0, -1, B)
        C = (Q0 * invP0) % B
        mid = sum(P_prev[a] * Q_prev[i - a] for a in range(1, i))
        rhs = (n_chunks[i] - prod_carry - mid) % B
        A = (rhs * invP0) % B
        # Q_i = A - C * P_i (mod 2^32)

        def rec_bits(k, P):
            if k == 32:
                Pi = P
                Qi = (A - C * Pi) % B
                DPi = (INV17 * (kp * Pi - c)) % B
                DQi = (INV17 * (kq * Qi - d)) % B
                calc = (Pi ^ (DPi >> 3)) + ((Qi ^ DQi) << 8) + (Pi & Qi)
                if calc == w_i:
                    S = prod_carry + P0 * Qi + Pi * Q0 + mid
                    if S % B != n_chunks[i] % B:
                        return
                    cn = (c + 17 * DPi - kp * Pi) // B
                    dn = (d + 17 * DQi - kq * Qi) // B
                    yield (Pi, Qi, DPi, DQi, cn, dn, S // B)
                return
            kk = k + 1
            modk1 = 1 << kk
            for bit in (0, 1):
                Pn = P | (bit << k)
                if kk >= 3:
                    m = kk - 3
                    modm = 1 << m
                    Pmod = Pn % modm
                    Qmod = (A - C * Pn) % modk1
                    DPmod = (INV17 * (kp * Pn - c)) % modk1
                    DQmod = (INV17 * (kq * Qmod - d)) % modk1
                    DPm = DPmod % (1 << (m + 3))
                    X = Pmod ^ (DPm >> 3)
                    Zm = Pmod & (Qmod % modm)
                    Ym = ((Qmod ^ DQmod) << 8) % modm if m > 8 else 0
                    if ((X + Ym + Zm) % modm) != (w_i % modm):
                        continue
                yield from rec_bits(kk, Pn)

        yield from rec_bits(0, 0)


def solve(n, w):
    nchunks = [(n >> (32 * i)) & MASK for i in range(32)]
    solutions = []

    def dfs_word(i, P, Q, kp, kq, c, d, pc):
        if i == 16:
            p = sum(P[j] << (32 * j) for j in range(16))
            q = sum(Q[j] << (32 * j) for j in range(16))
            if p * q == n:
                solutions.append((p, q))
            return
        for (Pi, Qi, DPi, DQi, cn, dn, pcn) in find_candidates_word(
                i, P, Q, kp, kq, c, d, pc, w[i], nchunks):
            dfs_word(i + 1, P + [Pi], Q + [Qi], kp, kq, cn, dn, pcn)

    for kp in range(1, 17):
        for kq in range(1, 17):
            if solutions:
                return solutions
            for (P0, Q0, DP0, DQ0, c1, d1, pc1) in find_candidates_word(
                    0, [], [], kp, kq, 0, 0, 0, w[0], nchunks):
                dfs_word(1, [P0], [Q0], kp, kq, c1, d1, pc1)
    return solutions


def local_test():
    from Crypto.Util.number import getPrime
    while True:
        p, q = getPrime(512), getPrime(512)
        if (p - 1) % E and (q - 1) % E:
            break
    n = p * q
    dp, dq = pow(E, -1, p - 1), pow(E, -1, q - 1)
    P = [(p >> (32 * i)) & MASK for i in range(16)]
    Q = [(q >> (32 * i)) & MASK for i in range(16)]
    DP = [(dp >> (32 * i)) & MASK for i in range(16)]
    DQ = [(dq >> (32 * i)) & MASK for i in range(16)]
    w = [(P[i] ^ (DP[i] >> 3)) + ((Q[i] ^ DQ[i]) << 8) + (P[i] & Q[i])
         for i in range(16)]
    t0 = time.time()
    sols = solve(n, w)
    print(f'[{time.time()-t0:.3f}s] {len(sols)} solution(s), '
          f'p,q corrects: {bool(sols and {sols[0][0], sols[0][1]} == {p, q})}')


def remote():
    s = socket.create_connection((HOST, PORT), timeout=10)
    s.settimeout(5)
    data = b''
    while b'p = ' not in data:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    txt = data.decode(errors='replace')
    print(txt, end='')
    n = int(re.search(r'n = (\d+)', txt).group(1))
    w = [int(x) for x in re.search(r'w = \[([^\]]+)\]', txt).group(1).split(',')]
    t0 = time.time()
    sols = solve(n, w)
    print(f'\n[+] p,q trouves en {time.time()-t0:.3f}s ({len(sols)} solution)')
    if not sols:
        print('[-] echec')
        return
    p, q = sols[0]
    s.sendall(f'{p}\n{q}\n'.encode())
    out = b''
    while True:
        try:
            chunk = s.recv(4096)
            if not chunk:
                break
            out += chunk
            if b'flag' in out.lower() or b'Wrong' in out or b'slow' in out:
                break
        except socket.timeout:
            break
    print(out.decode(errors='replace'))
    s.close()


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'test':
        local_test()
    else:
        remote()
```

## Local test and retrieving the flag

Before hitting the service, we can verify the solver on a locally generated `p, q`:

```text
$ cd challenges/crypto/gauloises
$ python3 solve.py test
[0.113s] 1 solution(s), p,q corrects: True
```

The solver recovers the generated pair in a little over 0.1 seconds. We then attack the remote service with `python3 solve.py`:

```text
$ python3 solve.py
n = 145553103388818771045024551894592604324815200526873603333659376928501325673633044379273872173104447150023570600095877684916772389988322344379013010306947449036466361521753656424703148767502580672944873147636993332087991472180902447506988281829074418145097274270588000426844029608027646624009539488850968820013
e = 17
w = [853708399994, 714913437050, ...]
p = 
[+] p,q trouves en 0.150s (1 solution)
q = Well done here is your flag: shellmates{4f02cb4cdb34fdd82694cc260a153fcc}
```

The reconstruction took 0.150 seconds on the script side, the reply goes out well before the timeout, and the server prints the flag directly once it receives `p` and `q`.

## The flag

```text
shellmates{4f02cb4cdb34fdd82694cc260a153fcc}
```
