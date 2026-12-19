# Gauloises (crypto — 500 pts, id 49)

Gauloises est un challenge de cryptographie signé krypt00, dont l'énoncé tient en une phrase : « Izouss would have loved this challenge ». On nous donne une connexion vers `nc crypto-gauloises.challenges.bsides.shellmates.club 11104` et une archive `dist.zip` contenant un unique `server.py`. Sur ce serveur, un RSA un peu particulier est généré, puis le service imprime `n = p*q`, l'exposant `e = 17` et seize entiers `w[i]`, avant de nous demander de retrouver `p` et `q`. La contrainte qui change tout est le chronomètre : une fois les paramètres reçus, il faut répondre en moins de cinq secondes. Impossible donc de lancer un solveur SMT générique sur des nombres de 512 bits ; il faut une reconstruction directe, structurée et rapide.

## Ce que fabrique le serveur

Le code fourni commence par tirer deux nombres premiers de 512 bits, `p` et `q`, en imposant que `p - 1` et `q - 1` ne soient pas divisibles par `e = 17` :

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

Autrement dit, `p`, `q`, `dp` et `dq` sont découpés en seize mots de 32 bits, en base `B = 2^32`, et chaque indice `i` donne un mot `w[i]` calculé à partir du même rang :

```text
w[i] = (P[i] XOR (DP[i] >> 3)) + ((Q[i] XOR DQ[i]) << 8) + (P[i] AND Q[i])
```

Chaque `w[i]` monte jusqu'à environ 41 bits : le terme `(Q ^ DQ) << 8` occupe déjà 40 bits, et l'addition des deux autres termes peut ajouter une retenue. Sur les seize mots, on dispose donc d'environ 16 × 41 = 656 bits d'information pour retrouver un secret de 512 bits (`p`, puisque `q = n / p`). C'est suffisant, mais toute l'information est mélangée par des XOR, des ET et des additions avec retenues.

Le service attend ensuite ceci :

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

## Relier `dp` à `p` grâce au petit exposant

La première clé du challenge est que `e = 17` est minuscule et que `dp = 17^{-1} mod (p - 1)`. Par définition de l'inverse modulaire, il existe un entier `kp` tel que :

```text
17 * dp = kp * (p - 1) + 1 = kp * p - kp + 1
```

avec `1 <= kp <= 16`, puisque `dp < p - 1` et que `17 * dp` reste strictement inférieur à `17 * (p - 1)`. Le même raisonnement vaut pour `q` et `dq` avec un entier `kq` lui aussi compris entre 1 et 16. Il n'y a donc que `16 × 16 = 256` couples `(kp, kq)` possibles. Et surtout, pour un couple fixé, le mot `DP[i]` est entièrement déterminé par le mot `P[i]` et une petite retenue, et `DQ[i]` par `Q[i]` et une petite retenue.

Détaillons la récurrence. On pose `c_0 = kp - 1`. Après avoir traité les mots `0..i-1`, on maintient une retenue `c_i` telle que :

```text
17 * (somme des DP[0..i-1] * B^j) - kp * (somme des P[0..i-1] * B^j) - (1 - kp) = c_i * B^i
```

Pour que l'égalité finale soit exacte, il faut choisir `DP[i]` de façon à annuler le terme courant modulo `B` :

```text
c_i + 17*DP[i] - kp*P[i] ≡ 0  (mod B)
```

Comme 17 est inversible modulo `2^32`, on obtient directement :

```text
DP[i] = 17^{-1} * (kp * P[i] - c_i)  mod 2^32
c_{i+1} = (c_i + 17*DP[i] - kp*P[i]) / 2^32
```

La retenue `c_i` reste minuscule, de l'ordre de -16 à 17, et une fois tous les mots traités il faut `c_16 = 0`. Exactement la même formule s'applique à `q` et `dq`, avec `kq` et une retenue `d_i`. C'est cette relation locale entre `P[i]` et `DP[i]` (et entre `Q[i]` et `DQ[i]`) qui rend possible une reconstruction mot par mot, sans jamais manipuler `p` ou `dp` en entier.

## La multiplication `p * q = n` comme contrainte de rang

Il reste à relier `Q[i]` à `P[i]`. On note `n_i` les mots de 32 bits de `n = p * q`. Lorsqu'on multiplie `p` et `q` en base `B`, le mot de poids `i` du produit vaut :

```text
S_i = carry_i + sum_{a+b=i} P[a]*Q[b]
```

et l'on doit avoir `S_i ≡ n_i (mod B)`, avec la retenue sortante `carry_{i+1} = S_i // B`. Si tous les mots de poids inférieur à `i` de `p` et `q` sont déjà connus, la congruence au rang `i` s'écrit :

```text
P[0]*Q[i] + P[i]*Q[0] + milieu(i) + carry_i ≡ n_i (mod B)
```

où `milieu(i)` regroupe les termes `P[a]*Q[b]` avec `a + b = i` et `a, b >= 1`. Comme `p` est un nombre premier impair, `P[0]` est impair et donc inversible modulo `2^32`. Pour un `P[i]` donné, on en déduit immédiatement :

```text
Q[i] = P[0]^{-1} * (n_i - carry_i - milieu(i) - P[i]*Q[0])  mod 2^32
```

Ainsi, pour un couple `(kp, kq)` et des mots précédents connus, le mot `Q[i]` est une fonction affine de `P[i]` modulo `2^32`, et `DP[i]` comme `DQ[i]` le sont aussi. Il ne reste qu'une seule inconnue de 32 bits par rang, `P[i]`, et une contrainte `w[i]` d'environ 41 bits pour la déterminer.

## Reconstruction bit par bit

L'astuce finale consiste à retrouver `P[i]` par un DFS sur ses bits, du poids faible vers le poids fort. Les opérations `XOR`, `AND`, l'addition et la multiplication par des constantes modulo `2^k` sont compatibles avec cette approche : connaître `P[i] mod 2^k` détermine `Q[i] mod 2^k`, `DP[i] mod 2^k` et `DQ[i] mod 2^k`. On peut donc vérifier les bits de poids faible de `w[i]` au fur et à mesure.

Attention tout de même au décalage `DP[i] >> 3` : pour contrôler les `m` bits de poids faible de `w[i]`, il faut connaître `DP[i]` sur `m + 3` bits, donc `P[i]` sur `m + 3` bits. Concrètement, après avoir fixé `k + 1` bits de `P[i]`, on peut vérifier `m = (k + 1) - 3` bits de `w[i]`. Les douze bits de poids fort de `w[i]`, au-delà des 29 bits vérifiés, ne sont contrôlés qu'une fois les 32 bits de `P[i]` obtenus, par un calcul complet de la formule.

Les détails de départ comptent aussi. Le bit 0 de `P[0]` est forcé à 1, car `p` est impair. Pour `i = 0`, la congruence du produit donne directement `Q[0] = n_0 * P[0]^{-1} mod 2^32` : l'inverse 2-adique se calcule aussi bit par bit, ce qui permet de filtrer les branches dès les premiers bits. À chaque bit, la contrainte `w` élimine environ la moitié des candidats, et le nombre de branches restantes reste minuscule. On essaie les 256 couples `(kp, kq)`, on reconstruit le mot 0, puis les mots 1 à 15 en propageant les retenues `c_i`, `d_i` et `carry_i`, et on vérifie à la fin `p * q == n`.

En pratique, tout le solve tourne en 0,1 à 0,2 seconde, très en dessous de la limite de cinq secondes imposée par le serveur.

## Le script complet

Le script `challenges/crypto/gauloises/solve.py` implémente cette attaque de bout en bout. La fonction `find_candidates_word(...)` effectue le DFS bit-à-bit pour le mot courant, en gérant séparément le mot 0 (où `Q[0] = n_0 / P[0] mod 2^32`) et les suivants (où `Q_i` est affine en `P_i` via la multiplication). La fonction `solve(n, w)` boucle sur les couples `kp, kq` puis enchaîne les seize mots ; `local_test()` refait une génération aléatoire pour vérifier le solveur hors ligne, et `remote()` se connecte au service, parse `n` et `w`, résout et renvoie `p` puis `q`.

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

## Test local et récupération du flag

Avant de taper le service, on peut vérifier le solveur sur un `p, q` tirés localement :

```text
$ cd challenges/crypto/gauloises
$ python3 solve.py test
[0.113s] 1 solution(s), p,q corrects: True
```

Le solveur retrouve bien la paire générée en un peu plus de 0,1 seconde. On attaque ensuite le service distant avec `python3 solve.py` :

```text
$ python3 solve.py
n = 145553103388818771045024551894592604324815200526873603333659376928501325673633044379273872173104447150023570600095877684916772389988322344379013010306947449036466361521753656424703148767502580672944873147636993332087991472180902447506988281829074418145097274270588000426844029608027646624009539488850968820013
e = 17
w = [853708399994, 714913437050, ...]
p = 
[+] p,q trouves en 0.150s (1 solution)
q = Well done here is your flag: shellmates{4f02cb4cdb34fdd82694cc260a153fcc}
```

La reconstruction a pris 0,150 seconde côté script, la réponse part avant le timeout, et le serveur affiche directement le flag après réception de `p` et `q`.

## Le flag

```text
shellmates{4f02cb4cdb34fdd82694cc260a153fcc}
```
