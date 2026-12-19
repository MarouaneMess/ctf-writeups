# The Rains of Castamere — Crypto (id 51, 500 pts)

Le serveur génère un secret à partir de quatre entiers aléatoires `W = (W0, W1, W2, W3)` de tailles respectives **43, 52, 61 et 70 bits**, puis les concatène pour former un secret de 226 bits :

```python
secret = W[0] | (W[1] << 43) | (W[2] << 95) | (W[3] << 156)
```

Ce secret sert de graine à une clé AES-256 qui chiffre le flag en AES-ECB. On nous donne `M`, une matrice 4×4 triangulaire supérieure à diagonale de 1 et à coefficients aléatoires dans `1..6`, ainsi que le chiffré. Le serveur calcule aussi :

```python
T = M * W                # produit matrice-vecteur, M triangulaire supérieure
b = secrets.randbelow(mod)   # masque aléatoire de 127 bits
mod = 2**127 - 1
```

On dispose ensuite de **5 hints maximum**. Chaque hint tire un vecteur aléatoire `a` de quatre coefficients modulo `p = 2^127 - 1` et renvoie :

```python
val  = (a · T + b) % p
hint = (val >> 31) & ((1 << 59) - 1)
```

Autrement dit, on obtient les **bits 31 à 89** d'une combinaison linéaire de `T`, masquée par `b`. L'énoncé résume la situation d'une phrase : *« The server hints a little bit too much but it is okay right? »*. Le mot « trop » est exactement la piste : ces cinq hints contiennent plus d'information qu'il n'y paraît.

## Cinq hints et un masque commun

On connaît `T` par la relation `T = M * W`, donc retrouver `W` (226 bits) suffit. Chaque hint révèle 59 bits d'un nombre de 127 bits : les bits bas 0..30 (31 bits) et les bits hauts 90..126 (37 bits) restent inconnus. Le comptage naïf donne :

- inconnues : `W` (226 bits) + le masque `b` (127 bits) = **353 bits** ;
- information : 5 × 59 = **295 bits**.

Il semblerait donc manquer 58 bits. C'est un mauvais comptage, parce que `b` est **le même pour tous les hints**. En soustrayant deux hints, le masque s'élimine complètement.

## Éliminer le masque en soustrayant deux hints

Pour `i ≥ 1`, posons :

```text
x_i = (a_i - a_0) · T mod p
    = (val_i - val_0) mod p
```

Si l'on écrit `val_i = H_i·2^90 + h_i·2^31 + L_i`, avec `h_i` la valeur du hint (59 bits connus), `0 ≤ L_i < 2^31` et `0 ≤ H_i < 2^37`, alors les bits 31..89 de `x_i` sont reliés à `h_i - h_0`, à une retenue de 0 ou 1 près due à la soustraction des bits bas :

```text
bits_31..89(x_i) = (h_i - h_0 + δ_i) mod 2^59,   δ_i ∈ {0, 1}
```

On obtient donc **4 équations indépendantes** (pour `i = 1..4`) qui ne portent que sur `T`, soit environ 236 bits d'information sur `W` (226 bits). Le déficit apparent disparaît : une fois `b` éliminé, il ne coûte plus rien.

## Transformer les bits du milieu en système linéaire entier

Pour chaque `i = 1..4`, on écrit `x_i` sous la forme :

```text
x_i = H_i · 2^90 + c_i · 2^31 + L_i
```

où `c_i` est le milieu connu (à `δ_i` près), tandis que `H_i < 2^37` et `L_i < 2^31` sont **petits**. Et comme `x_i = (a_i - a_0)·T mod p` avec `T = M·W`, il existe un quotient entier `q_i` tel que :

```text
Σ_j (b_i M)_j W_j  −  H_i·2^90  −  L_i  −  p·q_i  =  c_i·2^31
```

avec `b_i = a_i - a_0`. C'est un **système linéaire entier** de 4 équations à 16 inconnues bornées :

| Inconnue | Nombre | Taille |
|---|---:|---:|
| `W_j` | 4 | 43, 52, 61, 70 bits |
| `H_i` | 4 | 37 bits |
| `L_i` | 4 | 31 bits |
| `q_i` | 4 | ~73 bits |

Le système est sur-contraint : 4 × 127 = 508 bits d'équations pour environ 498 bits d'inconnues. La solution est unique et « petite » devant les coefficients (le module `p` et les coefficients `a_i` font 127 bits). C'est le cadre typique d'une attaque par **réseau euclidien (LLL / CVP)**.

## Résolution par CVP avec fpylll

On centre chaque variable (`W_j − 2^(D_j−1)`, `H_i − 2^36`, `L_i − 2^30`) pour travailler avec des inconnues signées et bornées par une puissance de deux. On construit alors un réseau de dimension 20 :

- une ligne par variable `k` : `[2^(S−b_k)·e_k | A_col_k · Wt]`, où `b_k` est le nombre de bits de la borne et `Wt` un poids qui rend toute violation d'équation coûteuse ;
- 4 lignes de padding `λ·e_r` avec `λ` énorme pour compléter le réseau ;
- la cible est `[0,...,0 | t'·Wt]`, où `t'` est le membre de droite après centrage.

On réduit avec LLL, puis on cherche le vecteur le plus proche de la cible via `CVP.closest_vector`. Le vecteur trouvé donne directement `W`. On essaie les 16 combinaisons de `δ_i ∈ {0,1}` ; en pratique la bonne est `(0,0,0,0)` et on la vérifie en re-chiffrant le flag (ou en vérifiant que le texte déchiffré commence par `shellmates{`).

L'idée centrale du solveur se résume à ce bloc :

```python
# Pour chaque i = 1..4 :
# A[row][0..3]  = coefficients de W (b_i * M)
# A[row][4+r]   = -2^90     (H_i)
# A[row][8+r]   = -1        (L_i)
# A[row][12+r]  = -p        (q_i)
# t[row]        = c_i * 2^31

B[k, k] = 1 << (S - bbits[k])
B[k, n+row] = A[row][k] * Wt
...
LLL.reduction(B, delta=0.99)
v = CVP.closest_vector(B, target)
```

Dans les faits, l'exécution converge immédiatement et livre :

```text
W = [676422168451, 3339859926605182, 1606437915810705325, 1093160481172834153493]
déchiffré : shellmates{dcd4eac106f7ec1c93aebae019fe8068}
```

## Vérifier le déchiffrement

La vérification est directe : on reconstruit `secret` à partir de `W` avec la concaténation de l'énoncé, on dérive `sha256(long_to_bytes(secret))` et on déchiffre le ciphertext AES-ECB. On obtient `shellmates{dcd4eac106f7ec1c93aebae019fe8068}` suivi d'un padding PKCS#7 valide (`\x04\x04\x04\x04`). Le re-chiffrement du bloc redonne exactement le chiffré du serveur, ce qui confirme que la clé et donc le secret sont corrects. Aucun flag n'a été soumis à la plateforme.

## Le script complet

```python
#!/usr/bin/env python3
"""
Solveur pour The Rains of Castamere (crypto, id 51).

Idée clé : le masque b est commun aux 5 hints. En soustrayant le premier hint
aux quatre autres, b disparaît. On obtient 4 mesures des bits 31..89 de
x_i = (a_i - a_0).T mod p (p = 2^127 - 1), avec T = M.W.
Pour chaque x_i on écrit x_i = H_i*2^90 + c_i*2^31 + L_i où H_i < 2^37 et
L_i < 2^31 sont petits. Avec les bornes W = (43,52,61,70) bits, on obtient
un système linéaire entier sur-contraint (4 équations, 16 inconnues bornées)
que l'on résout par CVP/LLL (fpylll). Le flag est ensuite déchiffré avec la
clé AES dérivée de W.
"""
import socket, re, json, itertools, sys, time
from fpylll import IntegerMatrix, LLL, CVP
from hashlib import sha256
from Crypto.Cipher import AES
from Crypto.Util.number import long_to_bytes

HOST = "crypto-the-rains-of-castamere.challenges.bsides.shellmates.club"
PORT = 11102
P = 2**127 - 1
MOD2 = 1 << 59
D = [43, 52, 61, 70]

def collect():
    s = socket.create_connection((HOST, PORT), timeout=15)
    buf = b""
    def read_prompt():
        nonlocal buf
        while b"> " not in buf:
            d = s.recv(4096)
            if not d: break
            buf += d
        if b"> " not in buf:
            out = buf; buf = b""; return out.decode(errors="replace")
        idx = buf.index(b"> ") + 2
        out, buf = buf[:idx], buf[idx:]
        return out.decode(errors="replace")
    def cmd(c):
        s.sendall((c + "\n").encode())
        return read_prompt()
    read_prompt()
    out1 = cmd("1")
    M = json.loads(re.search(r"M = (\[\[.*?\]\])", out1).group(1))
    ct = bytes.fromhex(re.search(r"ciphertext = ([0-9a-f]+)", out1).group(1))
    hints = []
    for _ in range(5):
        out = cmd("2")
        a = [int(x) for x in re.search(r"a = \[([^\]]+)\]", out).group(1).split(",")]
        h = int(re.search(r"hint = (\d+)", out).group(1))
        hints.append((a, h))
    s.close()
    return M, ct, hints

def solve_lattice(M, hints, deltas):
    n, r = 16, 4
    a0, h0 = hints[0]
    A = [[0]*n for _ in range(r)]
    t = [0]*r
    for row in range(4):
        ai, hi = hints[row+1]
        diff = [ai[k] - a0[k] for k in range(4)]
        for j in range(4):
            A[row][j] = sum(diff[k] * M[k][j] for k in range(4))
        A[row][4+row] = -(1 << 90)   # H_i
        A[row][8+row] = -1           # L_i
        A[row][12+row] = -P          # quotient q_i
        c = (hi - h0 + deltas[row]) % MOD2
        t[row] = c * (1 << 31)
    centers = [1 << (D[j]-1) for j in range(4)] + [1 << 36]*4 + [1 << 30]*4 + [0]*4
    tp = [t[row] - sum(A[row][k]*centers[k] for k in range(n)) for row in range(r)]
    bbits = [D[j]-1 for j in range(4)] + [36]*4 + [30]*4
    qbits = 0
    for row in range(4):
        maxnum = sum(abs(A[row][j]) * (1 << D[j]) for j in range(4))
        qbits = max(qbits, (maxnum // P + 2).bit_length())
    bbits += [qbits]*4
    S = max(bbits) + 1
    Wt = 1 << (S + 5)
    dim = n + r
    B = IntegerMatrix(dim, dim)
    for k in range(n):
        B[k, k] = 1 << (S - bbits[k])
        for row in range(r):
            B[k, n+row] = A[row][k] * Wt
    lam = 1 << (Wt.bit_length() + 400)
    for row in range(r):
        B[n+row, n+row] = lam
    target = [0]*n + [tp[row]*Wt for row in range(r)]
    LLL.reduction(B, delta=0.99)
    v = CVP.closest_vector(B, target)
    xs = []
    for k in range(n):
        scale = 1 << (S - bbits[k])
        if v[k] % scale:
            return None
        xs.append(v[k] // scale)
    for row in range(r):
        if sum(A[row][k]*xs[k] for k in range(n)) != tp[row]:
            return None
    W = [xs[j] + centers[j] for j in range(4)]
    if any(not (0 <= W[j] < (1 << D[j])) for j in range(4)):
        return None
    secret = sum(W[i] << sum(D[:i]) for i in range(4))
    key = sha256(long_to_bytes(secret)).digest()
    return W, secret, key

def main():
    M, ct, hints = collect()
    print("[*] paramètres et 5 hints collectés")
    for deltas in itertools.product([0, 1], repeat=4):
        res = solve_lattice(M, hints, deltas)
        if res is None:
            continue
        W, secret, key = res
        pt = AES.new(key, AES.MODE_ECB).decrypt(ct)
        try:
            txt = pt.decode()
        except Exception:
            txt = repr(pt)
        print("[*] candidat deltas", deltas, "W =", W)
        print("[*] déchiffré :", txt)
        if "shellmates{" in txt:
            flag = re.search(r"shellmates\{[^}]+\}", txt).group(0)
            print("[+] FLAG :", flag)
            # vérification par re-chiffrement
            assert AES.new(key, AES.MODE_ECB).encrypt(pt) == ct
            return flag
    print("[-] échec")

if __name__ == "__main__":
    main()
```

## Le flag

```text
shellmates{dcd4eac106f7ec1c93aebae019fe8068}
```
