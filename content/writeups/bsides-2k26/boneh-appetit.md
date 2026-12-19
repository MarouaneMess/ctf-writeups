# Boneh Appetit (crypto — 500 pts, id 94)

**Auteur :** sp1n0z4  
**Énoncé :** « well, that's on you »  
**Connexion :** `nc crypto-boneh-appetit.challenges.bsides.shellmates.club 11101`  
**Fichier fourni :** `server.py` (dans `challenges/crypto/boneh-appetit/dist.zip`)

On nous donne un service qui ne renvoie jamais le flag. Il commence par tirer un modulus RSA de 1024 bits, un générateur `g = 4`, un secret Diffie-Hellman `a`, puis quatre coefficients aléatoires `f[0..3]`, et calcule une valeur `lucky` à partir du flag :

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

Le but est donc double : d'abord retrouver `lucky = f(flag) mod N` à travers les 32 réponses de l'oracle, ensuite inverser le polynôme `f` en l'entier `m = bytes_to_long(FLAG)`, avec la contrainte `len(FLAG) <= 36`, soit `m < 2^288`. Le nom du challenge annonce déjà la couleur : on va faire du Boneh–Venkatesan (Hidden Number Problem résolu par LLL), puis du Coppersmith pour la racine du cubique.

## Un oracle qui divise par N

À chaque requête, on choisit une clé publique `X` entre 2 et `N - 2`, et le serveur répond :

```text
ticket = (lucky * X^a mod N) / N
```

Ce qui compte ici, c'est la division `/` en Python 3 sur deux entiers. Le résidu `lucky * X^a mod N` est un entier de 1024 bits, mais `residu / N` est converti en `float` IEEE 754 double précision, avec environ 53 bits de mantisse. Le ticket nous livre donc les bits de poids fort du résidu, avec une erreur relative de l'ordre de `2^-53`. Concrètement, si on note `u = round(ticket * N)`, alors `u` est très proche du vrai résidu modulo `N`.

Le problème immédiat, c'est que `X^a mod N` dépend de `a`, que l'on ne connaît pas. Si `X` était choisi au hasard, le résidu serait inutilisable. C'est là qu'intervient l'astuce de Diffie-Hellman : on connaît `A = g^a mod N`. En choisissant `X = g^r mod N` pour un `r` aléatoire que l'on tire nous-mêmes, on obtient :

```text
X^a = (g^r)^a = g^(a*r) = (g^a)^r = A^r  (mod N)
```

`alpha = A^r mod N` est calculable localement. Pour chaque requête, on envoie donc `X_i = g^{r_i} mod N` et on note `alpha_i = A^{r_i} mod N`. L'oracle retourne alors une approximation des bits de poids fort de `lucky * alpha_i mod N`, où tout est connu sauf `lucky`. On est ramené exactement au Hidden Number Problem avec fuite des bits de poids fort, le terrain de jeu classique de Boneh et Venkatesan.

Pourquoi 32 requêtes ? `N` fait 1024 bits et chaque ticket apporte environ 53 bits d'information sur le produit modulaire. Avec `m = 32` échantillons, on cumule `32 × 53 = 1696` bits, largement de quoi déterminer les 1024 bits de `lucky`.

## Le réseau HNP qui retrouve lucky

On pose `u_i = round(ticket_i * N)`. L'erreur commise par l'arrondi flottant est bornée par `E ≈ N / 2^52` :

```text
lucky * alpha_i - k_i * N - u_i = e_i,   avec |e_i| <= E
```

Pour retrouver `lucky` par réduction de réseau, on construit une matrice de dimension `m + 2 = 34`. Les `m` premières lignes font apparaître `N` sur la diagonale des échantillons ; l'avant-dernière ligne contient les `alpha_i * S` et un `1` dans la colonne `lucky` ; la dernière ligne contient les `u_i * S` et un `N` dans la dernière colonne :

```text
[ N*S   0   ...   0       0   0 ]
[  0   N*S  ...   0       0   0 ]
[ ...                          ]
[ alpha_0*S ... alpha_{m-1}*S   1   0 ]
[ u_0*S     ... u_{m-1}*S       0   N ]
```

Le facteur d'échelle `S = 2^54` sert à équilibrer les coordonnées. La combinaison linéaire `lucky × (ligne alpha) - (ligne u) - Σ k_i × (ligne i)` donne le vecteur :

```text
( e_0*S, e_1*S, ..., e_{m-1}*S,  lucky,  -N )
```

Chaque `e_i * S` est de l'ordre de `N` puisque `E ≈ N / 2^52` et `S = 2^54`, la coordonnée avant-dernière vaut `lucky`, et la dernière vaut `N`. C'est un vecteur anormalement court par rapport aux vecteurs génériques du réseau, donc LLL le fait remonter. En pratique on utilise `fpylll` avec `IntegerMatrix` et `LLL.reduction`. On récupère `lucky` dans l'avant-dernière colonne du vecteur court (à un signe près, d'où le test sur `val` et `N - val`), puis on vérifie le candidat en contrôlant que `alpha_i * lucky mod N` reste à moins de `8*E + 16` de `u_i` pour les 32 échantillons. Cette vérification évite de lancer Coppersmith sur un mauvais candidat.

## Remonter au flag avec Coppersmith

Une fois `lucky` connu, on a l'équation :

```text
f[0] + f[1]*m + f[2]*m^2 + f[3]*m^3 ≡ lucky  (mod N)
```

avec `m = bytes_to_long(flag)`. Le flag fait au plus 36 octets, donc `m < 2^288`. Le modulus `N` est un produit de deux nombres premiers de 512 bits, soit environ 1024 bits, et `288 < 1024/3`, donc `m < N^(1/3)`. C'est précisément la borne du théorème de Coppersmith pour une petite racine d'un polynôme unitaire de degré 3 modulo `N`. On rend d'abord le polynôme unitaire en multipliant par `f[3]^{-1} mod N` :

```text
F(x) = f[3]^{-1} * (f[0] - lucky + f[1]*x + f[2]*x^2 + f[3]*x^3) mod N
```

Pour `d = deg F = 3`, on construit le réseau de Coppersmith avec `m = 4` et `t = 1` : les polynômes `x^j * N^{m-i} * F(x)^i` pour `i = 0..m-1`, `j = 0..d-1`, puis `x^j * F(x)^m` pour `j = 0..t-1`. Chaque coefficient de `x^k` est multiplié par `X^k` avec `X = 2^288`, la borne sur la racine, avant la réduction LLL. La dimension obtenue est `m*d + t = 13`, et la réduction est quasi instantanée, autour de 0,07 seconde.

Après LLL, on parcourt les lignes de la matrice réduite. Pour chaque ligne dont tous les coefficients sont divisibles par `X^k`, on divise par `X^k` pour retrouver les coefficients entiers du polynôme `h(x)`, puis on demande ses racines entières à `flint.fmpz_poly(coeffs).roots()`. On garde les racines `cand` telles que `0 < cand < X` et `F(cand) ≡ 0 mod N`, et on convertit en octets avec `long_to_bytes`. On évite `sympy.nroots` sur les polynômes à coefficients énormes, qui peut être très lent ; `python-flint` traite ça immédiatement.

## Le script complet

Le script ci-dessous, stocké dans `challenges/crypto/boneh-appetit/solve.py`, enchaîne la connexion, les 32 requêtes, le HNP par LLL, Coppersmith et l'affichage du flag.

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

Il faut les dépendances `fpylll`, `cysignals`, `python-flint` et `pycryptodome`. Un lancement donne la sortie suivante :

```text
$ cd challenges/crypto/boneh-appetit
$ python3 solve.py
[+] N bits=1024, g=4, f=[92350220524765105789062880190649878956338858158181052184743365586934871932028542779673883498370406324035099587307550993855565271236966826865897684292169446137567901013327272051241695603204608754398043314999250388794851810533002870455773686050406835410200019462591793747071104973442874733894343640113126862037, ...]
[+] collected 32 tickets
[+] lucky recovered: True
shellmates{3v3n_th3_w4lls_h4v3_34rs}
```

Le candidat `lucky` est validé sur les 32 congruences avant d'attaquer le polynôme, et la racine trouvée est revérifiée contre `f(cand) ≡ lucky mod N`. Les deux étapes se recoupent : le flag obtenu est bien celui qui a servi à construire `lucky`.

## Le flag

```text
shellmates{3v3n_th3_w4lls_h4v3_34rs}
```
