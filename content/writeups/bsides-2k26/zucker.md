# Zucker — Crypto (500 pts)

Zucker est un challenge de crypto asymétrique un peu particulier : on nous donne une archive `dist.zip` contenant un générateur `chall.py` et un fichier `output.txt` avec deux couples `(n, c)`. L'énoncé se résume à une citation latine, *Aegroto dum anima est, spes est* (« tant qu'il y a de la vie, il y a de l'espoir »), signée de l'auteur sp1n0z4. Pas d'indice technique directement exploitable, donc tout se joue dans la lecture du code et dans la taille du message par rapport au module.

## Ce que fabrique le serveur de chiffrement

Le script fourni est court :

```python
import os
from Crypto.Util.number import getPrime, bytes_to_long

FLAG = os.environ.get("FLAG", "shellmates{dummy_flag_dummy_flag_dummy_flag}").encode()
assert 44 <= len(FLAG) <= 46


def cup():
    while True:
        p, q = getPrime(512), getPrime(512)
        if (p - 1) % 3 and (q - 1) % 3:
            return p * q


m = bytes_to_long(FLAG)
for _ in range(2):
    n = cup()
    print(f"{n = }\nc = {pow((m << 64) | bytes_to_long(os.urandom(8)), 3, n)}")
```

Deux choses sautent aux yeux. D'abord, la génération de `n` impose `(p - 1) % 3 != 0` et `(q - 1) % 3 != 0`, autrement dit `p ≡ 2 (mod 3)` et `q ≡ 2 (mod 3)`. Cela garantit que `gcd(3, phi(n)) = 1`, donc que l'exponentiation cubique `x -> x^3 mod n` est une bijection sur `Z/nZ`. Le chiffrement est donc inversible… à condition de connaître la factorisation de `n`, ce qui n'est pas le cas ici.

Ensuite, le message chiffré n'est pas directement le flag. On construit d'abord

```text
x = (m << 64) | r
```

où `r = bytes_to_long(os.urandom(8))` est un entier aléatoire de 64 bits, puis on calcule `c = x^3 mod n`. Le décalage de 64 bits et l'aléa ajoutent donc 64 bits d'inconnue. Le challenge fait deux essais avec deux modules `n` différents et deux aléas différents.

Le fichier `output.txt` contient les valeurs publiées :

```text
n = 123214315831012148595827379614770693446591546527968333509253499664824749361919740660861853872690803489162110577636260611828657409243086963197744090569610114027540071770440168947144399977428139801635811671879836850023851836677154307677739389624582741560174675947364947081887212956241037555377162068552589215587
c = 101723580839658189751474425677492886434423599628577908183503687312564045338402945946690334135007258414111888991472733161589710122168347905428364834010760696617951947312705563834320008159946485926224275478971372175703091049045852961816451388899663512291968379094038241576325032639986168403712205091747970829858

n = 53431694506474719331249857319501157899784009493086624879371793191073293145004130422495451899256845905604467814440016154188107884244940127879101858578831152818423963299539878456942414192755956003500440710824514342662707737326880500198249489685562841864061004429109862119849310657297304542441774482113591817043
c = 2368015650290427280302689510104322683312109835454822242929267614956710378485179778623228788162457723931097442804694940677740703701508873224235572347171017163692157098383157529155247962967911001589565534641451926692033270393815949461523293694179419410486358347244554643834179615058252372395133852847638379026
```

## Pourquoi le cube seul ne suffit pas

On connaît `c = x^3 mod n`. Si l'on voulait prendre une racine cubique modulo `n`, il faudrait inverser 3 modulo `phi(n)`, donc factoriser `n`. Les deux facteurs `p` et `q` sont des premiers aléatoires de 512 bits : inutile d'espérer une factorisation.

L'autre angle est de considérer que `x` est petit devant `n`. Le flag fait entre 44 et 46 octets d'après l'assertion du script, donc `x = m * 2^64 + r` pèse environ `8 * 44 + 64 = 416` bits, face à un module de 1024 bits. Ça reste toutefois au-dessus de la borne classique de Coppersmith pour un polynôme de degré 3, qui est de l'ordre de `n^(1/3) ≈ 2^341`. Avec un `x` de 415 bits, on est à `n^0.406`, trop haut pour une attaque directe.

C'est ici que le format connu du flag devient décisif. On sait qu'il commence par `shellmates{` (11 octets) et se termine par `}`. Si on note `L` sa longueur (44, 45 ou 46), on peut écrire

```text
m = P * 256^(L-11) + W * 256 + 0x7d
```

avec `P = int.from_bytes(b"shellmates{", "big")` et `W < 256^(L-12)` la partie intérieure inconnue. En remplaçant dans `x` :

```text
x = m * 2^64 + r
  = (P * 256^(L-11) + 0x7d) * 2^64 + W * 2^72 + r
  = A + y
```

La constante `A = (P * 256^(L-11) + 0x7d) * 2^64` est entièrement connue. Tout ce qui reste inconnu est

```text
y = W * 2^72 + r < 2^(8L - 24)
```

Pour `L = 44`, cela donne `y < 2^328`, ce qui repasse sous la borne `n^(1/3) ≈ 2^341`. On est donc ramené à chercher une petite racine `y` du polynôme

```text
f(y) = (A + y)^3 - c  mod n.
```

Une fois `y` trouvé, on récupère `x = A + y`, puis `m = x >> 64`.

## Construire l'attaque de Coppersmith pas à pas

On utilise la construction classique de Howgrave-Graham pour un polynôme unitaire de degré `d = 3` modulo `N`, avec une borne `X = 2^328` sur la racine. On choisit deux paramètres `m` et `t` (le `m` de la lattice n'a rien à voir avec le message) et on forme les polynômes :

- `x^j * N^(m-i) * f(x)^i` pour `i = 0..m-1` et `j = 0..d-1` ;
- `x^j * f(x)^m` pour `j = 0..t-1`.

Chaque polynôme évalué en la racine inconnue `y0` est divisible par `N^m`. On place les coefficients dans une matrice en multipliant la colonne du monôme `x^k` par `X^k`, puis on réduit cette base par LLL. Un vecteur court donne un polynôme `h` vérifiant

```text
|h(y0)| <= sqrt(w) * ||h|| < N^m
```

où `w` est la dimension du réseau. Comme `h(y0)` est entier et de valeur absolue strictement inférieure à `N^m`, il est forcément nul : `h(y0) = 0` dans les entiers. En prenant le PGCD de plusieurs polynômes courts obtenus, on isole le facteur `(x - y0)` et on lit la racine.

Le dimensionnement pratique pour `d = 3`, un module de 1024 bits et `X = 2^328` donne un compromis optimal autour de `t ≈ 0.06 m`. Avec `m = 18` et `t = 2`, la dimension vaut `w = 3*18 + 2 = 56` et la marge est suffisante : plusieurs vecteurs passent sous la borne et fournissent assez de polynômes courts pour que le PGCD soit de degré 1.

Un détail d'implémentation important : dans le solveur, les coefficients des polynômes sont stockés du degré le plus bas au plus haut, alors que SymPy attend l'ordre inverse. Il faut donc renverser la liste (`p[::-1]`) au moment de créer les `Poly`, sous peine d'obtenir une racine rationnelle aberrante alors même que la réduction LLL est correcte.

## Le script de résolution

Le solveur complet, `challenges/crypto/zucker/solve_zucker.py`, lit `output.txt`, essaie les longueurs 44 et 45 avec plusieurs couples `(m, t)`, réduit la lattice avec `fpylll`, extrait les polynômes courts et vérifie chaque candidat en recalculant `pow(xval, 3, N) == C` :

```python
#!/usr/bin/env python3
import re, math, sys
from fpylll import IntegerMatrix, LLL

txt = open('output.txt').read()
ns = [int(a) for a in re.findall(r'n = (\d+)', txt)]
cs = [int(a) for a in re.findall(r'c = (\d+)', txt)]
N, C = ns[0], cs[0]

def poly_mul(a, b, mod=None):
    res = [0]*(len(a)+len(b)-1)
    for i,x in enumerate(a):
        if x:
            for j,y in enumerate(b):
                res[i+j] += x*y
    if mod:
        res = [z % mod for z in res]
    return res

def poly_shift(a, j):
    return [0]*j + a

def build_lattice(m, t, X, f, N):
    d = len(f)-1
    w = d*m + t
    MOD = N**m
    fpows = [[1]]
    for i in range(1, m+1):
        fpows.append(poly_mul(fpows[-1], f, None))
    B = IntegerMatrix(w, w)
    row = 0
    for i in range(m):
        base = [coef * (N ** (m-i)) for coef in fpows[i]]
        for j in range(d):
            p = poly_shift(base, j)
            for k, coef in enumerate(p):
                B[row, k] = coef * (X**k)
            row += 1
    for j in range(t):
        p = poly_shift(fpows[m], j)
        for k, coef in enumerate(p):
            B[row, k] = coef * (X**k)
        row += 1
    assert row == w
    return B, w, MOD

def row_poly(B, r, X, mod=None):
    w = B.ncols
    poly = []
    xp = 1
    for k in range(w):
        val = int(B[r, k])
        if val % xp:
            return None
        coef = val // xp
        poly.append(coef)
        xp *= X
    while len(poly) > 1 and poly[-1] == 0:
        poly.pop()
    return poly

def try_len(L, m, t):
    prefix = b"shellmates{"
    P = int.from_bytes(prefix, 'big')
    A = (P * (256 ** (L - 11)) + 0x7d) * (2**64)
    f = [ (pow(A,3,N) - C) % N, (3*A*A) % N, (3*A) % N, 1 ]
    xbits = 8*L - 24
    X = 1 << xbits
    B, w, MOD = build_lattice(m, t, X, f, N)
    print(f'[L={L} m={m} t={t}] dim={w} entries~{(MOD.bit_length())} bits, running LLL...', flush=True)
    LLL.reduction(B, delta=0.99)
    print('  LLL done', flush=True)
    bound = MOD // int(math.isqrt(w)) - 1
    bestbits = min((sum(int(B[r,k])**2 for k in range(w))).bit_length()//2 for r in range(w))
    print(f'  target norm bits ~ {bound.bit_length()} ; shortest norm bits ~ {bestbits}', flush=True)
    polys = []
    for r in range(w):
        norm2 = sum(int(B[r,k])**2 for k in range(w))
        if norm2 == 0:
            continue
        if norm2 < bound*bound:
            p = row_poly(B, r, X, MOD)
            if p and len(p) > 1:
                polys.append(p)
                if len(polys) >= 8:
                    break
    print(f'  short polys: {len(polys)}', flush=True)
    if not polys:
        return None
    from sympy import Poly, symbols, gcd as sgcd
    x = symbols('x')
    spolys = [Poly(p[::-1], x, domain='QQ') for p in polys]
    g = spolys[0]
    for p in spolys[1:]:
        g = sgcd(g, p)
    print('  gcd degree:', g.degree(), flush=True)
    cands = set()
    from sympy import Rational
    def add_roots(poly):
        try:
            deg = poly.degree()
            if deg == 1:
                a, b = poly.all_coeffs()  # a*x + b
                rr = Rational(-b, a)
                if rr.q == 1:
                    cands.add(int(rr.p))
                return
            for rr, mult in Poly(poly, x, domain='QQ').ground_roots().items():
                rr = Rational(rr)
                if rr.q == 1:
                    cands.add(int(rr.p))
        except Exception as e:
            print('  root find err', e)
    if g.degree() >= 1:
        add_roots(g)
    if not cands:
        for p in spolys[:3]:
            add_roots(p)
    print('  candidates:', len(cands), flush=True)
    for y in cands:
        if y < 0 or y >= X:
            continue
        xval = A + y
        mflag = xval >> 64
        try:
            fb = mflag.to_bytes(L, 'big')
        except OverflowError:
            continue
        if fb.startswith(prefix) and fb.endswith(b'}'):
            if pow(xval, 3, N) == C:
                print('  FOUND', fb)
                return fb
    return None

if __name__ == '__main__':
    configs = {
        44: [(18,2), (18,3), (20,3)],
        45: [(47,2), (47,3)],
    }
    argv = sys.argv[1:]
    lengths = [int(argv[0])] if argv else [44, 45]
    for L in lengths:
        for (m,t) in configs[L]:
            res = try_len(L, m, t)
            if res:
                print('FLAG:', res.decode())
                sys.exit(0)
    print('not found')
```

Lancé depuis le dossier contenant `output.txt`, il traite d'abord `L = 44` avec `m = 18, t = 2` et trouve immédiatement la racine :

```text
[L=44 m=18 t=2] dim=56 entries~18423 bits, running LLL...
  LLL done
  target norm bits ~ 18420 ; shortest norm bits ~ 18396
  short polys: 8
  gcd degree: 1
  candidates: 1
  FOUND b'shellmates{h1dd3n_h4rm0ny_b34ts_th3_0bv10us}'
FLAG: shellmates{h1dd3n_h4rm0ny_b34ts_th3_0bv10us}
```

## Vérifier sur les deux chiffrés

Le challenge fournit deux chiffrés avec deux modules et deux aléas distincts : c'est une occasion idéale de confirmer le résultat sans se fier au simple format. Pour le premier module, le solveur a déjà vérifié `pow(A + y, 3, N1) == C1`. Pour le second, on ne connaît pas `r2`, mais il doit exister un `r2 < 2^64` tel que `(m * 2^64 + r2)^3 ≡ c2 (mod n2)`. C'est un problème de petite racine bien plus facile : on refait Coppersmith avec `f(r) = (m * 2^64 + r)^3 - c2 mod n2`, la borne `2^64` et les paramètres `m_param = 2`, `t = 0`, soit un réseau de dimension 6 seulement.

Le script `verify_zucker.py` prend le flag en argument et retrouve ainsi les deux aléas :

```bash
python3 verify_zucker.py 'shellmates{h1dd3n_h4rm0ny_b34ts_th3_0bv10us}'
```

```text
flag: b'shellmates{h1dd3n_h4rm0ny_b34ts_th3_0bv10us}' len 44 m bits 351
cipher 1: r = 9065242261599948970 ; verified = True
cipher 2: r = 16434273967391026985 ; verified = True
BOTH CIPHERTEXTS VERIFIED
```

Les deux équations cubiques sont satisfaites avec des `r` de 64 bits, ce qui valide le flag de façon indépendante.

## Le flag

```text
shellmates{h1dd3n_h4rm0ny_b34ts_th3_0bv10us}
```
