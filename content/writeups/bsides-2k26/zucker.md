# Zucker — Crypto (500 pts)

## Énoncé et fichiers fournis

L'archive `dist.zip` contient `chall.py` et `output.txt`.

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

`output.txt` donne deux couples `(n, c)`.

```text
n = 123214315831012148595827379614770693446591546527968333509253499664824749361919740660861853872690803489162110577636260611828657409243086963197744090569610114027540071770440168947144399977428139801635811671879836850023851836677154307677739389624582741560174675947364947081887212956241037555377162068552589215587
c = 101723580839658189751474425677492886434423599628577908183503687312564045338402945946690334135007258414111888991472733161589710122168347905428364834010760696617951947312705563834320008159946485926224275478971372175703091049045852961816451388899663512291968379094038241576325032639986168403712205091747970829858

n = 53431694506474719331249857319501157899784009493086624879371793191073293145004130422495451899256845905604467814440016154188107884244940127879101858578831152818423963299539878456942414192755956003500440710824514342662707737326880500198249489685562841864061004429109862119849310657297304542441774482113591817043
c = 2368015650290427280302689510104322683312109835454822242929267614956710378485179778623228788162457723931097442804694940677740703701508873224235572347171017163692157098383157529155247962967911001589565534641451926692033270393815949461523293694179419410486358347244554643834179615058252372395133852847638379026
```

## Analyse

### Ce que fait le chiffrement

Pour chaque essai, on génère deux nombres premiers `p`, `q` de 512 bits tels que
`p ≡ 2 (mod 3)` et `q ≡ 2 (mod 3)`. On pose `n = p*q` puis on chiffre le message

```
x = (m << 64) | r
```

où `r` est un entier aléatoire de 64 bits (`os.urandom(8)`), en calculant

```
c = x^3 mod n.
```

La condition sur `p` et `q` garantit que `3` est inversible modulo `phi(n)`, donc que
l'exponentiation cubique est une bijection modulo `n`. Sans la factorisation de `n`,
impossible de calculer l'inverse de 3 modulo `phi(n)` — c'est le cœur du challenge.

Deux observations cruciales :

1. `m` est le flag, donc son format est connu : préfixe `shellmates{` (11 octets) et
   suffixe `}`. Sa longueur est entre 44 et 46 octets d'après l'assertion du source.
2. Le message chiffré est `x = m * 2^64 + r` avec `0 <= r < 2^64`. Le décalage de 64 bits
   et l'aléa de 64 bits empêchent une lecture directe, mais `x` reste **petit** devant
   `n` (environ 415 bits contre 1024 bits pour `n`).

### Pourquoi la racine cubique directe ne suffit pas

On connaît `c = x^3 mod n`. Si on connaissait assez de bits de `x`, on pourrait utiliser
le théorème de Coppersmith pour retrouver les bits inconnus. Sans le format du flag,
`x` ferait 415 bits, soit `n^0.406`, au-dessus de la borne classique `n^(1/3) ≈ 2^341`
pour un polynôme de degré 3.

Cependant, grâce au format connu, on connaît déjà 11 octets au début de `m` et l'octet
`}` à la fin. Écrivons `L` la longueur du flag (44, 45 ou 46). On a :

```
m = P * 256^(L-11) + W * 256 + 0x7d
```

avec `P = int.from_bytes(b"shellmates{", "big")` et `W < 256^(L-12)` l'intérieur inconnu.
Donc

```
x = m * 2^64 + r
  = (P * 256^(L-11) + 0x7d) * 2^64 + W * 2^72 + r
  = A + y
```

où `A = (P * 256^(L-11) + 0x7d) * 2^64` est **connu**, et

```
y = W * 2^72 + r < 2^(8L - 24)
```

est l'inconnue. Pour `L = 44`, `y < 2^328`, ce qui est maintenant **en dessous** de
`n^(1/3) ≈ 2^341` ! On peut donc appliquer Coppersmith à

```
f(y) = (A + y)^3 - c  mod n
```

pour retrouver la petite racine `y`, puis `x = A + y`, `m = x >> 64`, et donc le flag.

## Attaque de Coppersmith (Howgrave-Graham) pas à pas

On utilise la construction classique pour un polynôme unitaire de degré `d = 3` modulo
`N`, avec une borne `X = 2^328` sur la racine.

On choisit deux paramètres `m` et `t` (attention : ce `m` de lattice n'est pas le
message) et on construit le réseau engendré par les coefficients des polynômes :

- `x^j * N^(m-i) * f(x)^i` pour `i = 0..m-1` et `j = 0..2` ;
- `x^j * f(x)^m` pour `j = 0..t-1`.

Chaque polynôme est évalué en la racine inconnue `y0` et est divisible par `N^m`. On
met les coefficients dans une matrice, en multipliant la colonne du monôme `x^k` par
`X^k`. Une réduction LLL fournit un vecteur court correspondant à un polynôme `h` tel
que

```
|h(y0)| <= sqrt(w) * ||h|| < N^m
```

(avec `w` la dimension du réseau), donc `h(y0) = 0` dans les entiers. En prenant le PGCD
de plusieurs polynômes courts obtenus, on isole le facteur `(x - y0)`.

### Choix des paramètres

La condition de taille (borne de Howgrave-Graham) pour `d = 3`, `N` de 1024 bits et
`X = 2^328` donne un compromis optimal pour `t ≈ 0.06 m`. En pratique, avec `m = 18` et
`t = 2`, la dimension est `w = 3*18 + 2 = 56`, et la marge est suffisante : on obtient
8 vecteurs courts, donc plusieurs polynômes qui s'annulent en `y0`.

## Implémentation

Le script complet est `challenges/crypto/zucker/solve_zucker.py` (bibliothèques
`fpylll` pour LLL et `sympy` pour les polynômes). Points clés :

```python
prefix = b"shellmates{"
P = int.from_bytes(prefix, 'big')
A = (P * (256 ** (L - 11)) + 0x7d) * (2**64)

f = [ (pow(A,3,N) - C) % N, (3*A*A) % N, (3*A) % N, 1 ]  # bas -> haut
X = 1 << (8*L - 24)

B, w, MOD = build_lattice(18, 2, X, f, N)
LLL.reduction(B, delta=0.99)
```

On parcourt ensuite les lignes de la base réduite : celles dont la norme vérifie
`norm < N^m / sqrt(w)` donnent un polynôme qui s'annule en `y0`. On calcule le PGCD des
polynômes courts, ici de degré 1, et on extrait sa racine rationnelle :

```python
spolys = [Poly(p[::-1], x, domain='QQ') for p in polys]  # p est bas -> haut
g = spolys[0]
for p in spolys[1:]:
    g = gcd(g, p)
# g.degree() == 1 -> racine = -b/a
```

Résultat de l'exécution :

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

**Flag : `shellmates{h1dd3n_h4rm0ny_b34ts_th3_0bv10us}`**

## Vérification solide par les deux chiffrés

Le challenge fournit **deux** chiffrés avec deux modules différents et deux aléas `r`
différents. Une fois le flag `m` trouvé, on peut vérifier qu'il correspond bien aux
deux :

- Pour le premier module `n1`, le solveur a trouvé `y`, donc `x1 = m<<64 | r1`, et on
  vérifie `pow(x1, 3, n1) == c1`.
- Pour le second module `n2`, on ne connaît pas `r2` a priori. Mais on sait qu'il existe
  `r2 < 2^64` tel que `(m * 2^64 + r2)^3 ≡ c2 (mod n2)`. C'est un tout petit problème de
  racine : on refait Coppersmith avec `f(r) = (m * 2^64 + r)^3 - c2 mod n2`, borne
  `2^64`, paramètres `m_param = 2`, `t = 0` (réseau de dimension 6 seulement).

Le script `verify_zucker.py` fait cette double vérification :

```text
flag: b'shellmates{h1dd3n_h4rm0ny_b34ts_th3_0bv10us}' len 44 m bits 351
cipher 1: r = 9065242261599948970 ; verified = True
cipher 2: r = 16434273967391026985 ; verified = True
BOTH CIPHERTEXTS VERIFIED
```

Les deux équations sont satisfaites avec des `r` de 64 bits, ce qui confirme le flag de
façon indépendante du simple format.

## Pièges et leçons

- **Ne pas essayer de factoriser `n`** : `p` et `q` sont des premiers aléatoires de 512
  bits. La faiblesse est dans le message, pas dans le module.
- **La condition `(p-1) % 3` et `(q-1) % 3`** rend le cube bijectif modulo `n`, donc le
  chiffrement est valide, mais elle n'aide pas à inverser sans `phi(n)`.
- **L'importance du format connu** : sans `shellmates{...}`, `x` ferait 415 bits, trop
  grand pour Coppersmith (`> n^(1/3)`). En retirant le préfixe connu et le `}` final, il
  ne reste qu'une inconnue de 328 bits, sous la borne.
- **Le `<< 64` avec `r` aléatoire** semble ajouter 64 bits d'incertitude, mais combiné à
  un flag de 44 octets, l'inconnue totale reste à 328 bits. C'était justement calculé
  pour tomber juste sous `n^(1/3)`.
- **Piège d'implémentation** : SymPy attend les coefficients d'un polynôme du degré le
  plus haut au plus bas, alors que notre liste de coefficients était stockée dans
  l'ordre inverse. Sans inverser la liste, le PGCD calculé est faux (racine rationnelle
  aberrante) même si le réseau est correct. Vérifier toujours que le polynôme reconstruit
  s'évalue bien à zéro en la racine attendue.
- **Toujours vérifier avec les deux chiffrés** : cela élimine tout risque d'erreur de
  paramètre ou de faux positif.
