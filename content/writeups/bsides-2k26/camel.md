# Camel — Crypto (500 pts)

On nous donne deux fichiers : un petit `chall.py` et un `output.txt` qui contient quinze grands entiers, chacun d'environ 527 bits. Le script de génération tient en quelques lignes et ne laisse aucun doute sur la nature du problème :

```python
from Crypto.Util.number import bytes_to_long, getPrime

flag = b"shellmates{REDACTED}"
a = bytes_to_long(flag)
for _ in range(15):
    b = getPrime(256)
    c = getPrime(128)
    print(a * b + c)
```

Chaque ligne `y_i` de `output.txt` est donc de la forme `y_i = a * b_i + c_i`, où `b_i` est un nombre premier de 256 bits et `c_i` un nombre premier de 128 bits. La valeur `a` est le flag converti en entier, soit à peu près 271 bits (le flag fait 34 octets, 272 bits au maximum). Les `b_i` et les `c_i` changent à chaque ligne, mais `a` reste le même.

## Des multiples à peine brouillés

L'envie immédiate est de calculer le PGCD de deux lignes, ou de diviser l'une par l'autre. Ça ne marche pas : les `y_i` ne sont pas exactement divisibles par `a`, il y a à chaque fois un reste `c_i`. Mais ce reste est petit : 128 bits contre 256 bits pour `b_i` et 271 bits pour `a`. Autrement dit, chaque `y_i` est un multiple de `a` à une erreur près bien plus petite que les facteurs eux-mêmes.

En regardant le rapport de deux lignes, on obtient

```
y_i / y_0 ≈ b_i / b_0
```

avec une erreur relative de l'ordre de `2^-399`. C'est une approximation rationnelle simultanée extrêmement précise, avec un dénominateur commun `b_0` de 256 bits. C'est exactement le terrain de jeu d'une attaque par réseau (LLL) de type *approximate common divisor* / *hidden number*.

## Le réseau qui fait apparaître `b_0`

L'idée est de chercher des entiers `b_0, b_1, ..., b_14` tels que les combinaisons

```
e_i = b_0 * y_i - b_i * y_0
```

soient toutes petites. En remplaçant `y_i` et `y_0` par leur expression, les termes en `a` s'annulent :

```
e_i = b_0 (a b_i + c_i) - b_i (a b_0 + c_0)
    = b_0 c_i - b_i c_0
```

On a donc `|e_i| ≈ 2^(256 + 128) = 2^384`, alors que `b_0` et les `b_i` sont de taille `2^256`. Le vecteur

```
(b_0, e_1, e_2, ..., e_14)
```

est anormalement court par rapport aux vecteurs « génériques » du réseau que l'on va construire.

La matrice 15×15 suivante fait le travail :

```
[ 1   y_1   y_2  ...  y_14 ]
[ 0   y_0    0   ...   0   ]
[ 0    0    y_0  ...   0   ]
[ ...                     ]
[ 0    0     0   ...  y_0  ]
```

En prenant la combinaison entière avec les coefficients `(b_0, -b_1, ..., -b_14)`, on obtient précisément

```
(b_0, b_0 y_1 - b_1 y_0, ..., b_0 y_14 - b_14 y_0) = (b_0, e_1, ..., e_14).
```

Son déterminant vaut `y_0^14`, donc la norme de Gauss attendue d'un vecteur générique est `det^(1/15) ≈ y_0^(14/15) ≈ 2^492`. Notre vecteur cible a une norme d'environ `2^384`, soit plus de 100 bits en dessous : la réduction LLL n'a aucune peine à le sortir dans la base réduite.

## Extraire `a` du vecteur trouvé

Une fois la base réduite par LLL, on parcourt ses lignes `v`. Pour chacune, on pose `q = |v[0]|`, qui doit être `b_0`. On vérifie alors que `q * y_i - v_i` est bien divisible par `y_0` pour tout `i`, ce qui donne `b_i = (q * y_i - v_i) / y_0`. Comme `y_0 = a * b_0 + c_0` avec `0 <= c_0 < b_0 = q`, la division euclidienne `a = y_0 // q` redonne directement `a`.

Il reste à valider le candidat : on recalcule `c_i = y_i - a * b_i` pour les quinze lignes et on exige `0 < c_i < 2^128`, puis on vérifie que les `b_i` et les `c_i` sont bien des nombres premiers de tailles attendues. Ces contrôles éliminent tout faux positif éventuel de LLL.

## Le script complet

Le script de résolution du challenge est `challenges/crypto/camel/solve_camel.py`. Il utilise `fpylll` pour la réduction de réseau et `sympy` pour le test de primalité.

```python
#!/usr/bin/env python3
from fpylll import IntegerMatrix, LLL
from Crypto.Util.number import long_to_bytes

ys = [int(x) for x in open('output.txt').read().split()]
assert len(ys) == 15
d = len(ys) - 1
y0 = ys[0]

# Lattice of vectors (q, q*y1 - b1*y0, ..., q*y14 - b14*y0)
B = IntegerMatrix(d + 1, d + 1)
B[0, 0] = 1
for i in range(1, d + 1):
    B[0, i] = ys[i]
    B[i, i] = y0
LLL.reduction(B)

found = None
for r in range(d + 1):
    v = [int(B[r, j]) for j in range(d + 1)]
    q = v[0]
    if q == 0:
        continue
    if q < 0:
        q = -q
        v = [-x for x in v]
    # b_i = (q*y_i - v_i) / y0 must be exact
    if any((q * ys[i] - v[i]) % y0 != 0 for i in range(1, d + 1)):
        continue
    bs = [q] + [(q * ys[i] - v[i]) // y0 for i in range(1, d + 1)]
    if any(b <= 0 or b.bit_length() < 200 for b in bs):
        continue
    a = y0 // q
    cs = [ys[i] - a * bs[i] for i in range(len(ys))]
    if all(0 < c < 2**128 for c in cs) and all(ys[i] == a*bs[i]+cs[i] for i in range(len(ys))):
        found = (a, bs, cs)
        break

assert found, "lattice attack failed"
a, bs, cs = found
print("a =", a)
print("flag =", long_to_bytes(a).decode())
print("check all:", all(ys[i] == a*bs[i]+cs[i] for i in range(15)))
print("b bit lengths:", [b.bit_length() for b in bs])
print("c bit lengths:", [c.bit_length() for c in cs])
from sympy import isprime
print("c primes:", all(isprime(c) for c in cs), "b primes:", all(isprime(b) for b in bs))
```

Son exécution donne :

```
a = 3421007359592797086379764437502728624926678632723221823366982300271756754268286077
flag = shellmates{b4by_LLL_3ich_ya_galil}
check all: True
b bit lengths: [256, 256, ...]
c bit lengths: [128, 128, ...]
c primes: True b primes: True
```

## Le flag

Le contrôle est double. Les quinze équations `y_i = a * b_i + c_i` sont vérifiées avec les `b_i` et `c_i` recalculés ; chaque `b_i` est un entier de 256 bits premier, chaque `c_i` un entier positif de 128 bits premier ; et `long_to_bytes(a)` redonne une chaîne ASCII complète au format `shellmates{...}` terminée par `}`. Tout concorde, le flag est donc :

**`shellmates{b4by_LLL_3ich_ya_galil}`**
