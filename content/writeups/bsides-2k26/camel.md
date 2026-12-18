# Camel — Crypto (500 pts)

## Énoncé et fichiers fournis

On dispose de `chall.py` et `output.txt`.

```python
from Crypto.Util.number import bytes_to_long, getPrime

flag = b"shellmates{REDACTED}"
a = bytes_to_long(flag)
for _ in range(15):
    b = getPrime(256)
    c = getPrime(128)
    print(a * b + c)
```

`output.txt` contient 15 grands entiers d'environ 527 bits.

## Analyse

On sait que :

- `a = bytes_to_long(flag)` est un entier d'environ 271 bits (le flag fait 34 octets,
  soit 272 bits au maximum) ;
- pour chaque ligne `y_i`, on a
  `y_i = a * b_i + c_i`, avec `b_i` premier de 256 bits et `c_i` premier de 128 bits.

Autrement dit, tous les `y_i` sont des **multiples approchés** de `a`, avec une erreur
`c_i` d'environ 128 bits. L'erreur est bien plus petite que `a` (271 bits) et que les
`b_i` (256 bits).

On ne peut pas faire un simple `gcd` des `y_i` : les `y_i` ne sont pas exactement
divisibles par `a`, ils ont un reste `c_i`. En revanche, le rapport

```
y_i / y_0 ≈ b_i / b_0
```

est une très bonne approximation rationnelle simultanée avec un dénominateur commun
`b_0` (256 bits). L'erreur relative est de l'ordre de `2^-399`, ce qui est minuscule.

### Lattice utilisé

Cherchons des entiers `b_0, b_1, ..., b_14` tels que les quantités

```
e_i = b_0 * y_i - b_i * y_0
```

soient petites pour tout `i = 1..14`.

En remplaçant `y_i = a b_i + c_i` et `y_0 = a b_0 + c_0` :

```
e_i = b_0 (a b_i + c_i) - b_i (a b_0 + c_0)
    = b_0 c_i - b_i c_0
```

donc `|e_i| ≈ 2^(256 + 128) = 2^384`, tandis que `b_0` et `b_i` sont de taille
`2^256`. Le vecteur

```
(b_0, e_1, e_2, ..., e_14)
```

est donc beaucoup plus court que les vecteurs génériques d'un réseau bien choisi.

On construit la matrice 15×15 suivante :

```
[ 1   y_1   y_2  ...  y_14 ]
[ 0   y_0    0   ...   0   ]
[ 0    0    y_0  ...   0   ]
[ ...                     ]
[ 0    0     0   ...  y_0  ]
```

Une combinaison entière avec les coefficients `(b_0, -b_1, ..., -b_14)` donne exactement

```
(b_0, b_0 y_1 - b_1 y_0, ..., b_0 y_14 - b_14 y_0) = (b_0, e_1, ..., e_14).
```

Le déterminant de ce réseau est `y_0^14`, donc sa norme de Gauss attendue est
`det^(1/15) ≈ y_0^(14/15) ≈ 2^492`. Le vecteur recherché a une norme d'environ `2^384`,
soit plus de 100 bits plus court : la réduction LLL le trouve immédiatement.

## Résolution pas à pas

Le script complet est `challenges/crypto/camel/solve_camel.py`. Il utilise `fpylll` pour
la réduction de réseau.

```python
from fpylll import IntegerMatrix, LLL
from Crypto.Util.number import long_to_bytes

ys = [int(x) for x in open('output.txt').read().split()]
d = len(ys) - 1
y0 = ys[0]

B = IntegerMatrix(d + 1, d + 1)
B[0, 0] = 1
for i in range(1, d + 1):
    B[0, i] = ys[i]
    B[i, i] = y0

LLL.reduction(B)
```

Ensuite on inspecte les vecteurs de la base réduite. Pour chaque ligne `v` :

1. on prend `q = |v[0]|` (c'est `b_0`) ;
2. on vérifie que `q * y_i - v_i` est divisible par `y_0` pour tout `i` ;
3. on calcule `b_i = (q * y_i - v_i) / y_0` ;
4. on récupère `a = y_0 // q` (car `y_0 = a b_0 + c_0` avec `0 <= c_0 < b_0`) ;
5. on vérifie que pour tout `i`, `y_i = a b_i + c_i` avec
   `0 < c_i < 2^128`, et que `b_i` et `c_i` sont bien des nombres premiers de tailles
   attendues.

Extrait de sortie :

```
a = 3421007359592797086379764437502728624926678632723221823366982300271756754268286077
flag = shellmates{b4by_LLL_3ich_ya_galil}
check all: True
b bit lengths: [256, 256, ...]
c bit lengths: [128, 128, ...]
c primes: True b primes: True
```

On obtient donc directement :

**Flag : `shellmates{b4by_LLL_3ich_ya_galil}`**

## Vérification

Pour être sûr du résultat, on vérifie les 15 équations avec le `a` retrouvé :

- chaque `b_i` est un entier de 256 bits et est premier ;
- chaque `c_i = y_i - a * b_i` est un entier de 128 bits, positif, et est premier ;
- `long_to_bytes(a)` redonne exactement une chaîne ASCII du format
  `shellmates{...}` et se termine par `}`.

Toutes ces vérifications passent, ce qui confirme le flag sans aucune ambiguïté.

## Pourquoi ça marche / leçons

- Ici, il n'y a pas de chiffrement classique : c'est un problème de **hidden number /
  approximate common divisor** résolu par réduction de réseau.
- Ce qui rend l'attaque possible, c'est que le bruit `c_i` (128 bits) est petit devant
  le multiplicateur `b_i` (256 bits) et devant `a` (271 bits). Le vecteur
  `(b_0, b_0 c_i - b_i c_0, ...)` est anormalement court.
- Piège classique : essayer de calculer `gcd(y_i, y_j)` ou de diviser naïvement par un
  `b_i` approché. Les `y_i` ne sont pas divisibles par `a` à cause des `c_i`.
- Autre piège : oublier de vérifier que `a = y_0 // q` est exact. C'est légitime ici
  uniquement parce que `0 <= c_0 < b_0 = q` ; on le confirme en testant toutes les
  équations.
- `b_i` et `c_i` étant générés par `getPrime`, la contrainte « premier » et les tailles
  en bits sont un excellent moyen de valider le vecteur trouvé et d'éliminer d'éventuels
  faux positifs de LLL.
