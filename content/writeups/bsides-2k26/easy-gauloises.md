# Easy Gauloises — Crypto (500 pts, id 125)

## Contexte et énoncé

- **Nom :** Easy Gauloises
- **Catégorie :** crypto
- **Auteur :** krypt00
- **Type :** dynamic (version facile du challenge Gauloises id 49, destinée aux joueurs onsite)
- **Fichiers fournis :** `chall.py` et `output.txt` dans `dist.zip`

L'énoncé précise simplement :

> This is just an easy version of the Gauloises challenges, mainly for onsite players

Contrairement au challenge Gauloises original (id 49), qui utilisait `e = 17`, des
inverses modulaires `dp`/`dq` et une contrainte de temps de 5 secondes, cette version
« facile » utilise un RSA classique avec `e = 65537` mais **divulgue 16 mots de 32 bits
calculés à partir des mots de `p` et `q`**.

Le script fourni :

```python
import secrets
from Crypto.Util.number import getPrime, bytes_to_long

p = getPrime(512)
q = getPrime(512)
n = p * q

m = open("flag.txt", "rb").read()
e = 65537
ct = pow(bytes_to_long(m), e, n)

with open("output.txt", "w") as f:
    f.write(f"n = {n}\n")
    f.write(f"e = {e}\n")
    f.write(f"ct = {ct}\n")

M = (1 << 32) - 1
A = [(p >> (32 * i)) & M for i in range(16)]
B = [(q >> (32 * i)) & M for i in range(16)]

a = [(A[i] * B[i]) & M for i in range(16)]
b = [(A[i] + B[(i + 3) % 16]) & M for i in range(16)]
c = [A[(i + 5) % 16] ^ B[i] for i in range(16)]

with open("output.txt", "a") as f:
    f.write(f"a = {a}\n")
    f.write(f"b = {b}\n")
    f.write(f"c = {c}\n")
```

`output.txt` contient donc `n`, `e = 65537`, `ct`, puis trois listes `a`, `b`, `c` de
16 entiers de 32 bits chacun (parfois avec des zéros de tête implicites).

## Analyse du problème

On note `A[i]` et `B[i]` les 16 mots de 32 bits de `p` et `q` (du poids faible au poids
fort) :

```
p = sum_{i=0}^{15} A[i] * 2^(32i)
q = sum_{i=0}^{15} B[i] * 2^(32i)
```

Les listes publiées donnent, pour `i = 0..15` (indices modulo 16) :

```
a[i] = A[i] * B[i]                  mod 2^32
b[i] = A[i] + B[(i + 3) % 16]       mod 2^32
c[i] = A[(i + 5) % 16] XOR B[i]
```

On a donc 32 inconnues de 32 bits (`A[0..15]`, `B[0..15]`) et 48 équations de 32 bits
(mais elles sont mélangées : multiplication, addition avec retenue, XOR, décalages
d'indices 3 et 5).

### Pourquoi on ne peut pas inverser directement

- L'équation `c[i]` donne `B[i]` si on connaît `A[(i+5)%16]`, mais l'indice est décalé.
- L'équation `b[i]` relie `A[i]` à un autre mot `B[i+3]`, avec une addition modulo `2^32`
  (donc des retenues inconnues).
- L'équation `a[i]` est un produit modulo `2^32`, non inversible en général (et `A[i]`
  ou `B[i]` peuvent être pairs pour `i > 0`).
- Les décalages cycliques `3` et `5` créent un système fortement couplé.

### L'idée clé : lever les bits de poids faible vers les bits de poids fort

Toutes les opérations sont compatibles avec la réduction modulo `2^k` :

- `(A[i] * B[i]) mod 2^k` ne dépend que de `A[i] mod 2^k` et `B[i] mod 2^k` ;
- `(A[i] + B[j]) mod 2^k` ne dépend que des `k` bits de poids faible, avec une retenue
  calculable à partir des bits déjà connus ;
- le XOR agit bit à bit sans retenue.

On reconstruit donc les 32 mots **bit par bit**, en commençant par le bit 0 (poids
faible) jusqu'au bit 31.

À l'étape `k` (position du bit), on connaît déjà les `k` bits de poids faible de tous
les `A[i]` et `B[i]`. Les seules inconnues à cette étape sont les 32 nouveaux bits :

```
A[0][k], ..., A[15][k], B[0][k], ..., B[15][k]
```

(soit 32 variables binaires). Pour chaque `i`, on écrit les contraintes sur le bit `k` :

#### 1. Contrainte `c` (XOR) — linéaire sur GF(2)

```
A[(i+5)%16][k] XOR B[i][k] = bit_k(c[i])
```

#### 2. Contrainte `b` (addition) — linéaire sur GF(2)

La retenue entrant dans le bit `k` de l'addition `A[i] + B[i+3]` est entièrement
déterminée par les bits inférieurs déjà connus :

```
carry_b = ((A_lo[i] + B_lo[(i+3)%16]) >> k) & 1
```

où `A_lo[i]` et `B_lo[j]` sont les valeurs déjà reconstruites modulo `2^k`. Alors :

```
A[i][k] XOR B[(i+3)%16][k] = bit_k(b[i]) XOR carry_b
```

#### 3. Contrainte `a` (multiplication) — linéaire sur GF(2) pour `k >= 1`

Écrivons `A = A_lo + A[k] * 2^k + ...` et `B = B_lo + B[k] * 2^k + ...`.
Le bit `k` du produit (pour `k >= 1`) vaut :

```
bit_k(A * B) = ((A_lo * B_lo) >> k) & 1
               XOR ((B_lo & 1) & A[k])
               XOR ((A_lo & 1) & B[k])
```

Le premier terme est une constante connue (les bits inférieurs), et les coefficients
`(B_lo & 1)` et `(A_lo & 1)` sont des bits connus (0 ou 1). L'équation est donc
**linéaire sur GF(2)** en `A[k]` et `B[k]`.

Pour `k = 0`, le bit 0 du produit est simplement `A[i][0] & B[i][0]`, qui est non
linéaire ; on traite ce cas à part après avoir résolu les équations linéaires `b`/`c`
(il n'y a que peu de solutions à énumérer).

### Résolution du système linéaire à chaque bit

À chaque position `k`, on construit donc un système de 48 équations linéaires sur
GF(2) en 32 variables (les 32 nouveaux bits), et on le résout par élimination de Gauss
binaire. On obtient :

- une solution particulière ;
- une base du noyau (variables libres restantes).

On énumère les solutions affines (en pratique la nullité est très faible grâce aux
équations de produit `a`). On poursuit la descente bit par bit avec les états
possibles, en mettant à jour les valeurs `A_lo`, `B_lo` et les retenues.

Dans ce challenge, l'arbre reste minuscule : **2 états candidats à chaque niveau**, et
2 états finaux. La contrainte `p * q == n` (qui n'a pas encore été utilisée pendant la
descente) élimine le mauvais candidat et ne laisse qu'une seule paire `(p, q)`.

## Implémentation

Le solveur complet est dans `challenges/crypto/easy-gauloises/solve.py`. Il ne dépend
que de la bibliothèque standard Python.

### Résolution GF(2)

```python
def solve_gf2(rows, nvars=32):
    # rows = [(mask, rhs), ...]
    # élimination de Gauss-Jordan sur les bits, RHS stocké au bit nvars
    ...
    return partic, basis   # ou None si incompatible
```

On énumère ensuite les solutions affines :

```python
def affine_solutions(partic, basis):
    sols = [partic]
    for vec in basis:
        sols = sols + [s ^ vec for s in sols]
    return sols
```

### Boucle sur les 32 positions de bit

```python
for k in range(32):
    for A_lo, B_lo in states:
        rows = []
        # c : A_{i+5}[k] XOR B_i[k] = c_i[k]
        ...
        # b : A_i[k] XOR B_{i+3}[k] = b_i[k] XOR carry
        carry = ((A_lo[i] + B_lo[j]) >> k) & 1
        ...
        # a (si k >= 1) : linéaire sur GF(2)
        if k > 0:
            carry = ((A_lo[i] * B_lo[i]) >> k) & 1
            rhs = ((a[i] >> k) & 1) ^ carry
            mask = (1 << i if (B_lo[i] & 1) else 0) | \
                   (1 << (16+i) if (A_lo[i] & 1) else 0)
            rows.append((mask, rhs))
        ...
        # ajouter les nouveaux bits aux valeurs déjà reconstruites
        An = [x | (((s >> i) & 1) << k) for i, x in enumerate(A_lo)]
        Bn = [x | (((s >> (16+i)) & 1) << k) for i, x in enumerate(B_lo)]
```

Pour `k == 0`, on filtre les solutions linéaires par la condition non linéaire
`(A[i][0] & B[i][0]) == (a[i] & 1)`.

### Reconstruction finale

Après les 32 niveaux, chaque état donne un candidat `(p, q)` :

```python
p = sum(A[i] << (32 * i) for i in range(16))
q = sum(B[i] << (32 * i) for i in range(16))
if p * q == n:
    solutions.append((p, q))
```

## Déroulement de l'exécution

```text
$ cd challenges/crypto/easy-gauloises
$ python3 solve.py
  bit  0 : 2 état(s)
  bit  1 : 2 état(s)
  ...
  bit 31 : 2 état(s)
[+] 1 paire(s) (p,q) vérifiant p*q == n
p = 9593623481662741371563011373619524024956673171159755508450019194171527705865286567492214193329181961081799898538397521946014588109177202171469943749330703
q = 8993899686819224059607628718568815454346821093748048855373056716347854189987127570956480920143982287423274917549333691878686771286538796461391366502669493
FLAG = shellmates{bff803a2847d28a5dc3f3befcfc27f90}
Vérifications: mots a,b,c, p*q==n, RSA -> OK
```

### Vérifications effectuées par le solveur

1. Les 16 équations `a[i] = (A[i] * B[i]) mod 2^32` sont reproduites.
2. Les 16 équations `b[i] = (A[i] + B[i+3]) mod 2^32` sont reproduites.
3. Les 16 équations `c[i] = A[i+5] XOR B[i]` sont reproduites.
4. `p * q == n`.
5. RSA : `phi = (p-1)(q-1)`, `d = e^{-1} mod phi`, `m = ct^d mod n`, et on vérifie
   `pow(m, e, n) == ct`.
6. Le message déchiffré est un ASCII valide `shellmates{...}` (avec le `\n` final du
   fichier `flag.txt` retiré).

## Flag

```
shellmates{bff803a2847d28a5dc3f3befcfc27f90}
```

## Pourquoi ça marche / leçons

- **Compatible 2-adique** : les opérations modulo `2^32` (addition, multiplication, XOR)
  peuvent être décomposées bit par bit du poids faible vers le poids fort. C'est le même
  principe que la remontée de Hensel ou les attaques bit-à-bit sur RSA.
- **Linéarisation du produit** : pour `k >= 1`, le bit `k` du produit `A*B` est linéaire
  sur GF(2) en les nouveaux bits `A[k]`, `B[k]`, car les termes croisés font intervenir
  les bits de poids faible déjà connus. Seul le bit 0 du produit (`A0 & B0`) est non
  linéaire.
- **Retenues** : bien distinguer la retenue de l'addition (calculée par
  `(A_lo + B_lo) >> k`) et la "retenue" du produit (calculée par
  `(A_lo * B_lo) >> k`). Les oublier fausse tout le système.
- **Variables et indices** : il y a 32 variables binaires par niveau (16 pour `A`, 16
  pour `B`), et non 16 ; les équations `b` et `c` seules ont des cycles (8 composantes
  indépendantes), mais les équations `a` couplent les mots et réduisent fortement la
  nullité.
- **La contrainte `n = p*q` sert de vérification finale** : les équations sur les mots
  laissent deux candidats (un degré de liberté résiduel), mais un seul donne le bon
  produit `n`. C'est un excellent moyen de valider la solution.
- **Différence avec Gauloises id 49** : le challenge original cachait `dp` et `dq` et
  utilisait `e = 17` ; ici `e = 65537` est standard et toute la faiblesse vient des
  équations de mots publiées (`a`, `b`, `c`) qui, bien que mélangées, sont résolubles
  bit par bit. Le timeout de 5 secondes du challenge original n'existe pas ici : la
  résolution locale prend moins d'une seconde.
- **Erreur de débutant à éviter** : vouloir utiliser Z3 directement sur les 1024 bits
  (lent et inutile) ou traiter le problème modulo `2^32` globalement. La structure
  bit-à-bit transforme un système non linéaire de 1024 bits en 32 petits systèmes
  linéaires GF(2) de 32 variables.
