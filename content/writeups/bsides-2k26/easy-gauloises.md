# Easy Gauloises — Crypto (500 pts, id 125)

Easy Gauloises est la version facile de Gauloises (id 49), pensée pour les joueurs onsite, avec l'énoncé laconique « This is just an easy version of the Gauloises challenges, mainly for onsite players ». L'auteur est `krypt00`, et l'archive `dist.zip` contient deux fichiers : `chall.py` et `output.txt`.

Là où le challenge original utilisait `e = 17`, des inverses modulaires `dp`/`dq` et un timeout de 5 secondes, cette variante reste sur un RSA classique avec `e = 65537`. La faiblesse est ailleurs : le générateur publie 16 mots de 32 bits calculés à partir de ceux de `p` et `q`.

## Ce que le générateur laisse filtrer

Le script fourni ne fait rien de compliqué au premier regard :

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

`output.txt` contient donc `n`, `e = 65537`, `ct`, puis trois listes `a`, `b` et `c` de 16 entiers de 32 bits chacun (certains zéros de tête ne sont pas écrits explicitement).

## Les équations publiées, mot par mot

On découpe `p` et `q` en 16 mots de 32 bits, du poids faible au poids fort :

```text
p = sum_{i=0}^{15} A[i] * 2^(32i)
q = sum_{i=0}^{15} B[i] * 2^(32i)
```

Les listes publiées donnent alors, pour tout `i` de 0 à 15 (avec les indices modulo 16) :

```text
a[i] = A[i] * B[i]              mod 2^32
b[i] = A[i] + B[(i + 3) % 16]   mod 2^32
c[i] = A[(i + 5) % 16] XOR B[i]
```

On a donc 32 inconnues de 32 bits (`A[0..15]` et `B[0..15]`) pour 48 équations de 32 bits. Le mélange est volontairement pénible : la multiplication dans `a`, l'addition avec retenue dans `b`, le XOR dans `c`, et surtout des décalages cycliques de 3 et de 5.

Inverser tout ça directement ne fonctionne pas. `c[i]` donnerait `B[i]` si on connaissait `A[(i+5)%16]`, mais l'indice est décalé ; `b[i]` relie `A[i]` à un autre mot `B[i+3]` avec une addition modulo `2^32` dont les retenues sont inconnues ; et `a[i]` est un produit modulo `2^32`, non inversible en général puisque `A[i]` ou `B[i]` peut être pair pour `i > 0`. Les décalages cycliques créent en plus un système fortement couplé.

## Remonter les bits depuis le poids faible

L'idée qui débloque tout est que les trois opérations sont compatibles avec la réduction modulo `2^k`. Le produit `(A[i] * B[i]) mod 2^k` ne dépend que des `k` bits de poids faible de `A[i]` et `B[i]`. L'addition `(A[i] + B[j]) mod 2^k` ne dépend elle aussi que des `k` bits de poids faible, la retenue étant calculable à partir de ces bits déjà connus. Le XOR, enfin, agit bit à bit sans retenue.

On reconstruit donc les 32 mots bit par bit, en commençant par le bit 0 et en montant jusqu'au bit 31. À l'étape `k`, on connaît déjà les `k` bits de poids faible de tous les `A[i]` et `B[i]` ; les seules inconnues sont les 32 nouveaux bits `A[0][k]...A[15][k]` et `B[0][k]...B[15][k]`.

Pour chaque `i`, on écrit trois contraintes sur le bit `k` :

Pour `c`, c'est directement linéaire sur GF(2) :

```text
A[(i+5)%16][k] XOR B[i][k] = bit_k(c[i])
```

Pour `b`, la retenue entrante dans le bit `k` de l'addition `A[i] + B[i+3]` est entièrement déterminée par les bits inférieurs déjà connus :

```text
carry_b = ((A_lo[i] + B_lo[(i+3)%16]) >> k) & 1
```

où `A_lo[i]` et `B_lo[j]` sont les valeurs déjà reconstruites modulo `2^k`. L'équation devient linéaire :

```text
A[i][k] XOR B[(i+3)%16][k] = bit_k(b[i]) XOR carry_b
```

Pour `a`, on écrit `A = A_lo + A[k] * 2^k + ...` et `B = B_lo + B[k] * 2^k + ...`. Pour `k >= 1`, le bit `k` du produit vaut :

```text
bit_k(A * B) = ((A_lo * B_lo) >> k) & 1
               XOR ((B_lo & 1) & A[k])
               XOR ((A_lo & 1) & B[k])
```

Le premier terme est constant, et les coefficients `(B_lo & 1)` et `(A_lo & 1)` sont des bits connus. L'équation est donc là aussi linéaire sur GF(2) en `A[k]` et `B[k]`. Le seul cas non linéaire est `k = 0`, où le bit 0 du produit est simplement `A[i][0] & B[i][0]` : on traite ce niveau à part après avoir résolu les équations linéaires de `b` et `c`, en énumérant les quelques solutions compatibles.

À chaque position `k`, on assemble donc un système de 48 équations linéaires sur GF(2) à 32 variables et on le résout par élimination de Gauss binaire. On obtient une solution particulière et une base du noyau ; on énumère les solutions affines correspondantes. En pratique la nullité est très faible grâce aux équations de produit `a` : l'arbre reste minuscule, avec **2 états candidats à chaque niveau** et 2 états finaux. La contrainte `p * q == n`, gardée pour la fin, élimine le mauvais candidat et ne laisse qu'une seule paire `(p, q)`.

## Construire la résolution bit par bit

Le solveur ne dépend que de la bibliothèque standard Python. La résolution GF(2) tient dans une fonction `solve_gf2(rows, nvars=32)` : chaque ligne est encodée par un masque de coefficients et un membre de droite stocké au bit `nvars`, puis on fait une élimination de Gauss-Jordan. La fonction renvoie la solution particulière et la base du noyau, ou `None` si le système est incompatible.

L'énumération des solutions affines se fait simplement en doublant la liste à chaque vecteur de base :

```python
def affine_solutions(partic, basis):
    sols = [partic]
    for vec in basis:
        sols = sols + [s ^ vec for s in sols]
    return sols
```

La boucle principale parcourt `k` de 0 à 31. Pour chaque état `(A_lo, B_lo)` déjà construit, on ajoute les 16 équations `c`, les 16 équations `b` avec leur retenue, puis, si `k > 0`, les 16 équations `a`. Pour `k == 0`, on filtre les solutions linéaires par la condition non linéaire `(A[i][0] & B[i][0]) == (a[i] & 1)`. Les nouveaux bits sont ensuite collés dans `A_lo` et `B_lo` via un OR avec `bit << k`.

Après les 32 niveaux, chaque état restant donne un candidat :

```python
p = sum(A[i] << (32 * i) for i in range(16))
q = sum(Bw[i] << (32 * i) for i in range(16))
if p * q == n:
    solutions.append((p, q))
```

Une résolution globale modulo `2^32` ou un solveur SMT directement sur les 1024 bits serait beaucoup plus lourd et inutile : le découpage bit à bit transforme le système non linéaire en 32 petits systèmes linéaires de 32 variables.

## Le script complet

```python
#!/usr/bin/env python3
"""
Easy Gauloises (crypto, id 125) — solveur complet.

On dispose de n=p*q, e=65537, ct, et de 16 mots de 32 bits :
    a[i] = A[i] * B[i]            mod 2^32
    b[i] = A[i] + B[(i+3) % 16]   mod 2^32
    c[i] = A[(i+5) % 16] ^ B[i]
où A[i], B[i] sont les mots de 32 bits de p et q.

On reconstruit tous les bits des 32 mots (16 pour p, 16 pour q) du bit de poids
faible vers le bit de poids fort. Pour chaque position k, les équations de b, c
et a sont linéaires sur GF(2) si l'on connaît déjà les bits < k (les retenues
de l'addition et de la multiplication sont alors connues). On résout le système
linéaire, on énumère les quelques solutions (nullité faible), et on poursuit.
À la fin, p*q == n sélectionne l'unique paire (p,q) correcte.
"""
import re
from math import gcd

B = 1 << 32
MASK = B - 1


def solve_gf2(rows, nvars=32):
    """Résout un système linéaire sur GF(2).

    rows: liste de (mask, rhs) où mask encode les coefficients des nvars
    variables dans ses bits 0..nvars-1. Retourne (particuliere, base_noyau)
    ou None si le système est incompatible.
    """
    mat = [mask | (rhs << nvars) for mask, rhs in rows]
    pivots = {}  # col -> index de ligne
    r = 0
    for col in range(nvars):
        piv = None
        for i in range(r, len(mat)):
            if (mat[i] >> col) & 1:
                piv = i
                break
        if piv is None:
            continue
        mat[r], mat[piv] = mat[piv], mat[r]
        for i in range(len(mat)):
            if i != r and ((mat[i] >> col) & 1):
                mat[i] ^= mat[r]
        pivots[col] = r
        r += 1

    full_mask = (1 << nvars) - 1
    for i in range(r, len(mat)):
        if (mat[i] & full_mask) == 0 and ((mat[i] >> nvars) & 1):
            return None

    # solution particulière : variables libres = 0
    partic = 0
    for col, row in pivots.items():
        if (mat[row] >> nvars) & 1:
            partic |= 1 << col

    # base du noyau : une vector par variable libre
    free = [col for col in range(nvars) if col not in pivots]
    basis = []
    for f in free:
        vec = 1 << f
        for col, row in pivots.items():
            if (mat[row] >> f) & 1:
                vec |= 1 << col
        basis.append(vec)
    return partic, basis


def affine_solutions(partic, basis):
    sols = [partic]
    for vec in basis:
        sols = sols + [s ^ vec for s in sols]
    return sols


def solve_words(n, a, b, c, verbose=True):
    """Retrouve p et q à partir des mots a, b, c."""
    # Variables à chaque position de bit k :
    #   bit i       (0..15)  : A_i[k]
    #   bit 16+i    (0..15)  : B_i[k]
    states = [([0] * 16, [0] * 16)]  # (A_low, B_low) : bits < k déjà fixés

    for k in range(32):
        new_states = []
        for A_lo, B_lo in states:
            rows = []

            # c[i] = A[i+5] XOR B[i]  ->  A_{i+5}[k] XOR B_i[k] = c_i[k]
            for i in range(16):
                ai5 = (i + 5) % 16
                rows.append(((1 << ai5) | (1 << (16 + i)), (c[i] >> k) & 1))

            # b[i] = A[i] + B[i+3] mod 2^32
            # bit k : A_i[k] XOR B_{i+3}[k] XOR retenue = b_i[k]
            for i in range(16):
                j = (i + 3) % 16
                carry = ((A_lo[i] + B_lo[j]) >> k) & 1
                rows.append(((1 << i) | (1 << (16 + j)),
                             ((b[i] >> k) & 1) ^ carry))

            if k > 0:
                # a[i] = A_i * B_i mod 2^32.
                # Pour k>=1, le bit k du produit vaut
                #   (A_lo*B_lo >> k) + A_i[k]*(B_lo&1) + B_i[k]*(A_lo&1)  (mod 2)
                # C'est linéaire en A_i[k], B_i[k].
                for i in range(16):
                    carry = ((A_lo[i] * B_lo[i]) >> k) & 1
                    rhs = ((a[i] >> k) & 1) ^ carry
                    A0 = A_lo[i] & 1
                    B0 = B_lo[i] & 1
                    mask = 0
                    if B0:
                        mask |= 1 << i
                    if A0:
                        mask |= 1 << (16 + i)
                    rows.append((mask, rhs))

            sol = solve_gf2(rows)
            if sol is None:
                continue
            partic, basis = sol
            sols = affine_solutions(partic, basis)

            if k == 0:
                # bit 0 du produit : A_i[0] & B_i[0] = a_i[0] (non linéaire)
                for s in sols:
                    ok = True
                    for i in range(16):
                        abit = (s >> i) & 1
                        bbit = (s >> (16 + i)) & 1
                        if (abit & bbit) != (a[i] & 1):
                            ok = False
                            break
                    if not ok:
                        continue
                    An = [x | (((s >> i) & 1) << 0) for i, x in enumerate(A_lo)]
                    Bn = [x | (((s >> (16 + i)) & 1) << 0) for i, x in enumerate(B_lo)]
                    new_states.append((An, Bn))
            else:
                # en pratique la nullité est très faible (0 ou 1) grâce aux équations a
                for s in sols:
                    An = [x | (((s >> i) & 1) << k) for i, x in enumerate(A_lo)]
                    Bn = [x | (((s >> (16 + i)) & 1) << k) for i, x in enumerate(B_lo)]
                    new_states.append((An, Bn))

        states = new_states
        if verbose:
            print(f"  bit {k:2d} : {len(states)} état(s)")
        assert states, "aucun candidat"

    solutions = []
    for A, Bw in states:
        p = sum(A[i] << (32 * i) for i in range(16))
        q = sum(Bw[i] << (32 * i) for i in range(16))
        if p * q == n:
            solutions.append((p, q))
    return solutions


def main():
    txt = open('output.txt').read()
    n = int(re.search(r'n = (\d+)', txt).group(1))
    e = int(re.search(r'e = (\d+)', txt).group(1))
    ct = int(re.search(r'ct = (\d+)', txt).group(1))
    a = eval(re.search(r'a = (\[.*?\])', txt).group(1))
    b = eval(re.search(r'b = (\[.*?\])', txt).group(1))
    c = eval(re.search(r'c = (\[.*?\])', txt).group(1))

    # Sanity check des données
    assert len(a) == len(b) == len(c) == 16

    sols = solve_words(n, a, b, c)
    print(f"[+] {len(sols)} paire(s) (p,q) vérifiant p*q == n")
    assert len(sols) == 1
    p, q = sols[0]
    print("p =", p)
    print("q =", q)

    # Vérification complète des équations sur les mots
    A = [(p >> (32 * i)) & MASK for i in range(16)]
    B = [(q >> (32 * i)) & MASK for i in range(16)]
    assert [(A[i] * B[i]) & MASK for i in range(16)] == a
    assert [(A[i] + B[(i + 3) % 16]) & MASK for i in range(16)] == b
    assert [A[(i + 5) % 16] ^ B[i] for i in range(16)] == c
    assert p * q == n

    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    m = pow(ct, d, n)
    raw = m.to_bytes((m.bit_length() + 7) // 8, 'big')
    flag = raw.strip().decode()
    print("FLAG =", flag)
    assert pow(m, e, n) == ct
    assert flag.startswith("shellmates{") and flag.endswith("}")
    print("Vérifications: mots a,b,c, p*q==n, RSA -> OK")


if __name__ == '__main__':
    main()
```

## La sortie du solveur et ses contrôles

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

Le solveur contrôle six choses avant d'annoncer le résultat : il reproduit les 16 équations `a[i] = (A[i] * B[i]) mod 2^32`, les 16 équations `b[i] = (A[i] + B[i+3]) mod 2^32` et les 16 équations `c[i] = A[i+5] XOR B[i]`, vérifie `p * q == n`, puis déchiffre avec `phi = (p-1)(q-1)`, `d = e^{-1} mod phi` et `m = ct^d mod n`, en s'assurant que `pow(m, e, n) == ct`. Le message obtenu est un ASCII valide `shellmates{...}`, une fois le `\n` final du fichier `flag.txt` retiré. La résolution locale prend moins d'une seconde, sans aucune contrainte de temps.

## Le flag

```text
shellmates{bff803a2847d28a5dc3f3befcfc27f90}
```
