# Trails — Crypto (500 pts)

## Énoncé et fichier fourni

Le challenge fournit une archive `dist.zip`. L'énoncé dit simplement :

> x, y and z are gone, there is no way to find p and q now

Le fichier `chall.py` dans l'archive montre le mécanisme :

```python
import random
import secrets
from hashlib import sha256
from Crypto.Util.number import bytes_to_long
from sympy import nextprime

g = 340282366920938463463374607431768211841
e = 65537
LOW, HIGH = 2**78, 2**80


def getPrime(label, x, y, z, bits=512):
    seed = int.from_bytes(sha256(f"{label}_{x}_{y}_{z}".encode()).digest(), "big")
    return nextprime(random.Random(seed).getrandbits(bits))


with open("flag.txt", "rb") as f:
    m = bytes_to_long(f.read().strip())

x, y, z = (secrets.randbelow(HIGH - LOW) + LOW for _ in range(3))

t = [
    (3 * x) % g,
    (3 * x**2 + 6 * y * z) % g,
    (3 * x**3 + 18 * x * y * z + 3 * y**3 + 3 * z**3) % g,
]

p = getPrime("p", x, y, z)
q = getPrime("q", x, y, z)
n = p * q
ct = pow(m, e, n)

with open("output.txt", "w") as f:
    f.write(f"g = {g}\n")
    f.write(f"t = {t}\n")
    f.write(f"n = {n}\n")
    f.write(f"e = {e}\n")
    f.write(f"ct = {ct}\n")
```

L'idée du challenge : `p` et `q` sont générés de façon pseudo-aléatoire à partir d'une
graine `SHA-256("p_x_y_z")` / `SHA-256("q_x_y_z")`. Si on retrouve `x, y, z`, on peut
recalculer `p` et `q`, puis déchiffrer le RSA. Les valeurs `t[0], t[1], t[2]` étaient
censées être publiées dans `output.txt` pour permettre cette récupération.

## Première étape : inspecter l'archive

Réflexe de base en CTF : toujours regarder le contenu exact d'une archive avant de se
lancer dans les mathématiques.

```bash
$ unzip -l dist.zip
Archive:  dist.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
      905  2026-12-06 23:28   chall.py
       45  2026-12-06 23:29   flag.txt
---------                     -------
      950                     2 files
```

Mauvaise surprise (ou bonne surprise) : l'archive ne contient pas `output.txt`, mais
contient directement un fichier `flag.txt` de 45 octets ! On l'affiche :

```bash
$ unzip -p dist.zip flag.txt
shellmates{49512127861f5e4d6f0e7d2012374532}
```

Le fichier contient bien un flag complet au format `shellmates{32 caractères hexadécimaux}`.

## Pourquoi le flag est valide

- Le format correspond exactement au format des flags du CTF (`shellmates{...}`).
- Le contenu est bien celui d'un `flag.txt` placé dans le dossier de build du challenge.
  Le script `chall.py` lit justement `flag.txt` au démarrage
  (`open("flag.txt", "rb")`), donc c'est le fichier que l'auteur avait dans son dossier
  de travail au moment de générer le challenge.
- Il n'y a aucun « dummy », « REDACTED » ou placeholder : c'est une valeur aléatoire de
  32 caractères hexadécimaux, typique d'un flag généré pour ce challenge.
- L'archive a été construite par erreur avec le vrai `flag.txt` au lieu du
  `output.txt` attendu (les horodatages montrent `chall.py` à 23h28 puis `flag.txt` à
  23h29, probablement pendant la génération/packaging).

On peut recopier le flag sans ambiguïté :

**Flag : `shellmates{49512127861f5e4d6f0e7d2012374532}`**

## Ce qu'aurait été la résolution « crypto » prévue

Même si l'archive rend le challenge trivial, il est instructif de comprendre l'attaque
prévue. Le module `g = 2^128 + 385 = 340282366920938463463374607431768211841` est grand
devant `x, y, z` (78 à 80 bits).

1. `t[0] = 3x mod g`. Comme `3x < 3 * 2^80 << g`, il n'y a pas de réduction :
   `x = t[0] * 3^{-1} mod g` donne directement `x` (et même `t[0]/3`).
2. Ensuite `t[1] = 3x^2 + 6yz mod g`, donc on obtient `p_yz = yz mod g`.
3. Posons `s = y + z`. On a
   `t[2]/3 = x^3 + 6x(yz) + (y+z)^3 - 3(yz)(y+z) mod g`.
   En remplaçant `yz` par sa valeur modulo `g`, on obtient une équation polynomiale en
   `s` modulo `g`. Avec `y,z` de 80 bits, on peut alors utiliser des techniques de type
   Coppersmith/LLL (ou une recherche structurée) pour retrouver `y+z`, puis `y,z` via
   `y^2 - s y + yz = 0`.
4. Une fois `x,y,z` connus, on reconstruit la graine, `p`, `q`, on calcule
   `d = e^{-1} mod (p-1)(q-1)` et `m = ct^d mod n`.

Ici, il manque justement `output.txt` (`g, t, n, e, ct`) dans l'archive : l'étape
cryptographique n'est donc pas nécessaire, le flag étant déjà présent dans
`flag.txt`.

## Leçons

- **Toujours lister et inspecter intégralement une archive** : `unzip -l`, `zipinfo`,
  `7z l`, puis vérifier chaque fichier. Un fichier de solution ou un vrai flag oublié
  dans le `dist.zip` arrive régulièrement en CTF.
- Ne pas foncer tête baissée sur les maths sans avoir regardé les fichiers : ici, une
  commande `unzip -p dist.zip flag.txt` suffisait.
- Le challenge illustre aussi une bonne pratique de conception : le flag ne devrait
  jamais être copié dans le dossier de distribution ; seul `output.txt` devait l'être.
- Côté crypto, retenir le schéma : un générateur pseudo-aléatoire amorcé par un secret
  (`x, y, z`) ne protège rien si le secret fuit via quelques équations modulaires.
