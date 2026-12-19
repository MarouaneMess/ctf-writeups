# Baby RSA — Warmup (id 66, 250 pts)

« Let's warm up for crypto » : l'énoncé de Baby RSA tient en une phrase. L'auteur est `0xy4c1n3` et le fichier fourni est une archive `dist.zip` qui contient le script de génération `chall.py` et les valeurs publiques `output.txt`.

```text
$ unzip -l dist.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
      513  2026-12-14 12:16   chall.py
      637  2026-12-14 12:19   output.txt
```

On a donc affaire à un RSA classique : `n`, `e` et le chiffré `c`. L'indice se cache dans la façon dont `q` est fabriqué.

## Une génération de clés trop paresseuse

Le script de génération montre tout de suite le problème :

```python
from Crypto.Util.number import getPrime, GCD, isPrime, bytes_to_long
from secrets import randbelow

flag = open("flag.txt", "rb").read().strip()
m = bytes_to_long(flag)
e = 65537

while True:
    p = getPrime(512)
    q = p + 2 * randbelow(2**20)
    while not isPrime(q):
        q += 2

    n = p * q
    phi = (p - 1) * (q - 1)
    if p != q and GCD(e, phi) == 1:
        break

c = pow(m, e, n)
```

Les valeurs publiques sont les suivantes :

```text
n = 108386938383674273713120221465355085952650988132477638117722329588533973954396176820144854307773863246508768543349050276248346871442880349430155689280392214573468936154261530520046819415182284713076148811164038845078988301757090546806664411523913964459305863150123937733463451959479159408634753324097501762251
e = 65537
c = 43043588010288931118399840738036553188690111562459172504711410100561169890182710102181912082601412086883540249469943182231623675536271643237973492284392451151399812180892087822099683826928398458082031020729871371312845456744724313094654883755447034748158813199449970372952037928050175768287763025521386856758
```

`p` est un grand premier de 512 bits, mais `q` est choisi **très proche de `p`** : l'écart initial vaut au maximum `2 * (2**20 - 1)`, soit environ 2 millions. La boucle qui ajoute 2 jusqu'à tomber sur un premier n'ajoute que quelques centaines au plus. En résumé :

```text
|q - p| < 2^21   (environ 20 bits)
```

Alors que `p` et `q` font 512 bits chacun. Dans un RSA correctement généré, les deux premiers sont indépendants et `q - p` est de l'ordre de `2^511` ; ici, ils sont presque identiques.

## Pourquoi Fermat tombe pile

Quand deux facteurs sont aussi proches, la méthode de factorisation de Fermat devient redoutablement efficace. On écrit :

```text
n = p * q = ((p + q) / 2)^2 - ((p - q) / 2)^2
```

En posant `a = (p + q) / 2` et `b = (q - p) / 2`, on obtient `n = a^2 - b^2`. On part de `a = ceil(sqrt(n))` et on augmente `a` de 1 en 1 jusqu'à ce que `a^2 - n` soit un carré parfait `b^2` ; à ce moment-là, `p = a - b` et `q = a + b`.

Le nombre d'itérations dépend directement de l'écart `q - p`. Ici, `q - p` ne vaut que 544 170 : `sqrt(n)` est déjà extrêmement proche de `(p + q) / 2`, à tel point que `a = floor(sqrt(n)) + 1` donne le bon `a` du premier coup.

On peut le vérifier en quelques lignes de Python :

```python
import math

a = math.isqrt(n) + 1
b2 = a*a - n
b = math.isqrt(b2)
print(b*b == b2)   # True
```

`a^2 - n` est immédiatement un carré parfait. On récupère `p = a - b` et `q = a + b`, puis on calcule la clé privée :

```python
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)
m = pow(c, d, n)
flag = long_to_bytes(m)
```

La taille de `n` (1024 bits) n'est pas le sujet : ce qui compte, c'est l'écart minuscule entre `p` et `q`. Les attaques classiques sur un petit `e` ou un petit `d` (Wiener) ne s'appliquent pas ici, puisque `e = 65537` et que `d` n'a rien de particulier.

## Le script de résolution

Le script complet `challenges/warmup/baby-rsa/solve.py` lit `output.txt` directement, ou va le chercher dans `dist.zip` s'il n'est pas extrait, puis applique Fermat et déchiffre :

```python
#!/usr/bin/env python3
"""Baby RSA (id 66) — factorisation de Fermat car p et q sont tres proches."""
import math
import re
import zipfile
from pathlib import Path

from Crypto.Util.number import long_to_bytes


def load_output(base: Path) -> str:
    txt = base / "output.txt"
    if txt.exists():
        return txt.read_text()
    with zipfile.ZipFile(base / "dist.zip") as zf:
        return zf.read("output.txt").decode()


def main() -> None:
    base = Path(__file__).resolve().parent
    text = load_output(base)
    n = int(re.search(r"n = (\d+)", text).group(1))
    e = int(re.search(r"e = (\d+)", text).group(1))
    c = int(re.search(r"c = (\d+)", text).group(1))

    if math.isqrt(n) ** 2 == n:
        raise SystemExit("n est un carre parfait, cas inattendu")

    a = math.isqrt(n) + 1
    for step in range(1_000_000):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p * q == n:
                break
        a += 1
    else:
        raise SystemExit("Fermat n'a rien trouve")

    print(f"[+] Fermat : trouve en {step} iteration(s)")
    print(f"[+] p = {p}")
    print(f"[+] q = {q}")
    print(f"[+] q - p = {q - p} (environ {abs(q - p).bit_length()} bits)")

    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    m = pow(c, d, n)
    flag = long_to_bytes(m).decode()
    print(f"[+] FLAG = {flag}")


if __name__ == "__main__":
    main()
```

À l'exécution, la sortie confirme que la toute première valeur de `a` suffit :

```text
$ python3 solve.py
[+] Fermat : trouve en 0 iteration(s)
[+] p = 10410904782182683746933478010651227898061032257372598125151785516853381028580185547866017786628552505446935630882415581762645586835641155521056671450888489
[+] q = 10410904782182683746933478010651227898061032257372598125151785516853381028580185547866017786628552505446935630882415581762645586835641155521056671451432659
[+] q - p = 544170 (environ 20 bits)
[+] FLAG = shellmates{4a530388554fdd65e793139981cdd4fb}
```

## Contrôler la factorisation et lire le flag

Le script vérifie `p * q == n` avant de sortir de la boucle, et l'écart calculé `q - p = 544170` tient bien sur 20 bits face aux 512 bits de `p` et `q`. Le déchiffrement redonne un message lisible au format `shellmates{...}`, ce qui confirme à la fois la factorisation et la clé privée reconstruite.

## Le flag

```text
shellmates{4a530388554fdd65e793139981cdd4fb}
```
