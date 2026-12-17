# Baby RSA — Writeup

- **Challenge :** Baby RSA (`id: 66`)
- **Catégorie :** warmup (crypto)
- **Points :** 250
- **Auteur :** 0xy4c1n3
- **Fichier fourni :** `dist.zip` (contient `chall.py` et `output.txt`)
- **Flag :** `shellmates{4a530388554fdd65e793139981cdd4fb}`

## 1. Contexte et énoncé

L'énoncé est minimaliste :

> Let's warm up for crypto

On récupère une archive `dist.zip` qui contient le script de génération et les valeurs publiques :

```text
$ unzip -l dist.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
      513  2026-12-14 12:16   chall.py
      637  2026-12-14 12:19   output.txt
```

`chall.py` :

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

`output.txt` :

```text
n = 108386938383674273713120221465355085952650988132477638117722329588533973954396176820144854307773863246508768543349050276248346871442880349430155689280392214573468936154261530520046819415182284713076148811164038845078988301757090546806664411523913964459305863150123937733463451959479159408634753324097501762251
e = 65537
c = 43043588010288931118399840738036553188690111562459172504711410100561169890182710102181912082601412086883540249469943182231623675536271643237973492284392451151399812180892087822099683826928398458082031020729871371312845456744724313094654883755447034748158813199449970372952037928050175768287763025521386856758
```

C'est un RSA classique : on a `n`, `e` et le chiffré `c`. Le piège (ou plutôt l'indice) est dans la génération de `q`.

## 2. Analyse du point faible

Regardons comment `p` et `q` sont fabriqués :

```python
p = getPrime(512)
q = p + 2 * randbelow(2**20)
while not isPrime(q):
    q += 2
```

`p` est un grand premier de 512 bits, et `q` est choisi **très proche de `p`** : l'écart initial est au maximum `2 * (2**20 - 1)`, soit environ 2 millions, et la boucle qui incrémente `q` de 2 pour trouver le premier suivant n'ajoute que quelques centaines au plus. Autrement dit :

```text
|q - p| < 2^21   (environ 20 bits)
```

Alors que `p` et `q` font 512 bits chacun. Pour un RSA normal, `p` et `q` sont indépendants et `q - p` est de l'ordre de `2^511`. Ici, ils sont quasi identiques.

Quand `p` et `q` sont très proches, la méthode de **factorisation de Fermat** est redoutablement efficace.

### Rappel : la méthode de Fermat

On écrit :

```text
n = p * q = ((p + q) / 2)^2 - ((p - q) / 2)^2
```

Posons `a = (p + q) / 2` et `b = (q - p) / 2`. Alors :

```text
n = a^2 - b^2
```

Si on part de `a = ceil(sqrt(n))` et qu'on augmente `a` de 1 en 1, on cherche si `a^2 - n` est un carré parfait `b^2`. Quand c'est le cas, on a :

```text
p = a - b,   q = a + b
```

Le nombre d'itérations nécessaires est lié à `q - p`. Ici, `q - p` vaut seulement 544 170 : `sqrt(n)` est déjà extrêmement proche de `(p + q) / 2`, à tel point que `a = floor(sqrt(n)) + 1` donne directement le bon `a` du premier coup.

## 3. Résolution pas à pas

On peut déjà vérifier l'idée en Python :

```python
import math

a = math.isqrt(n) + 1
b2 = a*a - n
b = math.isqrt(b2)
print(b*b == b2)   # True
```

`a^2 - n` est immédiatement un carré parfait. On récupère donc `p = a - b` et `q = a + b`, puis on calcule la clé privée :

```python
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)
m = pow(c, d, n)
flag = long_to_bytes(m)
```

Le script complet est dans [`solve.py`](../../challenges/warmup/baby-rsa/solve.py). Il lit `output.txt` directement (ou dans `dist.zip` s'il n'est pas extrait) et fait la factorisation.

Sortie :

```text
$ python3 solve.py
[+] Fermat : trouve en 0 iteration(s)
[+] p = 10410904782182683746933478010651227898061032257372598125151785516853381028580185547866017786628552505446935630882415581762645586835641155521056671450888489
[+] q = 10410904782182683746933478010651227898061032257372598125151785516853381028580185547866017786628552505446935630882415581762645586835641155521056671451432659
[+] q - p = 544170 (environ 20 bits)
[+] FLAG = shellmates{4a530388554fdd65e793139981cdd4fb}
```

On peut vérifier que `p * q == n` et que `q - p` est bien minuscule par rapport aux 512 bits de `p` et `q`. La vérification du flag est solide : le message déchiffré est lisible, au bon format `shellmates{...}`, et l'arithmétique RSA est vérifiée par `p*q == n` et la reconstruction du clair.

## 4. Pourquoi ça marche (et ce qu'il faut retenir)

- Un RSA est cassé si la génération des nombres premiers n'est pas robuste. Ici, `q` est dérivé de `p` avec un écart de seulement 20 bits.
- Pour `p` et `q` proches, Fermat trouve la factorisation en un temps négligeable, alors que la factorisation générale d'un `n` de 1024 bits serait irréalisable.
- En pratique, il ne faut jamais dériver `q` de `p` de cette manière : les deux premiers doivent être tirés indépendamment (et vérifier qu'ils sont suffisamment distants).

### Erreurs de débutant fréquentes

- Chercher à utiliser une attaque de Wiener ou un petit `e`/`d` : ici `e = 65537` et `d` n'a rien de particulier, ce n'est pas le bon axe.
- Paniquer parce que `n` fait 1024 bits : la taille de `n` n'est pas le problème, c'est l'écart `q - p`.
- Oublier de vérifier que `p * q == n` après Fermat : toujours faire cette assertion, même si `a^2 - n` est un carré.

## 5. Flag

```text
shellmates{4a530388554fdd65e793139981cdd4fb}
```
