# Baby ECC — Writeup

- **Challenge :** Baby ECC (`id: 78`)
- **Catégorie :** warmup (crypto)
- **Points :** 250
- **Auteur :** krypt00
- **Fichier fourni :** `dist.zip` (contient `chall.py`, `helper.py`, `output.txt`)
- **Flag :** `shellmates{h4D_a_n1C3_W4RMuP?}`

## 1. Contexte et énoncé

> Who cares if the nonce has been reused

Le titre et la blague de l'énoncé donnent presque directement l'attaque : un **nonce réutilisé** dans des signatures ECDSA. Voyons le code fourni.

`chall.py` :

```python
from hashlib import sha256
from secrets import randbelow

from Crypto.Util.number import bytes_to_long

from helper import G, mul, n


def sign(msg, d, k):
    z = bytes_to_long(sha256(msg).digest())
    R = mul(k, G)
    r = R[0] % n
    s = (pow(k, -1, n) * (z + r * d)) % n
    return r, s, z


with open("flag.txt", "rb") as f:
    flag = f.read().strip()

d = bytes_to_long(flag)
k = randbelow(n - 1) + 1 # My nonce

msg1 = b"Welcome to Bsides Algiers 2026"
msg2 = b"really hoping you will enjoy it"

r1, s1, z1 = sign(msg1, d, k)
r2, s2, z2 = sign(msg2, d, k) # Ops!

assert s1 != s2
```

`helper.py` implémente les courbes elliptiques sur **secp256k1** (celle de Bitcoin) :

```python
p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
a = 0
b = 7

Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (Gx, Gy)
```

Les valeurs publiques dans `output.txt` :

```text
r = 26903313077186566861694467561701886227551392981622393565163967422040688683802
s1 = 66425534313663358593714840388119531977927523705645595306407900046160445033374
s2 = 50644926615305947181466558312158290488634259992003754761441031451834077762509
z1 = 53137634499444772809389491871194112551961008485078262658768262159577169796515
z2 = 49619845991864537608501677256070349363864079275977807648820064627775107635198
n = 115792089237316195423570985008687907852837564279074904382605163141518161494337
```

## 2. Le point faible : nonce réutilisé

Dans ECDSA, pour signer un message de hash `z` avec la clé privée `d`, on choisit un nombre aléatoire secret `k` (le *nonce*), on calcule `R = kG`, `r = R.x mod n`, puis :

```text
s = k^-1 * (z + r * d)   (mod n)
```

Le nonce `k` **doit être unique pour chaque signature**. Ici, le challenge utilise le même `k` pour signer `msg1` et `msg2` :

```python
k = randbelow(n - 1) + 1 # My nonce
...
r1, s1, z1 = sign(msg1, d, k)
r2, s2, z2 = sign(msg2, d, k) # Ops!
```

Comme `R = kG` est le même, on retrouve logiquement le même `r` dans les deux signatures (les deux lignes `r1` et `r2` ne sont d'ailleurs pas distinctes dans `output.txt`).

On a donc le système :

```text
s1 = k^-1 * (z1 + r * d)   (mod n)
s2 = k^-1 * (z2 + r * d)   (mod n)
```

En soustrayant les deux égalités, le terme `r * d` disparaît :

```text
s1 - s2 = k^-1 * (z1 - z2)   (mod n)
```

D'où :

```text
k = (z1 - z2) * (s1 - s2)^-1   (mod n)
```

Puis on récupère la clé privée `d` à partir de la première équation :

```text
s1 * k = z1 + r * d   (mod n)
d = (s1 * k - z1) * r^-1   (mod n)
```

Et ici, `d` n'est rien d'autre que `bytes_to_long(flag)` ! Il suffit de reconvertir `d` en octets pour obtenir le flag.

## 3. Résolution pas à pas

Le script [`solve.py`](../../challenges/warmup/baby-ecc/solve.py) lit `output.txt` (ou le récupère dans `dist.zip`), applique les deux formules ci-dessus et vérifie les signatures.

```python
k = (z1 - z2) * pow(s1 - s2, -1, n) % n
d = (s1 * k - z1) * pow(r, -1, n) % n
flag = long_to_bytes(d)
```

Sortie :

```text
$ python3 solve.py
[+] nonce k = 44917894924336882062448800364233050019883822732089149149783101264115450587112
[+] cle privee d = 796515345478615976492819478287680647176405215518532140769219405985890173
[+] FLAG = shellmates{h4D_a_n1C3_W4RMuP?}
[+] Signatures verifiees pour les deux messages.
```

### Vérifications supplémentaires

Pour être certain qu'il n'y a pas de piège, on peut aussi vérifier que :

1. `z1` et `z2` correspondent bien aux SHA-256 des deux messages annoncés :
   - `sha256(b"Welcome to Bsides Algiers 2026")` → `z1`
   - `sha256(b"really hoping you will enjoy it")` → `z2`
   - Les deux correspondent.
2. `r == (k * G).x mod n` : en important `mul` et `G` depuis `helper.py`, on retrouve bien le `r` publié.
3. Les deux équations ECDSA se reconstruisent avec `k` et `d` :

```python
assert (pow(k, -1, n) * (z1 + r * d)) % n == s1
assert (pow(k, -1, n) * (z2 + r * d)) % n == s2
```

Les deux assertions passent : le flag est donc parfaitement cohérent avec toutes les données du challenge.

## 4. Pourquoi ça marche (et ce qu'il faut retenir)

- La sécurité d'ECDSA repose entièrement sur le secret et l'unicité du nonce `k`.
- Si `k` est réutilisé pour deux signatures, n'importe qui peut calculer `k` puis `d` à partir de données publiques uniquement.
- Si `k` est faible ou prévisible (par exemple généré avec un mauvais PRNG), il existe des attaques similaires (lattice/HNP) même sans réutilisation exacte.
- En pratique, on génère `k` avec un générateur aléatoire cryptographique, ou on utilise un schéma déterministe comme RFC 6979.

### Erreurs de débutant fréquentes

- Croire qu'il faut résoudre un logarithme discret sur la courbe elliptique : ce n'est pas nécessaire ici. La réutilisation de `k` transforme le problème en simple algèbre linéaire modulo `n`.
- Diviser « normalement » au lieu d'utiliser l'inverse modulaire : toutes les opérations se font modulo `n`, d'où `pow(x, -1, n)`.
- Oublier que le flag est directement l'entier `d` (pas un message chiffré) : il suffit de faire `long_to_bytes(d)`.

## 5. Flag

```text
shellmates{h4D_a_n1C3_W4RMuP?}
```
