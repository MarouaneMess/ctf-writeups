# Baby ECC — Writeup

- **Challenge :** Baby ECC (`id: 78`)
- **Catégorie :** warmup (crypto)
- **Points :** 250
- **Auteur :** krypt00
- **Fichier fourni :** `dist.zip` (contient `chall.py`, `helper.py`, `output.txt`)
- **Flag :** `shellmates{h4D_a_n1C3_W4RMuP?}`

Le titre et la petite phrase d'accroche — « Who cares if the nonce has been reused » — donnent presque la réponse : on a affaire à des signatures ECDSA où le même nonce a servi deux fois. Voyons ce que contient le code fourni.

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

`helper.py` implémente les courbes elliptiques sur secp256k1, celle de Bitcoin :

```python
p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
a = 0
b = 7

Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (Gx, Gy)
```

Et `output.txt` nous donne les valeurs publiques :

```text
r = 26903313077186566861694467561701886227551392981622393565163967422040688683802
s1 = 66425534313663358593714840388119531977927523705645595306407900046160445033374
s2 = 50644926615305947181466558312158290488634259992003754761441031451834077762509
z1 = 53137634499444772809389491871194112551961008485078262658768262159577169796515
z2 = 49619845991864537608501677256070349363864079275977807648820064627775107635198
n = 115792089237316195423570985008687907852837564279074904382605163141518161494337
```

## Le nonce partagé dans chall.py

Dans ECDSA, pour signer un message de hash `z` avec la clé privée `d`, on choisit un nombre aléatoire secret `k` (le nonce), on calcule `R = kG`, `r = R.x mod n`, puis :

```text
s = k^-1 * (z + r * d)   (mod n)
```

Le nonce `k` doit être unique pour chaque signature. Ici, le challenge réutilise exactement le même `k` pour `msg1` et `msg2` :

```python
k = randbelow(n - 1) + 1 # My nonce
...
r1, s1, z1 = sign(msg1, d, k)
r2, s2, z2 = sign(msg2, d, k) # Ops!
```

Comme `R = kG` est identique, les deux signatures partagent logiquement le même `r` — dans `output.txt`, une seule valeur `r` est publiée.

## Deux signatures, une seule inconnue à éliminer

On dispose donc du système :

```text
s1 = k^-1 * (z1 + r * d)   (mod n)
s2 = k^-1 * (z2 + r * d)   (mod n)
```

En soustrayant les deux égalités, le terme `r * d` disparaît :

```text
s1 - s2 = k^-1 * (z1 - z2)   (mod n)
```

D'où le nonce :

```text
k = (z1 - z2) * (s1 - s2)^-1   (mod n)
```

Puis la clé privée `d` se récupère depuis la première équation :

```text
s1 * k = z1 + r * d   (mod n)
d = (s1 * k - z1) * r^-1   (mod n)
```

Et ici, `d` n'est rien d'autre que `bytes_to_long(flag)`. Il suffit de reconvertir cet entier en octets pour obtenir le flag. Pas besoin de logarithme discret : tout se joue en algèbre linéaire modulo `n`, avec des inverses modulaires.

## Retrouver le flag en Python

Le script `solve.py` lit `output.txt` directement ou dans `dist.zip`, extrait les valeurs, applique les deux formules et vérifie les signatures. Le voici en entier :

```python
#!/usr/bin/env python3
"""Baby ECC (id 78) — reutilisation de nonce ECDSA (secp256k1)."""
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
    vals = {k: int(v) for k, v in re.findall(r"^(\w+) = (\d+)$", text, re.M)}
    r, s1, s2 = vals["r"], vals["s1"], vals["s2"]
    z1, z2, n = vals["z1"], vals["z2"], vals["n"]

    # s = k^-1 * (z + r*d)  (mod n), avec le meme k pour les deux signatures.
    # En soustrayant : s1 - s2 = k^-1 * (z1 - z2)  (mod n).
    k = (z1 - z2) * pow(s1 - s2, -1, n) % n
    d = (s1 * k - z1) * pow(r, -1, n) % n

    print(f"[+] nonce k = {k}")
    print(f"[+] cle privee d = {d}")
    flag = long_to_bytes(d)
    print(f"[+] FLAG = {flag.decode()}")

    # Verification : les deux signatures doivent se reconstruire avec k et d.
    assert (pow(k, -1, n) * (z1 + r * d)) % n == s1
    assert (pow(k, -1, n) * (z2 + r * d)) % n == s2
    print("[+] Signatures verifiees pour les deux messages.")


if __name__ == "__main__":
    main()
```

Son exécution donne :

```text
$ python3 solve.py
[+] nonce k = 44917894924336882062448800364233050019883822732089149149783101264115450587112
[+] cle privee d = 796515345478615976492819478287680647176405215518532140769219405985890173
[+] FLAG = shellmates{h4D_a_n1C3_W4RMuP?}
[+] Signatures verifiees pour les deux messages.
```

## Vérifications croisées

Pour être certain qu'aucune donnée n'a été mal lue ou qu'aucun piège ne se cache dans les constantes, on peut recouper plusieurs éléments. D'abord, `z1` et `z2` correspondent bien aux SHA-256 des deux messages annoncés : `sha256(b"Welcome to Bsides Algiers 2026")` donne `z1` et `sha256(b"really hoping you will enjoy it")` donne `z2`. Ensuite, `r == (k * G).x mod n` en important `mul` et `G` depuis `helper.py` : on retrouve bien le `r` publié.

Enfin, les deux équations ECDSA se reconstruisent exactement avec `k` et `d` :

```python
assert (pow(k, -1, n) * (z1 + r * d)) % n == s1
assert (pow(k, -1, n) * (z2 + r * d)) % n == s2
```

Les deux assertions passent, et le flag est cohérent avec l'ensemble des données du challenge.

```text
shellmates{h4D_a_n1C3_W4RMuP?}
```
