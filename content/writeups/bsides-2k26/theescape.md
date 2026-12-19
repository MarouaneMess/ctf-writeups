# TheEscape — Writeup

- **Challenge :** TheEscape (`id: 83`)
- **Catégorie :** warmup (reverse)
- **Points :** 250
- **Auteur :** t4k1
- **Fichier fourni :** `TheEscape.zip` (source du jeu Pygame + README + assets)
- **Flag :** `shellmates{n0_r04dbl0ck_st0ps_th3_cr3w}`

L'énoncé plante le décor :

> Hey, Rockey, I hope you know how to drive. The cops are on our tail.
> Get us to the dock before they catch us.
> Download the source and follow README.md to play.

Le ZIP contient un véritable petit jeu de course en Pygame, avec tout ce qu'il faut pour le lancer :

```text
TheEscape/
├── README.md
├── requirements.txt
├── game.py
├── dock.map
├── fonts/
│   ├── LiberationSans-Regular.ttf
│   ├── LiberationSans-Bold.ttf
│   └── LICENSE.txt
└── sounds/
    └── *.wav
```

Le `README.md` explique les commandes (conduire avec A/D ou les flèches, accélérer avec W/Haut, boost avec Espace, éviter la police et les voitures, atteindre la sortie du dock) et ajoute une remarque qui oriente la résolution : *« Reach the dock exit to read the crew's radio message. The source is yours if the road gives you trouble. »* Autrement dit, le code source est fourni et la mécanique de récompense y est forcément lisible. Pas besoin de gagner la course à la main.

## La radio du chauffeur

`game.py` se lit directement. On y trouve les constantes du parcours et du chiffrement :

```python
CAMERAS = (
    (440, "DINER", "f3a9734c"),
    (1180, "ARCADE", "4f539024"),
    (1970, "MOTEL", "2ddc4d70"),
    (2770, "DOCKS", "e7480790"),
)
NONCE = bytes.fromhex("09d18e85ac819bb7d61b59ea")
MESSAGE = bytes.fromhex("22597ff779f847e7e3124e86de59f41242a5569b09ccebb970ead9a6885b2dc4a2a171cbb3edbb")
MAC = bytes.fromhex("ff41814158f595d082bb91be17d81616")
```

Quatre bornes-kilomètres (`DINER`, `ARCADE`, `MOTEL`, `DOCKS`), chacune associée à un petit paquet hexadécimal de 4 octets. Le traitement des messages radio tient dans une fonction très courte :

```python
def receive(packet, milepost, channel):
    fragment = bytearray()
    for byte in bytes.fromhex(packet):
        value = byte ^ channel
        fragment.append(value)
        channel = (value + milepost) & 255
    return fragment, channel
```

Et dans `Chase.update`, à chaque fois que la voiture franchit la distance d'une caméra, le jeu enchaîne les paquets dans l'ordre :

```python
while self.camera < len(CAMERAS) and self.distance >= CAMERAS[self.camera][0]:
    mile, _, packet = CAMERAS[self.camera]
    fragment, self.channel = receive(packet, mile, self.channel)
    self.radio_key.extend(fragment)
    self.camera += 1
```

Le canal initial est fixé dans `Chase.__init__` :

```python
self.channel = 0x6d
```

Enfin, une fois la sortie du dock atteinte, le jeu utilise la clé reconstituée pour déchiffrer le message final :

```python
if self.distance >= EXIT_AT:
    cipher = AES.new(bytes(self.radio_key), AES.MODE_GCM, nonce=NONCE)
    self.flag = cipher.decrypt_and_verify(MESSAGE, MAC).decode()
```

Tout le mécanisme est donc limpide. Chaque panneau transmet 4 octets chiffrés par un XOR avec le canal courant. Après chaque octet, le canal est mis à jour par `channel = (value + milepost) & 255`. Les quatre fragments, soit 4 × 4 = 16 octets, forment la clé AES `radio_key`. `MESSAGE` est ensuite déchiffré en AES-GCM avec `NONCE` et authentifié par le tag `MAC` ; le clair est le flag.

## Rejouer les quatre bornes

Comme on a la formule exacte, il suffit de reproduire `receive` en Python, en partant de `channel = 0x6d` et en enchaînant les quatre paquets dans l'ordre des bornes. Le résultat intermédiaire est facile à vérifier :

| Borne | Lieu | Paquet chiffré | Fragment déchiffré | Canal suivant |
|------:|------|:--------------:|:------------------:|--------------:|
| 440 | DINER | `f3a9734c` | `9effc430` | `0xe8` |
| 1180 | ARCADE | `4f539024` | `a7103cfc` | `0x98` |
| 1970 | MOTEL | `2ddc4d70` | `b5bb20a2` | `0x54` |
| 2770 | DOCKS | `e7480790` | `b3cd98fa` | `0xcc` |

Détail du premier fragment pour s'assurer qu'on a bien compris la formule :

```text
channel = 0x6d
octet 0xf3 : valeur = 0xf3 ^ 0x6d = 0x9e
             nouveau canal = (0x9e + 440) & 0xff = (158 + 440) & 255 = 0xe8
octet 0xa9 : valeur = 0xa9 ^ 0xe8 = 0x41
...
```

Le `& 255` est essentiel : on travaille sur un canal d'un octet, et la borne 440 dépasse largement 255, donc seul le reste modulo 256 compte. En respectant l'ordre des caméras (440, 1180, 1970, 2770), on obtient la clé radio complète :

```text
radio_key = 9effc430 a7103cfc b5bb20a2 b3cd98fa
          = 9effc430a7103cfcb5bb20a2b3cd98fa
```

## Vérifier le message AES-GCM

On reprend `NONCE`, `MESSAGE` (le ciphertext) et `MAC` (le tag d'authentification) tels quels depuis `game.py`, et on appelle `decrypt_and_verify` :

```python
from Crypto.Cipher import AES

key = bytes.fromhex("9effc430a7103cfcb5bb20a2b3cd98fa")
nonce = bytes.fromhex("09d18e85ac819bb7d61b59ea")
message = bytes.fromhex("22597ff779f847e7e3124e86de59f41242a5569b09ccebb970ead9a6885b2dc4a2a171cbb3edbb")
mac = bytes.fromhex("ff41814158f595d082bb91be17d81616")

cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
flag = cipher.decrypt_and_verify(message, mac).decode()
print(flag)
```

La vérification du tag GCM est précieuse ici : si un seul octet de la clé reconstruite était faux, `decrypt_and_verify` lèverait une exception. Le fait que le déchiffrement aboutisse et donne une chaîne lisible au format `shellmates{...}` confirme donc à la fois la clé radio et le flag.

## Le script complet

Le script `challenges/warmup/theescape/solve.py` fait tout le travail depuis `TheEscape.zip` : il lit `TheEscape/game.py` directement dans l'archive, en extrait `CAMERAS`, `NONCE`, `MESSAGE` et `MAC` par expressions régulières, rejoue l'algorithme de `receive` et déchiffre le message AES-GCM. Voici sa sortie et son code complet :

```text
$ python3 solve.py
[+]  440 DINER  -> fragment 9effc430 (canal suivant 0xe8)
[+] 1180 ARCADE -> fragment a7103cfc (canal suivant 0x98)
[+] 1970 MOTEL  -> fragment b5bb20a2 (canal suivant 0x54)
[+] 2770 DOCKS  -> fragment b3cd98fa (canal suivant 0xcc)
[+] Cle radio (16 octets) : 9effc430a7103cfcb5bb20a2b3cd98fa
[+] FLAG = shellmates{n0_r04dbl0ck_st0ps_th3_cr3w}
```

```python
#!/usr/bin/env python3
"""TheEscape (id 83) — reconstruction de la cle radio puis dechiffrement AES-GCM."""
import re
import zipfile
from pathlib import Path

from Crypto.Cipher import AES


def main() -> None:
    base = Path(__file__).resolve().parent
    with zipfile.ZipFile(base / "TheEscape.zip") as zf:
        src = zf.read("TheEscape/game.py").decode()

    block = re.search(r"CAMERAS = \((.*?)\n\)", src, re.S).group(1)
    cameras = [
        (int(mile), name, pkt)
        for mile, name, pkt in re.findall(
            r'\((\d+),\s*"([^"]+)",\s*"([0-9a-fA-F]+)"\)', block
        )
    ]
    nonce = bytes.fromhex(re.search(r'NONCE = bytes\.fromhex\("([0-9a-f]+)"\)', src).group(1))
    message = bytes.fromhex(re.search(r'MESSAGE = bytes\.fromhex\("([0-9a-f]+)"\)', src).group(1))
    mac = bytes.fromhex(re.search(r'MAC = bytes\.fromhex\("([0-9a-f]+)"\)', src).group(1))

    # Même algorithme que receive(packet, milepost, channel) dans game.py.
    channel = 0x6D
    key = bytearray()
    for milepost, name, packet in cameras:
        fragment = bytearray()
        for byte in bytes.fromhex(packet):
            value = byte ^ channel
            fragment.append(value)
            channel = (value + milepost) & 0xFF
        print(f"[+] {milepost:4d} {name:6s} -> fragment {fragment.hex()} (canal suivant 0x{channel:02x})")
        key.extend(fragment)

    print(f"[+] Cle radio ({len(key)} octets) : {bytes(key).hex()}")
    cipher = AES.new(bytes(key), AES.MODE_GCM, nonce=nonce)
    flag = cipher.decrypt_and_verify(message, mac).decode()
    print(f"[+] FLAG = {flag}")


if __name__ == "__main__":
    main()
```

## Le flag

```text
shellmates{n0_r04dbl0ck_st0ps_th3_cr3w}
```
