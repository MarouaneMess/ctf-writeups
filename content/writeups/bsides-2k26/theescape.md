# TheEscape — Writeup

- **Challenge :** TheEscape (`id: 83`)
- **Catégorie :** warmup (reverse)
- **Points :** 250
- **Auteur :** t4k1
- **Fichier fourni :** `TheEscape.zip` (source du jeu Pygame + README + assets)
- **Flag :** `shellmates{n0_r04dbl0ck_st0ps_th3_cr3w}`

## 1. Contexte et énoncé

> Hey, Rockey, I hope you know how to drive. The cops are on our tail.
> Get us to the dock before they catch us.
> Download the source and follow README.md to play.

Le ZIP contient un véritable petit jeu de course en Pygame :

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

Le `README.md` explique les commandes (conduire avec A/D ou les flèches, accélérer avec W/Haut, boost avec Espace, éviter la police et les voitures, atteindre la sortie du dock) et précise : *« Reach the dock exit to read the crew's radio message. The source is yours if the road gives you trouble. »* Autrement dit, tout est dans le code source : pas besoin de finir le jeu à la main.

## 2. Analyse du code source

Le fichier `game.py` est lisible directement. On y trouve notamment les constantes de parcours et de chiffrement :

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

Et la fonction qui traite les messages radio :

```python
def receive(packet, milepost, channel):
    fragment = bytearray()
    for byte in bytes.fromhex(packet):
        value = byte ^ channel
        fragment.append(value)
        channel = (value + milepost) & 255
    return fragment, channel
```

Dans `Chase.update`, à chaque borne kilométrique `mile` (caméra) franchie, le jeu fait :

```python
while self.camera < len(CAMERAS) and self.distance >= CAMERAS[self.camera][0]:
    mile, _, packet = CAMERAS[self.camera]
    fragment, self.channel = receive(packet, mile, self.channel)
    self.radio_key.extend(fragment)
    self.camera += 1
```

Le canal initial est défini dans `Chase.__init__` :

```python
self.channel = 0x6d
```

Enfin, à la sortie du dock :

```python
if self.distance >= EXIT_AT:
    cipher = AES.new(bytes(self.radio_key), AES.MODE_GCM, nonce=NONCE)
    self.flag = cipher.decrypt_and_verify(MESSAGE, MAC).decode()
```

Le fonctionnement est donc limpide :

1. Chaque panneau (`DINER`, `ARCADE`, `MOTEL`, `DOCKS`) transmet 4 octets chiffrés par un XOR avec le canal courant.
2. Après chaque octet, le canal est mis à jour : `channel = (value + milepost) & 255`.
3. Les 4 fragments (4 × 4 = 16 octets) forment la clé AES `radio_key`.
4. `MESSAGE` est déchiffré en AES-GCM avec `NONCE` et authentifié avec `MAC`. Le clair est le flag.

Pas besoin de piloter la voiture ni de franchir les obstacles : on peut reproduire `receive` directement en Python.

## 3. Reconstruction de la clé radio

On part avec `channel = 0x6d` et on enchaîne les quatre paquets dans l'ordre des bornes :

| Borne | Lieu | Paquet chiffré | Fragment déchiffré | Canal suivant |
|------:|------|:--------------:|:------------------:|--------------:|
| 440 | DINER | `f3a9734c` | `9effc430` | `0xe8` |
| 1180 | ARCADE | `4f539024` | `a7103cfc` | `0x98` |
| 1970 | MOTEL | `2ddc4d70` | `b5bb20a2` | `0x54` |
| 2770 | DOCKS | `e7480790` | `b3cd98fa` | `0xcc` |

Détail du premier fragment pour vérifier :

```text
channel = 0x6d
octet 0xf3 : valeur = 0xf3 ^ 0x6d = 0x9e
             nouveau canal = (0x9e + 440) & 0xff = (158 + 440) & 255 = 0xe8
octet 0xa9 : valeur = 0xa9 ^ 0xe8 = 0x41
...
```

La clé radio complète est donc :

```text
radio_key = 9effc430 a7103cfc b5bb20a2 b3cd98fa
          = 9effc430a7103cfcb5bb20a2b3cd98fa
```

## 4. Déchiffrement AES-GCM

On utilise `NONCE`, `MESSAGE` (le ciphertext) et `MAC` (le tag) récupérés dans `game.py` :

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

Le script complet, qui parse directement `game.py` depuis `TheEscape.zip`, est disponible dans [`solve.py`](../../challenges/warmup/theescape/solve.py).

Sortie :

```text
$ python3 solve.py
[+]  440 DINER  -> fragment 9effc430 (canal suivant 0xe8)
[+] 1180 ARCADE -> fragment a7103cfc (canal suivant 0x98)
[+] 1970 MOTEL  -> fragment b5bb20a2 (canal suivant 0x54)
[+] 2770 DOCKS  -> fragment b3cd98fa (canal suivant 0xcc)
[+] Cle radio (16 octets) : 9effc430a7103cfcb5bb20a2b3cd98fa
[+] FLAG = shellmates{n0_r04dbl0ck_st0ps_th3_cr3w}
```

La vérification du tag GCM (`decrypt_and_verify`) garantit que la clé reconstruite est exacte : si un seul octet de la clé était faux, l'authentification échouerait. Le clair obtenu est lisible et a exactement le format `shellmates{...}`, ce qui confirme le flag.

## 5. Pourquoi ça marche (et ce qu'il faut retenir)

- Le jeu cache le flag derrière une logique de « radio » : chaque borne transmet un morceau de clé, mélangé par XOR avec un canal qui évolue selon la borne et la valeur précédente. C'est un chiffrement de flux léger, entièrement décrit dans le source.
- Comme le code est fourni et que l'on peut appeler `receive` soi-même, il suffit de rejouer les quatre paquets dans le bon ordre pour reconstituer la clé AES.
- Le message final est protégé par AES-GCM : le tag `MAC` authentifie à la fois la clé et le ciphertext, ce qui rend la vérification immédiate.

### Erreurs de débutant fréquentes

- Lancer le jeu et essayer de gagner à la main pendant des heures : c'est possible, mais inutile quand la source montre exactement le chiffrement.
- Se tromper dans l'ordre des bornes ou dans la mise à jour du canal : le canal dépend du `milepost` et de la valeur déchiffrée, donc il faut respecter l'ordre des caméras (440, 1180, 1970, 2770) et la formule `(value + milepost) & 255`.
- Oublier le `mod 256` (`& 255`) dans la mise à jour du canal.
- Confondre `MESSAGE` (le ciphertext) et le flag en clair : il faut bien appeler AES-GCM avec `NONCE` et vérifier `MAC`.

## 6. Flag

```text
shellmates{n0_r04dbl0ck_st0ps_th3_cr3w}
```
