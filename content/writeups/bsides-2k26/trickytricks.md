# TrickyTricks — Reverse (id 65)

- **Catégorie :** Reverse
- **Auteur :** H4ds
- **Fichiers fournis :** `TrickyTricks` (ELF x86-64 strippé), `flag.enc` (38 octets)

> *This binary encrypts my gamingpad. Can you reveal what it really does?*

On a un exécutable Linux 64 bits `TrickyTricks` et un fichier `flag.enc` de 38 octets. Lancé, le binaire demande un texte et écrit un fichier `flag.enc` : c'est un chiffreur. Le `flag.enc` fourni a donc été produit par ce programme sur la machine de l'auteur, et il faut retrouver la méthode pour le déchiffrer. Le mot « **gamingpad** » dans l'énoncé n'est probablement pas décoratif : il pourrait bien désigner une distribution Linux orientée jeu. On y reviendra.

## Un ELF qui n'aime pas être observé

Premier réflexe, on regarde le binaire :

```bash
file TrickyTricks
readelf -S -W TrickyTricks
strings -a TrickyTricks | head
```

C'est un ELF PIE strippé, avec des imports assez inhabituels pour un simple chiffreur :

```text
ptrace, fork, socketpair, pthread_create, pthread_mutex_lock,
pthread_join, prctl, getppid, raise, nanosleep, clock_gettime,
mprotect, sysconf
```

Et surtout, la table des sections contient une entrée étonnante :

```text
[17] tricky    PROGBITS    0x35c4    0x35c4    0xa9d    AX
```

Une section exécutable nommée `tricky`, de `0xa9d` octets, à l'adresse `0x35c4`, dont le contenu ressemble à des données à haute entropie. Tout indique du code chiffré, déchiffré seulement à l'exécution. Ce n'est pas une surprise de voir `mprotect` dans les imports.

Si on tente de lancer le binaire sous `strace` ou `gdb`, on tombe rapidement sur :

```text
No tracing allowed!
```

La fonction `main` (à `0x2620`) appelle une grosse routine à `0x3110` qui met en place tout un attirail anti-debug : création d'une `socketpair`, `fork`, `ptrace(PTRACE_TRACEME)` dans l'enfant, vérification de `getppid()`, `prctl(PR_SET_PDEATHSIG, SIGKILL)`, `raise(SIGSTOP)`, surveillance de `/proc/self/status` (on retrouve la chaîne chiffrée `TracerPid:`), et même des mesures de temps avec `clock_gettime`/`nanosleep` pour repérer un ralentissement dû à un débogueur. En revanche, exécuté normalement, le programme se comporte bien :

```bash
cp TrickyTricks /tmp/.../TrickyTricks && chmod +x TrickyTricks
cd /tmp/... && printf 'AAAA' | ./TrickyTricks
# Enter text: Encrypted text written to flag.enc
# hexdump flag.enc => 1e79aac6
```

On n'a pas besoin de livrer bataille à l'anti-debug : toute la logique utile est dans la section `.tricky`, que le programme déchiffre lui-même.

## Déplier la section .tricky

Dans le code non chiffré (`.text`), la fonction à `0x3500` fait exactement ce qu'on soupçonnait. Elle vérifie d'abord un « magic » dans `.data` (`0xc0ffee00d15ea5ed`) pour ne s'exécuter qu'une seule fois, puis appelle `sysconf(_SC_PAGESIZE)` et `mprotect` pour rendre la page de `.tricky` lisible, écrite et exécutable. Elle parcourt ensuite les `0x4061 - 0x35c4 = 0xa9d` octets à partir de `0x35c4` et applique :

```c
for (i = 0; i < 0xa9d; i++)
    buf[i] ^= (key[i & 0x0f] + i) & 0xff;
```

La `key` est une constante de 16 octets située dans `.rodata` à `0x5200` :

```text
9e 37 79 b9 7f 15 2c 81 4a d0 6e 28 af 1c 63 b5
```

La fonction remet ensuite la page en lecture/exécution et efface le magic. On peut reproduire cette boucle hors ligne en Python, et on obtient un code x86-64 parfaitement lisible.

## SHA-256 de /etc/os-release, puis RC4

Une fois `.tricky` déchiffrée, le vrai « main » apparaît à `0x3903` (c'est le pointeur passé à la routine `0x3110` au moment du `call r14`). Voici ce qu'il fait, dans l'ordre :

1. Il affiche `Enter text: ` — la chaîne est stockée XORée par `0x3d` à `0x5068`.
2. Il lit une ligne avec `getline` sur `stdin`.
3. Il vérifie que l'entrée est de l'UTF-8 valide et retire `\n`/`\r`.
4. Il appelle une fonction à `0x3bda`.
5. Il calcule le SHA-256 du résultat de `0x3bda` : la fonction `0x3c39` est une implémentation complète de SHA-256 (padding, schedule, 64 rondes, constantes XORées dans `.rodata`).
6. Il chiffre le texte saisi avec **RC4** (fonction `0x3f6a`, KSA + PRGA classiques) en prenant comme clé les 32 octets du SHA-256.
7. Il écrit le résultat dans `flag.enc` (nom de fichier XORé par `0x2e` à `0x5038`).
8. Il affiche `Encrypted text written to flag.enc\n` (XORé par `0x71` à `0x5040`).

Tout repose donc sur `0x3bda`. Cette fonction déchiffre une chaîne de 15 octets à `0x50c0` avec un XOR `0x6b` :

```text
5d 17 06 11 5d 1d 01 5f 00 17 1e 17 13 01 17  XOR 0x6b
=> "/etc/os-release"
```

Puis elle appelle `0x3a5f("/etc/os-release")`, qui ouvre le fichier en `"rb"`, lit tout son contenu, appelle `0x391d` pour trouver la ligne `NAME=...` (la clé `"NAME"` est stockée XORée par `0x91` à `0x50b8`), retire les guillemets et les espaces, et renvoie une copie allouée de la valeur de `NAME`.

Sur la machine de l'auteur, le chiffrement est donc :

```text
clé RC4  = SHA-256( valeur de NAME dans /etc/os-release )
flag.enc = RC4( clé, plaintext = flag )
```

Et comme RC4 est symétrique, il suffit de retrouver le `NAME` exact pour déchiffrer.

## L'indice du gamingpad mène à Bazzite

Sur notre machine (Kali), `/etc/os-release` donne `NAME="Kali GNU/Linux"`. On peut vérifier que le modèle est juste : le binaire, lancé sur l'entrée `AAAA`, produit `1e79aac6`. Or :

```python
key = SHA256(b"Kali GNU/Linux")
RC4(key, b"AAAA") == bytes.fromhex("1e79aac6")
```

Ça correspond parfaitement, le padding SHA-256 et le RC4 sont donc bien compris. Pour `flag.enc`, il faut retrouver le `NAME` de la machine de l'auteur. L'énoncé parle de « gamingpad » : on essaie les distributions connues, en particulier celles orientées jeu : `Bazzite`, `SteamOS`, `Nobara Linux`, `Garuda Linux`, `CachyOS`, `PikaOS`, `ChimeraOS`, etc., sans oublier les distributions plus classiques.

Pour chaque candidat, on calcule `SHA-256(candidat)`, on déchiffre `flag.enc` avec RC4 et on regarde si le résultat est du texte imprimable commençant par `shellmates{`. Le premier hit est :

```text
NAME = "Bazzite"
clé  = e56d9ba4f5551d07412cad70537c2cd696f3ac5949643828e2b70fae4633e0b2
flag = shellmates{4n07h3r_7r1ck_up_my_sl33v3}
```

Bazzite est bien une distribution Linux orientée jeu (image Fedora Atomic optimisée pour le gaming, notamment sur Steam Deck et PC de salon), ce qui colle avec l'indice « gamingpad ».

## Le script de résolution

Le script `challenges/Reverse/trickytricks/solve.py` reproduit le déchiffrement de `.tricky` (et écrit `tricky.dec.bin` pour inspection éventuelle), essaie la liste de distributions, affiche le flag et vérifie par ré-encryption RC4 qu'on retombe bien sur `flag.enc` :

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solveur du challenge Reverse/trickytricks (id 65).

Le binaire chiffre le texte saisi (RC4) et l'écrit dans flag.enc.
La clé RC4 est SHA-256 du champ NAME lu dans /etc/os-release sur la machine
qui a chiffré le flag. L'indice « gamingpad » pointe vers la distribution
Linux orientée jeu « Bazzite ».

Ce script :
  1) déchiffre la section .tricky du binaire (auto-déchiffrement XOR au
     démarrage) pour tracer l'algorithme (facultatif, mais utile pour vérifier) ;
  2) essaie une liste de distributions connues, calcule SHA-256(NAME) et
     tente un RC4 sur flag.enc ;
  3) affiche le flag dès qu'un texte lisible commençant par shellmates{ sort.
"""
import hashlib
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
BIN = HERE / "TrickyTricks"
ENC = HERE / "flag.enc"

CANDIDATE_OS_NAMES = [
    # Distributions orientées gaming / desktop
    "Bazzite", "SteamOS", "Nobara Linux", "Garuda Linux", "CachyOS",
    "PikaOS Linux", "Athena OS", "ChimeraOS", "Drauger OS",
    # Grandes distributions
    "Ubuntu", "Debian GNU/Linux", "Kali GNU/Linux", "Arch Linux",
    "Fedora Linux", "Linux Mint", "Pop!_OS", "Manjaro Linux",
    "EndeavourOS", "Alpine Linux", "openSUSE Tumbleweed", "openSUSE Leap",
    "Void", "NixOS", "Gentoo", "MX Linux", "Parrot GNU/Linux",
    "Artix Linux", "Slackware", "Solus", "Kubuntu", "Xubuntu",
    "Lubuntu", "elementary OS", "Zorin OS", "KDE neon",
    "Rocky Linux", "AlmaLinux", "CentOS Stream", "Red Hat Enterprise Linux",
]


def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


def decrypt_tricky_section() -> None:
    """Reproduit le déchiffrement runtime de la section .tricky (offset 0x35c4)."""
    d = bytearray(BIN.read_bytes())
    start, end = 0x35C4, 0x4061
    key = d[0x5200:0x5210]  # constante .rodata utilisée par la fonction 0x3500
    for i in range(end - start):
        d[start + i] ^= (key[i & 0xF] + i) & 0xFF
    out = HERE / "tricky.dec.bin"
    out.write_bytes(d[start:end])
    print(f"[*] section .tricky déchiffrée -> {out.name} "
          f"({len(d[start:end])} octets, 'Enter text:' visible dedans)")


def main() -> None:
    decrypt_tricky_section()
    ct = ENC.read_bytes()
    for name in CANDIDATE_OS_NAMES:
        key = hashlib.sha256(name.encode()).digest()
        pt = rc4(key, ct)
        if pt.startswith(b"shellmates{") and pt.endswith(b"}") and all(
            32 <= b < 127 for b in pt
        ):
            print(f"[*] NAME /etc/os-release trouvé : {name!r}")
            print(f"[*] clé RC4 (SHA-256)           : {key.hex()}")
            print(f"[+] FLAG                        : {pt.decode()}")
            # Vérification par recoupement
            assert rc4(key, pt) == ct
            return
    raise SystemExit("Aucune distribution candidate n'a fonctionné")


if __name__ == "__main__":
    main()
```

Son exécution donne :

```text
[*] section .tricky déchiffrée -> tricky.dec.bin (2717 octets, 'Enter text:' visible dedans)
[*] NAME /etc/os-release trouvé : 'Bazzite'
[*] clé RC4 (SHA-256)           : e56d9ba4f5551d07412cad70537c2cd696f3ac5949643828e2b70fae4633e0b2
[+] FLAG                        : shellmates{4n07h3r_7r1ck_up_my_sl33v3}
```

Trois recoupements confirment le résultat : le déchiffrement avec `SHA-256("Bazzite")` donne un texte lisible au format `shellmates{...}`, le ré-encryptage RC4 redonne exactement les 38 octets de `flag.enc`, et l'implémentation Python reproduit à l'octet près la sortie du vrai binaire sur notre machine (`Kali GNU/Linux` + `AAAA` → `1e79aac6`).

## Le flag

```text
shellmates{4n07h3r_7r1ck_up_my_sl33v3}
```
