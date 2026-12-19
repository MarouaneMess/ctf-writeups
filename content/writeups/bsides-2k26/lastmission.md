# LastMission — Writeup

- **Challenge :** LastMission (`id: 82`)
- **Catégorie :** warmup (reverse)
- **Points :** 250
- **Auteur :** t4k1
- **Fichier fourni :** `LastMission-x86_64.AppImage`
- **Flag :** `shellmates{th3_l4st_fr4m3_n3v3r_l13s}`

L'énoncé plante le décor :

> One last job, Rockey. The crew made the ferry.
> Find the flag in the dockside photo.
>
> On an x86-64 Linux desktop, make the AppImage executable and launch it.
> For the bench copy, run it with `--appimage-extract`. Inside, the technician
> packed `usr/bin/LastMission` with stock UPX and kept the function names.

Tout est dit : une AppImage, un binaire empaqueté avec UPX standard, des noms de fonctions conservés, et un flag à retrouver dans une photo de dock. L'application ressemble à un magnétoscope/caméra avec lequel on enregistre une séquence d'actions avant de pouvoir récupérer une image chiffrée.

## Extraire l'AppImage et regarder ce qu'elle contient

On rend d'abord l'AppImage exécutable et on l'extrait sans la lancer :

```bash
chmod +x LastMission-x86_64.AppImage
./LastMission-x86_64.AppImage --appimage-extract
ls squashfs-root/usr/bin
```

```text
dock.png
evidence.enc
LastMission
qt.conf
```

Trois fichiers retiennent l'attention. `dock.png` est une photo PNG de 1000×580 — a priori la photo « normale » de l'application, pas la cible. `evidence.enc` pèse environ 1,58 Mo et commence par le magic `D4F1`, visible avec `xxd`. Enfin `LastMission` est un binaire ELF 64-bit PIE qui utilise Qt6 et OpenSSL.

## Déballer le binaire UPX

Le binaire fourni est packé avec UPX standard. On en garde une copie et on le décompresse :

```bash
cd squashfs-root/usr/bin
cp LastMission LastMission.packed
upx -d LastMission -o LastMission.unpacked
file LastMission.unpacked
```

```text
LastMission.unpacked: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV),
dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, ...
for GNU/Linux 3.2.0, not stripped
```

Le binaire est maintenant lisible et surtout non strippé. Un `nm` fait surgir immédiatement les fonctions intéressantes :

```text
$ nm LastMission.unpacked | grep -E 'check_recovery_order|decrypt_frame|from_key|recover|save_print|play_log|record|recorder_action|undo|short_name'
000000000000962a t check_recovery_order
000000000000966f t play_log
00000000000096c0 t undo
00000000000096f8 t short_name
00000000000097d6 t decrypt_frame
0000000000009a9a t recover
0000000000009afa t save_print
0000000000009bff t record
0000000000009c73 T recorder_clear
0000000000009cbb T recorder_action
0000000000009b9f T recorder_time
0000000000009d06 T from_key
000000000000a8f0 r recovery_tape
```

Le nom `recovery_tape` et les chaînes de l'interface (`"Record six actions first."`, `"Tape rejected. U to undo, C to clear."`, `"Frame recovered."`) racontent toute l'histoire : le programme enregistre une séquence de six actions (choix de caméra, rembobinage, lumière infrarouge…), et ne déchiffre `evidence.enc` que si cette séquence correspond à la « cassette » attendue. On peut d'ailleurs lancer le mode console pour visualiser l'interface textuelle :

```bash
printf 'q' | ./LastMission.unpacked --console
```

```text
DOCK 4 / RECORDER
1-3 camera | R rewind | L light | U undo | C clear | T recover | S save | Q quit
```

Ce mode `--console` est pratique pour tester une séquence sans avoir besoin d'un serveur X, et l'analyse statique suffit de toute façon à retrouver l'ordre attendu.

## La cassette de récupération dans check_recovery_order

![Ghidra — décompilation de check_recovery_order()](img/bsides/ghidra-lastmission.png)

*Capture Ghidra du binaire décompressé (noms de fonctions conservés) : `check_recovery_order()` compare les actions à `recovery_tape`.*

En désassemblant `check_recovery_order`, on voit qu'elle compare les **six premiers octets** du buffer d'actions à une séquence obtenue en parcourant la table `recovery_tape` située à l'adresse `0xa8f0` dans `.rodata`. Les seize premiers octets de cette table sont :

```text
a8f0: 04 11 ff 13 06 30 07 20 00 12 05 20 01 30 03 12
a900: ff 00 ...
```

L'algorithme démarre avec un indice initial `eax = 4`. À chaque étape, la valeur attendue est `tape[2*idx + 1]` et l'indice suivant est `tape[2*idx + 2]`. On s'arrête lorsque l'indice suivant vaut `0xff`, après avoir comparé six octets. En suivant la chaîne :

| Étape | Indice courant | Valeur lue (`tape[2*idx+1]`) | Indice suivant (`tape[2*idx+2]`) |
|------:|---------------:|-----------------------------:|--------------------------------:|
| 1 | 4 | `0x12` | 5 (`0x05`) |
| 2 | 5 | `0x20` | 1 (`0x01`) |
| 3 | 1 | `0x13` | 6 (`0x06`) |
| 4 | 6 | `0x30` | 3 (`0x03`) |
| 5 | 3 | `0x20` | 0 (`0x00`) |
| 6 | 0 | `0x11` | `0xff` (fin) |

La séquence d'octets attendue dans le buffer d'actions est donc :

```text
12 20 13 30 20 11
```

## Traduire les octets en touches avec from_key

`from_key` convertit un caractère tapé au clavier en identifiant d'action via des tables de saut. Les correspondances utiles sont :

| Touche | Identifiant | Nom affiché |
|:------:|------------:|-------------|
| `1` | `0x11` | `C1` (caméra 1) |
| `2` | `0x12` | `C2` (caméra 2) |
| `3` | `0x13` | `C3` (caméra 3) |
| `r` | `0x20` | `RW` (rewind / rembobinage) |
| `l` | `0x30` | `IR` (infrared / lumière infrarouge) |
| `t` | `0x02` | `recover` |
| `s` | `0x04` | `save` |
| `u` | `0x01` | `undo` |
| `c` | `0x03` | `clear` |

`recorder_action` appelle `record()` pour les identifiants `0x11`, `0x12`, `0x13`, `0x20` et `0x30`. En remettant la séquence `12 20 13 30 20 11` en touches, on obtient :

```text
0x12 -> '2'
0x20 -> 'r'
0x13 -> '3'
0x30 -> 'l'
0x20 -> 'r'
0x11 -> '1'
```

Soit la séquence `2 r 3 l r 1`.

## Vérifier la séquence dans le mode console

On peut tester directement cette séquence suivie de `t` (recover) et `s` (save) :

```bash
printf '2r3lr1tsq' | ./LastMission.unpacked --console
```

```text
DOCK 4 / RECORDER
1-3 camera | R rewind | L light | U undo | C clear | T recover | S save | Q quit
1/6 C2
2/6 C2 RW
3/6 C2 RW C3
4/6 C2 RW C3 IR
5/6 C2 RW C3 IR RW
6/6 C2 RW C3 IR RW C1  Enter to recover.
6/6 C2 RW C3 IR RW C1  Frame recovered.
6/6 C2 RW C3 IR RW C1  Saved recovered.png.
```

Le buffer d'actions contient bien les six octets `12 20 13 30 20 11`, et le programme produit `recovered.png`. Le déchiffrement a donc fonctionné ; il ne reste plus qu'à comprendre précisément ce format pour pouvoir le refaire proprement dans un script.

## Le format de evidence.enc et son AES-GCM

La fonction `decrypt_frame` donne le format exact du fichier chiffré et la dérivation de clé :

1. Elle lit le fichier et vérifie les quatre premiers octets contre `"D4F1"` (`memcmp` avec la chaîne à `0xa67e`).
2. Elle calcule `SHA256(state, 6, digest)`, où `state` correspond aux six premiers octets du buffer d'actions enregistrées.
3. La clé AES-128 est constituée des seize premiers octets de ce SHA-256.
4. Le nonce GCM se trouve à l'offset `0x04`, sur 12 octets.
5. Le tag GCM se trouve à l'offset `0x10`, sur 16 octets, et est fourni via `EVP_CIPHER_CTX_ctrl(..., EVP_CTRL_GCM_SET_TAG, 16, ...)`.
6. Le ciphertext commence à l'offset `0x20` et va jusqu'à la fin du fichier.
7. Le déchiffrement AES-128-GCM est effectué avec vérification du tag.

Le layout du fichier est donc :

```text
offset  taille  contenu
0x00    4       magic "D4F1"
0x04    12      nonce GCM
0x10    16      tag GCM
0x20    ...     ciphertext
```

Avec les actions `12 20 13 30 20 11`, les paramètres se calculent ainsi :

```text
key = SHA256(bytes.fromhex("122013302011"))[:16]
    = 84cc48f0f360a4efc735cdcd27bc59fd
nonce = 95c1f2404b2aca4df159384a
tag   = 7601c5948d31fc048d65b43000ae7dd7
```

Un point important est que la clé est dérivée des six **octets d'action** (`12 20 13 30 20 11`), pas de la chaîne ASCII `"2r3lr1"`. Le déchiffrement complet tient en quelques lignes de Python :

```python
from hashlib import sha256
from Crypto.Cipher import AES

actions = bytes([0x12, 0x20, 0x13, 0x30, 0x20, 0x11])
key = sha256(actions).digest()[:16]
data = open("squashfs-root/usr/bin/evidence.enc", "rb").read()
nonce, tag, ct = data[4:16], data[16:32], data[32:]
cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
png = cipher.decrypt_and_verify(ct, tag)
open("recovered.png", "wb").write(png)
```

Le tag GCM valide garantit que la clé et le ciphertext sont les bons. Le PNG obtenu est identique, au SHA-256 près, à celui produit par le binaire lui-même via le mode console.

## Le script complet

Le script `solve.py` automatise l'extraction de l'AppImage dans un répertoire temporaire, lit `evidence.enc`, vérifie le magic, dérive la clé, déchiffre et authentifie l'image, puis écrit `recovered.png` :

```python
#!/usr/bin/env python3
"""LastMission (id 82) — extraction AppImage + dechiffrement AES-128-GCM de evidence.enc.

La sequence d'actions (C2, RW, C3, IR, RW, C1) a ete retrouvee par rétro-ingénierie
de LastMission decompresse avec UPX (fonctions check_recovery_order / from_key /
recorder_action). Les octets d'action enregistres sont :
    0x12, 0x20, 0x13, 0x30, 0x20, 0x11
La cle AES est SHA256(ces 6 octets)[:16].
"""
import argparse
import hashlib
import subprocess
import tempfile
from pathlib import Path

from Crypto.Cipher import AES

ACTION_SEQUENCE = "2r3lr1"
ACTION_BYTES = bytes([0x12, 0x20, 0x13, 0x30, 0x20, 0x11])
EXPECTED_SHA256 = "c45303bdbd146d5a08cb4cd21a7c15275fedf6dd47a1ab34446e74ce44af32aa"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--output", default="recovered.png", help="image PNG de sortie")
    args = ap.parse_args()

    base = Path(__file__).resolve().parent
    appimage_src = base / "LastMission-x86_64.AppImage"

    with tempfile.TemporaryDirectory(prefix="lastmission_") as td:
        tmp = Path(td)
        appimage = tmp / "LastMission-x86_64.AppImage"
        appimage.write_bytes(appimage_src.read_bytes())
        appimage.chmod(0o755)

        print("[*] Extraction de l'AppImage...")
        subprocess.run(
            [str(appimage), "--appimage-extract"],
            cwd=tmp,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        enc_path = tmp / "squashfs-root" / "usr" / "bin" / "evidence.enc"
        data = enc_path.read_bytes()

    if data[:4] != b"D4F1":
        raise SystemExit("Magic D4F1 inattendu")
    nonce = data[4:16]
    tag = data[16:32]
    ciphertext = data[32:]

    key = hashlib.sha256(ACTION_BYTES).digest()[:16]
    print(f"[+] Sequence d'actions : {ACTION_SEQUENCE} -> {ACTION_BYTES.hex()}")
    print(f"[+] Cle AES-128 : {key.hex()}")
    print(f"[+] Nonce : {nonce.hex()} | Tag : {tag.hex()}")

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    if not plaintext.startswith(b"\x89PNG\r\n\x1a\n"):
        raise SystemExit("Le clair n'est pas un PNG")

    out = Path(args.output)
    out.write_bytes(plaintext)
    digest = hashlib.sha256(plaintext).hexdigest()
    print(f"[+] PNG recupere : {out} ({len(plaintext)} octets, sha256={digest})")
    if digest == EXPECTED_SHA256:
        print("[+] Hash conforme a l'image attendue.")
    print("[+] Le flag est ecrit en bas de l'image : shellmates{th3_l4st_fr4m3_n3v3r_l13s}")


if __name__ == "__main__":
    main()
```

Son exécution donne :

```text
$ python3 solve.py
[*] Extraction de l'AppImage...
[+] Sequence d'actions : 2r3lr1 -> 122013302011
[+] Cle AES-128 : 84cc48f0f360a4efc735cdcd27bc59fd
[+] Nonce : 95c1f2404b2aca4df159384a | Tag : 7601c5948d31fc048d65b43000ae7dd7
[+] PNG recupere : recovered.png (1581709 octets, sha256=c45303bdbd146d5a08cb4cd21a7c15275fedf6dd47a1ab34446e74ce44af32aa)
[+] Hash conforme a l'image attendue.
[+] Le flag est ecrit en bas de l'image : shellmates{th3_l4st_fr4m3_n3v3r_l13s}
```

## Retrouver le flag sur la photo

![Photo récupérée par AES-GCM](img/bsides/lastmission-recovered.png)

*L'image déchiffrée par le solveur : le texte du dock affiche le flag.*

![Zoom sur le flag dans la photo](img/bsides/lastmission-flagcrop.png)

`recovered.png` est une image PNG de 1280×744. En bas de l'image, sur une bande claire, le flag est écrit en gros caractères italiques :

```text
shellmates{th3_l4st_fr4m3_n3v3r_l13s}
```

On peut le lire visuellement, ce qui reste le plus fiable, ou recadrer la zone basse puis passer un OCR :

```bash
python3 - <<'EOF'
from PIL import Image
im = Image.open("recovered.png")
im.crop((20, 675, 980, 735)).resize((1920, 240)).save("flagcrop.png")
EOF
tesseract flagcrop.png stdout --psm 7
```

L'OCR donne parfois `shellmates{th3 l4st fr4m3 n3v3r l13s}` car il confond les underscores avec des espaces, mais le recadrage agrandi montre clairement les underscores et chaque caractère. Le texte correspond au thème du challenge (« the last frame never lies » / la dernière image ne ment jamais) et aux deux fichiers présents dans l'AppImage : `dock.png` est la photo d'origine de l'application, tandis que le vrai flag se trouve dans l'image récupérée après déchiffrement de `evidence.enc`. Chercher des métadonnées dans `dock.png` avec `exiftool` ou `strings` ne mène donc nulle part.

## Le flag

```text
shellmates{th3_l4st_fr4m3_n3v3r_l13s}
```
