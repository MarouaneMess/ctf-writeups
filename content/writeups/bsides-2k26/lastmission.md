# LastMission — Writeup

- **Challenge :** LastMission (`id: 82`)
- **Catégorie :** warmup (reverse)
- **Points :** 250
- **Auteur :** t4k1
- **Fichier fourni :** `LastMission-x86_64.AppImage`
- **Flag :** `shellmates{th3_l4st_fr4m3_n3v3r_l13s}`

## 1. Contexte et énoncé

> One last job, Rockey. The crew made the ferry.
> Find the flag in the dockside photo.
>
> On an x86-64 Linux desktop, make the AppImage executable and launch it.
> For the bench copy, run it with `--appimage-extract`. Inside, the technician
> packed `usr/bin/LastMission` with stock UPX and kept the function names.

Le challenge nous donne plusieurs indices précieux :

- c'est une AppImage ;
- on peut l'extraire avec `--appimage-extract` ;
- le binaire `usr/bin/LastMission` est packé avec **UPX** ;
- les **noms de fonctions** ont été conservés (le binaire décompressé n'est donc pas stripped).

L'objectif : récupérer le flag dans une photo (« dockside photo »). On s'attend à trouver une image chiffrée ou cachée dans l'application.

## 2. Extraction de l'AppImage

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

On a donc :

- `dock.png` : une photo PNG de 1000×580 ;
- `evidence.enc` : un fichier de ~1,58 Mo qui commence par le magic `D4F1` (visible avec `xxd`) ;
- `LastMission` : binaire ELF 64-bit PIE qui utilise Qt6 et OpenSSL.

## 3. Décompression UPX et analyse du binaire

Le README indique que le binaire est packé avec UPX standard :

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

Le binaire est maintenant lisible et non strippé. Un petit `nm` révèle tout de suite les fonctions intéressantes :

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

Le nom `recovery_tape` et les messages de l'interface (`"Record six actions first."`, `"Tape rejected. U to undo, C to clear."`, `"Frame recovered."`) montrent que le programme fonctionne comme un magnétoscope/caméra : l'utilisateur enregistre une séquence de 6 actions (choix de caméra, rembobinage, lumière infrarouge…), et le programme déchiffre `evidence.enc` lorsque la séquence est la bonne.

On peut même lancer le mode console pour voir l'interface textuelle :

```bash
printf 'q' | ./LastMission.unpacked --console
```

```text
DOCK 4 / RECORDER
1-3 camera | R rewind | L light | U undo | C clear | T recover | S save | Q quit
```

## 4. Reverse des fonctions clés

![Ghidra — décompilation de check_recovery_order()](img/bsides/ghidra-lastmission.png)

*Capture Ghidra du binaire décompressé (noms de fonctions conservés) : `check_recovery_order()` compare les actions à `recovery_tape`.*



### 4.1. `check_recovery_order` et `recovery_tape`

En désassemblant `check_recovery_order`, on voit qu'elle vérifie les **6 premiers octets** du buffer d'actions en parcourant une table `recovery_tape` située à l'adresse `0xa8f0` dans `.rodata`.

La table contient 16 octets intéressants :

```text
a8f0: 04 11 ff 13 06 30 07 20 00 12 05 20 01 30 03 12
a900: ff 00 ...
```

L'algorithme démarre avec un indice `eax = 4`. À chaque étape :

- la valeur attendue est `tape[2*idx + 1]` ;
- l'indice suivant est `tape[2*idx + 2]` ;
- on s'arrête quand l'indice suivant vaut `0xff` (après avoir comparé 6 octets).

En suivant cette chaîne :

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

### 4.2. `from_key` : des touches vers les identifiants d'action

La fonction `from_key` convertit un caractère tapé au clavier en un identifiant d'action (via des tables de saut). Les correspondances utiles sont :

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

Et `recorder_action` appelle `record()` pour les identifiants `0x11`, `0x12`, `0x13`, `0x20` et `0x30`.

En remettant la séquence `12 20 13 30 20 11` en touches, on obtient :

```text
0x12 -> '2'
0x20 -> 'r'
0x13 -> '3'
0x30 -> 'l'
0x20 -> 'r'
0x11 -> '1'
```

Soit la séquence :

```text
2 r 3 l r 1
```

### 4.3. Vérification dans le mode console

On peut tester directement la séquence suivie de `t` (recover) et `s` (save) :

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

Le buffer d'actions contient bien les 6 octets `12 20 13 30 20 11`, et le programme produit `recovered.png`.

## 5. Comprendre `decrypt_frame` et `evidence.enc`

La fonction `decrypt_frame` nous donne le format exact de `evidence.enc` et la dérivation de clé :

1. Elle lit le fichier et vérifie les 4 premiers octets contre `"D4F1"` (`memcmp` avec la chaîne à `0xa67e`).
2. Elle calcule :

```c
SHA256(state, 6, digest);   // les 6 premiers octets = les actions enregistrées
```

3. La clé AES-128 est les 16 premiers octets de ce SHA-256.
4. Le nonce GCM est à l'offset `0x04` (12 octets).
5. Le tag GCM est à l'offset `0x10` (16 octets), posé avec `EVP_CIPHER_CTX_ctrl(..., EVP_CTRL_GCM_SET_TAG, 16, ...)`.
6. Le ciphertext commence à l'offset `0x20` et va jusqu'à la fin.
7. Déchiffrement AES-128-GCM avec vérification du tag.

Layout du fichier :

```text
offset  taille  contenu
0x00    4       magic "D4F1"
0x04    12      nonce GCM
0x10    16      tag GCM
0x20    ...     ciphertext
```

Avec les actions `12 20 13 30 20 11` :

```text
key = SHA256(bytes.fromhex("122013302011"))[:16]
    = 84cc48f0f360a4efc735cdcd27bc59fd
nonce = 95c1f2404b2aca4df159384a
tag   = 7601c5948d31fc048d65b43000ae7dd7
```

Le script [`solve.py`](../../challenges/warmup/lastmission/solve.py) réalise ce déchiffrement en Python :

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

Sortie :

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

Le PNG obtenu est identique (SHA-256) à celui produit par le binaire lui-même via le mode console : le tag GCM valide garantit que la clé et le ciphertext sont les bons.

## 6. Lecture du flag dans la photo

![Photo récupérée par AES-GCM](img/bsides/lastmission-recovered.png)

*L'image déchiffrée par le solveur : le texte du dock affiche le flag.*

![Zoom sur le flag dans la photo](img/bsides/lastmission-flagcrop.png)



`recovered.png` est une image PNG de 1280×744. En bas de l'image, sur une bande claire, le flag est écrit en gros caractères italiques :

```text
shellmates{th3_l4st_fr4m3_n3v3r_l13s}
```

On peut le lire visuellement (c'est le plus fiable) ou avec un OCR après recadrage de la zone du bas :

```bash
python3 - <<'EOF'
from PIL import Image
im = Image.open("recovered.png")
im.crop((20, 675, 980, 735)).resize((1920, 240)).save("flagcrop.png")
EOF
tesseract flagcrop.png stdout --psm 7
```

L'OCR donne parfois `shellmates{th3 l4st fr4m3 n3v3r l13s}` (les underscores sont reconnus comme des espaces), mais le recadrage agrandi montre clairement les underscores et chaque caractère :

```text
shellmates{th3_l4st_fr4m3_n3v3r_l13s}
```

Le texte est cohérent avec le thème du challenge (« the last frame never lies » / la dernière image ne ment jamais) et avec la présence de `dock.png` (la photo d'origine) et `evidence.enc` (la « preuve » chiffrée).

## 7. Pourquoi ça marche (et ce qu'il faut retenir)

- Les commentaires et le README disaient de ne pas se battre contre l'interface : le binaire contient tout ce qu'il faut. `--appimage-extract` + `upx -d` redonnent accès au code.
- Les noms de fonctions non strippés (`check_recovery_order`, `decrypt_frame`, `from_key`, `recovery_tape`, etc.) permettent de comprendre la logique très rapidement.
- La « cassette » d'actions est un simple buffer de 6 octets. La table `recovery_tape` est une petite liste chaînée encodée en octets qui donne l'ordre attendu.
- `decrypt_frame` vérifie le magic `D4F1` et authentifie le déchiffrement avec AES-GCM : le tag valide sert de preuve cryptographique qu'on a la bonne clé.
- `dock.png` est la photo « normale » de l'application ; le vrai flag se trouve dans l'image récupérée `recovered.png`.

### Erreurs de débutant fréquentes

- Chercher des métadonnées cachées (`exiftool`, `strings`) dans `dock.png` : ce n'est pas la bonne image. Le flag se trouve dans l'image chiffrée qu'il faut d'abord déchiffrer.
- Essayer de lancer l'interface Qt sans serveur X et bloquer. Le binaire possède un mode `--console` parfait pour tester, et l'analyse statique suffit.
- Oublier de décompresser le binaire avec UPX : le binaire packé rend l'analyse bien plus pénible, alors que `upx -d` est indiqué dans l'énoncé.
- Se tromper dans le sens de lecture de `recovery_tape` : il faut suivre `tape[2*idx+1]` pour la valeur et `tape[2*idx+2]` pour l'indice suivant, en partant de l'indice 4.
- Négliger le fait que la clé est dérivée des **octets d'action** (`12 20 13 30 20 11`) et non de la chaîne ASCII `"2r3lr1"`.

## 8. Flag

```text
shellmates{th3_l4st_fr4m3_n3v3r_l13s}
```
