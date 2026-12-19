# CodeCracker — Writeup

- **Challenge :** CodeCracker (`id: 81`)
- **Catégorie :** warmup (reverse)
- **Points :** 250
- **Auteur :** t4k1
- **Fichiers fournis :** `CodeCracker.part-00` (80 Mo) et `CodeCracker.part-01` (~40 Mo)
- **Flag :** `shellmates{w3lc0m3_t0_th3_cr3w_r00k13}`

> Welcome to the crew, Rockey. You said you could crack any safe.
> Let's see you prove it.
>
> Download both parts, then join them with
> `cat CodeCracker.part-00 CodeCracker.part-01 > CodeCracker.AppImage`
> before launching the AppImage.

Le défi nous met face à une application Electron déguisée en coffre-fort électronique : il faut retrouver la combinaison à trois chiffres qui fait apparaître le flag.

## Reconstituer et extraire l'AppImage

Première étape, coller les deux morceaux dans le bon ordre :

```bash
cat CodeCracker.part-00 CodeCracker.part-01 > CodeCracker.AppImage
chmod +x CodeCracker.AppImage
file CodeCracker.AppImage
```

```text
CodeCracker.AppImage: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 2.6.18, stripped
```

C'est une AppImage classique. Pas besoin de lancer l'interface graphique ni de monter quoi que ce soit via FUSE : l'option `--appimage-extract` suffit à déballer le contenu dans `squashfs-root` :

```bash
./CodeCracker.AppImage --appimage-extract
ls squashfs-root
```

On y trouve notamment :

```text
squashfs-root/resources/app.asar
squashfs-root/codecracker        # binaire Electron
...
```

Toute la logique de l'application réside dans `resources/app.asar`. Un fichier ASAR est simplement une archive avec un en-tête JSON décrivant l'arborescence, suivi du contenu des fichiers aux offsets indiqués. On peut utiliser `npx asar extract`, ou lire l'en-tête directement en Python sans rien installer. Le script `solve.py` retient cette seconde approche pour extraire `src/renderer.js`.

Le format de l'en-tête est le suivant :

```text
uint32  4                       (taille du champ taille)
uint32  header_size
uint32  ...
uint32  json_length
bytes   json_length octets de JSON
...     données des fichiers, aux offsets indiqués dans le JSON
```

L'adresse de base des données vaut `8 + header_size`. Concrètement, on lit les quatre `uint32` au début du fichier, on décode le JSON qui suit, on parcourt les nœuds `files` jusqu'à `src/renderer.js`, puis on lit `size` octets à `base + offset`.

## Le XOR caché dans renderer.js

Dans `src/renderer.js`, on trouve le tableau des octets du flag « scellé » et la fonction de décodage :

```javascript
const sealedFlag = [
  0x47, 0x5a, 0x55, 0x58, 0x5e, 0x5d, 0x55, 0x46,
  0x55, 0x47, 0x49, 0x47, 0x07, 0x5e, 0x53, 0x04,
  0x5f, 0x03, 0x6b, 0x46, 0x00, 0x6b, 0x46, 0x58,
  0x07, 0x6d, 0x53, 0x46, 0x01, 0x47, 0x6b, 0x40,
  0x00, 0x04, 0x59, 0x01, 0x07, 0x4f
];

function decodeFlag(code) {
  const bytes = sealedFlag.map((byte, i) => byte ^ code.charCodeAt(i % code.length));
  return String.fromCharCode(...bytes);
}
```

Et dans `pullHandle()` :

```javascript
const code = inputs.map((input) => input.value).join('');
const contents = decodeFlag(code);
if (!contents.startsWith('she')) {
    ...
    statusLine.textContent = 'Locked. Try another combination.';
    return;
}
...
flag.textContent = contents;
```

Chaque octet de `sealedFlag` est donc XORé avec le caractère ASCII du code à la position `i`, modulo la longueur du code (trois chiffres). Le code va de `000` à `999`, soit seulement 1000 combinaisons : un brute force exhaustif est immédiat.

On peut même éviter le brute force grâce au préfixe connu du flag `shellmates{`. Les trois premiers octets suffisent à retrouver les trois chiffres :

```text
sealedFlag[0] ^ 's' = 0x47 ^ 0x73 = 0x34 = '4'
sealedFlag[1] ^ 'h' = 0x5a ^ 0x68 = 0x32 = '2'
sealedFlag[2] ^ 'e' = 0x55 ^ 0x65 = 0x30 = '0'
```

Le code est donc `420`. On peut vérifier à la main :

```python
sealed = [
  0x47, 0x5a, 0x55, 0x58, 0x5e, 0x5d, 0x55, 0x46,
  0x55, 0x47, 0x49, 0x47, 0x07, 0x5e, 0x53, 0x04,
  0x5f, 0x03, 0x6b, 0x46, 0x00, 0x6b, 0x46, 0x58,
  0x07, 0x6d, 0x53, 0x46, 0x01, 0x47, 0x6b, 0x40,
  0x00, 0x04, 0x59, 0x01, 0x07, 0x4f
]
code = "420"
flag = ''.join(chr(b ^ ord(code[i % 3])) for i, b in enumerate(sealed))
print(flag)
# shellmates{w3lc0m3_t0_th3_cr3w_r00k13}
```

Le résultat est lisible, commence par `shellmates{` et se termine par `}`, exactement la condition `contents.startsWith('she')` du `renderer.js`.

## Le script complet

Le script enchaîne tout le pipeline : reconstitution de l'AppImage dans un dossier temporaire, extraction avec `--appimage-extract`, lecture directe de `src/renderer.js` dans `resources/app.asar`, récupération du tableau `sealedFlag`, déduction du code depuis les trois premiers octets, puis vérification par balayage des 1000 codes possibles.

```python
#!/usr/bin/env python3
"""CodeCracker (id 81) — extraction de l'AppImage Electron et brute force du code a 3 chiffres."""
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path


def read_asar_member(asar_path: Path, parts: list[str]) -> bytes:
    data = asar_path.read_bytes()
    _, header_size, _, json_len = struct.unpack_from("<IIII", data, 0)
    header = json.loads(data[16 : 16 + json_len])
    node = header
    for name in parts:
        node = node["files"][name]
    offset = int(node["offset"])
    size = node["size"]
    base = 8 + header_size
    return data[base + offset : base + offset + size]


def main() -> None:
    base = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="codecracker_") as td:
        tmp = Path(td)
        appimage = tmp / "CodeCracker.AppImage"

        print("[*] Reconstitution de l'AppImage...")
        with appimage.open("wb") as out:
            for part_name in ("CodeCracker.part-00", "CodeCracker.part-01"):
                out.write((base / part_name).read_bytes())
        appimage.chmod(0o755)

        print("[*] Extraction du squashfs...")
        subprocess.run(
            [str(appimage), "--appimage-extract"],
            cwd=tmp,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        asar = tmp / "squashfs-root" / "resources" / "app.asar"
        js = read_asar_member(asar, ["src", "renderer.js"]).decode()

    m = re.search(r"const sealedFlag = \[(.*?)\];", js, re.S)
    if not m:
        raise SystemExit("sealedFlag introuvable dans renderer.js")
    sealed = [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(1))]
    assert len(sealed) >= 11

    # Le debut du flag est "shellmates{" : les 3 premiers octets suffisent
    # a retrouver le code (XOR avec les caracteres du code qui se repetent).
    guess = "".join(chr(sealed[i] ^ ord("shellmates{"[i])) for i in range(3))
    print(f"[+] Code deduit des 3 premiers octets : {guess}")

    for code in range(1000):
        s = f"{code:03d}"
        text = "".join(chr(b ^ ord(s[i % 3])) for i, b in enumerate(sealed))
        if text.startswith("shellmates{"):
            print(f"[+] Code valide : {s}")
            print(f"[+] FLAG = {text}")
            return
    raise SystemExit("Aucun code a 3 chiffres ne donne un flag valide")


if __name__ == "__main__":
    main()
```

La sortie attendue est :

```text
$ python3 solve.py
[*] Reconstitution de l'AppImage...
[*] Extraction du squashfs...
[+] Code deduit des 3 premiers octets : 420
[+] Code valide : 420
[+] FLAG = shellmates{w3lc0m3_t0_th3_cr3w_r00k13}
```

## Le flag

```text
shellmates{w3lc0m3_t0_th3_cr3w_r00k13}
```
