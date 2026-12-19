# Old and Not Reliable — Reverse (id 107)

> Our image-parsing service runs on ancient in-house code. Last night it
> crashed, and we don't think it was an accident -- the legacy parser finally
> caught up with us, and someone seems to be abusing it. Our old reliable code
> isn't reliable any more. Trace the crash and figure out what that image was
> really doing.
>
> **Author:** BSides Algiers

On dispose de `old-not-reliable.tar.xz` (environ 20 Mo), qui contient le système de fichiers d'un conteneur Linux. Les éléments qui sautent aux yeux sont :

- `/opt/imgsvc/bin/thumbnail-worker` : un parseur d'images legacy, ELF strippé ;
- `/opt/imgsvc/share/README.libarray`, avec cette note :
  ```
  libarray v2 -- in-house ARIM decoder.
  NOTE(2023): comment (CMT) chunks are assumed short; do not send >64B notes.
  TODO: migrate off the legacy stack path, add canary + bounds check. (never done)
  ```
- `/var/spool/thumbnail-worker/incoming/incident.arim` : l'image qui a fait planter le service ;
- `/var/lib/thumbnail-worker/state.json` : `last_status: SIGSEGV` ;
- `/var/crash/thumbnail-worker.core` : le core dump du crash ;
- `/var/log/thumbnail-worker.log` et quelques fichiers système.

Le flag n'est écrit nulle part en clair dans le filesystem. Il faut d'abord comprendre le crash, puis ce que l'image malveillante cherchait réellement à exécuter.

## Ce que raconte le crash

On extrait l'archive et on regarde les logs, le README et les types de fichiers :

```bash
tar -xJf old-not-reliable.tar.xz -C extracted/
cd extracted
cat var/log/thumbnail-worker.log
cat opt/imgsvc/share/README.libarray
file opt/imgsvc/bin/thumbnail-worker var/crash/thumbnail-worker.core
```

Le log retrace le traitement de l'image :

```text
[libarray] chunk 0 PAL  len=96
[libarray] palette: 32 entries
[libarray] chunk 1 PIX  len=24416
[libarray] pixels: 80x64, 24416 bytes, digest 6af3033c
[libarray] chunk 2 CMT  len=288
[libarray] comment: legacy export note
worker crashed (SIGSEGV), core dumped to /var/crash
```

Un commentaire `CMT` de 288 octets, alors que le README recommande explicitement de ne pas dépasser 64 octets. Le point d'entrée de l'exploit est là.

## Le format ARIM et le flux XOR

![Ghidra — routine de décodage des chunks ARIM](img/bsides/ghidra-old-not-reliable.png)

*Capture Ghidra : la fonction de décodage des chunks à `0x4012ed`, point de départ du débordement `CMT`.*

Le binaire `thumbnail-worker` est petit (14 Ko). On le désassemble pour étudier le parsing :

```bash
objdump -d -M intel opt/imgsvc/bin/thumbnail-worker > worker.dis
```

La routine de décodage se trouve à `0x4012ed`. L'en-tête du fichier ARIM est le suivant :

- magie `ARIM` sur 4 octets ;
- version `uint16 = 2` ;
- largeur `uint16` (80) et hauteur `uint16` (64) ;
- nombre de chunks `uint8` (3) ;
- une graine `uint8`, ici `0x7a` à l'offset `0x0b`.

Les chunks commencent à l'offset `0x0c`. Chacun est constitué d'un type ASCII sur 4 octets, d'une longueur `uint32` little-endian, puis des données. Celles-ci sont XORées avec un flux qui dépend de l'index `i` du chunk :

```c
uint8_t k = ((i << 5) - i) ^ header[0x0b];   // soit 31*i ^ seed
for (j = 0; j < len; j++) {
    data[j] ^= k;
    k = k * 13 + 0x5b;                        // modulo 256
}
```

En Python, cela s'écrit :

```python
k = ((31 * i) & 0xff) ^ seed
for j in range(len(payload)):
    payload[j] ^= k
    k = (k * 13 + 0x5b) & 0xff
```

Une fois `incident.arim` déchiffré, le contenu réel des trois chunks est éloquent :

| Chunk | Taille | Contenu réel |
|-------|--------|--------------|
| 0 `PAL ` | 96 | palette de 32 entrées `00 01 02 ... 1f` (anodine) |
| 1 `PIX ` | 24416 | **du code x86-64**, pas des pixels ! |
| 2 `CMT ` | 288 | `legacy export note\0` + remplissage + **ROP chain** |

## Le débordement du chunk CMT et la ROP chain qui échoue

Dans `decode()` (`0x4012ed`), lorsque le type vaut `CMT `, le binaire effectue :

```
lea    rbp, [rsp+0x20]        ; buffer local
mov    rdx, rbx               ; rbx = longueur du chunk (288)
mov    rsi, [rsp+0x10]        ; pointeur sur les données déchiffrées
mov    rdi, rbp
call   memcpy
```

Le buffer local fait au maximum 72 octets avant d'écraser les registres sauvegardés (`rbx`, `rbp`, `r12`, `r13`, `r14`, `r15`), puis l'adresse de retour se trouve à l'offset `0x78` (120) depuis le début du buffer. Avec une longueur de 288 octets et ni canary ni vérification de taille, l'adresse de retour est écrasable. En lisant les qwords à partir de l'offset `0x78` du payload `CMT`, on tombe sur une ROP chain :

```
0x78: 0x00000000004011b6  ; pop rdi ; ret
0x80: 0x0000000013370000
0x88: 0x00000000004011b8  ; pop rsi ; ret
0x90: 0x0000000000002000
0x98: 0x00000000004011ba  ; pop rdx ; ret
0xa0: 0x0000000000000007
0xa8: 0x00000000004011bc  ; pop rcx ; ret
0xb0: 0x0000000000000032
0xb8: 0x00000000004011be  ; pop r8 ; ret
0xc0: 0xffffffffffffffff
0xc8: 0x00000000004011c1  ; pop r9 ; ret
0xd0: 0x0000000000000000
0xd8: 0x0000000000401050  ; mmap@plt
0xe0: 0x00000000004011b6  ; pop rdi ; ret
0xe8: 0x0000000013370000
0xf0: 0x00000000004011b8  ; pop rsi ; ret
0xf8: 0x0000000000434080
0x100:0x00000000004011ba  ; pop rdx ; ret
0x108:0x0000000000000400
0x110:0x0000000000401080  ; memcpy@plt
0x118:0x0000000013370000
```

La chaîne demande d'abord un `mmap(0x13370000, 0x2000, PROT_READ|PROT_WRITE|PROT_EXEC (7), MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED (0x32), -1, 0)` pour créer une zone exécutable à adresse fixe. Elle enchaîne avec `memcpy(0x13370000, 0x434080, 0x400)` pour copier 1024 octets depuis `0x434080`, puis saute vers `0x13370000`.

Sauf que `0x434080` correspond au buffer global de lecture du fichier (`0x404080`) plus `0x30000`. Or `incident.arim` ne fait que `0x6104` octets ; le reste du buffer est nul. La ROP chain copie donc 1024 octets de zéros et saute dedans. Le CPU exécute des `00 00` (`add [rax], al`) sur toute la page, dépasse la fin de la zone mappée (`0x13370000 + 0x2000`) et déclenche un SIGSEGV.

Le core dump le confirme :

```bash
gdb -q -batch -ex 'info registers' -ex 'bt' \
    opt/imgsvc/bin/thumbnail-worker var/crash/thumbnail-worker.core
```

```
Program terminated with signal SIGSEGV
#0  0x0000000013372000 in ?? ()
rip = 0x0000000013372000
rsp = 0x7ffedc180070
```

À `$rsp` on retrouve la suite de la ROP chain (`0x4011b6, 0x13370000, 0x4011b8, 0x434080, ...`). L'exploit a donc échoué à cause d'un mauvais offset de copie, mais il trahit l'intention de l'attaquant : exécuter un payload caché.

## Le chunk PIX cache un loader ARIM-LDR

Le chunk `PIX ` déchiffré commence par un prologue de fonction tout à fait classique (`55 48 89 e5 41 55 41 54 53 ...`) et contient les chaînes `ARIM-LDR` ainsi que des instructions AES-NI (`aeskeygenassist`, `aesenc`, `aesenclast`). Ce ne sont clairement pas des pixels : c'est un **loader** chargé de déchiffrer et d'exécuter un second étage.

Son fonctionnement, code à l'offset 0 du chunk, est le suivant :

1. il charge une clé AES-128 de 16 octets à l'offset `0x3e0` : `aa00bb11cc22dd33ee44ff5566778899` ;
2. il lit une longueur sur 24 bits aux offsets `0x400`–`0x402` : `0x5b5c`, soit 23388 octets ;
3. il construit un bloc compteur de 16 octets : `"ARIM-LDR"` (8 octets à l'offset `0x3f0`) suivi d'un compteur 64 bits big-endian (0, 1, 2…) ;
4. il chiffre ce bloc avec AES-128-ECB pour produire le keystream, puis XOR avec les données situées à partir de l'offset `0x404` sur la longueur `0x5b5c` ;
5. il écrit le résultat déchiffré dans un `memfd_create("arim", 0)`, puis appelle :
   ```
   execveat(fd, "", ["arim", NULL], [NULL], AT_EMPTY_PATH)
   ```
   Autrement dit, il exécute directement le second étage en mémoire, sans jamais l'écrire sur disque.

On reproduit ce déchiffrement en Python :

```python
key = pix[0x3e0:0x3f0]
length = pix[0x400] | (pix[0x401] << 8) | (pix[0x402] << 16)
enc = pix[0x404:0x404+length]
# AES-CTR avec blocs "ARIM-LDR" + compteur big-endian
```

On obtient un ELF de 23388 octets, `stage2_packed`. Il est packé avec **UPX** :

```bash
upx -d -q -f stage2_packed
file stage2_packed
# ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped
```

## L'étage 2 : le coffre-fort libarray

Après déballage UPX, le binaire contient les chaînes suivantes :

```
libarray vault // password:
wrong password
access granted // artifact written to %s
unp4ck_th3_c0r3
ARV1-IV!
/tmp/.arv_
.jpg
```

Sa fonction `main` (`0x1260`) fonctionne ainsi :

1. elle demande un mot de passe (128 octets maximum), retire les `\n`/`\r`, exige une longueur de 15 et le compare à `unp4ck_th3_c0r3` ;
2. elle copie ce mot de passe (15 caractères plus le NUL final) dans une clé AES-128 de 16 octets ;
3. elle alloue `0x3ca4` octets (15524) et y copie un blob chiffré présent dans `.rodata` à l'offset `0x20c0` ;
4. elle le déchiffre avec un AES-128-CTR maison : clé `b"unp4ck_th3_c0r3\x00"`, bloc compteur `"ARV1-IV!"` suivi d'un compteur 64 bits big-endian partant de 0 ;
5. elle génère 8 octets aléatoires via `getrandom`, les convertit en 16 caractères hexadécimaux, construit le chemin `/tmp/.arv_<16 hex>.jpg`, crée le fichier et y écrit les 15524 octets déchiffrés.

En appliquant ces paramètres au blob, on obtient un **JPEG** de 480×371 pixels. Le script `solve.py` automatise toute la chaîne : extraction de l'archive, décodage ARIM, déchiffrement du loader, unpack UPX et déchiffrement du JPEG.

## Le mème et le flag

L'image déchiffrée est un mème noir et blanc avec une légende rouge en haut :

```
SHELLMATES{M3MFD_3X3C_TH3_L4ST_F4ULT_N3V3R_R4N}
```

et en bas la mention « YOU COOKED ». Le texte fait un clin d'œil à `memfd` + `exec` (le loader utilise `memfd_create` et `execveat`) ainsi qu'au crash (« the last fault never ran »).

Le format standard des flags du CTF est `shellmates{...}` en minuscules, comme sur les autres challenges ; le rendu tout en majuscules vient du style du mème. Le flag exact est donc :

```text
shellmates{m3mfd_3x3c_th3_l4st_f4ult_n3v3r_r4n}
```

## Le script complet

```python
#!/usr/bin/env python3
"""Solve Old and Not Reliable (BSides Algiers 2k26, Reverse, id 107).

Chaîne complète :
 1. incident.arim est un conteneur ARIM v2 avec 3 chunks chiffrés (flux
    k = k*13 + 0x5b, k initial = 31*i ^ header[0x0b]).
 2. Le chunk PIX (24416 octets) n'est pas une image : c'est du code x86-64
    ("ARIM-LDR") qui déchiffre en AES-128-CTR un ELF embarqué puis l'exécute
    via memfd_create + execveat (AT_EMPTY_PATH).
 3. Le chunk CMT (288 octets) explose le buffer de pile de 72 octets dans
    decode() et installe une ROP chain : mmap RWX 0x13370000 + memcpy de
    0x434080 (zone .bss vide) + saut -> SIGSEGV à 0x13372000. C'est le crash
    observé dans le core dump.
 4. L'ELF de l'étage 2 est packé UPX. Après unpack : il demande un mot de
    passe ("libarray vault // password:"), dérive une clé AES-CTR avec les
    16 octets "unp4ck_th3_c0r3\\0", déchiffre un blob de 0x3ca4 octets et
    l'écrit dans /tmp/.arv_<random>.jpg.
 5. Le JPEG obtenu est un mème contenant le flag.

Usage: python3 solve.py
"""
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
from pathlib import Path

from Crypto.Cipher import AES

BASE = Path(__file__).resolve().parent
ARCHIVE = BASE / "old-not-reliable.tar.xz"


def parse_arim(data: bytes):
    assert data[:4] == b"ARIM"
    ver, w, h = struct.unpack_from("<HHH", data, 4)
    n, seed = data[10], data[11]
    off = 12
    chunks = []
    for i in range(n):
        typ = data[off:off + 4]
        ln = struct.unpack_from("<I", data, off + 4)[0]
        payload = bytearray(data[off + 8:off + 8 + ln])
        k = ((31 * i) & 0xFF) ^ seed
        for j in range(len(payload)):
            payload[j] ^= k
            k = (k * 13 + 0x5B) & 0xFF
        chunks.append((typ, bytes(payload)))
        off += 8 + ln
    return (ver, w, h), chunks


def aes_ctr_custom(key: bytes, prefix: bytes, data: bytes) -> bytes:
    """AES-128-CTR maison : bloc = prefix(8) || compteur big-endian(8)."""
    out = bytearray()
    ctr = 0
    while len(out) < len(data):
        ks = AES.new(key, AES.MODE_ECB).encrypt(prefix + ctr.to_bytes(8, "big"))
        block = data[len(out):len(out) + 16]
        out.extend(bytes(a ^ b for a, b in zip(block, ks)))
        ctr += 1
    return bytes(out[:len(data)])


def main():
    work = Path(tempfile.mkdtemp(prefix="oldnotrel_"))
    # Extraction ciblée depuis l'archive fournie
    with tarfile.open(ARCHIVE, "r:xz") as tf:
        for member in ("opt/imgsvc/bin/thumbnail-worker",
                       "var/spool/thumbnail-worker/incoming/incident.arim",
                       "opt/imgsvc/share/README.libarray"):
            tf.extract(member, work)
    incident = (work / "var/spool/thumbnail-worker/incoming/incident.arim").read_bytes()

    (ver, w, h), chunks = parse_arim(incident)
    assert ver == 2 and w == 80 and h == 64 and len(chunks) == 3
    print(f"[+] ARIM v{ver} {w}x{h}, chunks:",
          [(t.decode(errors='replace'), len(p)) for t, p in chunks])

    pal = chunks[0][1]
    pix = chunks[1][1]
    cmt = chunks[2][1]

    # --- 1. Analyse du chunk CMT : ROP chain -------------------------------
    print("[*] commentaire CMT :", cmt[:19])
    qwords = [struct.unpack_from("<Q", cmt, i)[0] for i in range(0x78, len(cmt) - 7, 8)]
    print("[*] ROP chain (gadgets) :", " ".join(hex(q) for q in qwords[:14]))
    # pop rdi;0x13370000 pop rsi;0x2000 pop rdx;7 pop rcx;0x32 pop r8;-1
    # pop r9;0 mmap@plt -> mmap(0x13370000,0x2000,RWX,MAP_FIXED|ANON|PRIV,...)
    # pop rdi;0x13370000 pop rsi;0x434080 pop rdx;0x400 memcpy@plt -> 0x13370000
    assert qwords[0] == 0x4011B6 and qwords[16] == 0x434080

    # --- 2. Chunk PIX = loader ARIM-LDR ------------------------------------
    assert b"ARIM-LDR" in pix
    key1 = pix[0x3E0:0x3F0]
    length1 = pix[0x400] | (pix[0x401] << 8) | (pix[0x402] << 16)
    print(f"[+] loader PIX : clé AES={key1.hex()} longueur={length1:#x}")
    stage2_enc = pix[0x404:0x404 + length1]
    stage2 = aes_ctr_custom(key1, b"ARIM-LDR", stage2_enc)
    assert stage2[:4] == b"\x7fELF"
    stage2_path = work / "stage2_packed"
    stage2_path.write_bytes(stage2)
    print(f"[+] ELF étage 2 déchiffré : {len(stage2)} octets (UPX)")

    # --- 3. Déballage UPX ---------------------------------------------------
    stage2_unpacked = work / "stage2_unpacked"
    shutil.copy(stage2_path, stage2_unpacked)
    if shutil.which("upx"):
        subprocess.run(["upx", "-d", "-q", "-f", str(stage2_unpacked)],
                       check=True, stdout=subprocess.DEVNULL)
        print("[+] UPX déballé")
    else:
        raise SystemExit("upx requis pour déballer l'étage 2")

    # --- 4. Extraction / déchiffrement du blob embarqué --------------------
    # Le mot de passe attendu par l'ELF est stocké en clair : unp4ck_th3_c0r3
    blob = stage2_unpacked.read_bytes()[0x20C0:0x20C0 + 0x3CA4]
    key2 = b"unp4ck_th3_c0r3\x00"          # 15 caractères + NUL = clé AES-128
    jpeg = aes_ctr_custom(key2, b"ARV1-IV!", blob)
    assert jpeg[:2] == b"\xff\xd8" and jpeg[-2:] == b"\xff\xd9"
    out_jpg = work / "artifact.jpg"
    out_jpg.write_bytes(jpeg)
    print(f"[+] JPEG déchiffré ({len(jpeg)} octets) : {out_jpg}")
    print("    Le texte du mème (lu visuellement) est :")
    print("    SHELLMATES{M3MFD_3X3C_TH3_L4ST_F4ULT_N3V3R_R4N}")
    print("    Flag (format standard en minuscules) :")
    print("    shellmates{m3mfd_3x3c_th3_l4st_f4ult_n3v3r_r4n}")
    print("    (gardé dans :", out_jpg, ")")


if __name__ == "__main__":
    main()
```

## Ce qui se cachait dans l'image

L'image `incident.arim` n'était pas une image : c'était un fichier d'exploit pour le parseur `libarray`. Le chunk `CMT` de 288 octets exploitait un débordement de pile pour installer une ROP chain (`mmap` d'une page RWX à `0x13370000`, copie d'un second étage puis saut), et le chunk `PIX` contenait un loader chiffré `ARIM-LDR` qui, une fois exécuté, déchiffrait en AES-CTR un ELF et le lançait via `memfd_create` + `execveat`. Cet ELF se présentait comme un coffre-fort demandant le mot de passe `unp4ck_th3_c0r3`, puis écrivait un JPEG contenant le flag dans `/tmp/.arv_<random>.jpg`. L'exploit a crashé avant d'atteindre le loader à cause du mauvais offset de copie, mais le core dump et le chunk `PIX` suffisaient à reconstituer toute la chaîne et à retrouver le flag.
