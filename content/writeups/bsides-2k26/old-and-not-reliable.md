# Old and Not Reliable — Reverse (id 107)

## Contexte / énoncé

> Our image-parsing service runs on ancient in-house code. Last night it
> crashed, and we don't think it was an accident -- the legacy parser finally
> caught up with us, and someone seems to be abusing it. Our old reliable code
> isn't reliable any more. Trace the crash and figure out what that image was
> really doing.
>
> **Author:** BSides Algiers

On récupère `old-not-reliable.tar.xz` (20 Mo), qui contient le système de
fichiers d'un conteneur Linux :

- `/opt/imgsvc/bin/thumbnail-worker` : le parseur d'images legacy (ELF strippé);
- `/opt/imgsvc/share/README.libarray` :
  ```
  libarray v2 -- in-house ARIM decoder.
  NOTE(2023): comment (CMT) chunks are assumed short; do not send >64B notes.
  TODO: migrate off the legacy stack path, add canary + bounds check. (never done)
  ```
- `/var/spool/thumbnail-worker/incoming/incident.arim` : l'image qui a fait
  planter le service ;
- `/var/lib/thumbnail-worker/state.json` : `last_status: SIGSEGV`;
- `/var/crash/thumbnail-worker.core` : le core dump du crash ;
- `/var/log/thumbnail-worker.log` et quelques fichiers système.

Le flag n'est pas écrit en clair dans le filesystem : il faut comprendre le
crash puis ce que faisait réellement l'image malveillante.

## 1. Examiner l'incident

```bash
tar -xJf old-not-reliable.tar.xz -C extracted/
cd extracted
cat var/log/thumbnail-worker.log
cat opt/imgsvc/share/README.libarray
file opt/imgsvc/bin/thumbnail-worker var/crash/thumbnail-worker.core
```

Le log donne le film du crash :

```
[libarray] chunk 0 PAL  len=96
[libarray] palette: 32 entries
[libarray] chunk 1 PIX  len=24416
[libarray] pixels: 80x64, 24416 bytes, digest 6af3033c
[libarray] chunk 2 CMT  len=288
[libarray] comment: legacy export note
worker crashed (SIGSEGV), core dumped to /var/crash
```

Le commentaire `CMT` fait 288 octets alors que le README dit de ne pas dépasser
64 octets. C'est le point d'entrée de l'exploit.

## 2. Format ARIM et routine de décodage

![Ghidra — routine de décodage des chunks ARIM](img/bsides/ghidra-old-not-reliable.png)

*Capture Ghidra : la fonction de décodage des chunks à `0x4012ed`, point de départ du débordement `CMT`.*


Le binaire `thumbnail-worker` n'est pas très gros (14 Ko). On le désassemble :

```bash
objdump -d -M intel opt/imgsvc/bin/thumbnail-worker > worker.dis
```

Le parsing se fait dans la fonction à `0x4012ed` :

- en-tête `ARIM` (4 octets), version `uint16 = 2`, largeur `uint16` (80),
  hauteur `uint16` (64), nombre de chunks `uint8` (3), puis une graine `uint8`
  (ici `0x7a` à l'offset `0x0b`) ;
- chaque chunk commence à l'offset `0x0c` par : type (4 octets ASCII),
  longueur `uint32` little-endian, puis les données.

Les données de chaque chunk sont XORées avec un flux qui dépend de l'index du
chunk `i` :

```c
uint8_t k = ((i << 5) - i) ^ header[0x0b];   // soit 31*i ^ seed
for (j = 0; j < len; j++) {
    data[j] ^= k;
    k = k * 13 + 0x5b;                        // modulo 256
}
```

En Python :

```python
k = ((31 * i) & 0xff) ^ seed
for j in range(len(payload)):
    payload[j] ^= k
    k = (k * 13 + 0x5b) & 0xff
```

Après déchiffrement des chunks de `incident.arim` :

| Chunk | Taille | Contenu réel |
|-------|--------|--------------|
| 0 `PAL ` | 96 | palette de 32 entrées `00 01 02 ... 1f` (anodine) |
| 1 `PIX ` | 24416 | **du code x86-64**, pas des pixels ! |
| 2 `CMT ` | 288 | `legacy export note\0` + remplissage + **ROP chain** |

## 3. Le bug : débordement de pile dans le chunk CMT

Dans `decode()` (`0x4012ed`), quand le type vaut `CMT `, le binaire fait :

```
lea    rbp, [rsp+0x20]        ; buffer local
mov    rdx, rbx               ; rbx = longueur du chunk (288)
mov    rsi, [rsp+0x10]        ; pointeur sur les données déchiffrées
mov    rdi, rbp
call   memcpy
```

Le buffer fait au maximum 72 octets avant d'écraser les registres sauvegardés
(`rbx`, `rbp`, `r12`, `r13`, `r14`, `r15`) puis l'adresse de retour à l'offset
`0x78` (120) depuis le début du buffer. La longueur `288` permet d'écraser
l'adresse de retour : il n'y a ni canary ni vérification de taille.

En regardant les 8 octets à partir de l'offset `0x78` du payload CMT, on lit la
ROP chain :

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

Ce que fait cette chaîne :

1. `mmap(0x13370000, 0x2000, PROT_READ|PROT_WRITE|PROT_EXEC (7),
   MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED (0x32), -1, 0)` : crée une zone
   exécutable à une adresse fixe.
2. `memcpy(0x13370000, 0x434080, 0x400)` : copie 1024 octets depuis
   `0x434080`.
3. `ret` vers `0x13370000`.

Le problème : `0x434080` correspond au buffer global de lecture du fichier
(`0x404080`) **plus `0x30000`**. Or `incident.arim` ne fait que `0x6104`
octets ; tout le reste du buffer est nul. La ROP chain copie donc 1024 octets
de zéros et saute dedans. Le CPU exécute des `00 00` (`add [rax], al`) sur toute
la page, puis dépasse la fin de la zone mappée (`0x13370000 + 0x2000`) et
provoque un SIGSEGV.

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

À `$rsp` on retrouve justement la fin de la ROP chain
(`0x4011b6, 0x13370000, 0x4011b8, 0x434080, ...`). L'exploit a échoué à cause
du mauvais offset de copie, mais il révèle l'intention de l'attaquant :
exécuter un payload caché.

## 4. Le chunk PIX est un loader (« ARIM-LDR »)

Le chunk `PIX ` déchiffré commence par un prologue de fonction classique
(`55 48 89 e5 41 55 41 54 53 ...`) et contient les chaînes `ARIM-LDR` et des
instructions AES-NI (`aeskeygenassist`, `aesenc`, `aesenclast`). Ce n'est pas
une image, c'est un **loader** qui va déchiffrer et exécuter un second étage.

Son fonctionnement (code à l'offset 0 du chunk) :

1. Il charge une clé AES-128 de 16 octets à l'offset `0x3e0` :
   `aa00bb11cc22dd33ee44ff5566778899`.
2. Il lit une longueur 24 bits aux offsets `0x400`–`0x402` :
   `0x5b5c` (23388 octets).
3. Il construit un bloc compteur CTR de 16 octets :
   `"ARIM-LDR"` (8 octets à `0x3f0`) + compteur 64 bits big-endian (0, 1, 2...).
4. Il chiffre ce bloc avec AES-128-ECB pour générer le keystream, puis XOR le
   résultat sur les données à partir de l'offset `0x404` (longueur `0x5b5c`).
5. Il écrit le résultat déchiffré dans un `memfd_create("arim", 0)`, puis
   appelle :
   ```
   execveat(fd, "", ["arim", NULL], [NULL], AT_EMPTY_PATH)
   ```
   C'est-à-dire qu'il exécute directement en mémoire le second étage, sans
   jamais l'écrire sur disque.

On peut reproduire ce déchiffrement en Python :

```python
key = pix[0x3e0:0x3f0]
length = pix[0x400] | (pix[0x401] << 8) | (pix[0x402] << 16)
enc = pix[0x404:0x404+length]
# AES-CTR avec blocs "ARIM-LDR" + compteur big-endian
```

On obtient un ELF : `stage2_packed` (23388 octets). Il est packé avec **UPX** :

```bash
upx -d -q -f stage2_packed
file stage2_packed
# ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped
```

## 5. Analyse de l'étage 2 : le « vault » libarray

Après déballage UPX, le binaire contient les chaînes :

```
libarray vault // password:
wrong password
access granted // artifact written to %s
unp4ck_th3_c0r3
ARV1-IV!
/tmp/.arv_
.jpg
```

La fonction `main` (`0x1260`) :

1. demande un mot de passe (max 128 octets), retire les `\n`/`\r`, exige une
   longueur de 15 et le compare avec `unp4ck_th3_c0r3` ;
2. copie ce même mot de passe (15 caractères + le NUL final) dans une clé
   AES-128 de 16 octets ;
3. alloue `0x3ca4` octets (15524) et copie un blob chiffré situé dans
   `.rodata` à l'offset `0x20c0` ;
4. le déchiffre avec un AES-128-CTR maison :
   - clé = `b"unp4ck_th3_c0r3\x00"` ;
   - bloc compteur = `"ARV1-IV!"` + compteur 64 bits big-endian à partir de 0 ;
5. génère 8 octets aléatoires (`getrandom`), les convertit en 16 caractères
   hexadécimaux, construit un chemin `/tmp/.arv_<16 hex>.jpg`, crée le fichier
   et y écrit les 15524 octets déchiffrés.

En déchiffrant le blob avec ces paramètres, on obtient bien un **JPEG** de
480×371 pixels. Le script `solve.py` automatise toute la chaîne (extraction de
l'archive, décodage ARIM, déchiffrement du loader, unpack UPX, déchiffrement du
JPEG).

## 6. Le flag dans l'image

L'image déchiffrée est un mème noir et blanc avec une légende rouge en haut :

```
SHELLMATES{M3MFD_3X3C_TH3_L4ST_F4ULT_N3V3R_R4N}
```

et en bas « YOU COOKED ». Le texte fait référence à `memfd` + `exec` (le loader
utilise `memfd_create` + `execveat`) et au crash (« the last fault never ran »).

Le format standard des flags du CTF est `shellmates{...}` en minuscules (comme
pour les autres challenges) ; le rendu tout en majuscules vient du style du
mème. Le flag est donc :

```
shellmates{m3mfd_3x3c_th3_l4st_f4ult_n3v3r_r4n}
```

## Bilan de ce que faisait réellement l'image

- `incident.arim` n'était pas une vraie image : c'était un fichier d'exploit
  pour le parseur `libarray`.
- Le chunk `CMT` de 288 octets exploitait un débordement de tampon sur la pile
  pour installer une ROP chain : `mmap` d'une page RWX à `0x13370000`, copie
  d'un second étage et saut.
- Le chunk `PIX` contenait un loader chiffré (`ARIM-LDR`) qui, une fois
  exécuté, déchiffrait en AES-CTR un binaire ELF et l'exécutait via
  `memfd_create` + `execveat`.
- Ce binaire ELF se présentait comme un « vault » demandant le mot de passe
  `unp4ck_th3_c0r3`, puis déchiffrait et écrivait un JPEG contenant le flag dans
  `/tmp/.arv_<random>.jpg`.
- L'exploit a crashé avant d'exécuter le loader (mauvaise source mémoire dans
  le `memcpy`), mais le core dump et le chunk `PIX` permettaient de reconstituer
  toute la chaîne.

## Leçons pour débutants

1. **Lire les logs et le README** : le commentaire `CMT` de 288 octets et la
   note « do not send >64B notes » orientent immédiatement vers un stack
   overflow.
2. **Le core dump est une mine d'or** : `info registers`, `bt`, `x/40gx $rsp`
   permettent de voir RIP, RSP et la ROP chain sans avoir à reproduire le crash.
3. **Reconnaître les motifs** : une suite de `pop rdi; ret`, `pop rsi; ret`, etc.
   dans un chunk « commentaire » = ROP chain. Un prologue de fonction dans un
   chunk « pixels » = code caché.
4. **Rejouer les déchiffrements à la main** : le loader AES-CTR et le blob du
   « vault » sont courts et se reproduisent facilement en Python avec
   `pycryptodome`.
5. **UPX** : `file` ne le dit pas toujours, mais les chaînes `UPX!` et un
   `upx -d` règlent rapidement le problème.
6. **Ne pas s'arrêter au crash** : le crash n'était que la conséquence de
   l'exploit ; le flag se trouvait dans le payload que l'attaquant cherchait à
   exécuter.
