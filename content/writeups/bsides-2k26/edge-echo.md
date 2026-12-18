# Edge_echo — Reverse (500 pts)

- **ID** : 63
- **Catégorie** : Reverse
- **Auteur** : H4ds
- **Fichier fourni** : `edge_echo.exe` (PE32+ Windows x86-64)
- **Flag** : `shellmates{3dg3_3ch03s_p0st_1337}`

---

## 1. Contexte et énoncé

> *A strange module has started speaking through Microsoft Edge. Find out what it says.*

On nous donne un exécutable Windows 64 bits nommé `edge_echo.exe`, sans symboles. Le texte parle d'un « module étrange » qui « parle à travers Microsoft Edge ». L'objectif est de retrouver ce qu'il dit, c'est-à-dire le flag caché dans son fonctionnement.

Réflexe de base : un binaire Windows qui mentionne Edge est souvent soit un injecteur, soit un module qui interagit avec le réseau/les processus. On va d'abord regarder sa surface (sections, imports, chaînes), puis désosser sa logique.

---

## 2. Première analyse statique

```bash
file edge_echo.exe
objdump -h edge_echo.exe
objdump -p edge_echo.exe | grep -A40 'DLL Name'
strings -a -n 4 edge_echo.exe | grep -iE 'edge|flag|shell|http|pipe|dll|str'
```

On obtient :

- un **PE32+** (x86-64) avec seulement `KERNEL32.dll` en import ;
- des imports très révélateurs :

```
OpenProcess
VirtualAllocEx
VirtualProtectEx
WriteProcessMemory
CreateRemoteThread
CreateToolhelp32Snapshot
Process32First
Process32Next
WaitForSingleObject
CloseHandle
```

C'est la recette classique d'une **injection de code dans un processus distant** (ici `msedge.exe`, on trouve la chaîne `msedge.exe` dans `.rdata`).

La section `.rdata` est assez grosse (`0x5230` octets) et contient énormément de données qui, passées à `strings`, ressemblent à du code ou à des chaînes bruitées. Signe qu'il y a une couche d'obfuscation/déchiffrement.

---

## 3. Comprendre l'injecteur (`main`)

Le point d'entrée logique est autour de `0x140001020` (l'image a pour base `0x140000000`). En désassemblant :

```bash
objdump -d -M intel edge_echo.exe --start-address=0x140001020 --stop-address=0x1400012a0
```

On voit immédiatement deux choses intéressantes.

### 3.1 Déchiffrement XOR du « module »

Au début de la fonction :

```asm
movdqu xmm1, [0x140002000]     ; 16 octets de clé
lea    rdx,  [0x140002030]     ; données chiffrées
...
movdqu xmm0, [rdx + rax]
pxor   xmm0, xmm1
movups [rbx + rax], xmm0       ; buffer clair alloué
add    rax, 0x10
cmp    rax, 0x51e0
```

Le binaire alloue `0x51e0` octets et déchiffre `0x51e0` octets situés à `0x140002030` en les XORant avec les 16 octets à `0x140002000`, répétés en boucle.

Avec l'analyse PE, on retrouve :

- clé XOR : `72 72 72 72 72 72 72 72 72 72 72 72 72 72 72 72` (`"rrrrrrrrrrrrrrrr"`) ;
- données chiffrées : `0x51e0` octets à partir de `.rdata + 0x30`.

On peut extraire et déchiffrer ce shellcode en Python (voir `solve.py`). Une fois déchiffré, on voit du code x86-64 valide et plein de chaînes utiles :

```
VirtualAlloc
VirtualProtect
FlushInstructionCache
CreateToolhelp32Snapshot
Thread32First
Thread32Next
OpenThread
SuspendThread
ResumeThread
GetThreadContext
SetThreadContext
...
ws2_32.dll
WSAStartup
socket
connect
sendto
send
WSASend
0123456789abcdef
POST rc4_flag:
POST rc4_key:
```

### 3.2 Injection dans `msedge.exe`

Le reste de la fonction parcourt la liste des processus avec `CreateToolhelp32Snapshot` / `Process32First` / `Process32Next`, cherche `msedge.exe`, ouvre le processus, alloue de la mémoire avec `VirtualAllocEx`, copie le shellcode avec `WriteProcessMemory`, passe la page en exécutable avec `VirtualProtectEx`, puis appelle :

```asm
; CreateRemoteThread(hProcess, NULL, 0, startAddress, NULL, 0, NULL)
```

Dans le code, l'adresse de départ n'est **pas** la base du buffer alloué, mais `base + 0x254` :

```asm
lea r9, [rdx+0x254]      ; rdx = base allouée, r9 = adresse de départ
...
call CreateRemoteThread
```

C'est une information capitale : le shellcode réel commence à l'offset `0x254` du blob déchiffré. Le début du blob contient des helpers (résolution d'API, fonctions de copie, etc.).

---

## 4. Analyse du shellcode

### 4.1 Résolution dynamique d'API

Le shellcode est position-independent et ne dépend pas d'une table d'imports. Il résout ses fonctions à la main :

- une routine parcourt la liste des modules chargés via le PEB (`gs:[0x30]` → TEB → PEB → `Ldr` → `InMemoryOrderModuleList`) ;
- elle calcule un **CRC32C** (polynôme réfléchi `0x82f63b78`) sur les noms de modules/exports et compare à des hashes codés en dur ;
- un des hashes d'export utilisés est `0xbc553b82`, qui correspond exactement à la chaîne `GetProcAddress` (CRC32C sans XOR final), ce qui confirme la méthode.

Ensuite, il récupère `GetProcAddress`, charge `ws2_32.dll` via `LoadLibraryA`, puis résout les API réseau (`WSAStartup`, `socket`, `connect`, `sendto`, `send`, `WSASend`) et les API de manipulation de threads/mémoire (`VirtualAlloc`, `VirtualProtect`, `FlushInstructionCache`, `CreateToolhelp32Snapshot`, `OpenThread`, `SuspendThread`, `GetThreadContext`, `SetThreadContext`, etc.).

### 4.2 Ce que fait le module dans Edge

Le shellcode installe des *hooks* sur les fonctions d'envoi réseau d'Edge (`send` et `WSASend`). Les callbacks de hook vérifient si le buffer commence par `POST` ; si oui, ils transforment le buffer et en envoient une copie via UDP vers `127.0.0.1:1337`, puis rendent la main à la fonction originale.

Mais surtout, le module prépare et envoie deux messages particuliers vers `127.0.0.1:31337` (UDP, `socket(AF_INET, SOCK_DGRAM, 0)` sous Windows où `SOCK_DGRAM = 2`) :

```
POST rc4_key:3dg3_3ch0_k3y\n
POST rc4_flag:<66 caractères hexadécimaux>\n
```

On retrouve ces deux préfixes en clair aux adresses `0x5118` (`POST rc4_key:`) et `0x5108` (`POST rc4_flag:`) du shellcode déchiffré.

### 4.3 Le blob de 46 octets caché dans le shellcode

Avant de construire ces messages, le shellcode déchiffre un petit blob interne de `0x2e` (46) octets :

- graine xorshift32 : dword à l'offset `0x51a8` du shellcode ;
- données chiffrées : `0x2e` octets à l'offset `0x51ac` ;
- le déchiffrement combine un xorshift32 et une petite transformation de chaque octet (rotation à droite de 3 bits, soustraction de l'index, XOR avec l'octet bas de l'état).

Le pseudo-code exact, reconstitué depuis le désassemblage, est :

```python
s = seed
for i, c in enumerate(ct):
    s ^= (s << 13) & 0xffffffff
    s ^= s >> 17
    s ^= (s << 5) & 0xffffffff
    ror3 = ((c >> 3) | ((c & 7) << 5)) & 0xff
    out[i] = ((ror3 - i) & 0xff) ^ (s & 0xff)
```

Résultat :

```
3dg3_3ch0_k3y  +  72 2f d6 68 97 5d e4 cd 80 b0 4f bf f2 b4 e3 dd
                  b3 de 0b 4c 35 60 af 93 6f e0 ff 0f 20 8b fa e0 75
```

Les 13 premiers octets sont la clé RC4 `3dg3_3ch0_k3y` ; les 33 octets suivants sont le **flag chiffré en RC4** (le shellcode les convertit en hexadécimal et les envoie dans le message `POST rc4_flag:`).

---

## 5. Résolution

Il suffit de faire l'inverse : RC4 étant symétrique, on déchiffre les 33 octets avec la clé `3dg3_3ch0_k3y`.

Le script `solve.py` (sauvegardé dans le dossier du challenge) fait toute la chaîne en partant du PE :

```bash
cd challenges/Reverse/edge-echo
python3 solve.py
```

Sortie :

```
[*] clé XOR externe      : 72727272727272727272727272727272
[*] shellcode dé-XORé    : 20960 octets
[*] clé RC4 (13 octets)  : b'3dg3_3ch0_k3y'
[*] flag chiffré (hex)   : 722fd668975de4cd80b04fbff2b4e3ddb3de0b4c3560af936fe0ff0f208bfae075
[+] FLAG                 : shellmates{3dg3_3ch03s_p0st_1337}
```

Le flag est donc :

```
shellmates{3dg3_3ch03s_p0st_1337}
```

Vérification par recoupement : le script ré-chiffre le flag avec la même clé RC4 et retrouve exactement les 33 octets d'origine ; le texte obtenu est un flag bien formé, de longueur 33, qui fait un clin d'œil aux messages `POST` et au port `1337`.

---

## 6. Pourquoi ça marche / leçons

- **Chaîne d'obfuscation en deux couches** : le PE cache un shellcode par XOR 16 octets ; le shellcode cache à son tour un petit blob par xorshift32 ; ce blob contient une clé RC4 et le flag chiffré. Chaque couche se voit quand on regarde les bonnes constantes/offsets.
- **Ne pas se fier au point d'entrée du buffer injecté** : ici `CreateRemoteThread` démarre à `base + 0x254`, pas à `base`. Toujours vérifier les arguments réels de l'appel.
- **Reconnaître les API Windows** : `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` = injection ; `ws2_32.dll` + `send`/`WSASend` = hooks réseau.
- **Erreur de débutant classique** : lancer `strings` sur le PE et s'arrêter là. Le flag n'est jamais en clair : il faut suivre le flux de déchiffrement (XOR → shellcode → blob xorshift → RC4).
- **Astuce d'analyse** : le CRC32C avec polynôme `0x82f63b78` et XOR final est très courant dans le résolution d'API par hash ; on peut identifier `GetProcAddress` en calculant les hashes de noms connus.

Fichiers produits dans `challenges/Reverse/edge-echo/` :

- `solve.py` : solveur complet et vérification ;
- `terminal_capture.txt` : trace de l'exécution du solveur.
