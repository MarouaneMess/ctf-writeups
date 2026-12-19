# Edge_echo — Reverse (500 pts)

- **ID** : 63
- **Catégorie** : Reverse
- **Auteur** : H4ds
- **Fichier fourni** : `edge_echo.exe` (PE32+ Windows x86-64)
- **Flag** : `shellmates{3dg3_3ch03s_p0st_1337}`

Le challenge nous tend un exécutable Windows 64 bits, `edge_echo.exe`, sans symboles, accompagné de cette phrase : « A strange module has started speaking through Microsoft Edge. Find out what it says. » Un binaire qui mentionne Edge est souvent soit un injecteur, soit un module qui discute avec le réseau ou d'autres processus. On commence donc par regarder sa surface — sections, imports, chaînes — avant de plonger dans sa logique.

## Un PE qui parle d'Edge

```bash
file edge_echo.exe
objdump -h edge_echo.exe
objdump -p edge_echo.exe | grep -A40 'DLL Name'
strings -a -n 4 edge_echo.exe | grep -iE 'edge|flag|shell|http|pipe|dll|str'
```

Le résultat est un PE32+ x86-64 qui n'importe que `KERNEL32.dll`, mais avec des fonctions très parlantes :

```text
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

C'est la recette classique d'une injection de code dans un processus distant ; la chaîne `msedge.exe` se trouve d'ailleurs dans `.rdata`. Cette même section est étonnamment volumineuse (`0x5230` octets) et contient beaucoup de données qui, passées à `strings`, ressemblent à du code ou à des chaînes bruitées. Il y a manifestement une couche d'obfuscation ou de déchiffrement à dépasser.

## Déchiffrer le module embarqué

Le point d'entrée logique se situe autour de `0x140001020` (l'image a pour base `0x140000000`). En désassemblant cette zone :

```bash
objdump -d -M intel edge_echo.exe --start-address=0x140001020 --stop-address=0x1400012a0
```

On tombe sur une boucle de déchiffrement XOR :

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

Le binaire alloue `0x51e0` octets et déchiffre autant d'octets à partir de `0x140002030` en les XORant avec les 16 octets répétés à `0x140002000`. L'analyse PE donne la clé XOR `72 72 72 72 72 72 72 72 72 72 72 72 72 72 72 72`, soit la chaîne `"rrrrrrrrrrrrrrrr"`, et les données chiffrées commencent à `.rdata + 0x30`.

Une fois extrait et déchiffré en Python, le blob est du code x86-64 valide parsemé de chaînes très utiles :

```text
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

## L'injection dans msedge.exe et l'offset 0x254

Le reste de la fonction parcourt les processus avec `CreateToolhelp32Snapshot`, `Process32First` et `Process32Next`, cherche `msedge.exe`, ouvre le processus, alloue de la mémoire avec `VirtualAllocEx`, y copie le shellcode via `WriteProcessMemory`, passe la page en exécutable avec `VirtualProtectEx`, puis appelle `CreateRemoteThread(hProcess, NULL, 0, startAddress, NULL, 0, NULL)`.

Le détail qui change tout est l'adresse de départ passée à ce thread distant : ce n'est pas la base du buffer alloué, mais `base + 0x254`.

```asm
lea r9, [rdx+0x254]      ; rdx = base allouée, r9 = adresse de départ
...
call CreateRemoteThread
```

Le vrai shellcode commence donc à l'offset `0x254` du blob déchiffré ; le début contient des helpers, comme la résolution d'API et des fonctions de copie.

## Dans le shellcode : API résolues par CRC32C

Le shellcode est position-independent et n'utilise aucune table d'imports. Il résout ses fonctions à la main : une routine parcourt la liste des modules chargés via le PEB (`gs:[0x30]` → TEB → PEB → `Ldr` → `InMemoryOrderModuleList`), calcule un CRC32C (polynôme réfléchi `0x82f63b78`) sur les noms de modules et d'exports, puis compare le résultat à des hashes codés en dur. L'un des hashes d'export utilisés vaut `0xbc553b82` et correspond exactement à la chaîne `GetProcAddress` (CRC32C sans XOR final), ce qui confirme la méthode.

Le shellcode récupère ensuite `GetProcAddress`, charge `ws2_32.dll` via `LoadLibraryA`, puis résout les API réseau (`WSAStartup`, `socket`, `connect`, `sendto`, `send`, `WSASend`) et les fonctions de manipulation de threads et de mémoire (`VirtualAlloc`, `VirtualProtect`, `FlushInstructionCache`, `CreateToolhelp32Snapshot`, `OpenThread`, `SuspendThread`, `GetThreadContext`, `SetThreadContext`, etc.).

## Les hooks réseau et les deux messages POST

Dans Edge, le module installe des hooks sur les fonctions d'envoi réseau (`send` et `WSASend`). Les callbacks vérifient si le buffer commence par `POST` ; le cas échéant, ils transforment le buffer et en envoient une copie en UDP vers `127.0.0.1:1337`, puis rendent la main à la fonction d'origine.

Mais surtout, le module prépare et envoie deux messages particuliers vers `127.0.0.1:31337`, en UDP, avec `socket(AF_INET, SOCK_DGRAM, 0)` (sous Windows, `SOCK_DGRAM = 2`) :

```text
POST rc4_key:3dg3_3ch0_k3y\n
POST rc4_flag:<66 caractères hexadécimaux>\n
```

Ces deux préfixes se retrouvent en clair aux adresses `0x5118` (`POST rc4_key:`) et `0x5108` (`POST rc4_flag:`) du shellcode déchiffré. Les 66 caractères hexadécimaux correspondent à 33 octets, soit le flag chiffré.

## Le blob xorshift32 de 46 octets

Avant de construire ces messages, le shellcode déchiffre un petit blob interne de `0x2e` (46) octets. La graine xorshift32 est le dword situé à l'offset `0x51a8` du shellcode, et les données chiffrées occupent `0x2e` octets à partir de `0x51ac`. Le déchiffrement combine un xorshift32 classique et une transformation par octet : rotation à droite de 3 bits, soustraction de l'index, puis XOR avec l'octet bas de l'état. Le pseudo-code exact reconstitué depuis le désassemblage est le suivant :

```python
s = seed
for i, c in enumerate(ct):
    s ^= (s << 13) & 0xffffffff
    s ^= s >> 17
    s ^= (s << 5) & 0xffffffff
    ror3 = ((c >> 3) | ((c & 7) << 5)) & 0xff
    out[i] = ((ror3 - i) & 0xff) ^ (s & 0xff)
```

On obtient 46 octets clairs dont les 13 premiers forment la clé RC4 `3dg3_3ch0_k3y` et les 33 suivants sont le flag chiffré en RC4, que le shellcode convertit en hexadécimal pour le message `POST rc4_flag:` :

```text
3dg3_3ch0_k3y  +  72 2f d6 68 97 5d e4 cd 80 b0 4f bf f2 b4 e3 dd
                  b3 de 0b 4c 35 60 af 93 6f e0 ff 0f 20 8b fa e0 75
```

## Déchiffrement RC4 et script complet

Il ne reste qu'à inverser le RC4 : il est symétrique, donc déchiffrer les 33 octets avec la clé `3dg3_3ch0_k3y` redonne le flag. Le script `solve.py` fait toute la chaîne en statique depuis le PE — conversion RVA vers offset dans les sections, dé-XOR, déchiffrement du blob interne, puis RC4 — et vérifie le résultat par recoupement en ré-chiffrant le flag.

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solveur du challenge Reverse/edge-echo (id 63).

Le PE est un injecteur : il XOR-décrypte un shellcode (0x51e0 octets) avec
une clé de 16 octets répétée, puis l'injecte dans msedge.exe à l'offset +0x254.
Le shellcode contient lui-même un blob de 0x2e octets décrypté par un
xorshift32 ; ce blob est composé de :
  - 13 octets : la clé RC4 ("3dg3_3ch0_k3y")
  - 33 octets : le flag chiffré en RC4

Ce script fait toute la chaîne en statique, sans lancer Windows/Edge.
"""
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
EXE = HERE / "edge_echo.exe"

SHELLCODE_SIZE = 0x51E0
# RVA dans .rdata (voir .rdata : VirtualAddress=0x2000, RawOffset=0x800)
RDATA_RVA = 0x2000
KEY_RVA = RDATA_RVA + 0x00          # 16 octets : 0x72 * 16
SHELLCODE_RVA = RDATA_RVA + 0x30    # données XORées


def rva_to_offset(pe: bytes, rva: int) -> int:
    """Convertit une RVA en offset fichier en parcourant les sections PE."""
    e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    nsec = struct.unpack_from("<H", pe, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", pe, e_lfanew + 20)[0]
    sec_off = e_lfanew + 24 + opt_size
    for i in range(nsec):
        off = sec_off + i * 40
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", pe, off + 8)
        span = max(vsize, rsize)
        if vaddr <= rva < vaddr + span:
            return rptr + (rva - vaddr)
    raise ValueError(f"RVA {rva:#x} introuvable")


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


def decrypt_blob(shellcode: bytes) -> bytes:
    """Décrypte les 0x2e octets à l'offset 0x51ac (xorshift32 + opérations)."""
    seed = struct.unpack_from("<I", shellcode, 0x51A8)[0]
    ct = shellcode[0x51AC:0x51AC + 0x2E]
    s = seed
    out = bytearray()
    for i, c in enumerate(ct):
        s ^= (s << 13) & 0xFFFFFFFF
        s &= 0xFFFFFFFF
        s ^= s >> 17
        s ^= (s << 5) & 0xFFFFFFFF
        s &= 0xFFFFFFFF
        ror3 = ((c >> 3) | ((c & 7) << 5)) & 0xFF
        out.append((((ror3 - i) & 0xFF) ^ (s & 0xFF)) & 0xFF)
    return bytes(out)


def main() -> None:
    pe = EXE.read_bytes()
    rdata_off = rva_to_offset(pe, RDATA_RVA)

    # 1) Dé-XOR du shellcode par la clé de 16 octets répétée.
    key16 = pe[rdata_off:rdata_off + 0x10]
    encrypted = pe[rdata_off + 0x30:rdata_off + 0x30 + SHELLCODE_SIZE]
    shellcode = bytes(encrypted[i] ^ key16[i % 16] for i in range(len(encrypted)))
    print(f"[*] clé XOR externe      : {key16.hex()}")
    print(f"[*] shellcode dé-XORé    : {len(shellcode)} octets")

    # 2) Décryptage du blob interne (xorshift32).
    blob = decrypt_blob(shellcode)
    rc4_key = blob[:13]
    flag_ct = blob[13:]
    print(f"[*] clé RC4 (13 octets)  : {rc4_key!r}")
    print(f"[*] flag chiffré (hex)   : {flag_ct.hex()}")

    # 3) Déchiffrement RC4.
    flag = rc4(rc4_key, flag_ct)
    print(f"[+] FLAG                 : {flag.decode()}")

    # Vérification par recoupement : ré-encryption == chiffré d'origine.
    assert rc4(rc4_key, flag) == flag_ct
    assert flag.startswith(b"shellmates{") and flag.endswith(b"}")


if __name__ == "__main__":
    main()
```

On l'exécute depuis le dossier du challenge :

```bash
cd challenges/Reverse/edge-echo
python3 solve.py
```

La sortie confirme chaque étape de la chaîne :

```text
[*] clé XOR externe      : 72727272727272727272727272727272
[*] shellcode dé-XORé    : 20960 octets
[*] clé RC4 (13 octets)  : b'3dg3_3ch0_k3y'
[*] flag chiffré (hex)   : 722fd668975de4cd80b04fbff2b4e3ddb3de0b4c3560af936fe0ff0f208bfae075
[+] FLAG                 : shellmates{3dg3_3ch03s_p0st_1337}
```

Le script ré-chiffre le flag avec la même clé RC4 et retrouve exactement les 33 octets d'origine. Le texte obtenu est un flag bien formé de 33 caractères, clin d'œil aux requêtes `POST` et au port `1337`.

Le flag est donc :

```text
shellmates{3dg3_3ch03s_p0st_1337}
```
