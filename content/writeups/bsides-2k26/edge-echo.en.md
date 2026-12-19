# Edge_echo — Reverse (500 pts)

- **ID:** 63
- **Category:** Reverse
- **Author:** H4ds
- **Provided file:** `edge_echo.exe` (PE32+ Windows x86-64)
- **Flag:** `shellmates{3dg3_3ch03s_p0st_1337}`

We are handed a 64-bit Windows executable, `edge_echo.exe`, with no symbols, along with this line: "A strange module has started speaking through Microsoft Edge. Find out what it says." A binary that mentions Edge is often either an injector or a module that talks to the network or to other processes. So we start by looking at its surface — sections, imports, strings — before diving into its logic.

## A PE that talks about Edge

```bash
file edge_echo.exe
objdump -h edge_echo.exe
objdump -p edge_echo.exe | grep -A40 'DLL Name'
strings -a -n 4 edge_echo.exe | grep -iE 'edge|flag|shell|http|pipe|dll|str'
```

The result is a PE32+ x86-64 binary importing only `KERNEL32.dll`, but with very telling functions:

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

That is the classic recipe for remote code injection, and the string `msedge.exe` indeed sits in `.rdata`. That section is surprisingly large (`0x5230` bytes) and holds a lot of data that looks like noisy code or strings when fed to `strings`. There is clearly a layer of obfuscation or decryption to get through.

## Decrypting the embedded module

The logical entry point is around `0x140001020` (the image base is `0x140000000`). Disassembling that area:

```bash
objdump -d -M intel edge_echo.exe --start-address=0x140001020 --stop-address=0x1400012a0
```

We immediately hit an XOR decryption loop:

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

The binary allocates `0x51e0` bytes and decrypts the same amount starting at `0x140002030` by XORing it with the 16 bytes repeated at `0x140002000`. The PE headers give us the XOR key `72 72 72 72 72 72 72 72 72 72 72 72 72 72 72 72`, i.e. the string `"rrrrrrrrrrrrrrrr"`, and the encrypted data starts at `.rdata + 0x30`.

Once extracted and decrypted in Python, the blob is valid x86-64 code dotted with very useful strings:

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

## Injecting into msedge.exe at offset 0x254

The rest of the function walks the process list with `CreateToolhelp32Snapshot`, `Process32First` and `Process32Next`, looks for `msedge.exe`, opens the process, allocates memory with `VirtualAllocEx`, copies the shellcode in with `WriteProcessMemory`, flips the page to executable with `VirtualProtectEx`, then calls `CreateRemoteThread(hProcess, NULL, 0, startAddress, NULL, 0, NULL)`.

The detail that changes everything is the start address passed to that remote thread: it is not the base of the allocated buffer, but `base + 0x254`.

```asm
lea r9, [rdx+0x254]      ; rdx = base allouée, r9 = adresse de départ
...
call CreateRemoteThread
```

The real shellcode therefore starts at offset `0x254` of the decrypted blob; the beginning holds helpers such as API resolution and copy routines.

## Inside the shellcode: CRC32C-resolved APIs

The shellcode is position-independent and uses no import table. It resolves its functions by hand: one routine walks the loaded module list through the PEB (`gs:[0x30]` → TEB → PEB → `Ldr` → `InMemoryOrderModuleList`), computes a CRC32C (reflected polynomial `0x82f63b78`) over module and export names, and compares the result against hardcoded hashes. One of the export hashes used is `0xbc553b82`, which matches the string `GetProcAddress` exactly (CRC32C without the final XOR), confirming the scheme.

The shellcode then fetches `GetProcAddress`, loads `ws2_32.dll` via `LoadLibraryA`, and resolves the network APIs (`WSAStartup`, `socket`, `connect`, `sendto`, `send`, `WSASend`) as well as the thread and memory helpers (`VirtualAlloc`, `VirtualProtect`, `FlushInstructionCache`, `CreateToolhelp32Snapshot`, `OpenThread`, `SuspendThread`, `GetThreadContext`, `SetThreadContext`, etc.).

## Network hooks and the two POST messages

Inside Edge, the module hooks the network send functions (`send` and `WSASend`). The hook callbacks check whether the buffer starts with `POST`; if so, they transform the buffer, send a copy over UDP to `127.0.0.1:1337`, and hand control back to the original function.

More importantly, the module prepares and sends two special messages to `127.0.0.1:31337` over UDP, using `socket(AF_INET, SOCK_DGRAM, 0)` (on Windows, `SOCK_DGRAM = 2`):

```text
POST rc4_key:3dg3_3ch0_k3y\n
POST rc4_flag:<66 caractères hexadécimaux>\n
```

Both prefixes appear in clear at addresses `0x5118` (`POST rc4_key:`) and `0x5108` (`POST rc4_flag:`) in the decrypted shellcode. The 66 hex characters encode 33 bytes, which is the encrypted flag.

## The 46-byte xorshift32 blob

Before building those messages, the shellcode decrypts a small internal blob of `0x2e` (46) bytes. The xorshift32 seed is the dword at offset `0x51a8` of the shellcode, and the encrypted data occupies `0x2e` bytes starting at `0x51ac`. The decryption combines a standard xorshift32 step with a per-byte transformation: rotate right by 3 bits, subtract the index, then XOR with the low byte of the state. The exact pseudocode reconstructed from the disassembly is:

```python
s = seed
for i, c in enumerate(ct):
    s ^= (s << 13) & 0xffffffff
    s ^= s >> 17
    s ^= (s << 5) & 0xffffffff
    ror3 = ((c >> 3) | ((c & 7) << 5)) & 0xff
    out[i] = ((ror3 - i) & 0xff) ^ (s & 0xff)
```

This yields 46 plaintext bytes: the first 13 form the RC4 key `3dg3_3ch0_k3y`, and the following 33 are the RC4-encrypted flag that the shellcode hex-encodes into the `POST rc4_flag:` message:

```text
3dg3_3ch0_k3y  +  72 2f d6 68 97 5d e4 cd 80 b0 4f bf f2 b4 e3 dd
                  b3 de 0b 4c 35 60 af 93 6f e0 ff 0f 20 8b fa e0 75
```

## RC4 decryption and the complete script

All that is left is to invert RC4: it is symmetric, so decrypting the 33 bytes with the key `3dg3_3ch0_k3y` gives back the flag. The script `solve.py` runs the entire chain statically from the PE — RVA-to-file-offset translation through the sections, un-XOR, internal blob decryption, then RC4 — and checks the result by re-encrypting the flag.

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

We run it from the challenge directory:

```bash
cd challenges/Reverse/edge-echo
python3 solve.py
```

The output confirms each step of the chain:

```text
[*] clé XOR externe      : 72727272727272727272727272727272
[*] shellcode dé-XORé    : 20960 octets
[*] clé RC4 (13 octets)  : b'3dg3_3ch0_k3y'
[*] flag chiffré (hex)   : 722fd668975de4cd80b04fbff2b4e3ddb3de0b4c3560af936fe0ff0f208bfae075
[+] FLAG                 : shellmates{3dg3_3ch03s_p0st_1337}
```

The script re-encrypts the flag with the same RC4 key and recovers the exact original 33 bytes. The resulting text is a well-formed 33-character flag, a nod to the `POST` requests and port `1337`.

The flag is therefore:

```text
shellmates{3dg3_3ch03s_p0st_1337}
```
