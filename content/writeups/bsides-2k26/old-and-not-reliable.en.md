# Old and Not Reliable — Reverse (id 107)

> Our image-parsing service runs on ancient in-house code. Last night it
> crashed, and we don't think it was an accident -- the legacy parser finally
> caught up with us, and someone seems to be abusing it. Our old reliable code
> isn't reliable any more. Trace the crash and figure out what that image was
> really doing.
>
> **Author:** BSides Algiers

We're given `old-not-reliable.tar.xz` (about 20 MB), containing the filesystem of a Linux container. The interesting pieces are:

- `/opt/imgsvc/bin/thumbnail-worker`: a legacy image parser, stripped ELF;
- `/opt/imgsvc/share/README.libarray`, with the following note:
  ```
  libarray v2 -- in-house ARIM decoder.
  NOTE(2023): comment (CMT) chunks are assumed short; do not send >64B notes.
  TODO: migrate off the legacy stack path, add canary + bounds check. (never done)
  ```
- `/var/spool/thumbnail-worker/incoming/incident.arim`: the image that crashed the service;
- `/var/lib/thumbnail-worker/state.json`: `last_status: SIGSEGV`;
- `/var/crash/thumbnail-worker.core`: the crash core dump;
- `/var/log/thumbnail-worker.log` and a few system files.

The flag isn't written anywhere in clear text on the filesystem. We first need to understand the crash, then what the malicious image was actually trying to run.

## What the crash tells us

We extract the archive and look at the log, the README and the file types:

```bash
tar -xJf old-not-reliable.tar.xz -C extracted/
cd extracted
cat var/log/thumbnail-worker.log
cat opt/imgsvc/share/README.libarray
file opt/imgsvc/bin/thumbnail-worker var/crash/thumbnail-worker.core
```

The log retraces the processing of the image:

```text
[libarray] chunk 0 PAL  len=96
[libarray] palette: 32 entries
[libarray] chunk 1 PIX  len=24416
[libarray] pixels: 80x64, 24416 bytes, digest 6af3033c
[libarray] chunk 2 CMT  len=288
[libarray] comment: legacy export note
worker crashed (SIGSEGV), core dumped to /var/crash
```

A `CMT` comment of 288 bytes, while the README explicitly warns not to exceed 64 bytes. That's the entry point of the exploit.

## The ARIM format and its XOR stream

![Ghidra — ARIM chunk decoding routine](img/bsides/ghidra-old-not-reliable.png)

*Ghidra capture: the chunk decoding function at `0x4012ed`, where the `CMT` overflow begins.*

The `thumbnail-worker` binary is small (14 KB). We disassemble it to study the parsing logic:

```bash
objdump -d -M intel opt/imgsvc/bin/thumbnail-worker > worker.dis
```

The decoding routine sits at `0x4012ed`. The ARIM header is laid out as follows:

- magic `ARIM` on 4 bytes;
- version `uint16 = 2`;
- width `uint16` (80) and height `uint16` (64);
- chunk count `uint8` (3);
- a seed `uint8`, here `0x7a` at offset `0x0b`.

Chunks start at offset `0x0c`. Each one consists of a 4-byte ASCII type, a little-endian `uint32` length, then the data. The data is XORed with a stream that depends on the chunk index `i`:

```c
uint8_t k = ((i << 5) - i) ^ header[0x0b];   // i.e. 31*i ^ seed
for (j = 0; j < len; j++) {
    data[j] ^= k;
    k = k * 13 + 0x5b;                        // modulo 256
}
```

In Python this becomes:

```python
k = ((31 * i) & 0xff) ^ seed
for j in range(len(payload)):
    payload[j] ^= k
    k = (k * 13 + 0x5b) & 0xff
```

Once `incident.arim` is decrypted, the actual content of the three chunks is quite telling:

| Chunk | Size | Actual content |
|-------|------|----------------|
| 0 `PAL ` | 96 | palette of 32 entries `00 01 02 ... 1f` (harmless) |
| 1 `PIX ` | 24416 | **x86-64 code**, not pixels! |
| 2 `CMT ` | 288 | `legacy export note\0` + padding + **ROP chain** |

## The CMT overflow and the ROP chain that fails

In `decode()` (`0x4012ed`), when the type is `CMT `, the binary does:

```
lea    rbp, [rsp+0x20]        ; local buffer
mov    rdx, rbx               ; rbx = chunk length (288)
mov    rsi, [rsp+0x10]        ; pointer to decrypted data
mov    rdi, rbp
call   memcpy
```

The local buffer is at most 72 bytes before overwriting the saved registers (`rbx`, `rbp`, `r12`, `r13`, `r14`, `r15`), and the return address sits at offset `0x78` (120) from the start of the buffer. With a length of 288 bytes and no canary or bounds check, the return address can be overwritten. Reading the qwords starting at offset `0x78` of the `CMT` payload reveals a ROP chain:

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

The chain first requests `mmap(0x13370000, 0x2000, PROT_READ|PROT_WRITE|PROT_EXEC (7), MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED (0x32), -1, 0)` to create an executable region at a fixed address. It then calls `memcpy(0x13370000, 0x434080, 0x400)` to copy 1024 bytes from `0x434080`, and jumps to `0x13370000`.

Except `0x434080` is the global file read buffer (`0x404080`) plus `0x30000`. But `incident.arim` is only `0x6104` bytes; the rest of the buffer is zero. The ROP chain therefore copies 1024 zero bytes and jumps into them. The CPU executes `00 00` (`add [rax], al`) across the page, runs past the end of the mapped region (`0x13370000 + 0x2000`) and triggers SIGSEGV.

The core dump confirms it:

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

At `$rsp` we find the rest of the ROP chain (`0x4011b6, 0x13370000, 0x4011b8, 0x434080, ...`). The exploit failed because of the wrong copy offset, but it reveals the attacker's intent: run a hidden payload.

## The PIX chunk hides an ARIM-LDR loader

The decrypted `PIX ` chunk begins with a perfectly normal function prologue (`55 48 89 e5 41 55 41 54 53 ...`) and contains the strings `ARIM-LDR` as well as AES-NI instructions (`aeskeygenassist`, `aesenc`, `aesenclast`). This is clearly not pixel data: it's a **loader** meant to decrypt and execute a second stage.

Its logic, with code at offset 0 of the chunk, is as follows:

1. it loads a 16-byte AES-128 key at offset `0x3e0`: `aa00bb11cc22dd33ee44ff5566778899`;
2. it reads a 24-bit length at offsets `0x400`–`0x402`: `0x5b5c`, i.e. 23388 bytes;
3. it builds a 16-byte counter block: `"ARIM-LDR"` (8 bytes at offset `0x3f0`) followed by a big-endian 64-bit counter (0, 1, 2…);
4. it encrypts this block with AES-128-ECB to produce the keystream, then XORs it with the data starting at offset `0x404` for `0x5b5c` bytes;
5. it writes the decrypted result into a `memfd_create("arim", 0)`, then calls:
   ```
   execveat(fd, "", ["arim", NULL], [NULL], AT_EMPTY_PATH)
   ```
   In other words, it runs the second stage directly from memory without ever writing it to disk.

We can reproduce this decryption in Python:

```python
key = pix[0x3e0:0x3f0]
length = pix[0x400] | (pix[0x401] << 8) | (pix[0x402] << 16)
enc = pix[0x404:0x404+length]
# AES-CTR with "ARIM-LDR" + big-endian counter blocks
```

This yields a 23388-byte ELF, `stage2_packed`. It is packed with **UPX**:

```bash
upx -d -q -f stage2_packed
file stage2_packed
# ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped
```

## Stage 2: the libarray vault

After unpacking UPX, the binary contains the following strings:

```
libarray vault // password:
wrong password
access granted // artifact written to %s
unp4ck_th3_c0r3
ARV1-IV!
/tmp/.arv_
.jpg
```

Its `main` function (`0x1260`) works like this:

1. it prompts for a password (up to 128 bytes), strips `\n`/`\r`, requires a length of 15 and compares it to `unp4ck_th3_c0r3`;
2. it copies that password (15 characters plus the trailing NUL) into a 16-byte AES-128 key;
3. it allocates `0x3ca4` bytes (15524) and copies an encrypted blob from `.rodata` at offset `0x20c0`;
4. it decrypts it with a homemade AES-128-CTR: key `b"unp4ck_th3_c0r3\x00"`, counter block `"ARV1-IV!"` followed by a big-endian 64-bit counter starting at 0;
5. it generates 8 random bytes via `getrandom`, converts them to 16 hex characters, builds the path `/tmp/.arv_<16 hex>.jpg`, creates the file and writes the 15524 decrypted bytes.

Applying these parameters to the blob yields a **JPEG** of 480×371 pixels. The `solve.py` script automates the entire chain: archive extraction, ARIM decoding, loader decryption, UPX unpacking, and JPEG decryption.

## The meme and the flag

The decrypted image is a black-and-white meme with a red caption at the top:

```
SHELLMATES{M3MFD_3X3C_TH3_L4ST_F4ULT_N3V3R_R4N}
```

and at the bottom the words "YOU COOKED". The text is a nod to `memfd` + `exec` (the loader uses `memfd_create` and `execveat`) and to the crash ("the last fault never ran").

The CTF's standard flag format is lowercase `shellmates{...}`, as in the other challenges; the all-caps rendering comes from the meme style. The exact flag is therefore:

```text
shellmates{m3mfd_3x3c_th3_l4st_f4ult_n3v3r_r4n}
```

## The full script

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

## What was really hidden in the image

`incident.arim` was not an image at all: it was an exploit file for the `libarray` parser. The 288-byte `CMT` chunk exploited a stack overflow to install a ROP chain (`mmap` of an RWX page at `0x13370000`, copy of a second stage, then jump), and the `PIX` chunk contained an encrypted `ARIM-LDR` loader that, once executed, decrypted an ELF in AES-CTR and ran it via `memfd_create` + `execveat`. That ELF posed as a vault asking for the password `unp4ck_th3_c0r3`, then wrote a JPEG containing the flag to `/tmp/.arv_<random>.jpg`. The exploit crashed before reaching the loader because of the wrong copy offset, but the core dump and the `PIX` chunk were enough to reconstruct the whole chain and recover the flag.
