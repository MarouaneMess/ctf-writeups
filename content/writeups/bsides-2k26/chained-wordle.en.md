# Chained Wordle — Reverse (id 62)

> Our word game arrived chained.
>
> **Author:** H4ds

We are given a single stripped x86-64 ELF binary: `chained_wordle` (31 KB). When run, it asks for three pieces of a password (7, 4, then 7 characters) and prints:

```
Chained Wordle
Three parts. One guess per part. A wrong guess ends the game.
Part 1 (7 characters):
```

The flag has the format `shellmates{part1_part2_part3}`; the goal is to recover the three parts.

## A stripped binary with unusual sections

A quick look at the file type and sections shows this is not an ordinary binary:

```bash
file chained_wordle
# ELF 64-bit LSB executable, x86-64, dynamically linked, stripped

readelf -S chained_wordle | tail -25
```

Notice the unusual sections:

```
[17] .chk1   PROGBITS  0000000000403000 ... size 0x2cf
[18] .chk2   PROGBITS  0000000000404000 ... size 0x0d5
[19] .chk3   PROGBITS  0000000000405000 ... size 0x0d5
[20] .fin    PROGBITS  0000000000406000 ... size 0x0d5
```

The strings in the binary tell the same story:

```
Part %u (%u characters):
Correct.
shellmates{%s_%s_%s}
Final check failed.
All three parts correct!
abcdefghijklmnopqrstuvwxyz0123456789
mprotect
```

The entry point calls `main` at `0x401000`. That "main" is really a small decoder: it decrypts `.chk1` in memory, makes it executable with `mprotect` and jumps into it. Each decrypted `.chk*` section does the same for the next one: this is a chain of four encrypted mini-programs.

![Ghidra — main() of the Chained Wordle binary](img/bsides/ghidra-chained-wordle.png)

*Ghidra screenshot: `main()` at `0x401000` calls the xorshift decryption routine with the seed `0xb10c5eed`.*

## Decrypting the xorshift blob

Disassembling the decryption routine at `0x400cd0` reveals what happens to each byte:

- a `xorshift32` generator is initialized with a 32-bit seed;
- for each byte at index `i`, it does `ror al, 3`, subtracts `i`, then XORs with the current byte of the xorshift32 stream.

In pseudocode:

```python
def decrypt_chunk(data, off, size, seed):
    out = bytearray()
    for i in range(size):
        seed ^= (seed << 13) & 0xffffffff
        seed ^= seed >> 17
        seed ^= (seed << 5) & 0xffffffff
        seed &= 0xffffffff
        al = data[off + i]
        al = ((al >> 3) | (al << 5)) & 0xff
        out.append((((al - i) & 0xffffffff) ^ seed) & 0xff)
    return bytes(out)
```

Looking at `main` (`0x401000`), we see the call for the first chunk:

```
rdi = 0x403000   ; start of .chk1
rsi = 0x4032cf   ; end
edx = 0xb10c5eed ; seed
```

So the initial seed is fixed: `0xb10c5eed`. Once `.chk1` is decrypted, it starts with `f3 0f 1e fa` (`endbr64`), confirming that the decryption is correct.

## Three stages and a final hash

### Stage 1 — `.chk1` (part 1)

We decrypt `.chk1` and inspect it. At address `0x403051` (offset `0x51` in the chunk), it calls an input routine with:

```
edi = 0            ; part index (part 1)
rsi = 0x403220     ; description structure
rdx = buffer
```

The structure at `0x403220` contains:

```
"CHNK" 07 1f4b97280c7044ccdffaec71835649b8 ...
        ^^ length 7
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ target MD5 (16 bytes)
```

The code computes the MD5 of the user input and compares it with those 16 bytes. The input buffer is also validated with `strspn` against the alphabet `abcdefghijklmnopqrstuvwxyz0123456789`: part 1 is therefore 7 characters from `[a-z0-9]`.

On success, the string is copied into a global (`0x407320`), and the program decrypts `.chk2`. Neat detail: the xorshift seed used for `.chk2` is not fixed, it is the **first 32-bit word of the MD5 of part 1** (loaded from the digest computed on the stack, `mov edx, [rsp+0xf0]`).

### Stage 2 — `.chk2` (part 2)

Same principle. At `0x4040c0` we find the structure:

```
"CHNK" 04 c509fdd0714e635f19595cb161253ef5
```

- length 4;
- target MD5 `c509fdd0714e635f19595cb161253ef5`;
- next seed = `0xd0fd09c5` (the first 4 bytes of the MD5, read little-endian).

### Stage 3 — `.chk3` (part 3)

Structure at `0x4050c0`:

```
"CHNK" 07 b3a063282589a7de75af7c9ed3c51adc
```

- length 7;
- target MD5 `b3a063282589a7de75af7c9ed3c51adc`;
- final seed = `0x2863a0b3`.

### Final stage — `.fin`

The last chunk rebuilds the string `shellmates{%s_%s_%s}` from the three answers stored at `0x407320`, `0x40732d` and `0x40733a`, then checks the MD5 of the complete flag against:

```
b79ad3aee5fef5aa02e28dfefff2fee6
```

If the hash matches, it prints `All three parts correct!` followed by the flag.

## Cracking the three MD5 hashes

### Part 2: brute force (36⁴)

Part 2 is only 4 characters over the alphabet `[a-z0-9]`, i.e. `36^4 = 1,679,616` combinations. A simple Python script gets through that in about a second:

```python
for tup in itertools.product(alpha, repeat=4):
    s = ''.join(tup)
    if hashlib.md5(s.encode()).hexdigest() == 'c509fdd0714e635f19595cb161253ef5':
        print(s)
```

Result: **`th3n`** ("then" in leet).

### Parts 1 and 3: words + leet

`36^7 ≈ 7.8 × 10¹⁰` combinations, too many for a naive Python brute force. The challenge text says "word game" and part 2 is an English word in leetspeak (`th3n`). So we generate leet variants of all 7-letter words from the local wordlists (`rockyou.txt`, `/usr/share/dict/*`) using the usual substitutions:

```
a->4  e->3  i->1  o->0  s->5  t->7  l->1  g->9  b->8  z->2  r->2
```

This recovers:

- part 1: **`3x3cut3`** ("execute");
- part 3: **`d3crypt`** ("decrypt").

The cracking script is `crack_wordle_hashes.py` in the challenge folder. The `solve.py` script below goes further: it decrypts all four chunks automatically, reads the target hashes, checks the three answers and replays the binary.

## Checking against the real binary

We can run the real binary with the three answers:

```bash
printf '3x3cut3\nth3n\nd3crypt\n' | ./chained_wordle
```

Output:

```
Chained Wordle
Three parts. One guess per part. A wrong guess ends the game.
Part 1 (7 characters): Correct.
Part 2 (4 characters): Correct.
Part 3 (7 characters): Correct.

All three parts correct!
shellmates{3x3cut3_th3n_d3crypt}
```

The intermediate hashes and the final hash confirm the result:

- `md5("3x3cut3") = 1f4b97280c7044ccdffaec71835649b8` ✔
- `md5("th3n")    = c509fdd0714e635f19595cb161253ef5` ✔
- `md5("d3crypt") = b3a063282589a7de75af7c9ed3c51adc` ✔
- `md5("shellmates{3x3cut3_th3n_d3crypt}") = b79ad3aee5fef5aa02e28dfefff2fee6` ✔ (hash stored in `.fin`)

## The complete script

The solver `challenges/Reverse/chained-wordle/solve.py` covers the whole chain: decrypting the four sections, reading the `CHNK` structures, validating the three answers against the hashes, checking the final MD5 and running the original binary in a temporary directory.

```python
#!/usr/bin/env python3
"""Solve Chained Wordle (BSides Algiers 2k26, Reverse, id 62).

Le binaire est un ELF strippé contenant quatre sections chiffrées :
  .chk1 (partie 1), .chk2 (partie 2), .chk3 (partie 3) et .fin.
Chaque étage est déchiffré à la volée avec un xorshift32 dont la graine est
les 4 premiers octets du MD5 de la réponse précédente, puis exécuté.

La partie 1 utilise la graine fixe 0xb10c5eed (visible dans main à 0x401006).
On retrouve ensuite la chaîne MD5 -> graine suivante en lisant les structures
"CHNK" déchiffrées.

Usage: python3 solve.py
"""
import hashlib
import struct
from pathlib import Path

BASE = Path(__file__).resolve().parent
BINARY = BASE / "chained_wordle"
ALPHABET = b"abcdefghijklmnopqrstuvwxyz0123456789"


def decrypt_chunk(data: bytes, off: int, size: int, seed: int) -> bytes:
    """Reproduit 0x400cd0 : xorshift32 + ror(al,3) - i ^ k."""
    out = bytearray()
    for i in range(size):
        seed ^= (seed << 13) & 0xFFFFFFFF
        seed ^= seed >> 17
        seed ^= (seed << 5) & 0xFFFFFFFF
        seed &= 0xFFFFFFFF
        al = data[off + i]
        al = ((al >> 3) | (al << 5)) & 0xFF  # ror al, 3
        out.append((((al - i) & 0xFFFFFFFF) ^ seed) & 0xFF)
    return bytes(out)


def read_struct(buf: bytes, off: int):
    """Lit un 'CHNK' + longueur (1 octet) + MD5 cible (16 octets)."""
    assert buf[off:off + 4] == b"CHNK", buf[off:off + 4]
    ln = buf[off + 4]
    digest = buf[off + 5:off + 21]
    return ln, digest


def main():
    data = BINARY.read_bytes()

    # --- Étage 1 : .chk1 avec la graine fixe 0xb10c5eed -------------------
    chk1 = decrypt_chunk(data, 0x3000, 0x2CF, 0xB10C5EED)
    assert chk1[:4] == b"\xf3\x0f\x1e\xfa"  # endbr64

    len1, digest1 = read_struct(chk1, 0x220)     # 0x403220
    seed2 = struct.unpack("<I", digest1[:4])[0]
    print(f"[1] longueur={len1}  md5={digest1.hex()}  seed2={seed2:#x}")

    # --- Étage 2 : .chk2, graine = premiers 4 octets de digest1 -----------
    chk2 = decrypt_chunk(data, 0x4000, 0xD5, seed2)
    assert chk2[:4] == b"\xf3\x0f\x1e\xfa"
    len2, digest2 = read_struct(chk2, 0xC0)      # 0x4040c0
    seed3 = struct.unpack("<I", digest2[:4])[0]
    print(f"[2] longueur={len2}  md5={digest2.hex()}  seed3={seed3:#x}")

    # --- Étage 3 : .chk3 ---------------------------------------------------
    chk3 = decrypt_chunk(data, 0x5000, 0xD5, seed3)
    assert chk3[:4] == b"\xf3\x0f\x1e\xfa"
    len3, digest3 = read_struct(chk3, 0xC0)      # 0x4050c0
    seed4 = struct.unpack("<I", digest3[:4])[0]
    print(f"[3] longueur={len3}  md5={digest3.hex()}  seed4={seed4:#x}")

    # --- Étage final : .fin, vérifie le MD5 de shellmates{p1_p2_p3} --------
    fin = decrypt_chunk(data, 0x6000, 0xD5, seed4)
    assert fin[:4] == b"\xf3\x0f\x1e\xfa"
    final_digest = fin[0xC5:0xD5]                # 0x4060c5
    print(f"[4] md5 final={final_digest.hex()}")

    # --- Réponses trouvées par cassage MD5 --------------------------------
    # p2 : brute-force complet de l'alphabet (36^4 ~ 1.7M) en ~1 seconde.
    # p1/p3 : mots anglais + substitutions leet (a->4,e->3,i->1,o->0,...),
    #          sur les wordlists (rockyou, /usr/share/dict).
    parts = ["3x3cut3", "th3n", "d3crypt"]
    print("[*] réponses :", parts)

    # Vérifications par recoupement avec les hashs du binaire
    for p, target, ln in zip(parts, (digest1, digest2, digest3), (len1, len2, len3)):
        h = hashlib.md5(p.encode()).digest()
        assert len(p) == ln, (p, len(p), ln)
        assert h == target, (p, h.hex(), target.hex())
        assert all(c in ALPHABET for c in p.encode())

    flag = "shellmates{%s}" % "_".join(parts)
    assert hashlib.md5(flag.encode()).digest() == final_digest

    # Vérification finale en exécutant le vrai binaire en mode non-tty
    # (copie temporaire car le fichier fourni n'a pas le bit +x)
    import os
    import shutil
    import subprocess
    import tempfile
    tmpdir = tempfile.mkdtemp(prefix="wordle_")
    exe = os.path.join(tmpdir, "chained_wordle")
    shutil.copyfile(BINARY, exe)
    os.chmod(exe, 0o755)
    res = subprocess.run(
        [exe], input=("\n".join(parts) + "\n").encode(),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10,
    )
    out = res.stdout.decode(errors="replace")
    assert flag in out, out
    print("[+] sortie du binaire :")
    print(out)
    print("[+] FLAG =", flag)


if __name__ == "__main__":
    main()
```

## The flag

```text
shellmates{3x3cut3_th3n_d3crypt}
```
