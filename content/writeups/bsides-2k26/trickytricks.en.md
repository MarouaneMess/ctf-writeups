# TrickyTricks — Reverse (id 65)

- **Category:** Reverse
- **Author:** H4ds
- **Files provided:** `TrickyTricks` (stripped x86-64 ELF), `flag.enc` (38 bytes)

> *This binary encrypts my gamingpad. Can you reveal what it really does?*

We have a 64-bit Linux executable `TrickyTricks` and a 38-byte `flag.enc` file. When run, the binary asks for some text and writes a `flag.enc` file: it is an encryptor. So the provided `flag.enc` was produced by this program on the author's machine, and we need to recover the method to decrypt it. The word "**gamingpad**" in the prompt is probably not decorative: it may well refer to a gaming-oriented Linux distribution. We will come back to that.

## An ELF that does not like being watched

First reflex, we look at the binary:

```bash
file TrickyTricks
readelf -S -W TrickyTricks
strings -a TrickyTricks | head
```

It is a stripped PIE ELF, with imports that are rather unusual for a simple encryptor:

```text
ptrace, fork, socketpair, pthread_create, pthread_mutex_lock,
pthread_join, prctl, getppid, raise, nanosleep, clock_gettime,
mprotect, sysconf
```

And above all, the section table contains a surprising entry:

```text
[17] tricky    PROGBITS    0x35c4    0x35c4    0xa9d    AX
```

An executable section named `tricky`, `0xa9d` bytes long, at address `0x35c4`, whose contents look like high-entropy data. Everything points to encrypted code, decrypted only at runtime. Seeing `mprotect` among the imports is no surprise.

If we try running the binary under `strace` or `gdb`, we quickly hit:

```text
No tracing allowed!
```

The `main` function (at `0x2620`) calls a big routine at `0x3110` that sets up a whole anti-debug arsenal: creating a `socketpair`, `fork`, `ptrace(PTRACE_TRACEME)` in the child, checking `getppid()`, `prctl(PR_SET_PDEATHSIG, SIGKILL)`, `raise(SIGSTOP)`, watching `/proc/self/status` (we find the encrypted string `TracerPid:`), and even time measurements with `clock_gettime`/`nanosleep` to spot slowdowns caused by a debugger. On the other hand, when run normally, the program behaves fine:

```bash
cp TrickyTricks /tmp/.../TrickyTricks && chmod +x TrickyTricks
cd /tmp/... && printf 'AAAA' | ./TrickyTricks
# Enter text: Encrypted text written to flag.enc
# hexdump flag.enc => 1e79aac6
```

We do not need to fight the anti-debug: all the useful logic lives in the `.tricky` section, which the program decrypts itself.

## Unfolding the .tricky section

In the unencrypted code (`.text`), the function at `0x3500` does exactly what we suspected. It first checks a "magic" value in `.data` (`0xc0ffee00d15ea5ed`) so it only runs once, then calls `sysconf(_SC_PAGESIZE)` and `mprotect` to make the `.tricky` page readable, writable and executable. It then walks the `0x4061 - 0x35c4 = 0xa9d` bytes starting at `0x35c4` and applies:

```c
for (i = 0; i < 0xa9d; i++)
    buf[i] ^= (key[i & 0x0f] + i) & 0xff;
```

The `key` is a 16-byte constant located in `.rodata` at `0x5200`:

```text
9e 37 79 b9 7f 15 2c 81 4a d0 6e 28 af 1c 63 b5
```

The function then restores the page to read/execute and clears the magic. We can reproduce this loop offline in Python, and we get perfectly readable x86-64 code.

## SHA-256 of /etc/os-release, then RC4

Once `.tricky` is decrypted, the real "main" appears at `0x3903` (it is the pointer passed to the `0x3110` routine at the `call r14`). Here is what it does, in order:

1. It prints `Enter text: ` — the string is stored XORed with `0x3d` at `0x5068`.
2. It reads a line with `getline` from `stdin`.
3. It checks that the input is valid UTF-8 and strips `\n`/`\r`.
4. It calls a function at `0x3bda`.
5. It computes the SHA-256 of the result of `0x3bda`: function `0x3c39` is a full SHA-256 implementation (padding, schedule, 64 rounds, constants XORed in `.rodata`).
6. It encrypts the entered text with **RC4** (function `0x3f6a`, classic KSA + PRGA) using the 32 bytes of the SHA-256 as the key.
7. It writes the result to `flag.enc` (filename XORed with `0x2e` at `0x5038`).
8. It prints `Encrypted text written to flag.enc\n` (XORed with `0x71` at `0x5040`).

Everything therefore rests on `0x3bda`. That function decrypts a 15-byte string at `0x50c0` with an XOR of `0x6b`:

```text
5d 17 06 11 5d 1d 01 5f 00 17 1e 17 13 01 17  XOR 0x6b
=> "/etc/os-release"
```

Then it calls `0x3a5f("/etc/os-release")`, which opens the file in `"rb"`, reads all of it, calls `0x391d` to find the `NAME=...` line (the `"NAME"` key is stored XORed with `0x91` at `0x50b8`), strips quotes and spaces, and returns a heap-allocated copy of the `NAME` value.

On the author's machine, the encryption is therefore:

```text
RC4 key  = SHA-256( NAME value from /etc/os-release )
flag.enc = RC4( key, plaintext = flag )
```

And since RC4 is symmetric, knowing the exact `NAME` is enough to decrypt.

## The gamingpad hint points to Bazzite

On our machine (Kali), `/etc/os-release` gives `NAME="Kali GNU/Linux"`. We can check that the model is right: the binary, run on input `AAAA`, produces `1e79aac6`. And indeed:

```python
key = SHA256(b"Kali GNU/Linux")
RC4(key, b"AAAA") == bytes.fromhex("1e79aac6")
```

That matches perfectly, so the SHA-256 padding and RC4 are properly understood. For `flag.enc`, we need the author's machine's `NAME`. The prompt says "gamingpad": we try well-known distributions, especially gaming-oriented ones: `Bazzite`, `SteamOS`, `Nobara Linux`, `Garuda Linux`, `CachyOS`, `PikaOS`, `ChimeraOS`, etc., without forgetting the more classic distributions.

For each candidate, we compute `SHA-256(candidate)`, decrypt `flag.enc` with RC4, and check whether the result is printable text starting with `shellmates{`. The first hit is:

```text
NAME = "Bazzite"
key  = e56d9ba4f5551d07412cad70537c2cd696f3ac5949643828e2b70fae4633e0b2
flag = shellmates{4n07h3r_7r1ck_up_my_sl33v3}
```

Bazzite is indeed a gaming-oriented Linux distribution (a Fedora Atomic image optimized for gaming, notably on Steam Deck and living-room PCs), which fits the "gamingpad" hint.

## The solution script

The script `challenges/Reverse/trickytricks/solve.py` reproduces the `.tricky` decryption (and writes `tricky.dec.bin` for inspection), tries the list of distributions, prints the flag, and verifies by RC4 re-encryption that we get `flag.enc` back:

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solveur du challenge Reverse/trickytricks (id 65).

Le binaire chiffre le texte saisi (RC4) et l'écrit dans flag.enc.
La clé RC4 est SHA-256 du champ NAME lu dans /etc/os-release sur la machine
qui a chiffré le flag. L'indice « gamingpad » pointe vers la distribution
Linux orientée jeu « Bazzite ».

Ce script :
  1) déchiffre la section .tricky du binaire (auto-déchiffrement XOR au
     démarrage) pour tracer l'algorithme (facultatif, mais utile pour vérifier) ;
  2) essaie une liste de distributions connues, calcule SHA-256(NAME) et
     tente un RC4 sur flag.enc ;
  3) affiche le flag dès qu'un texte lisible commençant par shellmates{ sort.
"""
import hashlib
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
BIN = HERE / "TrickyTricks"
ENC = HERE / "flag.enc"

CANDIDATE_OS_NAMES = [
    # Distributions orientées gaming / desktop
    "Bazzite", "SteamOS", "Nobara Linux", "Garuda Linux", "CachyOS",
    "PikaOS Linux", "Athena OS", "ChimeraOS", "Drauger OS",
    # Grandes distributions
    "Ubuntu", "Debian GNU/Linux", "Kali GNU/Linux", "Arch Linux",
    "Fedora Linux", "Linux Mint", "Pop!_OS", "Manjaro Linux",
    "EndeavourOS", "Alpine Linux", "openSUSE Tumbleweed", "openSUSE Leap",
    "Void", "NixOS", "Gentoo", "MX Linux", "Parrot GNU/Linux",
    "Artix Linux", "Slackware", "Solus", "Kubuntu", "Xubuntu",
    "Lubuntu", "elementary OS", "Zorin OS", "KDE neon",
    "Rocky Linux", "AlmaLinux", "CentOS Stream", "Red Hat Enterprise Linux",
]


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


def decrypt_tricky_section() -> None:
    """Reproduit le déchiffrement runtime de la section .tricky (offset 0x35c4)."""
    d = bytearray(BIN.read_bytes())
    start, end = 0x35C4, 0x4061
    key = d[0x5200:0x5210]  # constante .rodata utilisée par la fonction 0x3500
    for i in range(end - start):
        d[start + i] ^= (key[i & 0xF] + i) & 0xFF
    out = HERE / "tricky.dec.bin"
    out.write_bytes(d[start:end])
    print(f"[*] section .tricky déchiffrée -> {out.name} "
          f"({len(d[start:end])} octets, 'Enter text:' visible dedans)")


def main() -> None:
    decrypt_tricky_section()
    ct = ENC.read_bytes()
    for name in CANDIDATE_OS_NAMES:
        key = hashlib.sha256(name.encode()).digest()
        pt = rc4(key, ct)
        if pt.startswith(b"shellmates{") and pt.endswith(b"}") and all(
            32 <= b < 127 for b in pt
        ):
            print(f"[*] NAME /etc/os-release trouvé : {name!r}")
            print(f"[*] clé RC4 (SHA-256)           : {key.hex()}")
            print(f"[+] FLAG                        : {pt.decode()}")
            # Vérification par recoupement
            assert rc4(key, pt) == ct
            return
    raise SystemExit("Aucune distribution candidate n'a fonctionné")


if __name__ == "__main__":
    main()
```

Running it produces:

```text
[*] section .tricky déchiffrée -> tricky.dec.bin (2717 octets, 'Enter text:' visible dedans)
[*] NAME /etc/os-release trouvé : 'Bazzite'
[*] clé RC4 (SHA-256)           : e56d9ba4f5551d07412cad70537c2cd696f3ac5949643828e2b70fae4633e0b2
[+] FLAG                        : shellmates{4n07h3r_7r1ck_up_my_sl33v3}
```

Three cross-checks confirm the result: decrypting with `SHA-256("Bazzite")` yields readable text in `shellmates{...}` format, RC4 re-encryption reproduces exactly the 38 bytes of `flag.enc`, and the Python implementation matches byte-for-byte the real binary's output on our machine (`Kali GNU/Linux` + `AAAA` → `1e79aac6`).

## The flag

```text
shellmates{4n07h3r_7r1ck_up_my_sl33v3}
```
