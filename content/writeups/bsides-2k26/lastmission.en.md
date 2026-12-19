# LastMission — Writeup

- **Challenge:** LastMission (`id: 82`)
- **Category:** warmup (reverse)
- **Points:** 250
- **Author:** t4k1
- **Provided file:** `LastMission-x86_64.AppImage`
- **Flag:** `shellmates{th3_l4st_fr4m3_n3v3r_l13s}`

The description sets the scene:

> One last job, Rockey. The crew made the ferry.
> Find the flag in the dockside photo.
>
> On an x86-64 Linux desktop, make the AppImage executable and launch it.
> For the bench copy, run it with `--appimage-extract`. Inside, the technician
> packed `usr/bin/LastMission` with stock UPX and kept the function names.

Everything is spelled out: an AppImage, a binary packed with stock UPX, preserved function names, and a flag to find in a dockside photo. The application behaves like a camcorder/recorder where you log a sequence of actions before it will recover an encrypted image.

## Extracting the AppImage and seeing what it holds

We first make the AppImage executable and extract it without launching it:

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

Three files stand out. `dock.png` is a 1000×580 PNG — presumably the app's normal photo, not the target. `evidence.enc` weighs about 1.58 MB and starts with the magic `D4F1`, visible with `xxd`. Finally, `LastMission` is a 64-bit PIE ELF binary that uses Qt6 and OpenSSL.

## Unpacking the UPX binary

The provided binary is packed with stock UPX. We keep a copy and decompress it:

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

The binary is now readable and, more importantly, not stripped. An `nm` immediately surfaces the interesting functions:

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

The name `recovery_tape` and the UI strings (`"Record six actions first."`, `"Tape rejected. U to undo, C to clear."`, `"Frame recovered."`) tell the whole story: the program records a sequence of six actions (camera selection, rewind, infrared light, ...) and only decrypts `evidence.enc` when that sequence matches the expected "tape". We can also launch the console mode to see the text interface:

```bash
printf 'q' | ./LastMission.unpacked --console
```

```text
DOCK 4 / RECORDER
1-3 camera | R rewind | L light | U undo | C clear | T recover | S save | Q quit
```

This `--console` mode is handy for testing a sequence without an X server, and static analysis is enough to recover the expected order anyway.

## The recovery tape in check_recovery_order

![Ghidra — decompilation of check_recovery_order()](img/bsides/ghidra-lastmission.png)

*Ghidra capture of the unpacked binary (function names preserved): `check_recovery_order()` compares actions against `recovery_tape`.*

Disassembling `check_recovery_order` shows that it compares the **first six bytes** of the action buffer against a sequence obtained by walking the `recovery_tape` table located at address `0xa8f0` in `.rodata`. The first sixteen bytes of this table are:

```text
a8f0: 04 11 ff 13 06 30 07 20 00 12 05 20 01 30 03 12
a900: ff 00 ...
```

The algorithm starts with index `eax = 4`. At each step, the expected value is `tape[2*idx + 1]` and the next index is `tape[2*idx + 2]`. It stops when the next index equals `0xff`, after comparing six bytes. Following the chain:

| Step | Current index | Value read (`tape[2*idx+1]`) | Next index (`tape[2*idx+2]`) |
|-----:|--------------:|-----------------------------:|-----------------------------:|
| 1 | 4 | `0x12` | 5 (`0x05`) |
| 2 | 5 | `0x20` | 1 (`0x01`) |
| 3 | 1 | `0x13` | 6 (`0x06`) |
| 4 | 6 | `0x30` | 3 (`0x03`) |
| 5 | 3 | `0x20` | 0 (`0x00`) |
| 6 | 0 | `0x11` | `0xff` (end) |

The expected byte sequence in the action buffer is therefore:

```text
12 20 13 30 20 11
```

## Mapping the bytes to keys with from_key

`from_key` converts a typed key character into an action identifier through jump tables. The useful mappings are:

| Key | Identifier | Display name |
|:---:|-----------:|--------------|
| `1` | `0x11` | `C1` (camera 1) |
| `2` | `0x12` | `C2` (camera 2) |
| `3` | `0x13` | `C3` (camera 3) |
| `r` | `0x20` | `RW` (rewind) |
| `l` | `0x30` | `IR` (infrared light) |
| `t` | `0x02` | `recover` |
| `s` | `0x04` | `save` |
| `u` | `0x01` | `undo` |
| `c` | `0x03` | `clear` |

`recorder_action` calls `record()` for identifiers `0x11`, `0x12`, `0x13`, `0x20` and `0x30`. Translating `12 20 13 30 20 11` back into keys gives:

```text
0x12 -> '2'
0x20 -> 'r'
0x13 -> '3'
0x30 -> 'l'
0x20 -> 'r'
0x11 -> '1'
```

So the sequence is `2 r 3 l r 1`.

## Checking the sequence in console mode

We can test this sequence followed by `t` (recover) and `s` (save) directly:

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

The action buffer indeed holds the six bytes `12 20 13 30 20 11`, and the program produces `recovered.png`. Decryption worked; all that remains is to understand the format precisely enough to reproduce it in a script.

## The evidence.enc format and its AES-GCM

`decrypt_frame` reveals the exact layout of the encrypted file and the key derivation:

1. It reads the file and checks the first four bytes against `"D4F1"` (`memcmp` with the string at `0xa67e`).
2. It computes `SHA256(state, 6, digest)`, where `state` is the six-byte action buffer.
3. The AES-128 key consists of the first sixteen bytes of that SHA-256.
4. The GCM nonce sits at offset `0x04`, for 12 bytes.
5. The GCM tag sits at offset `0x10`, for 16 bytes, and is supplied via `EVP_CIPHER_CTX_ctrl(..., EVP_CTRL_GCM_SET_TAG, 16, ...)`.
6. The ciphertext starts at offset `0x20` and runs to the end of the file.
7. AES-128-GCM decryption is performed with tag verification.

The file layout is thus:

```text
offset  size    content
0x00    4       magic "D4F1"
0x04    12      GCM nonce
0x10    16      GCM tag
0x20    ...     ciphertext
```

With actions `12 20 13 30 20 11`, the parameters compute as follows:

```text
key = SHA256(bytes.fromhex("122013302011"))[:16]
    = 84cc48f0f360a4efc735cdcd27bc59fd
nonce = 95c1f2404b2aca4df159384a
tag   = 7601c5948d31fc048d65b43000ae7dd7
```

One important detail: the key is derived from the six **action bytes** (`12 20 13 30 20 11`), not from the ASCII string `"2r3lr1"`. The full decryption fits in a few lines of Python:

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

A valid GCM tag guarantees that the key and ciphertext are correct. The resulting PNG is identical, down to its SHA-256, to the one the binary itself produces in console mode.

## The complete script

`solve.py` automates extracting the AppImage into a temporary directory, reading `evidence.enc`, checking the magic, deriving the key, decrypting and authenticating the image, and writing `recovered.png`:

```python
#!/usr/bin/env python3
"""LastMission (id 82) — extraction AppImage + dechiffrement AES-128-GCM de evidence.enc.

La sequence d'actions (C2, RW, C3, IR, RW, C1) a ete retrouvee par rétro-ingénierie
de LastMission decompresse avec UPX (fonctions check_recovery_order / from_key /
recorder_action). Les octets d'action enregistres sont :
    0x12, 0x20, 0x13, 0x30, 0x20, 0x11
La cle AES est SHA256(ces 6 octets)[:16].
"""
import argparse
import hashlib
import subprocess
import tempfile
from pathlib import Path

from Crypto.Cipher import AES

ACTION_SEQUENCE = "2r3lr1"
ACTION_BYTES = bytes([0x12, 0x20, 0x13, 0x30, 0x20, 0x11])
EXPECTED_SHA256 = "c45303bdbd146d5a08cb4cd21a7c15275fedf6dd47a1ab34446e74ce44af32aa"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--output", default="recovered.png", help="image PNG de sortie")
    args = ap.parse_args()

    base = Path(__file__).resolve().parent
    appimage_src = base / "LastMission-x86_64.AppImage"

    with tempfile.TemporaryDirectory(prefix="lastmission_") as td:
        tmp = Path(td)
        appimage = tmp / "LastMission-x86_64.AppImage"
        appimage.write_bytes(appimage_src.read_bytes())
        appimage.chmod(0o755)

        print("[*] Extraction de l'AppImage...")
        subprocess.run(
            [str(appimage), "--appimage-extract"],
            cwd=tmp,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        enc_path = tmp / "squashfs-root" / "usr" / "bin" / "evidence.enc"
        data = enc_path.read_bytes()

    if data[:4] != b"D4F1":
        raise SystemExit("Magic D4F1 inattendu")
    nonce = data[4:16]
    tag = data[16:32]
    ciphertext = data[32:]

    key = hashlib.sha256(ACTION_BYTES).digest()[:16]
    print(f"[+] Sequence d'actions : {ACTION_SEQUENCE} -> {ACTION_BYTES.hex()}")
    print(f"[+] Cle AES-128 : {key.hex()}")
    print(f"[+] Nonce : {nonce.hex()} | Tag : {tag.hex()}")

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    if not plaintext.startswith(b"\x89PNG\r\n\x1a\n"):
        raise SystemExit("Le clair n'est pas un PNG")

    out = Path(args.output)
    out.write_bytes(plaintext)
    digest = hashlib.sha256(plaintext).hexdigest()
    print(f"[+] PNG recupere : {out} ({len(plaintext)} octets, sha256={digest})")
    if digest == EXPECTED_SHA256:
        print("[+] Hash conforme a l'image attendue.")
    print("[+] Le flag est ecrit en bas de l'image : shellmates{th3_l4st_fr4m3_n3v3r_l13s}")


if __name__ == "__main__":
    main()
```

Running it gives:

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

## Finding the flag on the photo

![Photo recovered through AES-GCM](img/bsides/lastmission-recovered.png)

*The image decrypted by the solver: the dock text shows the flag.*

![Zoom on the flag in the photo](img/bsides/lastmission-flagcrop.png)

`recovered.png` is a 1280×744 PNG. Along the bottom of the image, on a light strip, the flag is written in large italic letters:

```text
shellmates{th3_l4st_fr4m3_n3v3r_l13s}
```

We can either read it visually, which is the most reliable, or crop the bottom area and run OCR:

```bash
python3 - <<'EOF'
from PIL import Image
im = Image.open("recovered.png")
im.crop((20, 675, 980, 735)).resize((1920, 240)).save("flagcrop.png")
EOF
tesseract flagcrop.png stdout --psm 7
```

OCR occasionally yields `shellmates{th3 l4st fr4m3 n3v3r l13s}` because it reads underscores as spaces, but the enlarged crop clearly shows the underscores and every character. The text fits the challenge theme ("the last frame never lies") and the two files inside the AppImage: `dock.png` is the app's original photo, while the real flag lives in the image recovered after decrypting `evidence.enc`. Looking for metadata in `dock.png` with `exiftool` or `strings` leads nowhere.

## The flag

```text
shellmates{th3_l4st_fr4m3_n3v3r_l13s}
```
