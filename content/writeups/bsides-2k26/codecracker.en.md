# CodeCracker — Writeup

- **Challenge:** CodeCracker (`id: 81`)
- **Category:** warmup (reverse)
- **Points:** 250
- **Author:** t4k1
- **Provided files:** `CodeCracker.part-00` (80 MB) and `CodeCracker.part-01` (~40 MB)
- **Flag:** `shellmates{w3lc0m3_t0_th3_cr3w_r00k13}`

> Welcome to the crew, Rockey. You said you could crack any safe.
> Let's see you prove it.
>
> Download both parts, then join them with
> `cat CodeCracker.part-00 CodeCracker.part-01 > CodeCracker.AppImage`
> before launching the AppImage.

The challenge presents us with an Electron application disguised as an electronic safe: we need to find the three-digit combination that makes the flag appear.

## Rebuilding and extracting the AppImage

First step: glue the two parts together in the right order:

```bash
cat CodeCracker.part-00 CodeCracker.part-01 > CodeCracker.AppImage
chmod +x CodeCracker.AppImage
file CodeCracker.AppImage
```

```text
CodeCracker.AppImage: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 2.6.18, stripped
```

It's a standard AppImage. No need to launch the GUI or mount anything via FUSE: the `--appimage-extract` option unpacks the contents into `squashfs-root`:

```bash
./CodeCracker.AppImage --appimage-extract
ls squashfs-root
```

Among the files we find:

```text
squashfs-root/resources/app.asar
squashfs-root/codecracker        # Electron binary
...
```

All the application logic lives in `resources/app.asar`. An ASAR file is simply an archive with a JSON header describing the tree, followed by the file contents at the offsets given in the header. We can use `npx asar extract`, or parse the header directly in Python without installing anything. The `solve.py` script takes the latter approach to extract `src/renderer.js`.

The header format is:

```text
uint32  4                       (size of the size field)
uint32  header_size
uint32  ...
uint32  json_length
bytes   json_length bytes of JSON
...     file data, at the offsets given in the JSON
```

The data base address is `8 + header_size`. Concretely, we read the four `uint32` values at the start of the file, parse the JSON that follows, walk the `files` nodes down to `src/renderer.js`, then read `size` bytes at `base + offset`.

## The XOR hidden in renderer.js

In `src/renderer.js`, we find the array of bytes of the "sealed" flag and the decoding function:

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

And inside `pullHandle()`:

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

Each byte of `sealedFlag` is therefore XORed with the ASCII character of the code at position `i`, modulo the code length (three digits). The code ranges from `000` to `999`, only 1000 combinations: an exhaustive brute force is immediate.

We can even skip the brute force thanks to the known prefix of the flag, `shellmates{`. The first three bytes are enough to recover the three digits:

```text
sealedFlag[0] ^ 's' = 0x47 ^ 0x73 = 0x34 = '4'
sealedFlag[1] ^ 'h' = 0x5a ^ 0x68 = 0x32 = '2'
sealedFlag[2] ^ 'e' = 0x55 ^ 0x65 = 0x30 = '0'
```

So the code is `420`. We can verify by hand:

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

The result is readable, starts with `shellmates{` and ends with `}`, exactly matching the `contents.startsWith('she')` check in `renderer.js`.

## The full script

The script runs the entire pipeline: rebuilding the AppImage in a temporary folder, extracting it with `--appimage-extract`, reading `src/renderer.js` directly from `resources/app.asar`, grabbing the `sealedFlag` array, deducing the code from the first three bytes, then verifying by scanning all 1000 possible codes.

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

Expected output:

```text
$ python3 solve.py
[*] Reconstitution de l'AppImage...
[*] Extraction du squashfs...
[+] Code deduit des 3 premiers octets : 420
[+] Code valide : 420
[+] FLAG = shellmates{w3lc0m3_t0_th3_cr3w_r00k13}
```

## The flag

```text
shellmates{w3lc0m3_t0_th3_cr3w_r00k13}
```
