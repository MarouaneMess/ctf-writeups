# Zippet2 (forensics, id 73)

The challenge hands us an archive, `Zippet2.zip`, with two cryptic lines attached:

> Just learn how it works.
> What does ZIP even have to do with History ...?

The "History" pun is quite literal once you think about how ZIP compresses data. ZIP uses DEFLATE, and DEFLATE is built on LZ77 and its sliding history window of 32 KB. So before we even open the archive, we already know we should look at how the compressed stream references its past.

## The archive and its single file

A first `unzip` turns up nothing unusual. The archive contains one file, `data.bin`, exactly 16,384 bytes long:

```bash
unzip -o Zippet2.zip -d work
file work/data.bin
# work/data.bin: data
strings -a -n 5 work/data.bin | head
```

`file` recognizes no format and `strings` shows nothing readable. The content looks random: entropy around 7.82 bits per byte, no repeating pattern, no known magic. Both `unzip -l` and Python's `zipfile` describe a perfectly ordinary archive holding a single 16,384-byte file compressed with deflate. If we stop there, we are left with a big blob that goes nowhere.

![Hexdump and hidden deflate stream inside Zippet2.zip](img/bsides/hexdump-zippet2.png)

*Terminal capture: the 47-byte gap between the local header and the central directory, then decompression of the hidden stream using `data.bin` as `zdict` and ROT13.*

The next move is to inspect the archive itself rather than only the file extracted from it. `zipinfo -v` prints the central directory, and parsing the local header by hand exposes a suspicious inconsistency.

## Two headers telling different stories

In a ZIP file, an entry's metadata exists twice: the local header (`PK\x03\x04`) placed just before the data, and the central directory entry (`PK\x01\x02`) stored near the end of the file. Most tools trust the central directory and read only the number of bytes it advertises. Here the two copies disagree on the compressed size:

- local header: `compressed size = 16219`;
- central directory: `compressed size = 16172`;
- start of the central directory: offset `16257`.

The difference is `16219 - 16172 = 47` bytes. Reading both structures directly in Python makes the geometry even clearer:

```python
import struct, zlib
z = open("Zippet2.zip", "rb").read()

sig, ver, flags, method, mt, md, crc, cs_local, us, fnlen, exlen = \
    struct.unpack("<IHHHHHIIIHH", z[:30])
data_start = 30 + fnlen + exlen
print(hex(method), cs_local, data_start)
# 0x8 16219 38

eocd = z.rfind(b"PK\x05\x06")
cd_size, cd_off = struct.unpack_from("<II", z, eocd + 12)
cd = z[cd_off:cd_off+cd_size]
cs_central = struct.unpack_from("<I", cd, 20)[0]
print(cs_central, cd_off)
# 16172 16257
```

The data starts at offset 38. The deflate stream described by the central directory is 16,172 bytes long, so it ends at offset `38 + 16172 = 16210`. Yet the central directory does not begin until offset 16257. The 47 bytes between 16210 and 16257 are therefore hidden inside the local entry, right after the logical end of the stream advertised by the central directory. The local header, for its part, claims 16,219 bytes of data, which lands exactly on offset 16257. Everything lines up: someone appended a second stream to the tail of the first and concealed it by exploiting the difference between the two headers.

## 47 bytes left between two streams

To recover those bytes without slicing by hand, we use `zlib.decompressobj(-15)`. The `-15` argument means a raw deflate stream with no zlib header. Once the primary stream finishes, anything left in the buffer we fed it shows up in the `unused_data` attribute:

```python
dec = zlib.decompressobj(-15)
data_bin = dec.decompress(z[data_start:data_start+cs_local])
print(len(data_bin))       # 16384
print(len(dec.unused_data))# 47
print(dec.unused_data.hex())
# 03ce6803272280cb67806b9e809d1ca02dc06d29c0d127e03e50e0be046032063692809d50e01c0968cb3b68f21e00
```

We get `data.bin` back (16,384 bytes) and, in `unused_data`, a second raw deflate stream of 47 bytes.

## A second stream asking for its history

If we try to decompress those 47 bytes with a fresh deflate decoder and no context, zlib refuses immediately:

```text
zlib.error: Error -3 while decompressing data: invalid distance too far back
```

The message is very specific: the hidden stream contains LZ77 back-references pointing before the start of the stream. It is not self-contained; it needs an existing history. That is where the "History" hint clicks. DEFLATE lets the caller supply a preset dictionary with `zdict=`, corresponding to the last 32,768 bytes of history. Since `data.bin` is only 16,384 bytes, we can pass the whole thing (or its `[-32768:]` slice, which is identical here):

```python
dec2 = zlib.decompressobj(-15, zdict=data_bin[-32768:])
msg = dec2.decompress(hidden)
print(msg)
# b'furyyzngrf{A0J_Z4LO3_H_XA0J_Z00E3_4O0H7_M1C_S1Y35}'
```

So `data.bin` is not the flag: it is the history dictionary required to decompress the second stream. The output is still ROT13-encoded, recognizable from the prefix `furyyzngrf` matching `shellmates`. A simple ROT13 round-trip finishes the job:

```python
import codecs
print(codecs.decode(msg.decode(), "rot_13"))
# shellmates{N0W_M4YB3_U_KN0W_M00R3_4B0U7_Z1P_F1L35}
```

## The complete script

The script bundles the whole path: reading both headers, decompressing the main stream, recovering the hidden bytes, trying the dictionary and decoding ROT13.

```python
#!/usr/bin/env python3
"""Solveur Zippet2 : différence d'en-tête local/central ZIP + historique DEFLATE."""
import codecs
import struct
import zlib
from pathlib import Path

ZIP = Path(__file__).parent / "Zippet2.zip"
z = ZIP.read_bytes()

# En-tête local
sig, ver, flags, method, mt, md, crc, local_cs, uncomp_sz, fnlen, exlen = struct.unpack(
    "<IHHHHHIIIHH", z[:30]
)
assert sig == 0x04034B50
data_start = 30 + fnlen + exlen
print(f"local header: method={method} crc=0x{crc:08x} cs={local_cs} us={uncomp_sz} data_start={data_start}")

# Répertoire central (EOCD)
eocd = z.rfind(b"PK\x05\x06")
assert eocd >= 0
cd_size, cd_off = struct.unpack_from("<II", z, eocd + 12)
cd = z[cd_off:cd_off + cd_size]
assert cd[:4] == b"PK\x01\x02"
central_cs = struct.unpack_from("<I", cd, 20)[0]
central_us = struct.unpack_from("<I", cd, 24)[0]
print(f"central dir: cs={central_cs} us={central_us} cd_off={cd_off} (gap={cd_off - (data_start + local_cs)} octets)")

# Le flux deflate « officiel » (taille du répertoire central) se termine avant
# les 47 octets cachés.
dec = zlib.decompressobj(-15)
plain = dec.decompress(z[data_start:data_start + local_cs])
assert len(plain) == central_us == 16384
hidden = dec.unused_data
print(f"data.bin décompressé: {len(plain)} octets ; caché après le flux: {len(hidden)} octets")
print("hidden hex:", hidden.hex())

# Le flux caché est un second flux deflate brut qui référence l'historique
# LZ77 (fenêtre glissante) de data.bin comme dictionnaire prédéfini.
for zdict in (plain[-32768:], plain):
    try:
        d2 = zlib.decompressobj(-15, zdict=zdict)
        msg = d2.decompress(hidden)
        if d2.eof:
            print("décompressé avec dictionnaire:", msg.decode())
            break
    except zlib.error as exc:
        print("échec dictionnaire:", exc)
        raise

flag = codecs.decode(msg.decode(), "rot_13")
print("FLAG:", flag)
```

## The flag

```text
shellmates{N0W_M4YB3_U_KN0W_M00R3_4B0U7_Z1P_F1L35}
```
