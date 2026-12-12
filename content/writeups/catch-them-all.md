# Catch Them All — AlphaCTF Writeup

- **Challenge:** Catch Them All
- **Author:** graychi
- **Category:** Forensics
- **Points:** 362
- **Solves:** 8
- **Flag:** `Alphactf{P0k3mOn_g0tT4_C4tch_Th3m_4ll!!_Wh4t_th3_H3ll_1S_Plc}`

> *"Ot security bla bla, my favourite pokemon is Mewtwo!"*

## TL;DR

The MEGA download was a password-protected public link, so the first job was
fetching and decrypting it by hand. It turned out to be a small
**Modbus/TCP capture** (`capture.pcap`, 648 KiB). Almost all traffic was normal
PLC polling, except one host, `10.10.20.77`, which used Modbus function code
`16` (Write Multiple Registers) to write ASCII data into holding registers
`4096–4126`. The writes were sent in a shuffled register order, so simply
reading them in packet order produced garbage. Sorting the register values by
address and decoding each 16-bit word as big-endian ASCII revealed the flag.

```text
Alphactf{P0k3mOn_g0tT4_C4tch_Th3m_4ll!!_Wh4t_th3_H3ll_1S_Plc}
```

The content is Pokémon-themed: *"Pokémon gotta catch 'em all!! What the hell is
PLC"*, which fits both the challenge title and the "Mewtwo" hint.

---

## 1. Downloading the MEGA file

The challenge only provided a MEGA public link:

```text
https://mega.nz/file/cQsiCAxK#YyVblg1Vx-eLF8qp2ShbXLDTb9RTjYCKFPQb0yc0Fvs
```

The usual tools were not installed:

```console
$ which megadl megatools
megadl not found
megatools not found
```

I tried `pip3 download mega.py`, which worked, so the plan was to do the same
thing the library does: call the MEGA API, decrypt the file attributes, then
download and decrypt the file content.

### 1.1. MEGA API request

MEGA public files are looked up through the API using the file handle (the part
before `#`):

```console
$ curl -s -X POST 'https://g.api.mega.co.nz/cs?id=1&n=cQsiCAxK' \
    -H 'Content-Type: application/json' \
    --data '[{"a":"g","g":1,"p":"cQsiCAxK"}]'
```

The relevant response fields were:

```json
{
  "s": 662915,
  "at": "zOTzVp6yog5vglbtHdH8gwGqKUNqd-Lb1C-h90qwaIhvCRGxEnSwcbfWU8I3h4-HVMyy8LVzbcbU5vznNV5WAQ",
  "g": "http://gfs....userstorage.mega.co.nz/dl/..."
}
```

- `s` is the encrypted file size: **662,915 bytes**.
- `at` is the encrypted attributes blob (contains the real filename).
- `g` is a temporary download URL for the encrypted file content.

### 1.2. Deriving the key (first failed attempt)

The fragment after `#` is a base64url-encoded 256-bit key:

```python
YyVblg1Vx-eLF8qp2ShbXLDTb9RTjYCKFPQb0yc0Fvs
```

Decoding it gives 32 bytes, or eight big-endian 32-bit words:

```text
0x63255b96 0x0d55c7e7 0x8b17caa9 0xd9285b5c
0xb0d36fd4 0x538d808a 0x14f41bd3 0x273416fb
```

My first attempt assumed the first 16 bytes were the AES key directly and used
an all-zero IV for everything. That produced a file whose first bytes were
`cc24b21c...`, which is clearly **not** a pcap (a pcap starts with
`d4 c3 b2 a1` or `a1 b2 c3 d4`). So the key derivation was wrong.

After reading the source of `mega.py`, the correct scheme became clear:

1. Treat the 32-byte key as eight 32-bit words `k[0..7]`.
2. The **content key** is the XOR of the two halves:

   ```python
   key = (k[0] ^ k[4], k[1] ^ k[5], k[2] ^ k[6], k[3] ^ k[7])
   ```

3. The **IV / CTR nonce** is based on the second half:

   ```python
   iv = k[4:6] + [0, 0]
   ```

4. File attributes are AES-CBC encrypted with `key` and an all-zero IV.
5. File content is AES-CTR encrypted with `key`, where the 128-bit counter
   starts at `((iv[0] << 32) + iv[1]) << 64`.

### 1.3. Working download / decrypt script

```python
import base64, json, struct, requests
from Crypto.Cipher import AES
from Crypto.Util import Counter

def b64d(s):
    s += '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)

def to_a32(b):
    if len(b) % 4:
        b += b'\0' * (4 - len(b) % 4)
    return list(struct.unpack('>%dI' % (len(b) // 4), b))

def a32_to_str(a):
    return struct.pack('>%dI' % len(a), *a)

url = 'https://mega.nz/file/cQsiCAxK#YyVblg1Vx-eLF8qp2ShbXLDTb9RTjYCKFPQb0yc0Fvs'
handle = url.split('/file/')[1].split('#')[0]
fk = to_a32(b64d(url.split('#')[1]))

info = requests.post(
    'https://g.api.mega.co.nz/cs?id=1&n=' + handle,
    json=[{"a": "g", "g": 1, "p": handle}],
    timeout=30,
).json()[0]

size = info['s']

# XOR the two halves of the key
k = (fk[0] ^ fk[4], fk[1] ^ fk[5],
     fk[2] ^ fk[6], fk[3] ^ fk[7])
iv = fk[4:6] + [0, 0]

# Decrypt attributes: MEGA{"c":"...","n":"capture.pcap"}
attr = AES.new(a32_to_str(list(k)), AES.MODE_CBC,
               b'\0' * 16).decrypt(b64d(info['at']))
attr = attr.rstrip(b'\0')
attrs = json.loads(attr[4:])
print(attrs)  # {'c': '...', 'n': 'capture.pcap'}

# Download the encrypted content and decrypt it
data = requests.get(info['g'], timeout=60).content
counter = Counter.new(128, initial_value=((iv[0] << 32) + iv[1]) << 64)
plain = AES.new(a32_to_str(list(k)), AES.MODE_CTR,
                counter=counter).decrypt(data[:size])

open(attrs['n'], 'wb').write(plain)
```

The decrypted header was now correct:

```text
d4 c3 b2 a1 02 00 04 00 ...
```

That is the little-endian pcap magic. The attribute blob also confirmed the
filename:

```json
{"c": "flJkwfaPMBuzUZ7pNwQw8AS_5xpr", "n": "capture.pcap"}
```

So we ended up with `capture.pcap`.

---

## 2. First look at the capture

`capinfos` gave:

```text
Number of packets:   8,220
File size:           662 kB
Data size:           531 kB
Capture duration:    900.45 seconds
Earliest packet:     2025-12-10 11:00:00
Latest packet:       2025-12-10 11:15:00
```

The protocol hierarchy was almost empty, which is a strong hint:

```text
frame  -> eth -> ip -> tcp -> mbtcp -> modbus
```

Only **Modbus/TCP** on port `502`. There were three TCP conversations:

| Client | Server | Frames | Start |
|---|---|---:|---:|
| `10.10.20.21:49731` | `10.10.20.10:502` | 8,121 | 0 s |
| `10.10.20.35:52114` | `10.10.20.10:502` | 21 | 140.32 s |
| `10.10.20.77:40122` | `10.10.20.10:502` | 78 | 512.36 s |

`10.10.20.21` is the normal, chatty polling client. The two short-lived clients
are far more interesting — especially `10.10.20.77`, which appears only for
about 49 seconds and sends Modbus writes.

### 2.1. What we tried / ruled out

Before finding the flag, several things were checked and discarded:

- `strings -a capture.pcap | grep -i 'mew\|flag\|password\|key'` found
  nothing. The "Mewtwo" hint was flavour text, not a literal password in the
  capture.
- The normal polling traffic (`function codes 1, 3, 4`) is just coil/register
  reads. No useful payload there.
- `10.10.20.35` wrote to registers `0` and `4`:

  ```text
  reg 0 -> 345, 115, 715, 68
  reg 4 -> 470, 90
  ```

  These look like normal device configuration/startup values, not encoded text.
- `10.10.20.21` also did a few single writes (`function code 5` and `6`) to
  coils/registers `0–7`, with small integer values. Again normal control
  traffic.
- The interesting pattern was the burst of **function code 16** writes from
  `10.10.20.77` to registers `4096+`, whose values looked suspiciously like
  ASCII pairs.

---

## 3. Finding the hidden data

Function code `16` is *Write Multiple Registers*. Filtering the capture for it:

```console
$ tshark -r capture.pcap -Y 'modbus.func_code == 16' \
    -T fields -e frame.number -e frame.time_relative \
    -e ip.src -e modbus.reference_num -e modbus.word_cnt \
    -e modbus.regval_uint16
```

The relevant requests (removing the PLC's response packets) were:

```text
frame  time      src          start  count  values
4783   523.658   10.10.20.77  4116   1      22376
4813   526.902   10.10.20.77  4124   2      24400,27747
4834   528.355   10.10.20.77  4126   1      32000
4864   531.465   10.10.20.77  4100   2      31568,12395
4876   533.116   10.10.20.77  4114   2      27681,8543
4915   536.359   10.10.20.77  4112   2      27999,13420
4927   538.054   10.10.20.77  4102   3      13165,20334,24423
4957   540.406   10.10.20.77  4098   2      24931,29798
4987   543.857   10.10.20.77  4107   2      24387,13428
5026   547.254   10.10.20.77  4096   2      16748,28776
5047   550.039   10.10.20.77  4117   3      13428,24436,26675
5086   553.275   10.10.20.77  4105   2      12404,21556
5107   556.169   10.10.20.77  4120   3      24392,13164,27743
5119   557.012   10.10.20.77  4123   1      12627
5149   559.717   10.10.20.77  4109   3      25448,24404,26675
```

Look at the values: `16748 = 0x416C = "Al"`, `28776 = 0x7068 = "ph"`,
`24931 = 0x6163 = "ac"`, `29798 = 0x7466 = "tf"`.

That spells `Alphactf`.

The catch is that the writes arrive **out of order**. For example, register
`4096` is written at frame 5026, while register `4116` is written much earlier
at frame 4783. Concatenating the values in packet order gives unreadable
garbage. The flag is only recovered by using the Modbus `reference_num` as the
position and sorting by register address.

### 3.1. Register map

| Register | Word | Hex | ASCII |
|---:|---:|---:|---|
| 4096 | 16748 | `0x416C` | `Al` |
| 4097 | 28776 | `0x7068` | `ph` |
| 4098 | 24931 | `0x6163` | `ac` |
| 4099 | 29798 | `0x7466` | `tf` |
| 4100 | 31568 | `0x7B50` | `{P` |
| 4101 | 12395 | `0x306B` | `0k` |
| 4102 | 13165 | `0x336D` | `3m` |
| 4103 | 20334 | `0x4F6E` | `On` |
| 4104 | 24423 | `0x5F67` | `_g` |
| 4105 | 12404 | `0x3074` | `0t` |
| 4106 | 21556 | `0x5434` | `T4` |
| 4107 | 24387 | `0x5F43` | `_C` |
| 4108 | 13428 | `0x3474` | `4t` |
| 4109 | 25448 | `0x6368` | `ch` |
| 4110 | 24404 | `0x5F54` | `_T` |
| 4111 | 26675 | `0x6833` | `h3` |
| 4112 | 27999 | `0x6D5F` | `m_` |
| 4113 | 13420 | `0x346C` | `4l` |
| 4114 | 27681 | `0x6C21` | `l!` |
| 4115 | 8543 | `0x215F` | `!_` |
| 4116 | 22376 | `0x5768` | `Wh` |
| 4117 | 13428 | `0x3474` | `4t` |
| 4118 | 24436 | `0x5F74` | `_t` |
| 4119 | 26675 | `0x6833` | `h3` |
| 4120 | 24392 | `0x5F48` | `_H` |
| 4121 | 13164 | `0x336C` | `3l` |
| 4122 | 27743 | `0x6C5F` | `l_` |
| 4123 | 12627 | `0x3153` | `1S` |
| 4124 | 24400 | `0x5F50` | `_P` |
| 4125 | 27747 | `0x6C63` | `lc` |
| 4126 | 32000 | `0x7D00` | `}\0` |

Register 4127 was never written, but that is fine: register 4126 ends with
`0x7D00`, i.e. the closing `}` followed by a null byte. The message is complete.

### 3.2. Reconstruction script

```python
import struct

# (register, value) pairs taken from the fc16 requests above
writes = {
    4116: [22376],
    4124: [24400, 27747],
    4126: [32000],
    4100: [31568, 12395],
    4114: [27681, 8543],
    4112: [27999, 13420],
    4102: [13165, 20334, 24423],
    4098: [24931, 29798],
    4107: [24387, 13428],
    4096: [16748, 28776],
    4117: [13428, 24436, 26675],
    4105: [12404, 21556],
    4120: [24392, 13164, 27743],
    4123: [12627],
    4109: [25448, 24404, 26675],
}

regs = {}
for start, words in writes.items():
    for i, word in enumerate(words):
        regs[start + i] = word

lo, hi = min(regs), max(regs)
data = b''.join(struct.pack('>H', regs[reg]) for reg in range(lo, hi + 1))

print(repr(data))
print(data.split(b'\0')[0].decode())
```

Output:

```text
b'Alphactf{P0k3mOn_g0tT4_C4tch_Th3m_4ll!!_Wh4t_th3_H3ll_1S_Plc}\x00'
Alphactf{P0k3mOn_g0tT4_C4tch_Th3m_4ll!!_Wh4t_th3_H3ll_1S_Plc}
```

---

## 4. Flag

```text
Alphactf{P0k3mOn_g0tT4_C4tch_Th3m_4ll!!_Wh4t_th3_H3ll_1S_Plc}
```

---

## 5. Takeaways

- MEGA public links are encrypted client-side. Doing the decryption manually is
  a small but useful exercise: base64url key → eight 32-bit words → XOR the
  halves → AES-CBC for attributes, AES-CTR for content.
- Modbus/TCP has no authentication or encryption. Anyone who can reach port
  `502` can often write arbitrary holding registers.
- In pcap challenges, extract the protocol fields and look at *which* clients
  behave differently. Here, polling was noise; a short-lived client writing to
  high register addresses was the signal.
- When data is split across addressed fields, always sort by address, not by
  packet capture order.
- The Pokémon hint was mostly thematic — the recovered string itself is the
  Pokémon reference (*"Pokémon gotta catch 'em all!! What the hell is PLC"*).
