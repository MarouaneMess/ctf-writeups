# TheEscape — Writeup

- **Challenge:** TheEscape (`id: 83`)
- **Category:** warmup (reverse)
- **Points:** 250
- **Author:** t4k1
- **Provided file:** `TheEscape.zip` (Pygame game source + README + assets)
- **Flag:** `shellmates{n0_r04dbl0ck_st0ps_th3_cr3w}`

The prompt sets the scene:

> Hey, Rockey, I hope you know how to drive. The cops are on our tail.
> Get us to the dock before they catch us.
> Download the source and follow README.md to play.

The ZIP holds a small, real Pygame racing game, complete with everything needed to run it:

```text
TheEscape/
├── README.md
├── requirements.txt
├── game.py
├── dock.map
├── fonts/
│   ├── LiberationSans-Regular.ttf
│   ├── LiberationSans-Bold.ttf
│   └── LICENSE.txt
└── sounds/
    └── *.wav
```

The `README.md` explains the controls (drive with A/D or the arrows, accelerate with W/Up, boost with Space, avoid the police and cars, reach the dock exit) and adds a remark that points toward the solution: *"Reach the dock exit to read the crew's radio message. The source is yours if the road gives you trouble."* In other words, the source is provided and the reward mechanism must be readable in it. There is no need to win the race by hand.

## The driver's radio

`game.py` can be read directly. It contains the track and crypto constants:

```python
CAMERAS = (
    (440, "DINER", "f3a9734c"),
    (1180, "ARCADE", "4f539024"),
    (1970, "MOTEL", "2ddc4d70"),
    (2770, "DOCKS", "e7480790"),
)
NONCE = bytes.fromhex("09d18e85ac819bb7d61b59ea")
MESSAGE = bytes.fromhex("22597ff779f847e7e3124e86de59f41242a5569b09ccebb970ead9a6885b2dc4a2a171cbb3edbb")
MAC = bytes.fromhex("ff41814158f595d082bb91be17d81616")
```

Four mileposts (`DINER`, `ARCADE`, `MOTEL`, `DOCKS`), each tied to a small 4-byte hex packet. Radio message processing lives in a very short function:

```python
def receive(packet, milepost, channel):
    fragment = bytearray()
    for byte in bytes.fromhex(packet):
        value = byte ^ channel
        fragment.append(value)
        channel = (value + milepost) & 255
    return fragment, channel
```

And in `Chase.update`, whenever the car crosses a camera distance, the game processes the packets in order:

```python
while self.camera < len(CAMERAS) and self.distance >= CAMERAS[self.camera][0]:
    mile, _, packet = CAMERAS[self.camera]
    fragment, self.channel = receive(packet, mile, self.channel)
    self.radio_key.extend(fragment)
    self.camera += 1
```

The initial channel is set in `Chase.__init__`:

```python
self.channel = 0x6d
```

Finally, once the dock exit is reached, the game uses the reconstructed key to decrypt the final message:

```python
if self.distance >= EXIT_AT:
    cipher = AES.new(bytes(self.radio_key), AES.MODE_GCM, nonce=NONCE)
    self.flag = cipher.decrypt_and_verify(MESSAGE, MAC).decode()
```

So the mechanism is straightforward. Each sign sends 4 bytes encrypted by XOR with the current channel. After each byte, the channel is updated with `channel = (value + milepost) & 255`. The four fragments, 4 × 4 = 16 bytes, form the AES key `radio_key`. `MESSAGE` is then decrypted in AES-GCM with `NONCE` and authenticated by tag `MAC`; the plaintext is the flag.

## Replaying the four mileposts

Since we have the exact formula, all we need to do is reproduce `receive` in Python, starting from `channel = 0x6d` and chaining the four packets in milepost order. The intermediate result is easy to check:

| Milepost | Place | Encrypted packet | Decrypted fragment | Next channel |
|---------:|-------|:----------------:|:------------------:|-------------:|
| 440 | DINER | `f3a9734c` | `9effc430` | `0xe8` |
| 1180 | ARCADE | `4f539024` | `a7103cfc` | `0x98` |
| 1970 | MOTEL | `2ddc4d70` | `b5bb20a2` | `0x54` |
| 2770 | DOCKS | `e7480790` | `b3cd98fa` | `0xcc` |

First fragment in detail, to make sure we understand the formula:

```text
channel = 0x6d
byte 0xf3 : value = 0xf3 ^ 0x6d = 0x9e
            new channel = (0x9e + 440) & 0xff = (158 + 440) & 255 = 0xe8
byte 0xa9 : value = 0xa9 ^ 0xe8 = 0x41
...
```

The `& 255` matters: the channel is a single byte, and milepost 440 is well above 255, so only the remainder modulo 256 counts. Keeping the cameras in order (440, 1180, 1970, 2770) gives the full radio key:

```text
radio_key = 9effc430 a7103cfc b5bb20a2 b3cd98fa
          = 9effc430a7103cfcb5bb20a2b3cd98fa
```

## Verifying the AES-GCM message

We take `NONCE`, `MESSAGE` (the ciphertext) and `MAC` (the authentication tag) straight from `game.py`, and call `decrypt_and_verify`:

```python
from Crypto.Cipher import AES

key = bytes.fromhex("9effc430a7103cfcb5bb20a2b3cd98fa")
nonce = bytes.fromhex("09d18e85ac819bb7d61b59ea")
message = bytes.fromhex("22597ff779f847e7e3124e86de59f41242a5569b09ccebb970ead9a6885b2dc4a2a171cbb3edbb")
mac = bytes.fromhex("ff41814158f595d082bb91be17d81616")

cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
flag = cipher.decrypt_and_verify(message, mac).decode()
print(flag)
```

The GCM tag check is valuable here: if even one byte of the reconstructed key were wrong, `decrypt_and_verify` would raise an exception. The fact that decryption succeeds and yields a readable `shellmates{...}` string confirms both the radio key and the flag.

## The full script

The script `challenges/warmup/theescape/solve.py` does the whole job from `TheEscape.zip`: it reads `TheEscape/game.py` directly from the archive, extracts `CAMERAS`, `NONCE`, `MESSAGE` and `MAC` with regular expressions, replays the `receive` algorithm and decrypts the AES-GCM message. Here is its output and its complete code:

```text
$ python3 solve.py
[+]  440 DINER  -> fragment 9effc430 (canal suivant 0xe8)
[+] 1180 ARCADE -> fragment a7103cfc (canal suivant 0x98)
[+] 1970 MOTEL  -> fragment b5bb20a2 (canal suivant 0x54)
[+] 2770 DOCKS  -> fragment b3cd98fa (canal suivant 0xcc)
[+] Cle radio (16 octets) : 9effc430a7103cfcb5bb20a2b3cd98fa
[+] FLAG = shellmates{n0_r04dbl0ck_st0ps_th3_cr3w}
```

```python
#!/usr/bin/env python3
"""TheEscape (id 83) — reconstruction de la cle radio puis dechiffrement AES-GCM."""
import re
import zipfile
from pathlib import Path

from Crypto.Cipher import AES


def main() -> None:
    base = Path(__file__).resolve().parent
    with zipfile.ZipFile(base / "TheEscape.zip") as zf:
        src = zf.read("TheEscape/game.py").decode()

    block = re.search(r"CAMERAS = \((.*?)\n\)", src, re.S).group(1)
    cameras = [
        (int(mile), name, pkt)
        for mile, name, pkt in re.findall(
            r'\((\d+),\s*"([^"]+)",\s*"([0-9a-fA-F]+)"\)', block
        )
    ]
    nonce = bytes.fromhex(re.search(r'NONCE = bytes\.fromhex\("([0-9a-f]+)"\)', src).group(1))
    message = bytes.fromhex(re.search(r'MESSAGE = bytes\.fromhex\("([0-9a-f]+)"\)', src).group(1))
    mac = bytes.fromhex(re.search(r'MAC = bytes\.fromhex\("([0-9a-f]+)"\)', src).group(1))

    # Même algorithme que receive(packet, milepost, channel) dans game.py.
    channel = 0x6D
    key = bytearray()
    for milepost, name, packet in cameras:
        fragment = bytearray()
        for byte in bytes.fromhex(packet):
            value = byte ^ channel
            fragment.append(value)
            channel = (value + milepost) & 0xFF
        print(f"[+] {milepost:4d} {name:6s} -> fragment {fragment.hex()} (canal suivant 0x{channel:02x})")
        key.extend(fragment)

    print(f"[+] Cle radio ({len(key)} octets) : {bytes(key).hex()}")
    cipher = AES.new(bytes(key), AES.MODE_GCM, nonce=nonce)
    flag = cipher.decrypt_and_verify(message, mac).decode()
    print(f"[+] FLAG = {flag}")


if __name__ == "__main__":
    main()
```

## The flag

```text
shellmates{n0_r04dbl0ck_st0ps_th3_cr3w}
```
