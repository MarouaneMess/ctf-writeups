# SignalTa3Bladi — Reverse (id 108)

> Some top-notch CTF participants managed to swipe t4k1's phone, and now they're
> coming for his flag. Good thing he's on Signal. Well… Signal ta3 bladi. 🇩🇿
> Prove him wrong.
>
> **Author:** t4k1

We are handed `signalta3bladi-phone.zip` (29 MB), a filesystem dump of `t4k1`'s Android phone. The installed messaging app is `dz.wasla.messenger` ("Wasla"), a React Native app that advertises itself as a secure Algerian alternative to Signal:

> Private messaging, made in Algeria. Your chats are end-to-end encrypted and
> sealed in a vault on your phone.

We need to find the flag hidden in t4k1's messages. The path goes through several clues scattered across the phone: the app preferences, an encrypted SQLite database, a note, and above all a screenshot of the recent task that holds the pairing code.

## Unpacking the phone and spotting the key artifacts

We start by extracting the archive and listing everything related to Wasla:

```bash
unzip signalta3bladi-phone.zip -d phone
cd phone
find data/user/0/dz.wasla.messenger -ls
find data/media -type f
```

Four items quickly stand out:

- `/data/user/0/dz.wasla.messenger/shared_prefs/wasla_identity.xml`
- `/data/user/0/dz.wasla.messenger/databases/wasla.db`
- the APK: `/data/media/0/Download/Wasla-3.2.7.apk`
- a screenshot plus a few files from system apps (Notes, Chrome, etc.).

### The Wasla identity

The `wasla_identity.xml` file contains in particular:

```xml
<map>
    <long name="vault_created_at" value="1797521156277" />
    <long name="registered_at" value="1797521165000" />
    <string name="phone">+213 556 ff dd 09</string>
    <string name="build">3.2.7</string>
    <long name="vault_version" value="3" />
    <string name="handle">t4k1</string>
    <string name="vault_seed">432a577f2e4322f4f5f79ebe14ae92692ffabc3229108e5957d9469c29b553a7</string>
    ...
</map>
```

Three things jump out: we are on `vault_version = 3`, we have a 32-byte `vault_seed` (64 hex characters), but the **device link code** is missing, and it is clearly needed to open the vault.

### The encrypted database

In `wasla.db`, the tables are `contacts`, `conversations`, and `messages`. The `messages` table has the following structure:

```
_id | conversation_id | sender | sent_at | status | nonce (BLOB) | body (BLOB)
```

The `nonce` values are 12 bytes and the `body` values range from 24 to 102 bytes. That is the typical layout of AEAD encryption: nonce + ciphertext + authentication tag.

### Notes and SMS messages

The `org.fossify.notes` notes app holds a note titled "BSides final":

```
BSides Algiers final — ESI Oued Smar
...
- slides Coach: check slide 14
- demo token -> sleepwell sends it on Wasla, NOT sms
```

So the "demo token" — the flag — was sent on Wasla, not over SMS. The SMS threads only contain the conversation that pushed t4k1 to install Wasla, nothing secret there. Chrome only has the download history for the APK from `http://wasla.dz/`.

## The link code is hiding in the Android snapshot

![Recent Android task snapshot showing the Wasla link code](img/bsides/signalta3bladi-snapshot.jpg)

*Wasla recent-task snapshot (`/data/system_ce/0/snapshots/11.jpg`): the link code `2F46 DF90 5730` is visible in the preview.*

Wasla was opened before the phone was captured, and Android keeps screenshots of recent tasks in `/data/system_ce/0/snapshots/`. Snapshot `11.jpg` matches the `dz.wasla.messenger/.InboxActivity` activity, as confirmed by `/data/system_ce/0/recent_tasks/11_task.xml`.

Opening `11.jpg`, we read:

```
Your link code
Your vault was just created. Save this link code somewhere safe:
Wasla never stores it, and you will need it every time you open Wasla.

DEVICE LINK CODE
2F46 DF90 5730
@t4k1 · vault v3
```

So the link code is **`2F46 DF90 5730`**, or without spaces and dashes `2F46DF905730`. That is exactly what the app claims: the code is not stored on the phone… yet it still lingers in Android's snapshot.

## Decompiling the APK and understanding the vault

We decompile the APK with `jadx`:

```bash
jadx -d jadx_out Wasla-3.2.7.apk
```

The Java/Kotlin classes are essentially just a React Native wrapper. The interesting native module is `dz.wasla.messenger.WaslaStoreModule`:

- `identity()` returns the values from `wasla_identity`, including `vault_seed`;
- `randomHex(n)` generates `n` random bytes as hex;
- `query(sql, args)` runs a SQLite query and returns results to JS. BLOBs are encoded in **Base64** via `Base64.encodeToString(blob, 2)`.

All the cryptography therefore lives on the JavaScript side, in `assets/index.android.bundle`, which is a **Hermes** bundle (bytecode). We disassemble and decompile it with `hermes-dec`:

```bash
pip install hermes-dec
hbc-disassembler apk/assets/index.android.bundle bundle.hasm
hbc-decompiler  apk/assets/index.android.bundle bundle.js
```

In the decompiled JS we spot the vault module with the strings `wasla::vault::v3::dz|` and `wasla-local-message-key`, as well as the use of `chacha20poly1305`.

### Key derivation (`openVault`)

The reconstructed pseudocode is:

```js
const code = linkCode.replace(/-/g, '').toUpperCase();

const key = hkdf(
    sha256,
    hexToBytes(vault_seed),
    utf8ToBytes('wasla::vault::v3::dz|' + code),
    utf8ToBytes('wasla-local-message-key'),
    32
);
```

So the parameters are:

- **IKM**: `bytes.fromhex(vault_seed)`
- **salt**: `"wasla::vault::v3::dz|" + "2F46DF905730"`
- **info**: `"wasla-local-message-key"`
- **algorithm**: HKDF-SHA256
- **length**: 32 bytes

The app also computes a `fingerprint`, the first 16 hex characters of the SHA-256 of the key, for display in the UI.

### Message decryption (`open`)

On the JS side, decrypting a message works like this:

1. decode the `nonce` and `body` from Base64;
2. call `chacha20poly1305(key, nonce, aad)` with `aad = utf8ToBytes(conversation_id)`;
3. decrypt the `body`;
4. convert the plaintext bytes into a `%XX` string and then apply `decodeURIComponent`, which amounts to decoding UTF-8.

Each message is therefore encrypted with **ChaCha20-Poly1305 (IETF, 12-byte nonce)**, using the `conversation_id` as additional authenticated data (AAD).

## Decrypting the 33 messages

The `solve.py` script supplied in the challenge folder does the whole chain:

- reads `vault_seed` straight from the zip;
- applies HKDF-SHA256 with the link code `2F46DF905730`;
- walks the `messages` table and calls `ChaCha20Poly1305.decrypt(nonce, body, aad)`;
- prints the messages and extracts the flag.

With these parameters, the derived key is:

```
6d4f3c5c2621c405dcbfb10de869429fd7df6d48231a9b20a7f23c4de0bbcc3e
```

All 33 messages decrypt with **no** Poly1305 authentication error, which confirms the key, the link code, and the format. A sample:

```
[ 1] c_sleepwell / sleepwell: 'wesh, rak hna?'
[ 2] c_sleepwell / t4k1: 'hna khoya. installitha mn link ta3ek'
...
[ 7] c_sleepwell / sleepwell: "hada token ta3 l'demo. ma tdirhch f screenshot w ma t9olhch l7ad"
[ 8] c_sleepwell / sleepwell: 'shellmates{w4sl4_s34l3d_bu7_n07_s3cr37}'
...
[25] c_coach / Coach: "tnajem tchouf slide 14? l'diagramme ta3 Android task snapshots mch wad7"
```

The flag is in message 8, sent by `sleepwell` in the `c_sleepwell` conversation. Note that message 7 explicitly says the demo token was sent on Wasla and not over SMS, which fits the scenario and t4k1's note. The Coach's message 25 also echoes the Android snapshot clue ("slide 14").

## The solution script

Here is the complete script, available at `challenges/Reverse/signalta3bladi/solve.py`:

```python
#!/usr/bin/env python3
"""Solve SignalTa3Bladi (BSides Algiers 2k26, Reverse, id 108).

L'APK dz.wasla.messenger est une app React Native (Hermes bytecode).
Le code JS (bundle décompilé) montre :
  - la base SQLite wasla.db stocke, pour chaque message, un nonce et un body
    chiffrés avec ChaCha20-Poly1305 (AEAD) ;
  - la clé est dérivée par HKDF-SHA256 :
        ikm   = hex(vault_seed)                       (shared_prefs)
        salt  = "wasla::vault::v3::dz|" + LINK_CODE   (sans tirets, majuscules)
        info  = "wasla-local-message-key"
        len   = 32
  - le link code (12 hex) est visible sur la capture d'écran de la tâche
    récente Wasla (snapshots/11.jpg) : 2F46 DF90 5730
    -> LINK_CODE = "2F46DF905730"
  - AAD = conversation_id, puis le clair est décodé UTF-8.

Usage: python3 solve.py
"""
import base64
import hashlib
import re
import sqlite3
import tempfile
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from xml.etree import ElementTree as ET

BASE = Path(__file__).resolve().parent
ZIP = BASE / "signalta3bladi-phone.zip"
LINK_CODE = "2F46DF905730"  # snapshot 11.jpg : "2F46 DF90 5730"


def main():
    work = Path(tempfile.mkdtemp(prefix="signalta3bladi_"))
    with zipfile.ZipFile(ZIP) as z:
        db_bytes = z.read("data/user/0/dz.wasla.messenger/databases/wasla.db")
        prefs_xml = z.read("data/user/0/dz.wasla.messenger/shared_prefs/wasla_identity.xml")
        snapshot = z.read("data/system_ce/0/snapshots/11.jpg")

    (work / "snap11.jpg").write_bytes(snapshot)
    db_path = work / "wasla.db"
    db_path.write_bytes(db_bytes)

    # --- Identité / seed ---------------------------------------------------
    root = ET.fromstring(prefs_xml)
    seed_hex = None
    handle = None
    for item in root.findall("string"):
        if item.attrib.get("name") == "vault_seed":
            seed_hex = item.text
        if item.attrib.get("name") == "handle":
            handle = item.text
    print(f"[+] handle={handle} vault_seed={seed_hex}")
    seed = bytes.fromhex(seed_hex)

    # --- Dérivation de clé (HKDF-SHA256) -----------------------------------
    salt = ("wasla::vault::v3::dz|" + LINK_CODE).encode()
    info = b"wasla-local-message-key"
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(seed)
    print(f"[+] link code={LINK_CODE}")
    print(f"[+] clé={key.hex()}")
    print(f"[+] fingerprint={hashlib.sha256(key).hexdigest()[:16]}")

    # --- Déchiffrement des messages ---------------------------------------
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    rows = con.execute(
        "SELECT m._id, m.conversation_id, m.sender, m.sent_at, m.nonce, m.body "
        "FROM messages m ORDER BY m.sent_at"
    ).fetchall()
    aead = ChaCha20Poly1305(key)
    flag = None
    for r in rows:
        nonce, body = bytes(r["nonce"]), bytes(r["body"])
        aad = r["conversation_id"].encode()
        try:
            plain = aead.decrypt(nonce, body, aad).decode("utf-8")
        except Exception:
            continue
        print(f"  [{r['_id']:>2}] {r['conversation_id']} / {r['sender']}: {plain!r}")
        m = re.search(r"shellmates\{[^}]+\}", plain)
        if m:
            flag = m.group(0)

    if not flag:
        raise SystemExit("flag introuvable")
    print("\n[+] FLAG =", flag)


if __name__ == "__main__":
    main()
```

Decrypting all 33 messages with no Poly1305 tag failure is a cryptographic confirmation that the key derivation is right: if a single byte of the salt, seed, or AAD had been misinterpreted, authentication would have failed.

The final flag is:

```
shellmates{w4sl4_s34l3d_bu7_n07_s3cr37}
```
