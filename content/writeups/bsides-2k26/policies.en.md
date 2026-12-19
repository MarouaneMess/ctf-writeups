# Policies (forensics, id 110)

The challenge comes down to one small archive, `Policies.zip`, with a very short prompt:

> Policies ... , hmm

Once extracted, the archive holds a `SYSVOL` snapshot from an Active Directory domain (`shellmates.local`) with a Group Policy Preferences (GPP) `Groups.xml` file, an encrypted `handover.zip` archive, and a short `README.txt`:

> An old workstation deployment bundle turned up during the archive migration.
> The handover note says the archive password matched the archive service
> account when this policy snapshot was taken. Recover the handover.

The message is clear: the password for `handover.zip` is the one belonging to the service account `archive_svc`, whose preferences are described right there in `Groups.xml`.

The extracted tree looks like this:

```text
Policies/
├── README.txt
├── handover.zip
└── SYSVOL/shellmates.local/Policies/{B8F73A60-47EF-4DB4-B9F8-D37F3C542E81}/
    ├── GPT.INI
    └── Machine/Preferences/Groups/Groups.xml
```

## A password that isn't really a secret

The `Groups.xml` file describes an `archive_svc` account whose password sits in the `cpassword` attribute:

```xml
<User ... name="archive_svc" ...>
  <Properties action="U" newName="" fullName="Archive Service"
      description="Legacy archive handover account"
      cpassword="p0W3Om4YaoyoZ6NlfNGsVZAxeYn2fu+XpZ9Y1TwA5PP4+WeWULt7Qg6GZqt7HLLRM/4TBjgPoM1y86jqB4pG5RlVDJveCw1+laMNXE3xaEk"
      changeLogon="0" noChange="1" neverExpires="1"
      acctDisabled="0" userName="archive_svc"/>
</User>
```

That `cpassword` string is a GPP password: it is encrypted with AES-256-CBC using a **publicly known** key, published by Microsoft in the GPP advisory after the format was reverse-engineered. It is not a real cryptographic secret, just obfuscation: anyone who can read `Groups.xml` can recover the password.

On Kali, `gpp-decrypt` takes care of it directly:

```bash
gpp-decrypt 'p0W3Om4YaoyoZ6NlfNGsVZAxeYn2fu+XpZ9Y1TwA5PP4+WeWULt7Qg6GZqt7HLLRM/4TBjgPoM1y86jqB4pG5RlVDJveCw1+laMNXE3xaEk'
# 6VocjlW5DAldrgK8h6JyuD-jw_tlsOvK
```

We can also redo the math in Python to see what is actually happening under the hood. The string is 107 characters long, which is not a multiple of 4: first we pad the Base64 with the right number of `=`. Then we decrypt with AES-256-CBC using a zero 16-byte IV and the public GPP key:

```python
from Crypto.Cipher import AES
import base64

cp = "p0W3Om4YaoyoZ6NlfNGsVZAxeYn2fu+XpZ9Y1TwA5PP4+WeWULt7Qg6GZqt7HLLRM/4TBjgPoM1y86jqB4pG5RlVDJveCw1+laMNXE3xaEk"
data = base64.b64decode(cp + "=" * ((4 - len(cp) % 4) % 4))

key = bytes.fromhex(
    "4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b"
)
pt = AES.new(key, AES.MODE_CBC, b"\x00" * 16).decrypt(data)
# le clair est du UTF-16LE avec un padding PKCS#7 (16 octets de 0x10 ici)
pt = pt[:-pt[-1]]
print(pt.decode("utf-16-le"))
# 6VocjlW5DAldrgK8h6JyuD-jw_tlsOvK
```

Two format details are worth pointing out: the AES plaintext is **UTF-16LE**, and it carries PKCS#7 padding, here 16 bytes of `0x10`. If you decode as UTF-16 without stripping that padding first, you get stray characters at the end. The `archive_svc` account password is therefore:

```text
6VocjlW5DAldrgK8h6JyuD-jw_tlsOvK
```

## Opening the WinZip AES archive

Now we have the password for `handover.zip`, but the tool still has to handle the archive. `zipinfo -v handover.zip` shows that the single entry `flag.txt` is encrypted with method `99` (WinZip AES, with extra field `0x9901`). Classic `unzip` may fail depending on the version; `7z` handles AES encryption without trouble:

```bash
7z x -p'6VocjlW5DAldrgK8h6JyuD-jw_tlsOvK' -oout handover.zip
cat out/flag.txt
```

`flag.txt` contains two lines, a short message and the flag:

```text
Congrats, this was just a quick warmup, now you will start the real challenges

shellmates{QU1CK_D0P4M1N3_B3F0R3_R34L1TY_H1T}
```

The congratulatory message comes before the flag, so we grab the line containing `shellmates{...}` rather than dumping the whole file.

## The full script

The script `challenges/forensics/policies/solve.py` follows exactly the same path: it opens `Policies.zip`, reads `Groups.xml`, decrypts the GPP `cpassword`, extracts `handover.zip` to a temporary directory, opens it with `7z` passing the password, and pulls out the flag line.

```python
#!/usr/bin/env python3
"""Solveur Policies : déchiffrement d'un cpassword GPP puis archive ZIP AES."""
import base64
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path

from Crypto.Cipher import AES

HERE = Path(__file__).parent
ZIP = HERE / "Policies.zip"

# Clé AES-256 publique utilisée par Microsoft pour chiffrer les cpassword GPP.
GPP_KEY = bytes.fromhex(
    "4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b"
)


def decrypt_gpp(cpassword: str) -> str:
    data = base64.b64decode(cpassword + "=" * ((4 - len(cpassword) % 4) % 4))
    pt = AES.new(GPP_KEY, AES.MODE_CBC, b"\x00" * 16).decrypt(data)
    # PKCS#7
    pad = pt[-1]
    if 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad:
        pt = pt[:-pad]
    return pt.decode("utf-16-le").rstrip("\x00")


with zipfile.ZipFile(ZIP) as zf:
    names = zf.namelist()
    groups_name = next(n for n in names if n.endswith("Groups.xml"))
    xml = zf.read(groups_name).decode()
    handover = zf.read("Policies/handover.zip")

m = re.search(r'cpassword="([^"]+)"', xml)
assert m, "cpassword introuvable"
cpassword = m.group(1)
print("Groups.xml:", groups_name)
print("cpassword:", cpassword)
password = decrypt_gpp(cpassword)
print("mot de passe GPP:", password)

with tempfile.TemporaryDirectory() as td:
    zp = Path(td) / "handover.zip"
    zp.write_bytes(handover)
    out = Path(td) / "out"
    subprocess.run(
        ["7z", "x", f"-p{password}", f"-o{out}", "-y", str(zp)],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    text = (out / "flag.txt").read_text()
    flag = next(line.strip() for line in text.splitlines() if "shellmates{" in line)
print("FLAG:", flag)
```

## The flag

```text
shellmates{QU1CK_D0P4M1N3_B3F0R3_R34L1TY_H1T}
```
