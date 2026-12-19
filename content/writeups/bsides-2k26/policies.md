# Policies (forensics, id 110)

Le challenge tient dans une petite archive, `Policies.zip`, accompagnée d'un énoncé minimal :

> Policies ... , hmm

Une fois décompressée, l'archive contient un snapshot de `SYSVOL` d'un domaine Active Directory (`shellmates.local`) avec un fichier `Groups.xml` de préférences de groupe (Group Policy Preferences, GPP), une archive `handover.zip` chiffrée, et un court `README.txt` :

> An old workstation deployment bundle turned up during the archive migration.
> The handover note says the archive password matched the archive service
> account when this policy snapshot was taken. Recover the handover.

Le message est clair : le mot de passe de `handover.zip` est celui du compte de service `archive_svc`, dont les préférences sont justement décrites dans `Groups.xml`.

L'arborescence extraite se présente ainsi :

```text
Policies/
├── README.txt
├── handover.zip
└── SYSVOL/shellmates.local/Policies/{B8F73A60-47EF-4DB4-B9F8-D37F3C542E81}/
    ├── GPT.INI
    └── Machine/Preferences/Groups/Groups.xml
```

## Un mot de passe qui n'en est pas vraiment un

Le fichier `Groups.xml` contient notamment un compte `archive_svc` dont le mot de passe est stocké dans l'attribut `cpassword` :

```xml
<User ... name="archive_svc" ...>
  <Properties action="U" newName="" fullName="Archive Service"
      description="Legacy archive handover account"
      cpassword="p0W3Om4YaoyoZ6NlfNGsVZAxeYn2fu+XpZ9Y1TwA5PP4+WeWULt7Qg6GZqt7HLLRM/4TBjgPoM1y86jqB4pG5RlVDJveCw1+laMNXE3xaEk"
      changeLogon="0" noChange="1" neverExpires="1"
      acctDisabled="0" userName="archive_svc"/>
</User>
```

Cette chaîne `cpassword` est un mot de passe GPP : il est chiffré en AES-256-CBC avec une clé **publiquement connue**, publiée par Microsoft dans le cadre de l'advisory GPP après rétro-ingénierie du format. Ce n'est donc pas un vrai secret cryptographique, juste de l'obfuscation : si on peut lire `Groups.xml`, on peut retrouver le mot de passe.

Sur Kali, `gpp-decrypt` fait le travail directement :

```bash
gpp-decrypt 'p0W3Om4YaoyoZ6NlfNGsVZAxeYn2fu+XpZ9Y1TwA5PP4+WeWULt7Qg6GZqt7HLLRM/4TBjgPoM1y86jqB4pG5RlVDJveCw1+laMNXE3xaEk'
# 6VocjlW5DAldrgK8h6JyuD-jw_tlsOvK
```

On peut aussi refaire le calcul en Python pour comprendre ce qui se passe réellement sous le capot. La chaîne fait 107 caractères, ce qui n'est pas un multiple de 4 : il faut d'abord compléter le Base64 avec le bon nombre de `=`. On déchiffre ensuite en AES-256-CBC avec un IV nul de 16 octets et la clé publique GPP :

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

Deux détails du format valent la peine d'être soulignés : le clair AES est encodé en **UTF-16LE**, et il porte un padding PKCS#7, ici 16 octets de `0x10`. Sans retirer ce padding avant le décodage UTF-16, on récupère des caractères parasites à la fin. Le mot de passe du compte `archive_svc` est donc :

```text
6VocjlW5DAldrgK8h6JyuD-jw_tlsOvK
```

## Ouvrir l'archive WinZip AES

On a maintenant le mot de passe de `handover.zip`. Encore faut-il que l'outil sache ouvrir cette archive. `zipinfo -v handover.zip` indique que l'unique entrée `flag.txt` est chiffrée avec la méthode `99` (WinZip AES, avec le champ extra `0x9901`). `unzip` classique peut échouer selon la version ; `7z` gère le chiffrement AES sans souci :

```bash
7z x -p'6VocjlW5DAldrgK8h6JyuD-jw_tlsOvK' -oout handover.zip
cat out/flag.txt
```

`flag.txt` contient deux lignes, un petit message et le flag :

```text
Congrats, this was just a quick warmup, now you will start the real challenges

shellmates{QU1CK_D0P4M1N3_B3F0R3_R34L1TY_H1T}
```

Le message de félicitations précède le flag ; il faut donc extraire la ligne qui contient `shellmates{...}` plutôt que toute la sortie brute.

## Le script complet

Le script `challenges/forensics/policies/solve.py` refait exactement le parcours : il ouvre `Policies.zip`, lit `Groups.xml`, déchiffre le `cpassword` GPP, extrait `handover.zip` dans un dossier temporaire, l'ouvre avec `7z` en passant le mot de passe en paramètre et récupère la ligne du flag.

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

## Le flag

```text
shellmates{QU1CK_D0P4M1N3_B3F0R3_R34L1TY_H1T}
```
