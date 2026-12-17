# Policies (forensics, id 110)

## Contexte et énoncé

Le challenge fournit `Policies.zip`. L'énoncé est minimal :

> Policies ... , hmm

L'archive contient un snapshot de `SYSVOL` d'un domaine Active Directory
(`shellmates.local`) avec un fichier `Groups.xml` de préférences de groupe
(Group Policy Preferences, GPP), ainsi qu'une archive `handover.zip` chiffrée
et un court `README.txt` :

> An old workstation deployment bundle turned up during the archive migration.
> The handover note says the archive password matched the archive service
> account when this policy snapshot was taken. Recover the handover.

Le fichier `README.txt` nous dit donc que le mot de passe de `handover.zip`
est celui du compte de service `archive_svc`, présent dans `Groups.xml`.

## Analyse

L'arborescence extraite est :

```text
Policies/
├── README.txt
├── handover.zip
└── SYSVOL/shellmates.local/Policies/{B8F73A60-47EF-4DB4-B9F8-D37F3C542E81}/
    ├── GPT.INI
    └── Machine/Preferences/Groups/Groups.xml
```

Le fichier `Groups.xml` contient notamment :

```xml
<User ... name="archive_svc" ...>
  <Properties action="U" newName="" fullName="Archive Service"
      description="Legacy archive handover account"
      cpassword="p0W3Om4YaoyoZ6NlfNGsVZAxeYn2fu+XpZ9Y1TwA5PP4+WeWULt7Qg6GZqt7HLLRM/4TBjgPoM1y86jqB4pG5RlVDJveCw1+laMNXE3xaEk"
      changeLogon="0" noChange="1" neverExpires="1"
      acctDisabled="0" userName="archive_svc"/>
</User>
```

La chaîne `cpassword` est un mot de passe GPP : il est chiffré en AES-256-CBC
avec une clé **publiquement connue** (publiée par Microsoft dans le cadre de
l'advisory GPP, car le mécanisme a été rétro-conçu). Ce n'est donc pas un vrai
secret cryptographique, juste de l'obfuscation.

## Démarche pas à pas

### 1. Déchiffrer le `cpassword` GPP

Sur Kali, l'outil `gpp-decrypt` fait le travail :

```bash
gpp-decrypt 'p0W3Om4YaoyoZ6NlfNGsVZAxeYn2fu+XpZ9Y1TwA5PP4+WeWULt7Qg6GZqt7HLLRM/4TBjgPoM1y86jqB4pG5RlVDJveCw1+laMNXE3xaEk'
# 6VocjlW5DAldrgK8h6JyuD-jw_tlsOvK
```

On peut aussi le refaire en Python pour comprendre le format :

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

Le mot de passe du compte `archive_svc` est donc :

```text
6VocjlW5DAldrgK8h6JyuD-jw_tlsOvK
```

### 2. Ouvrir `handover.zip`

`zipinfo -v handover.zip` indique que l'unique entrée `flag.txt` est chiffrée
avec la méthode `99` (WinZip AES, champ extra `0x9901`). `unzip` classique
peut échouer selon la version ; `7z` gère le chiffrement AES :

```bash
7z x -p'6VocjlW5DAldrgK8h6JyuD-jw_tlsOvK' -oout handover.zip
cat out/flag.txt
```

Le fichier contient deux lignes :

```text
Congrats, this was just a quick warmup, now you will start the real challenges

shellmates{QU1CK_D0P4M1N3_B3F0R3_R34L1TY_H1T}
```

## Flag

```text
shellmates{QU1CK_D0P4M1N3_B3F0R3_R34L1TY_H1T}
```

## Pourquoi ça marche

- Les préférences de groupe Windows stockent les mots de passe dans
  `cpassword`. La clé AES-256 est fixe et connue publiquement ; n'importe qui
  ayant accès en lecture au SYSVOL peut donc retrouver le mot de passe.
- Le mot de passe du compte de service était réutilisé pour l'archive de
  transfert (`handover.zip`), ce qui permet de récupérer `flag.txt`.
- Côté défense : ne jamais mettre de mots de passe dans GPP (`cpassword`),
  utiliser LAPS/gMSA et des secrets distincts par service ; supprimer les
  anciens `Groups.xml` des SYSVOL.

## Leçons et pièges de débutant

- La chaîne `cpassword` fait 107 caractères (pas un multiple de 4) : il faut
  ajouter le bon nombre de `=` avant `base64.b64decode`.
- Le clair AES est en **UTF-16LE** et possède un padding PKCS#7 (ici 16 octets
  de `0x10`) : ne pas oublier de le retirer avant de décoder.
- Une archive ZIP « AES Encrypted » n'est pas du ZIP classique : utiliser
  `7z` ou un outil supportant WinZip AES.
- `flag.txt` contient un message de félicitations avant le flag ; extraire la
  ligne qui contient `shellmates{...}` plutôt que tout le fichier.
- Script de résolution sauvegardé : `challenges/forensics/policies/solve.py`.
