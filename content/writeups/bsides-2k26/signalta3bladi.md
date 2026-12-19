# SignalTa3Bladi — Reverse (id 108)

> Some top-notch CTF participants managed to swipe t4k1's phone, and now they're
> coming for his flag. Good thing he's on Signal. Well… Signal ta3 bladi. 🇩🇿
> Prove him wrong.
>
> **Author:** t4k1

On nous met entre les mains `signalta3bladi-phone.zip` (29 Mo), une extraction du système de fichiers du téléphone Android de `t4k1`. L'application de messagerie installée s'appelle `dz.wasla.messenger` (« Wasla »), une app React Native qui se présente comme une alternative algérienne sécurisée à Signal :

> Private messaging, made in Algeria. Your chats are end-to-end encrypted and
> sealed in a vault on your phone.

Il faut retrouver le flag caché dans les messages de t4k1. Le chemin passe par plusieurs indices dispersés dans le téléphone : les préférences de l'app, une base SQLite chiffrée, une note, et surtout une capture d'écran de la tâche récente qui contient le fameux code d'appairage.

## Déballer le téléphone et repérer l'essentiel

On commence simplement par extraire l'archive et lister ce qui concerne Wasla :

```bash
unzip signalta3bladi-phone.zip -d phone
cd phone
find data/user/0/dz.wasla.messenger -ls
find data/media -type f
```

Très vite, quatre éléments ressortent :

- `/data/user/0/dz.wasla.messenger/shared_prefs/wasla_identity.xml`
- `/data/user/0/dz.wasla.messenger/databases/wasla.db`
- l'APK : `/data/media/0/Download/Wasla-3.2.7.apk`
- une capture d'écran et quelques fichiers d'applications système (Notes, Chrome, etc.).

### L'identité Wasla

Le fichier `wasla_identity.xml` contient notamment :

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

Trois choses sautent aux yeux : on est en `vault_version = 3`, on dispose d'un `vault_seed` de 32 octets (64 caractères hexadécimaux), mais il manque le **device link code**, visiblement nécessaire pour ouvrir le vault.

### La base chiffrée

Dans `wasla.db`, les tables sont `contacts`, `conversations` et `messages`. La table `messages` a la structure suivante :

```
_id | conversation_id | sender | sent_at | status | nonce (BLOB) | body (BLOB)
```

Les `nonce` font 12 octets et les `body` entre 24 et 102 octets. C'est la taille typique d'un chiffrement AEAD : nonce + ciphertext + tag d'authentification.

### Les notes et les SMS

L'application de notes `org.fossify.notes` contient une note intitulée « BSides final » :

```
BSides Algiers final — ESI Oued Smar
...
- slides Coach: check slide 14
- demo token -> sleepwell sends it on Wasla, NOT sms
```

Le « demo token », autrement dit le flag, est donc envoyé sur Wasla et pas par SMS. Les SMS ne contiennent que la conversation qui a poussé t4k1 à installer Wasla, rien de secret. Côté Chrome, on ne trouve que l'historique de téléchargement de l'APK depuis `http://wasla.dz/`.

## Le link code se cache dans le snapshot Android

![Snapshot Android récent montrant le link code Wasla](img/bsides/signalta3bladi-snapshot.jpg)

*Snapshot de la tâche récente Wasla (`/data/system_ce/0/snapshots/11.jpg`) : le link code `2F46 DF90 5730` est visible dans l'aperçu.*

L'app Wasla a été ouverte avant la capture du téléphone, et Android conserve des captures d'écran des tâches récentes dans `/data/system_ce/0/snapshots/`. Le snapshot `11.jpg` correspond bien à l'activité `dz.wasla.messenger/.InboxActivity`, comme le confirme `/data/system_ce/0/recent_tasks/11_task.xml`.

En ouvrant `11.jpg`, on lit :

```
Your link code
Your vault was just created. Save this link code somewhere safe:
Wasla never stores it, and you will need it every time you open Wasla.

DEVICE LINK CODE
2F46 DF90 5730
@t4k1 · vault v3
```

Le link code est donc **`2F46 DF90 5730`**, soit sans espaces ni tirets `2F46DF905730`. C'est d'ailleurs exactement ce que prétend l'application : le code n'est pas stocké sur le téléphone… mais il traîne quand même dans le snapshot d'Android.

## Décompiler l'APK et comprendre le vault

On décompile l'APK avec `jadx` :

```bash
jadx -d jadx_out Wasla-3.2.7.apk
```

Les classes Java/Kotlin ne sont pour l'essentiel qu'un wrapper React Native. Le module natif intéressant est `dz.wasla.messenger.WaslaStoreModule` :

- `identity()` renvoie les valeurs de `wasla_identity`, dont `vault_seed` ;
- `randomHex(n)` génère `n` octets aléatoires en hexadécimal ;
- `query(sql, args)` exécute une requête SQLite et renvoie les résultats à JS. Les BLOB sont encodés en **Base64** via `Base64.encodeToString(blob, 2)`.

Toute la cryptographie est donc côté JavaScript, dans `assets/index.android.bundle`, qui est un bundle **Hermes** (bytecode). On le désassemble et on le décompile avec `hermes-dec` :

```bash
pip install hermes-dec
hbc-disassembler apk/assets/index.android.bundle bundle.hasm
hbc-decompiler  apk/assets/index.android.bundle bundle.js
```

Dans le JS décompilé, on repère le module du vault avec les chaînes `wasla::vault::v3::dz|` et `wasla-local-message-key`, ainsi que l'utilisation de `chacha20poly1305`.

### La dérivation de clé (`openVault`)

Le pseudo-code reconstitué est le suivant :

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

Les paramètres sont donc :

- **IKM** : `bytes.fromhex(vault_seed)`
- **salt** : `"wasla::vault::v3::dz|" + "2F46DF905730"`
- **info** : `"wasla-local-message-key"`
- **algorithme** : HKDF-SHA256
- **longueur** : 32 octets

L'app calcule aussi un `fingerprint`, les 16 premiers caractères hexadécimaux du SHA-256 de la clé, pour l'affichage dans l'interface.

### Le déchiffrement d'un message (`open`)

Côté JS, le déchiffrement d'un message se déroule ainsi :

1. décoder le `nonce` et le `body` depuis Base64 ;
2. appeler `chacha20poly1305(key, nonce, aad)` avec `aad = utf8ToBytes(conversation_id)` ;
3. déchiffrer le `body` ;
4. convertir les octets du clair en chaîne `%XX` puis appliquer `decodeURIComponent`, ce qui revient à décoder l'UTF-8.

Chaque message est donc chiffré en **ChaCha20-Poly1305 (IETF, nonce de 12 octets)**, avec le `conversation_id` comme données authentifiées supplémentaires (AAD).

## Déchiffrer les 33 messages

Le script `solve.py` fourni dans le dossier du challenge fait toute la chaîne :

- lit `vault_seed` directement dans le zip ;
- applique HKDF-SHA256 avec le link code `2F46DF905730` ;
- parcourt la table `messages` et appelle `ChaCha20Poly1305.decrypt(nonce, body, aad)` ;
- affiche les messages et extrait le flag.

Avec ces paramètres, la clé obtenue est :

```
6d4f3c5c2621c405dcbfb10de869429fd7df6d48231a9b20a7f23c4de0bbcc3e
```

Les 33 messages se déchiffrent **tous** sans erreur d'authentification Poly1305, ce qui confirme à la fois la clé, le link code et le format. Voici un extrait :

```
[ 1] c_sleepwell / sleepwell: 'wesh, rak hna?'
[ 2] c_sleepwell / t4k1: 'hna khoya. installitha mn link ta3ek'
...
[ 7] c_sleepwell / sleepwell: "hada token ta3 l'demo. ma tdirhch f screenshot w ma t9olhch l7ad"
[ 8] c_sleepwell / sleepwell: 'shellmates{w4sl4_s34l3d_bu7_n07_s3cr37}'
...
[25] c_coach / Coach: "tnajem tchouf slide 14? l'diagramme ta3 Android task snapshots mch wad7"
```

Le flag se trouve dans le message 8, envoyé par `sleepwell` dans la conversation `c_sleepwell`. On notera que le message 7 annonce explicitement que le token de démo a été envoyé sur Wasla et pas par SMS, ce qui colle au scénario et à la note de t4k1. Le message 25 du Coach fait aussi écho à l'indice du snapshot Android (« slide 14 »).

## Le script de résolution

Voici le script complet, disponible dans `challenges/Reverse/signalta3bladi/solve.py` :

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

Le décryptage intégral des 33 messages, sans aucun échec du tag Poly1305, valide cryptographiquement la dérivation de clé : si un seul octet du salt, du seed ou de l'AAD avait été mal interprété, la vérification aurait échoué.

Le flag final est :

```
shellmates{w4sl4_s34l3d_bu7_n07_s3cr37}
```
