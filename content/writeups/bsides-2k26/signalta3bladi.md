# SignalTa3Bladi — Reverse (id 108)

## Contexte / énoncé

> Some top-notch CTF participants managed to swipe t4k1's phone, and now they're
> coming for his flag. Good thing he's on Signal. Well… Signal ta3 bladi. 🇩🇿
> Prove him wrong.
>
> **Author:** t4k1

On nous fournit `signalta3bladi-phone.zip` (29 Mo), une extraction du système
de fichiers d'un téléphone Android appartenant à `t4k1`. L'application de
messagerie installée est `dz.wasla.messenger` (« Wasla »), une app React Native
qui se présente comme une alternative algérienne sécurisée à Signal :

> Private messaging, made in Algeria. Your chats are end-to-end encrypted and
> sealed in a vault on your phone.

Le but est de retrouver le flag caché dans les messages de t4k1.

## 1. Déballer et explorer le téléphone

```bash
unzip signalta3bladi-phone.zip -d phone
cd phone
find data/user/0/dz.wasla.messenger -ls
find data/media -type f
```

On trouve rapidement :

- `/data/user/0/dz.wasla.messenger/shared_prefs/wasla_identity.xml`
- `/data/user/0/dz.wasla.messenger/databases/wasla.db`
- l'APK : `/data/media/0/Download/Wasla-3.2.7.apk`
- une capture d'écran et des fichiers d'apps système (Notes, Chrome, etc.).

### L'identité Wasla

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

Points importants :

- `vault_version = 3`;
- `vault_seed` = 32 octets en hexadécimal (64 caractères) ;
- mais il manque le **device link code**, visiblement nécessaire pour ouvrir le
  vault.

### La base de données

`wasla.db` contient les tables `contacts`, `conversations`, `messages`. La table
`messages` stocke :

```
_id | conversation_id | sender | sent_at | status | nonce (BLOB) | body (BLOB)
```

Les `nonce` font 12 octets et les `body` entre 24 et 102 octets : c'est le
format typique d'un chiffrement AEAD (nonce + ciphertext + tag).

### Les notes et SMS (et un indice important)

L'application de notes `org.fossify.notes` contient une note « BSides final » :

```
BSides Algiers final — ESI Oued Smar
...
- slides Coach: check slide 14
- demo token -> sleepwell sends it on Wasla, NOT sms
```

Le « demo token » (le flag) est donc envoyé sur Wasla. Les SMS ne contiennent
que la conversation qui a poussé t4k1 à installer Wasla ; rien de secret. Le
navigateur Chrome n'a que l'historique de téléchargement de l'APK depuis
`http://wasla.dz/`.

## 2. Retrouver le link code

![Snapshot Android récent montrant le link code Wasla](img/bsides/signalta3bladi-snapshot.jpg)

*Snapshot de la tâche récente Wasla (`/data/system_ce/0/snapshots/11.jpg`) : le link code `2F46 DF90 5730` est visible dans l'aperçu.*


L'app Wasla a été ouverte avant la capture du téléphone. Android conserve des
captures d'écran des tâches récentes dans
`/data/system_ce/0/snapshots/`. Le snapshot `11.jpg` correspond à l'activité
`dz.wasla.messenger/.InboxActivity` (visible dans
`/data/system_ce/0/recent_tasks/11_task.xml`).

En ouvrant `11.jpg` :

```
Your link code
Your vault was just created. Save this link code somewhere safe:
Wasla never stores it, and you will need it every time you open Wasla.

DEVICE LINK CODE
2F46 DF90 5730
@t4k1 · vault v3
```

Le link code est donc **`2F46 DF90 5730`**, soit sans espaces/tirets :
`2F46DF905730`. C'est exactement ce que l'app dit : le code n'est pas stocké
sur le téléphone, mais il traîne dans le snapshot d'Android !

## 3. Reverse de l'APK

On décompile l'APK avec `jadx` :

```bash
jadx -d jadx_out Wasla-3.2.7.apk
```

Les classes Java/Kotlin sont surtout le wrapper React Native. Le module natif
intéressant est `dz.wasla.messenger.WaslaStoreModule` :

- `identity()` renvoie les valeurs de `wasla_identity` (dont `vault_seed`) ;
- `randomHex(n)` génère `n` octets aléatoires en hex ;
- `query(sql, args)` exécute une requête SQLite et renvoie les résultats à JS.
  Les BLOB sont encodés en **Base64** (`Base64.encodeToString(blob, 2)`).

Toute la cryptographie est donc faite côté JavaScript, dans
`assets/index.android.bundle` — un bundle **Hermes** (bytecode). On peut le
désassembler/décompiler avec `hermes-dec` :

```bash
pip install hermes-dec
hbc-disassembler apk/assets/index.android.bundle bundle.hasm
hbc-decompiler  apk/assets/index.android.bundle bundle.js
```

Dans le JS décompilé, on trouve le module du vault avec les chaînes
`wasla::vault::v3::dz|` et `wasla-local-message-key`, ainsi que
`chacha20poly1305`.

### Dérivation de clé (`openVault`)

Le pseudo-code reconstitué est :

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

Donc :

- **IKM** : `bytes.fromhex(vault_seed)`
- **salt** : `"wasla::vault::v3::dz|" + "2F46DF905730"`
- **info** : `"wasla-local-message-key"`
- **algorithme** : HKDF-SHA256
- **longueur** : 32 octets

L'app calcule aussi un `fingerprint` = 16 premiers caractères hex du SHA-256 de
la clé (pour l'affichage UI).

### Déchiffrement d'un message (`open`)

Le JS fait :

1. décode le `nonce` et le `body` depuis Base64 ;
2. utilise `chacha20poly1305(key, nonce, aad)` avec
   `aad = utf8ToBytes(conversation_id)` ;
3. déchiffre le `body` ;
4. convertit les octets du clair en chaîne `%XX` puis `decodeURIComponent`,
   ce qui équivaut à décoder l'UTF-8.

Donc chaque message est chiffré avec **ChaCha20-Poly1305 (IETF, nonce 12
octets)**, avec `conversation_id` comme données authentifiées (AAD).

## 4. Déchiffrer les 33 messages

Le script `solve.py` (dans le dossier du challenge) fait tout :

- lit `vault_seed` depuis le zip ;
- applique HKDF-SHA256 avec le link code `2F46DF905730` ;
- itère sur `messages` et appelle `ChaCha20Poly1305.decrypt(nonce, body, aad)` ;
- affiche les messages et extrait le flag.

Clé obtenue :

```
6d4f3c5c2621c405dcbfb10de869429fd7df6d48231a9b20a7f23c4de0bbcc3e
```

Les 33 messages se déchiffrent **tous** sans erreur d'authentification
Poly1305, ce qui confirme la clé, le link code et le format. Extrait :

```
[ 1] c_sleepwell / sleepwell: 'wesh, rak hna?'
[ 2] c_sleepwell / t4k1: 'hna khoya. installitha mn link ta3ek'
...
[ 7] c_sleepwell / sleepwell: "hada token ta3 l'demo. ma tdirhch f screenshot w ma t9olhch l7ad"
[ 8] c_sleepwell / sleepwell: 'shellmates{w4sl4_s34l3d_bu7_n07_s3cr37}'
...
[25] c_coach / Coach: "tnajem tchouf slide 14? l'diagramme ta3 Android task snapshots mch wad7"
```

Le flag se trouve dans le message 8 de `sleepwell` dans la conversation
`c_sleepwell`.

## Vérification

- Les 33 messages passent la vérification d'intégrité ChaCha20-Poly1305 avec la
  même clé (aucun échec), ce qui est une validation cryptographique très forte
  que la dérivation de clé est correcte.
- Le format du flag correspond au format habituel de la plateforme.
- Le message 7 annonce explicitement que le token de démo est envoyé via Wasla
  et pas par SMS, ce qui colle au scénario et à la note de t4k1.

## Flag

```
shellmates{w4sl4_s34l3d_bu7_n07_s3cr37}
```

## Pourquoi ça marche / leçons pour débutants

1. **Un téléphone « verrouillé » n'est jamais vraiment verrouillé.** Le link
   code n'est pas dans `shared_prefs`, mais Android garde les snapshots des
   applications récentes dans `/data/system_ce/0/snapshots/`. Sur un dump
   physique/root, c'est une source de fuite classique (écran de verrouillage,
   codes de secours, conversations, etc.).
2. **Ne pas se perdre dans le code Java.** L'APK est React Native : le vrai code
   métier est dans le bundle Hermes (`assets/index.android.bundle`). Les
   chaînes du bundle donnent déjà beaucoup d'indices (`chacha20poly1305`,
   `hkdf`, `vault_seed`, `wasla::vault::v3::dz|`).
3. **Hermes bytecode :** des outils comme `hermes-dec` (ou `hbctool`) permettent
   de désassembler/décompiler le bundle pour retrouver la logique exacte.
4. **Les paramètres cryptographiques comptent :** ici il fallait lire
   précisément l'ordre des arguments de `hkdf` (IKM, salt, info, longueur), le
   préfixe exact du salt, l'encodage du link code, et l'utilisation de
   `conversation_id` comme AAD. Le AEAD sert de checksum : si la dérivation est
   mauvaise, le tag échoue pour tous les messages.
5. **ChaCha20-Poly1305** est standard (RFC 8439) : `cryptography` en Python le
   gère directement avec `ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)`.
6. **Recouper plusieurs indices** : la note de l'app Notes, le snapshot Android,
   la base SQLite et le bundle JS sont complémentaires ; aucun fichier seul ne
   donne le flag.
