# Zippet2 (forensics, id 73)

## Contexte et énoncé

Le challenge fournit `Zippet2.zip`, une archive qui contient un unique fichier
`data.bin` de 16 384 octets. L'énoncé est très court :

> Just learn how it works.
> What does ZIP even have to do with History ...?

Le titre et la phrase sur l'« History » sont les indices principaux :
ZIP utilise DEFLATE, et DEFLATE est un algorithme LZ77 qui s'appuie sur une
**fenêtre d'historique glissante** (sliding window) de 32 Ko.

## Première analyse

![Hexdump et flux deflate caché dans Zippet2.zip](img/bsides/hexdump-zippet2.png)

*Capture terminal : l'écart de 47 octets entre l'en-tête local et le répertoire central, puis décompression du flux caché avec `data.bin` comme `zdict` et ROT13.*


On décompresse l'archive :

```bash
unzip -o Zippet2.zip -d work
file work/data.bin
# work/data.bin: data
strings -a -n 5 work/data.bin | head
```

`data.bin` semble être 16 Ko de données aléatoires (entropie ≈ 7,82 bits/octet,
aucun motif répété, aucun magic connu). `unzip -l` et `zipfile` ne signalent
rien d'anormal : l'archive contient bien un seul fichier de 16 384 octets,
compressé par deflate.

Le réflexe suivant est de regarder **l'archive elle-même**, et pas seulement le
fichier extrait. `zipinfo -v` donne le répertoire central, et un parsing de l'en-tête local
montre une incohérence intéressante :

- en-tête local (`PK\x03\x04`) : `compressed size = 16219` ;
- répertoire central : `compressed size = 16172` ;
- début du répertoire central : offset `16257`.

Autrement dit, l'en-tête local et le répertoire central **ne sont pas
d'accord** sur la taille des données compressées : il y a
`16219 - 16172 = 47` octets d'écart.

## Démarche pas à pas

### 1. Lire les en-têtes ZIP à la main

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

L'en-tête local place le début des données à l'offset 38. Le flux deflate
« officiel » décrit par le répertoire central fait 16 172 octets : il se
termine donc à l'offset `38 + 16172 = 16210`. Or le répertoire central ne
commence qu'à l'offset 16257. Les 47 octets entre 16210 et 16257 sont donc
cachés à l'intérieur de l'entrée locale.

### 2. Décompresser le flux principal et récupérer les 47 octets

`zlib.decompressobj(-15)` décompresse un flux deflate brut et expose dans
`unused_data` ce qui suit la fin du flux :

```python
dec = zlib.decompressobj(-15)
data_bin = dec.decompress(z[data_start:data_start+cs_local])
print(len(data_bin))       # 16384
print(len(dec.unused_data))# 47
print(dec.unused_data.hex())
# 03ce6803272280cb67806b9e809d1ca02dc06d29c0d127e03e50e0be046032063692809d50e01c0968cb3b68f21e00
```

### 3. Le flux caché a besoin de l'historique DEFLATE

Si on essaie de décompresser ces 47 octets avec un décodeur deflate neuf :

```text
zlib.error: Error -3 while decompressing data: invalid distance too far back
```

Le message est très parlant : le flux caché contient des références LZ77 vers
une distance qui sort de tout historique existant. Ce n'est pas un flux
autonome : **il utilise `data.bin` comme dictionnaire d'historique**.

En zlib, pour un flux deflate brut, on peut fournir un dictionnaire prédéfini
avec `zdict=` (les 32 768 derniers octets de l'historique) :

```python
dec2 = zlib.decompressobj(-15, zdict=data_bin[-32768:])
msg = dec2.decompress(hidden)
print(msg)
# b'furyyzngrf{A0J_Z4LO3_H_XA0J_Z00E3_4O0H7_M1C_S1Y35}'
```

On obtient une chaîne qui ressemble à un flag chiffré par ROT13. Le ROT13
donne :

```python
import codecs
print(codecs.decode(msg.decode(), "rot_13"))
# shellmates{N0W_M4YB3_U_KN0W_M00R3_4B0U7_Z1P_F1L35}
```

## Flag

```text
shellmates{N0W_M4YB3_U_KN0W_M00R3_4B0U7_Z1P_F1L35}
```

## Pourquoi ça marche

- Dans un ZIP, il existe **deux copies** des métadonnées : l'en-tête local
  (`PK\x03\x04`) et l'entrée du répertoire central (`PK\x01\x02`). La plupart
  des outils (dont `unzip`, `zipfile`) font confiance au répertoire central et
  ne lisent que `compressed_size` octets à partir du début des données.
- Le flux deflate réel s'arrête avant la taille indiquée par l'en-tête local.
  Les octets qui suivent la fin du flux (marqueur de fin de bloc deflate)
  peuvent donc être ignorés par un décodeur standard tout en restant dans
  l'archive.
- DEFLATE autorise un **dictionnaire prédéfini** (preset dictionary) : les
  premières références LZ77 peuvent pointer dans un historique fourni par
  l'appelant. Ici, l'historique est exactement `data.bin`, ce qui explique
  l'indice « History ». `data.bin` n'est pas le flag : c'est le dictionnaire
  qui permet de décompresser les 47 octets cachés.

## Leçons et pièges de débutant

- Ne pas s'arrêter au résultat d'`unzip` : explorer la structure binaire de
  l'archive (`xxd`, `zipinfo -v`, parsing manuel).
- Une différence entre en-tête local et répertoire central est souvent le
  signe d'un **polyglotte** ou de données cachées.
- Un flux deflate brut peut nécessiter un `zdict` ; l'erreur
  `invalid distance too far back` doit faire penser à un historique manquant.
- ROT13 n'est pas un chiffrement : c'est un indice/une étape de décodage.
- Script de résolution sauvegardé : `challenges/forensics/zippet2/solve.py`.
