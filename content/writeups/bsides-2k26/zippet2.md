# Zippet2 (forensics, id 73)

Le challenge nous tend une archive `Zippet2.zip` accompagnée de deux phrases sibyllines :

> Just learn how it works.
> What does ZIP even have to do with History ...?

Derrière le jeu de mots sur « History », il y a une allusion très concrète au fonctionnement interne de DEFLATE : le format de compression utilisé par ZIP repose sur LZ77 et son historique glissant de 32 Ko. Autrement dit, avant même d'ouvrir l'archive, on sait que l'on va devoir regarder comment le flux compressé référence son passé.

## L'archive et son fichier unique

Un premier `unzip` ne réserve aucune surprise. L'archive contient un seul fichier, `data.bin`, long de 16 384 octets exactement :

```bash
unzip -o Zippet2.zip -d work
file work/data.bin
# work/data.bin: data
strings -a -n 5 work/data.bin | head
```

`file` ne reconnaît aucun format et `strings` ne remonte rien de lisible. Le contenu paraît aléatoire : entropie d'environ 7,82 bits par octet, aucun motif qui se répète, aucun magic connu. `unzip -l` et le module `zipfile` de Python décrivent tous deux une archive parfaitement banale, avec un unique fichier de 16 384 octets compressé en deflate. Si on s'arrête là, on a un gros blob de données qui ne donne rien.

![Hexdump et flux deflate caché dans Zippet2.zip](img/bsides/hexdump-zippet2.png)

*Capture terminal : l'écart de 47 octets entre l'en-tête local et le répertoire central, puis décompression du flux caché avec `data.bin` comme `zdict` et ROT13.*

Le réflexe suivant consiste donc à regarder l'archive elle-même, et pas seulement ce qu'elle contient. `zipinfo -v` affiche le répertoire central, et un parsing manuel de l'en-tête local révèle une incohérence qui saute aux yeux.

## Deux en-têtes qui ne racontent pas la même histoire

Dans un ZIP, les métadonnées d'une entrée existent en deux exemplaires : l'en-tête local (`PK\x03\x04`) placé juste avant les données, et l'entrée du répertoire central (`PK\x01\x02`) placée en fin de fichier. La plupart des outils font confiance au répertoire central et ne lisent que le nombre d'octets qu'il annonce. Ici, les deux copies ne donnent pas la même taille compressée :

- en-tête local : `compressed size = 16219` ;
- répertoire central : `compressed size = 16172` ;
- début du répertoire central : offset `16257`.

L'écart est de `16219 - 16172 = 47` octets. Pour rendre la géométrie encore plus parlante, on peut lire les deux structures directement en Python :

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

Les données commencent à l'offset 38. Le flux deflate décrit par le répertoire central fait 16 172 octets : il se termine donc à l'offset `38 + 16172 = 16210`. Or le répertoire central ne commence qu'à l'offset 16257. Les 47 octets compris entre 16210 et 16257 sont donc cachés à l'intérieur de l'entrée locale, juste après la fin logique du flux annoncé par le répertoire central. L'en-tête local, lui, déclare bien 16 219 octets de données, soit exactement jusqu'à l'offset 16257. Tout concorde : quelqu'un a glissé un second flux à la queue du premier et l'a dissimulé en jouant sur la différence entre les deux en-têtes.

## 47 octets oubliés entre deux flux

Pour récupérer ces octets sans les découper à la main, on utilise `zlib.decompressobj(-15)`. Le paramètre `-15` signifie « flux deflate brut, sans en-tête zlib ». Une fois que le flux principal est terminé, tout ce qui suit dans le tampon fourni se retrouve dans l'attribut `unused_data` :

```python
dec = zlib.decompressobj(-15)
data_bin = dec.decompress(z[data_start:data_start+cs_local])
print(len(data_bin))       # 16384
print(len(dec.unused_data))# 47
print(dec.unused_data.hex())
# 03ce6803272280cb67806b9e809d1ca02dc06d29c0d127e03e50e0be046032063692809d50e01c0968cb3b68f21e00
```

On retrouve bien `data.bin` décompressé (16 384 octets) et, dans `unused_data`, un second flux deflate brut de 47 octets.

## Un second flux qui réclame son historique

Si on essaie de décompresser ces 47 octets avec un décodeur deflate neuf et sans contexte, zlib refuse immédiatement :

```text
zlib.error: Error -3 while decompressing data: invalid distance too far back
```

Le message est très précis : le flux caché contient des références LZ77 qui pointent vers une distance située avant le début du flux. Ce n'est donc pas un flux autonome ; il a besoin d'un historique préexistant. C'est ici que l'indice « History » prend tout son sens : DEFLATE permet de fournir un dictionnaire prédéfini via `zdict=`, qui correspond aux 32 768 derniers octets de l'historique. Comme `data.bin` ne fait que 16 384 octets, on peut le passer en entier (ou sa tranche `[-32768:]`, ce qui revient au même ici) :

```python
dec2 = zlib.decompressobj(-15, zdict=data_bin[-32768:])
msg = dec2.decompress(hidden)
print(msg)
# b'furyyzngrf{A0J_Z4LO3_H_XA0J_Z00E3_4O0H7_M1C_S1Y35}'
```

`data.bin` n'est donc pas le flag : c'est le dictionnaire d'historique nécessaire pour décompresser le second flux. Le résultat obtenu est encore encodé en ROT13, ce que l'on reconnaît au préfixe `furyyzngrf` qui correspond à `shellmates`. Un simple aller-retour ROT13 suffit :

```python
import codecs
print(codecs.decode(msg.decode(), "rot_13"))
# shellmates{N0W_M4YB3_U_KN0W_M00R3_4B0U7_Z1P_F1L35}
```

## Le script complet

Le script rassemble tout le cheminement : lecture des deux en-têtes, décompression du flux principal, récupération des octets cachés, tests de dictionnaire et décodage ROT13.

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

## Le flag

```text
shellmates{N0W_M4YB3_U_KN0W_M00R3_4B0U7_Z1P_F1L35}
```
