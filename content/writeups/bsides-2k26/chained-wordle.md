# Chained Wordle — Reverse (id 62)

> Our word game arrived chained.
>
> **Author:** H4ds

On nous fournit un unique binaire ELF x86-64 strippé : `chained_wordle` (31 Ko). Au lancement, il demande trois morceaux de mot de passe (7, 4 puis 7 caractères) et affiche :

```
Chained Wordle
Three parts. One guess per part. A wrong guess ends the game.
Part 1 (7 characters):
```

Le flag a le format `shellmates{partie1_partie2_partie3}` ; le but est de retrouver les trois parties.

## Un binaire strippé aux sections étranges

Un coup d'œil rapide au format et aux sections montre vite que ce n'est pas un binaire ordinaire :

```bash
file chained_wordle
# ELF 64-bit LSB executable, x86-64, dynamically linked, stripped

readelf -S chained_wordle | tail -25
```

On remarque des sections inhabituelles :

```
[17] .chk1   PROGBITS  0000000000403000 ... taille 0x2cf
[18] .chk2   PROGBITS  0000000000404000 ... taille 0x0d5
[19] .chk3   PROGBITS  0000000000405000 ... taille 0x0d5
[20] .fin    PROGBITS  0000000000406000 ... taille 0x0d5
```

Les chaînes du binaire sont tout aussi parlantes :

```
Part %u (%u characters):
Correct.
shellmates{%s_%s_%s}
Final check failed.
All three parts correct!
abcdefghijklmnopqrstuvwxyz0123456789
mprotect
```

Le point d'entrée appelle `main` à `0x401000`. Ce « main » est en fait un petit décodeur : il déchiffre `.chk1` en mémoire, la rend exécutable avec `mprotect` et saute dedans. Chaque section `.chk*` déchiffrée fait de même avec la suivante : c'est un chaînage de quatre mini-programmes chiffrés.

![Ghidra — main() du binaire Chained Wordle](img/bsides/ghidra-chained-wordle.png)

*Capture Ghidra : `main()` à `0x401000` appelle la routine de déchiffrement xorshift avec la graine `0xb10c5eed`.*

## Déchiffrer le blob xorshift

En désassemblant la routine de déchiffrement à `0x400cd0`, on comprend l'algorithme appliqué à chaque octet :

- un générateur `xorshift32` est initialisé avec une graine de 32 bits ;
- pour chaque octet d'indice `i`, on fait un `ror al, 3`, on soustrait `i`, puis on XOR avec l'octet courant du flux xorshift32.

En pseudo-code :

```python
def decrypt_chunk(data, off, size, seed):
    out = bytearray()
    for i in range(size):
        seed ^= (seed << 13) & 0xffffffff
        seed ^= seed >> 17
        seed ^= (seed << 5) & 0xffffffff
        seed &= 0xffffffff
        al = data[off + i]
        al = ((al >> 3) | (al << 5)) & 0xff
        out.append((((al - i) & 0xffffffff) ^ seed) & 0xff)
    return bytes(out)
```

En regardant `main` (`0x401000`), on voit l'appel pour le premier chunk :

```
rdi = 0x403000   ; début .chk1
rsi = 0x4032cf   ; fin
edx = 0xb10c5eed ; graine
```

La graine de départ est donc fixe : `0xb10c5eed`. Une fois `.chk1` déchiffré, les octets commencent bien par `f3 0f 1e fa` (`endbr64`), ce qui confirme que le déchiffrement est correct.

## Trois étages et un hash final

### Étage 1 — `.chk1` (partie 1)

On déchiffre `.chk1` et on l'inspecte. À l'adresse `0x403051` (offset `0x51` dans le chunk), elle appelle une fonction de saisie avec :

```
edi = 0            ; index de la partie (part 1)
rsi = 0x403220     ; structure de description
rdx = buffer
```

La structure à `0x403220` contient :

```
"CHNK" 07 1f4b97280c7044ccdffaec71835649b8 ...
        ^^ longueur 7
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ MD5 cible (16 octets)
```

Le code calcule le MD5 de l'entrée utilisateur et le compare à ces 16 octets. Le tampon de saisie est aussi validé par `strspn` contre l'alphabet `abcdefghijklmnopqrstuvwxyz0123456789` : la partie 1 est donc composée de 7 caractères parmi `[a-z0-9]`.

En cas de succès, la chaîne est copiée dans une globale (`0x407320`), puis le programme déchiffre `.chk2`. Détail malin : la graine du xorshift utilisée pour `.chk2` n'est pas fixe, c'est le **premier mot de 32 bits du MD5 de la partie 1** (chargé depuis le digest calculé sur la pile, `mov edx, [rsp+0xf0]`).

### Étage 2 — `.chk2` (partie 2)

Même principe. On trouve à `0x4040c0` la structure :

```
"CHNK" 04 c509fdd0714e635f19595cb161253ef5
```

- longueur 4 ;
- MD5 cible `c509fdd0714e635f19595cb161253ef5` ;
- graine suivante = `0xd0fd09c5` (les 4 premiers octets du MD5, lus en little-endian).

### Étage 3 — `.chk3` (partie 3)

Structure à `0x4050c0` :

```
"CHNK" 07 b3a063282589a7de75af7c9ed3c51adc
```

- longueur 7 ;
- MD5 cible `b3a063282589a7de75af7c9ed3c51adc` ;
- graine finale = `0x2863a0b3`.

### Étage final — `.fin`

Le dernier chunk reconstruit la chaîne `shellmates{%s_%s_%s}` avec les trois réponses stockées aux adresses `0x407320`, `0x40732d` et `0x40733a`, puis vérifie le MD5 du flag complet contre :

```
b79ad3aee5fef5aa02e28dfefff2fee6
```

Si le hash correspond, il affiche `All three parts correct!` suivi du flag.

## Casser les trois hashs MD5

### Partie 2 : brute-force (36⁴)

La partie 2 ne fait que 4 caractères sur l'alphabet `[a-z0-9]`, soit `36^4 = 1 679 616` combinaisons. Un simple script Python en vient à bout en environ une seconde :

```python
for tup in itertools.product(alpha, repeat=4):
    s = ''.join(tup)
    if hashlib.md5(s.encode()).hexdigest() == 'c509fdd0714e635f19595cb161253ef5':
        print(s)
```

Résultat : **`th3n`** (« then » en leet).

### Parties 1 et 3 : mots + leet

`36^7 ≈ 7,8 × 10¹⁰` combinaisons, trop pour un brute-force naïf en Python. L'énoncé parle de « word game » et la partie 2 est un mot anglais en leetspeak (`th3n`). On génère donc les variantes leet de tous les mots de 7 lettres des wordlists locales (`rockyou.txt`, `/usr/share/dict/*`) avec les substitutions habituelles :

```
a->4  e->3  i->1  o->0  s->5  t->7  l->1  g->9  b->8  z->2  r->2
```

On retrouve ainsi :

- partie 1 : **`3x3cut3`** (« execute ») ;
- partie 3 : **`d3crypt`** (« decrypt »).

Le script de cassage est `crack_wordle_hashes.py` dans le dossier du challenge. Le script `solve.py` ci-dessous va plus loin : il déchiffre automatiquement les quatre chunks, lit les hashs cibles, vérifie les trois réponses et rejoue le binaire.

## Vérifier contre le vrai binaire

On peut lancer le vrai binaire avec les trois réponses :

```bash
printf '3x3cut3\nth3n\nd3crypt\n' | ./chained_wordle
```

Sortie :

```
Chained Wordle
Three parts. One guess per part. A wrong guess ends the game.
Part 1 (7 characters): Correct.
Part 2 (4 characters): Correct.
Part 3 (7 characters): Correct.

All three parts correct!
shellmates{3x3cut3_th3n_d3crypt}
```

Les hashs intermédiaires et le hash final confirment le résultat :

- `md5("3x3cut3") = 1f4b97280c7044ccdffaec71835649b8` ✔
- `md5("th3n")    = c509fdd0714e635f19595cb161253ef5` ✔
- `md5("d3crypt") = b3a063282589a7de75af7c9ed3c51adc` ✔
- `md5("shellmates{3x3cut3_th3n_d3crypt}") = b79ad3aee5fef5aa02e28dfefff2fee6` ✔ (hash stocké dans `.fin`)

## Le script complet

Le solveur `challenges/Reverse/chained-wordle/solve.py` reprend toute la chaîne : déchiffrement des quatre sections, lecture des structures `CHNK`, validation des trois réponses contre les hashs, vérification du MD5 final et exécution du binaire original dans un répertoire temporaire.

```python
#!/usr/bin/env python3
"""Solve Chained Wordle (BSides Algiers 2k26, Reverse, id 62).

Le binaire est un ELF strippé contenant quatre sections chiffrées :
  .chk1 (partie 1), .chk2 (partie 2), .chk3 (partie 3) et .fin.
Chaque étage est déchiffré à la volée avec un xorshift32 dont la graine est
les 4 premiers octets du MD5 de la réponse précédente, puis exécuté.

La partie 1 utilise la graine fixe 0xb10c5eed (visible dans main à 0x401006).
On retrouve ensuite la chaîne MD5 -> graine suivante en lisant les structures
"CHNK" déchiffrées.

Usage: python3 solve.py
"""
import hashlib
import struct
from pathlib import Path

BASE = Path(__file__).resolve().parent
BINARY = BASE / "chained_wordle"
ALPHABET = b"abcdefghijklmnopqrstuvwxyz0123456789"


def decrypt_chunk(data: bytes, off: int, size: int, seed: int) -> bytes:
    """Reproduit 0x400cd0 : xorshift32 + ror(al,3) - i ^ k."""
    out = bytearray()
    for i in range(size):
        seed ^= (seed << 13) & 0xFFFFFFFF
        seed ^= seed >> 17
        seed ^= (seed << 5) & 0xFFFFFFFF
        seed &= 0xFFFFFFFF
        al = data[off + i]
        al = ((al >> 3) | (al << 5)) & 0xFF  # ror al, 3
        out.append((((al - i) & 0xFFFFFFFF) ^ seed) & 0xFF)
    return bytes(out)


def read_struct(buf: bytes, off: int):
    """Lit un 'CHNK' + longueur (1 octet) + MD5 cible (16 octets)."""
    assert buf[off:off + 4] == b"CHNK", buf[off:off + 4]
    ln = buf[off + 4]
    digest = buf[off + 5:off + 21]
    return ln, digest


def main():
    data = BINARY.read_bytes()

    # --- Étage 1 : .chk1 avec la graine fixe 0xb10c5eed -------------------
    chk1 = decrypt_chunk(data, 0x3000, 0x2CF, 0xB10C5EED)
    assert chk1[:4] == b"\xf3\x0f\x1e\xfa"  # endbr64

    len1, digest1 = read_struct(chk1, 0x220)     # 0x403220
    seed2 = struct.unpack("<I", digest1[:4])[0]
    print(f"[1] longueur={len1}  md5={digest1.hex()}  seed2={seed2:#x}")

    # --- Étage 2 : .chk2, graine = premiers 4 octets de digest1 -----------
    chk2 = decrypt_chunk(data, 0x4000, 0xD5, seed2)
    assert chk2[:4] == b"\xf3\x0f\x1e\xfa"
    len2, digest2 = read_struct(chk2, 0xC0)      # 0x4040c0
    seed3 = struct.unpack("<I", digest2[:4])[0]
    print(f"[2] longueur={len2}  md5={digest2.hex()}  seed3={seed3:#x}")

    # --- Étage 3 : .chk3 ---------------------------------------------------
    chk3 = decrypt_chunk(data, 0x5000, 0xD5, seed3)
    assert chk3[:4] == b"\xf3\x0f\x1e\xfa"
    len3, digest3 = read_struct(chk3, 0xC0)      # 0x4050c0
    seed4 = struct.unpack("<I", digest3[:4])[0]
    print(f"[3] longueur={len3}  md5={digest3.hex()}  seed4={seed4:#x}")

    # --- Étage final : .fin, vérifie le MD5 de shellmates{p1_p2_p3} --------
    fin = decrypt_chunk(data, 0x6000, 0xD5, seed4)
    assert fin[:4] == b"\xf3\x0f\x1e\xfa"
    final_digest = fin[0xC5:0xD5]                # 0x4060c5
    print(f"[4] md5 final={final_digest.hex()}")

    # --- Réponses trouvées par cassage MD5 --------------------------------
    # p2 : brute-force complet de l'alphabet (36^4 ~ 1.7M) en ~1 seconde.
    # p1/p3 : mots anglais + substitutions leet (a->4,e->3,i->1,o->0,...),
    #          sur les wordlists (rockyou, /usr/share/dict).
    parts = ["3x3cut3", "th3n", "d3crypt"]
    print("[*] réponses :", parts)

    # Vérifications par recoupement avec les hashs du binaire
    for p, target, ln in zip(parts, (digest1, digest2, digest3), (len1, len2, len3)):
        h = hashlib.md5(p.encode()).digest()
        assert len(p) == ln, (p, len(p), ln)
        assert h == target, (p, h.hex(), target.hex())
        assert all(c in ALPHABET for c in p.encode())

    flag = "shellmates{%s}" % "_".join(parts)
    assert hashlib.md5(flag.encode()).digest() == final_digest

    # Vérification finale en exécutant le vrai binaire en mode non-tty
    # (copie temporaire car le fichier fourni n'a pas le bit +x)
    import os
    import shutil
    import subprocess
    import tempfile
    tmpdir = tempfile.mkdtemp(prefix="wordle_")
    exe = os.path.join(tmpdir, "chained_wordle")
    shutil.copyfile(BINARY, exe)
    os.chmod(exe, 0o755)
    res = subprocess.run(
        [exe], input=("\n".join(parts) + "\n").encode(),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10,
    )
    out = res.stdout.decode(errors="replace")
    assert flag in out, out
    print("[+] sortie du binaire :")
    print(out)
    print("[+] FLAG =", flag)


if __name__ == "__main__":
    main()
```

## Le flag

```text
shellmates{3x3cut3_th3n_d3crypt}
```
