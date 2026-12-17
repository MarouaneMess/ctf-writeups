# Chained Wordle — Reverse (id 62)

## Contexte / énoncé

> Our word game arrived chained.
>
> **Author:** H4ds

On nous fournit un unique binaire ELF x86-64 strippé : `chained_wordle` (31 Ko).
Au lancement, il demande trois morceaux de mot de passe (7, 4 puis 7 caractères)
et affiche :

```
Chained Wordle
Three parts. One guess per part. A wrong guess ends the game.
Part 1 (7 characters):
```

Le flag a le format `shellmates{partie1_partie2_partie3}`. Le but est de
retrouver les trois parties.

## Première analyse

```bash
file chained_wordle
# ELF 64-bit LSB executable, x86-64, dynamically linked, stripped

readelf -S chained_wordle | tail -25
```

On remarque tout de suite des sections inhabituelles :

```
[17] .chk1   PROGBITS  0000000000403000 ... taille 0x2cf
[18] .chk2   PROGBITS  0000000000404000 ... taille 0x0d5
[19] .chk3   PROGBITS  0000000000405000 ... taille 0x0d5
[20] .fin    PROGBITS  0000000000406000 ... taille 0x0d5
```

Les chaînes du binaire sont très parlantes :

```
Part %u (%u characters):
Correct.
shellmates{%s_%s_%s}
Final check failed.
All three parts correct!
abcdefghijklmnopqrstuvwxyz0123456789
mprotect
```

Le point d'entrée appelle `main` à `0x401000`. Ce « main » est en fait un petit
décodeur : il déchiffre `.chk1` en mémoire, la rend exécutable avec `mprotect`
et saute dedans. Chaque section `.chk*` déchiffrée fait de même avec la
suivante : c'est un chaînage de quatre mini-programmes chiffrés.

## Déchiffrement de la routine (0x400cd0)

![Ghidra — main() du binaire Chained Wordle](img/bsides/ghidra-chained-wordle.png)

*Capture Ghidra : `main()` à `0x401000` appelle la routine de déchiffrement xorshift avec la graine `0xb10c5eed`.*


En désassemblant `0x400cd0`, on comprend l'algorithme de « déchiffrement » :

- un générateur `xorshift32` est initialisé avec une graine de 32 bits ;
- pour chaque octet d'indice `i` :
  - on fait un `ror al, 3`,
  - on soustrait `i`,
  - on XOR avec l'octet courant du flux xorshift32.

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

En regardant `main` (`0x401000`), on voit l'appel :

```
rdi = 0x403000   ; début .chk1
rsi = 0x4032cf   ; fin
edx = 0xb10c5eed ; graine
```

Donc la graine de départ est fixe : `0xb10c5eed`.

## Étude des étages déchiffrés

### Étage 1 — `.chk1` (partie 1)

On déchiffre `.chk1` et on l'inspecte. À l'adresse `0x403051` (donc offset
`0x51` dans le chunk), elle appelle une fonction de saisie avec :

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

Le code calcule le MD5 de l'entrée utilisateur et le compare à ces 16 octets.
Le tampon de saisie est aussi validé par `strspn` contre l'alphabet
`abcdefghijklmnopqrstuvwxyz0123456789` : la partie 1 est donc composée de 7
caractères parmi `[a-z0-9]`.

En cas de succès, la chaîne est copiée dans une globale (`0x407320`), puis le
programme déchiffre `.chk2`. Détail malin : la graine du xorshift utilisée pour
`.chk2` n'est pas fixe, c'est le **premier mot de 32 bits du MD5 de la partie
1** (chargé depuis le digest calculé sur la pile, `mov edx, [rsp+0xf0]`).

### Étage 2 — `.chk2` (partie 2)

Même principe. On trouve à `0x4040c0` la structure :

```
"CHNK" 04 c509fdd0714e635f19595cb161253ef5
```

- longueur 4 ;
- MD5 cible `c509fdd0714e635f19595cb161253ef5` ;
- graine suivante = `0xd0fd09c5` (les 4 premiers octets du MD5).

### Étage 3 — `.chk3` (partie 3)

Structure à `0x4050c0` :

```
"CHNK" 07 b3a063282589a7de75af7c9ed3c51adc
```

- longueur 7 ;
- MD5 cible `b3a063282589a7de75af7c9ed3c51adc` ;
- graine finale = `0x2863a0b3`.

### Étage final — `.fin`

Le dernier chunk reconstruit la chaîne `shellmates{%s_%s_%s}` avec les trois
réponses stockées aux adresses `0x407320`, `0x40732d` et `0x40733a`, puis
vérifie le MD5 du flag complet contre :

```
b79ad3aee5fef5aa02e28dfefff2fee6
```

Si le hash correspond, il affiche `All three parts correct!` suivi du flag.

## Cassage des trois hashs MD5

### Partie 2 : brute-force (36⁴)

La partie 2 ne fait que 4 caractères sur l'alphabet `[a-z0-9]`, soit
`36^4 = 1 679 616` combinaisons. Un simple script Python en vient à bout en
environ une seconde :

```python
for tup in itertools.product(alpha, repeat=4):
    s = ''.join(tup)
    if hashlib.md5(s.encode()).hexdigest() == 'c509fdd0714e635f19595cb161253ef5':
        print(s)
```

Résultat : **`th3n`** (« then » en leet).

### Parties 1 et 3 : mots + leet

`36^7 ≈ 7,8 × 10¹⁰` combinaisons, trop pour un brute-force naïf en Python.
L'énoncé parle de « word game » et la partie 2 est un mot anglais en leetspeak
(`th3n`). On génère donc les variantes leet de tous les mots de 7 lettres des
wordlists locales (`rockyou.txt`, `/usr/share/dict/*`) avec les substitutions
habituelles :

```
a->4  e->3  i->1  o->0  s->5  t->7  l->1  g->9  b->8  z->2  r->2
```

On retrouve ainsi :

- partie 1 : **`3x3cut3`** (« execute »);
- partie 3 : **`d3crypt`** (« decrypt »).

Le script complet est disponible dans le dossier du challenge :
`crack_wordle_hashes.py`. Le script `solve.py` déchiffre automatiquement les
quatre chunks, lit les hashs cibles, vérifie les trois réponses et rejoue le
binaire.

## Vérification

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

Vérifications complémentaires :

- `md5("3x3cut3") = 1f4b97280c7044ccdffaec71835649b8` ✔
- `md5("th3n")    = c509fdd0714e635f19595cb161253ef5` ✔
- `md5("d3crypt") = b3a063282589a7de75af7c9ed3c51adc` ✔
- `md5("shellmates{3x3cut3_th3n_d3crypt}") = b79ad3aee5fef5aa02e28dfefff2fee6` ✔ (hash stocké dans `.fin`)

## Flag

```
shellmates{3x3cut3_th3n_d3crypt}
```

## Pourquoi ça marche / leçons pour débutants

1. **Ne pas avoir peur des sections bizarres.** Ici `.chk1`, `.chk2`, etc. sont
   simplement des blobs de code chiffrés, chargés à des adresses fixes et rendus
   exécutables par `mprotect`. `readelf -S` les met immédiatement en évidence.
2. **Le déchiffrement est souvent plus simple qu'il n'y paraît.** Trois
   opérations par octet (rotation, soustraction de l'indice, XOR avec un PRNG
   xorshift) suffisent à rendre le code méconnaissable à `objdump`.
3. **Chaînage :** la graine du chunk suivant est dérivée du hash de la réponse
   courante. Il faut donc déchiffrer les chunks dans l'ordre et lire les
   structures `CHNK`.
4. **Les hashs MD5 ne sont pas tous incassables.** Un espace de 4 caractères
   tombe en une seconde ; pour les plus longs, les listes de mots et les
   transformations leet sont très efficaces quand l'énoncé donne un indice
   (« word game »). Utiliser `rockyou.txt` et `/usr/share/dict` est souvent
   rentable avant de lancer un brute-force exhaustif.
5. **Toujours recouper :** on valide chaque hash intermédiaire, le hash final et
   la sortie réelle du binaire, pas seulement une intuition sur le flag.
