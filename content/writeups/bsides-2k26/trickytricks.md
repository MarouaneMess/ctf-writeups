# TrickyTricks — Reverse (500 pts)

- **ID** : 65
- **Catégorie** : Reverse
- **Auteur** : H4ds
- **Fichiers fournis** : `TrickyTricks` (ELF x86-64 strippé), `flag.enc` (38 octets)
- **Flag** : `shellmates{4n07h3r_7r1ck_up_my_sl33v3}`

---

## 1. Contexte et énoncé

> *This binary encrypts my gamingpad. Can you reveal what it really does?*

On dispose d'un exécutable Linux 64 bits `TrickyTricks` et d'un fichier `flag.enc` de 38 octets. Le binaire, quand on le lance, demande un texte et écrit un fichier `flag.enc` : c'est donc un chiffreur. Le flag fourni a été chiffré par ce programme sur la machine de l'auteur. Il faut retrouver la méthode et déchiffrer `flag.enc`.

Petit détail de l'énoncé : « my **gamingpad** ». C'est probablement un indice sur la distribution Linux de l'auteur (une distribution orientée gaming). On y reviendra.

---

## 2. Premières observations

```bash
file TrickyTricks
readelf -S -W TrickyTricks
strings -a TrickyTricks | head
```

Le binaire est un ELF PIE strippé, avec pas mal d'imports inhabituels pour un simple chiffreur :

```
ptrace, fork, socketpair, pthread_create, pthread_mutex_lock,
pthread_join, prctl, getppid, raise, nanosleep, clock_gettime,
mprotect, sysconf
```

Et surtout une section étonnante dans la table des sections :

```
[17] tricky    PROGBITS    0x35c4    0x35c4    0xa9d    AX
```

Une section exécutable nommée `tricky`, de `0xa9d` octets, à l'adresse `0x35c4`, avec une apparence de données aléatoires (entropie élevée). C'est clairement du code chiffré, déchiffré à l'exécution.

### Anti-debug

Si on lance le binaire sous `strace` ou `gdb`, on tombe vite sur :

```
No tracing allowed!
```

La fonction `main` (à `0x2620`) appelle une grosse fonction à `0x3110` qui :

- crée une `socketpair`,
- fait un `fork`,
- utilise `ptrace(PTRACE_TRACEME)` dans l'enfant,
- vérifie `getppid()`, `prctl(PR_SET_PDEATHSIG, SIGKILL)`, `raise(SIGSTOP)` etc.,
- surveille `/proc/self/status` (on retrouve les chaînes chiffrées `TracerPid:`),
- joue avec `clock_gettime`/`nanosleep` pour détecter un ralentissement dû à un debugger.

En revanche, lancé normalement, le programme fonctionne :

```bash
cp TrickyTricks /tmp/.../TrickyTricks && chmod +x TrickyTricks
cd /tmp/... && printf 'AAAA' | ./TrickyTricks
# Enter text: Encrypted text written to flag.enc
# hexdump flag.enc => 1e79aac6
```

Pas besoin de combattre l'anti-debug : toute la partie utile est dans la section `.tricky` déchiffrée par le programme lui-même.

---

## 3. Déchiffrer la section `.tricky`

Dans le code non chiffré (`.text`), la fonction à `0x3500` fait exactement ceci :

1. vérifie un « magic » dans `.data` (`0xc0ffee00d15ea5ed`) pour ne s'exécuter qu'une fois ;
2. `sysconf(_SC_PAGESIZE)` puis `mprotect` pour rendre la page de `.tricky` lisible/écrite/exécutable ;
3. parcourt les `0x4061 - 0x35c4 = 0xa9d` octets à partir de `0x35c4` et applique :

```c
for (i = 0; i < 0xa9d; i++)
    buf[i] ^= (key[i & 0x0f] + i) & 0xff;
```

où `key` est la constante de 16 octets située en `.rodata` à `0x5200` :

```
9e 37 79 b9 7f 15 2c 81 4a d0 6e 28 af 1c 63 b5
```

4. remet la page en lecture/exécution et efface le magic.

On peut reproduire ça hors ligne en Python (c'est ce que fait `solve.py`) et obtenir un code x86-64 tout à fait lisible. La section déchiffrée contient notamment le désassemblage de la vraie logique du challenge.

---

## 4. Que fait réellement le binaire ?

Une fois `.tricky` déchiffrée, on voit que le « main » réel est à `0x3903` (c'est le pointeur passé à la fonction `0x3110` au moment de l'appel `call r14`). En résumé, il fait :

1. Affiche `Enter text: ` — la chaîne est stockée XORée par `0x3d` à `0x5068` ;
2. Lit une ligne avec `getline` sur `stdin` ;
3. Valide que l'entrée est de l'UTF-8 correct et retire `\n`/`\r` ;
4. Appelle une fonction à `0x3bda` ;
5. Calcule le SHA-256 du résultat de `0x3bda` (la fonction `0x3c39` est une implémentation complète de SHA-256 : padding, schedule, 64 rondes, constantes XORées dans `.rodata`) ;
6. Chiffre le texte saisi avec **RC4** (fonction `0x3f6a` : KSA + PRGA classiques) en utilisant comme clé les 32 octets du SHA-256 ;
7. Écrit le résultat dans `flag.enc` (le nom de fichier `flag.enc` est lui aussi XORé par `0x2e` à `0x5038`) ;
8. Affiche `Encrypted text written to flag.enc\n` (XORé par `0x71` à `0x5040`).

Le point crucial est donc la fonction `0x3bda`.

### 4.1 Ce que fait `0x3bda`

Elle déchiffre une chaîne de 15 octets à `0x50c0` avec XOR `0x6b` :

```
5d 17 06 11 5d 1d 01 5f 00 17 1e 17 13 01 17  XOR 0x6b
=> "/etc/os-release"
```

Puis elle appelle `0x3a5f("/etc/os-release")`, qui :

- ouvre le fichier en `"rb"` ;
- lit tout son contenu ;
- appelle `0x391d` pour chercher la ligne `NAME=...` (la clé `"NAME"` est stockée XORée par `0x91` à `0x50b8`) ;
- retire les guillemets et les espaces ;
- renvoie une copie allouée de la valeur de `NAME`.

Donc, sur la machine de l'auteur :

```
clé RC4 = SHA-256( valeur de NAME dans /etc/os-release )
```

Le chiffrement du fichier `flag.enc` est donc :

```
flag.enc = RC4( clé = SHA-256(NAME), plaintext = flag )
```

Et comme RC4 est symétrique, pour déchiffrer il suffit de connaître le `NAME` utilisé.

---

## 5. Retrouver le `NAME` de la distribution

Sur notre machine (Kali), `NAME="Kali GNU/Linux"`. On peut vérifier que notre compréhension de l'algorithme est exacte : le binaire, lancé sur l'entrée `AAAA`, produit `1e79aac6`. Or :

```python
key = SHA256(b"Kali GNU/Linux")
RC4(key, b"AAAA") == bytes.fromhex("1e79aac6")
```

Ça matche parfaitement : le modèle est validé.

Pour `flag.enc`, il faut trouver le `NAME` de la machine de l'auteur. L'énoncé parle de « gamingpad » : on teste donc les distributions Linux connues, en particulier celles orientées gaming :

`Bazzite`, `SteamOS`, `Nobara Linux`, `Garuda Linux`, `CachyOS`, `PikaOS`, `ChimeraOS`, etc., ainsi que les distributions classiques.

Un script teste chaque candidat : `SHA-256(candidat)` → clé RC4 → déchiffrement de `flag.enc` → on regarde si le résultat est un texte imprimable commençant par `shellmates{`.

Premier hit :

```
NAME = "Bazzite"
clé  = e56d9ba4f5551d07412cad70537c2cd696f3ac5949643828e2b70fae4633e0b2
flag = shellmates{4n07h3r_7r1ck_up_my_sl33v3}
```

Bazzite est bien une distribution Linux « gaming » (image Fedora Atomic optimisée pour le jeu, notamment sur Steam Deck / PC de salon), ce qui colle parfaitement à l'indice « gamingpad ».

---

## 6. Résolution et vérification

Le script `solve.py` dans `challenges/Reverse/trickytricks/` :

1. reproduit le déchiffrement de `.tricky` et écrit `tricky.dec.bin` pour inspection ;
2. essaie la liste de distributions ;
3. affiche le flag et vérifie par ré-encryption RC4 que l'on retombe sur `flag.enc`.

```bash
cd challenges/Reverse/trickytricks
python3 solve.py
```

Sortie :

```
[*] section .tricky déchiffrée -> tricky.dec.bin (2717 octets, 'Enter text:' visible dedans)
[*] NAME /etc/os-release trouvé : 'Bazzite'
[*] clé RC4 (SHA-256)           : e56d9ba4f5551d07412cad70537c2cd696f3ac5949643828e2b70fae4633e0b2
[+] FLAG                        : shellmates{4n07h3r_7r1ck_up_my_sl33v3}
```

Vérifications par recoupement :

- le déchiffrement avec `SHA-256("Bazzite")` donne un texte parfaitement lisible au format `shellmates{...}` ;
- le ré-encryptage RC4 redonne exactement les 38 octets de `flag.enc` ;
- l'implémentation Python (SHA-256 + RC4) reproduit à l'octet près la sortie du vrai binaire sur notre machine (`Kali GNU/Linux` + `AAAA` → `1e79aac6`).

Flag final :

```
shellmates{4n07h3r_7r1ck_up_my_sl33v3}
```

---

## 7. Leçons / erreurs de débutant

- **L'anti-debug n'est pas le chiffrement** : `ptrace`, `TracerPid`, timers… tout ça protège l'exécution, mais la section `.tricky` est déchiffrée par une simple boucle XOR qu'on peut reproduire statiquement en 5 lignes. Identifier une section exécutable « bizarre » et la fonction `mprotect` associée fait gagner beaucoup de temps.
- **Ne pas lancer le binaire sous `strace`/`gdb` sans réfléchir** : ici ça déclenche `No tracing allowed!`. On peut tout de même exécuter le binaire normalement pour observer les entrées/sorties, et faire le reste en statique.
- **Reconnaître les primitives crypto** : la présence de `0x428a2f98`/constantes de rondes et d'un schedule de message montre que `0x3c39` est SHA-256 ; le KSA/PRGA avec S-box de 256 octets montre que `0x3f6a` est RC4. Pas besoin de réinventer la roue.
- **La clé dépend de l'environnement** : le piège principal est de croire que SHA-256 porte directement sur le texte. Ici, c'est SHA-256 du champ `NAME` de `/etc/os-release`. L'indice « gaming » de l'énoncé oriente vers Bazzite.
- **Attention aux guillemets/retours ligne** de `/etc/os-release` : `NAME="Bazzite"` → la valeur utilisée est `Bazzite` sans guillemets (le parseur de `0x391d` les retire).
- **Vérifier son modèle** : reproduire le chiffrement d'une entrée connue avec son propre OS (`Kali GNU/Linux` → `1e79aac6`) permet de s'assurer qu'on a bien compris le padding SHA-256 et RC4 avant de brute-forcer les noms de distributions.

Fichiers produits dans `challenges/Reverse/trickytricks/` :

- `solve.py` : déchiffrement de section + brute-force des distributions + vérification ;
- `tricky.dec.bin` : section `.tricky` déchiffrée (analyse) ;
- `terminal_capture.txt` : trace de l'exécution du solveur.
