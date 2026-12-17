# CodeCracker — Writeup

- **Challenge :** CodeCracker (`id: 81`)
- **Catégorie :** warmup (reverse)
- **Points :** 250
- **Auteur :** t4k1
- **Fichiers fournis :** `CodeCracker.part-00` (80 Mo) et `CodeCracker.part-01` (~40 Mo)
- **Flag :** `shellmates{w3lc0m3_t0_th3_cr3w_r00k13}`

## 1. Contexte et énoncé

> Welcome to the crew, Rockey. You said you could crack any safe.
> Let's see you prove it.
>
> Download both parts, then join them with
> `cat CodeCracker.part-00 CodeCracker.part-01 > CodeCracker.AppImage`
> before launching the AppImage.

On a donc un coffre-fort électronique (une application Electron) dont il faut trouver la combinaison à trois chiffres. Le flag s'affiche lorsque le bon code est entré.

## 2. Reconstitution et extraction de l'AppImage

On concatène d'abord les deux morceaux :

```bash
cat CodeCracker.part-00 CodeCracker.part-01 > CodeCracker.AppImage
chmod +x CodeCracker.AppImage
file CodeCracker.AppImage
```

```text
CodeCracker.AppImage: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 2.6.18, stripped
```

C'est une AppImage classique. Inutile de lancer l'interface graphique : on peut extraire tout son contenu sans FUSE avec `--appimage-extract` :

```bash
./CodeCracker.AppImage --appimage-extract
ls squashfs-root
```

On trouve notamment :

```text
squashfs-root/resources/app.asar
squashfs-root/codecracker        # binaire Electron
...
```

Toute la logique de l'application est dans `resources/app.asar`. Un fichier `.asar` est une archive simple : un petit en-tête JSON qui décrit l'arborescence, suivi des contenus des fichiers. On peut soit utiliser `npx asar extract`, soit le faire directement en Python (pas besoin d'installer quoi que ce soit). Le script [`solve.py`](../../challenges/warmup/codecracker/solve.py) lit l'en-tête et en extrait `src/renderer.js`.

Petit rappel sur le format asar :

```text
uint32  4                       (taille du champ taille)
uint32  header_size
uint32  ...
uint32  json_length
bytes   json_length octets de JSON
...     données des fichiers, aux offsets indiqués dans le JSON
```

L'adresse de base des données est `8 + header_size`.

## 3. Analyse de `renderer.js`

Le fichier intéressant est `squashfs-root/.../src/renderer.js`. On y trouve :

```javascript
const sealedFlag = [
  0x47, 0x5a, 0x55, 0x58, 0x5e, 0x5d, 0x55, 0x46,
  0x55, 0x47, 0x49, 0x47, 0x07, 0x5e, 0x53, 0x04,
  0x5f, 0x03, 0x6b, 0x46, 0x00, 0x6b, 0x46, 0x58,
  0x07, 0x6d, 0x53, 0x46, 0x01, 0x47, 0x6b, 0x40,
  0x00, 0x04, 0x59, 0x01, 0x07, 0x4f
];

function decodeFlag(code) {
  const bytes = sealedFlag.map((byte, i) => byte ^ code.charCodeAt(i % code.length));
  return String.fromCharCode(...bytes);
}
```

Et dans la fonction `pullHandle()` :

```javascript
const code = inputs.map((input) => input.value).join('');
const contents = decodeFlag(code);
if (!contents.startsWith('she')) {
    ...
    statusLine.textContent = 'Locked. Try another combination.';
    return;
}
...
flag.textContent = contents;
```

Le mécanisme est donc un simple XOR entre chaque octet de `sealedFlag` et les caractères ASCII du code à trois chiffres, répété cycliquement (`i % code.length`). Le code est composé de trois chiffres (`000` à `999`), donc l'espace total est de 1000 possibilités : un brute force trivial suffit.

Bonus : on peut même retrouver le code directement sans brute force. Le flag commence par `shellmates{`, donc :

```text
sealedFlag[0] ^ 's' = 0x47 ^ 0x73 = 0x34 = '4'
sealedFlag[1] ^ 'h' = 0x5a ^ 0x68 = 0x32 = '2'
sealedFlag[2] ^ 'e' = 0x55 ^ 0x65 = 0x30 = '0'
```

Le code est donc `420`.

## 4. Résolution

Le script [`solve.py`](../../challenges/warmup/codecracker/solve.py) fait tout le pipeline :

1. reconstitue `CodeCracker.AppImage` dans un dossier temporaire ;
2. l'extrait avec `--appimage-extract` ;
3. lit `src/renderer.js` depuis `resources/app.asar` (sans outil externe) ;
4. récupère le tableau `sealedFlag` ;
5. déduit le code via les 3 premiers octets, puis teste les 1000 codes et vérifie que le résultat commence par `shellmates{`.

Sortie :

```text
$ python3 solve.py
[*] Reconstitution de l'AppImage...
[*] Extraction du squashfs...
[+] Code deduit des 3 premiers octets : 420
[+] Code valide : 420
[+] FLAG = shellmates{w3lc0m3_t0_th3_cr3w_r00k13}
```

On peut aussi vérifier à la main avec le code `420` :

```python
sealed = [...]
code = "420"
flag = ''.join(chr(b ^ ord(code[i % 3])) for i, b in enumerate(sealed))
print(flag)
# shellmates{w3lc0m3_t0_th3_cr3w_r00k13}
```

Le résultat est bien une chaîne lisible, préfixée par `shellmates{` et terminée par `}`. La logique du `renderer.js` dit explicitement que `contents.startsWith('she')` est la condition d'ouverture : le flag est donc exactement celui affiché ci-dessus.

## 5. Pourquoi ça marche (et ce qu'il faut retenir)

- Une application Electron embarque son code source JavaScript dans `resources/app.asar`. Ce n'est pas de la vraie compilation : le code est directement lisible (voire même en clair dans l'AppImage).
- Un secret « scellé » par XOR avec un code court est trivial à casser par force brute (1000 combinaisons ici) ; le préfixe connu du flag permet en plus de retrouver le code instantanément.
- `--appimage-extract` est le réflexe de base pour inspecter une AppImage sans avoir à la lancer ni à monter un système de fichiers.
- Savoir lire un ASAR à la main est utile quand `asar`/Node n'est pas installé.

### Erreurs de débutant fréquentes

- Essayer de lancer l'application dans un environnement sans affichage et bloquer là-dessus. Le code est dans les fichiers : l'interface n'est pas nécessaire.
- Chercher un binaire compliqué à désassembler alors que le JavaScript contient directement la fonction `decodeFlag`.
- Oublier de vérifier que la concaténation des deux parties est correcte (ordre `part-00` puis `part-01`) avant d'extraire l'AppImage.

## 6. Flag

```text
shellmates{w3lc0m3_t0_th3_cr3w_r00k13}
```
