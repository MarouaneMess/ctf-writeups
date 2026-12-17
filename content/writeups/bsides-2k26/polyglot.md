# Polyglot — Misc (id 99)

## Énoncé

> You put "polyglot programmer" on your CV.  
> Time to prove it.
>
> **Author:** t4k1

Le service fournit `server.py`. Il choisit un token aléatoire de 16 caractères (`[a-z0-9]`), puis exécute **le même fichier** avec quatre interpréteurs, en leur passant le token sur l'entrée standard :

| Interpréteur | Commande | Transformation attendue |
|---|---|---|
| Python 3 | `python3 <fichier>` | token inversé (`reversed`) |
| Node.js | `node <fichier>` | token en majuscules (`uppercase`) |
| Ruby | `ruby <fichier>` | token répété deux fois (`twice`) |
| Bash | `bash <fichier>` | longueur du token en décimal (`length`) |

Extrait de `server.py` :

```python
LANGS = [
    ("python3", ["python3"], "reversed",  lambda t: t[::-1]),
    ("node",    ["node"],    "uppercase", lambda t: t.upper()),
    ("ruby",    ["ruby"],    "twice",     lambda t: t * 2),
    ("bash",    ["bash"],    "length",    lambda t: str(len(t))),
]
...
for name, cmd, _, expect in LANGS:
    out = run(cmd, path, token)
    want = expect(token)
    if out.decode().strip() == want:
        ...
```

Le code est limité à 4096 octets et chaque interpréteur a 3 secondes de CPU. Le token est toujours de 16 caractères. Le fichier reçu en base64 n'a pas d'extension : c'est un simple fichier texte.

## Objectif : un vrai polyglotte Python / Node / Ruby / Bash

Il faut un fichier syntaxiquement valide dans les quatre langages, mais dont l'exécution produit quatre sorties différentes. Les astuces utilisées :

1. **Les chaînes multi-lignes avec `\` en fin de ligne** sont valides en Python, JavaScript, Ruby et Bash.
2. **Les commentaires et chaînes ne se terminent pas au même endroit selon le langage** :
   - `//` est un commentaire de ligne en JavaScript, mais une division entière `//` en Python et un début de regex en Ruby.
   - `'''` ouvre une chaîne triple en Python, mais en Ruby/Bash ce sont des chaînes simples vides/accolées.
   - `/* ... */` est un commentaire multi-ligne en JavaScript.
   - `#{ ... }` est une interpolation exécutée en Ruby, mais du texte inerte dans une chaîne Python/JS/Bash.
   - `"` en Bash peut ouvrir une chaîne multi-ligne qui avale tout le reste du fichier jusqu'au prochain `"`.
3. **Bash accepte une ligne de commande non finie** : tant qu'une chaîne double n'est pas refermée, il attend la suite ; une fois refermée, il exécute la commande complète et peut faire `exit`.

## Le fichier final

```text
"#{puts STDIN.read.strip*2; exit}\
";
x=1;1//1/x; q='''xy'; r="
console.log(require('fs').readFileSync(0,'utf8').trim().toUpperCase()); /*
#*/
1//;''' ; import sys; print(sys.stdin.read().strip()[::-1])
1//1#"; echo 16; exit # /
```

Ce fichier est stocké dans `challenges/misc/polyglot/polyglot_payload.txt`.

## Explication interpréteur par interpréteur

### Ruby

La première ligne commence par une chaîne double :

```ruby
"#{puts STDIN.read.strip*2; exit}\
"
```

Ruby évalue l'interpolation `#{...}` pendant l'évaluation de la chaîne :

- `STDIN.read.strip` lit le token et enlève le saut de ligne ;
- `*2` le duplique ;
- `puts` l'affiche ;
- `exit` termine immédiatement Ruby.

C'est gagné pour Ruby : il affiche `token + token`. Le reste du fichier doit simplement rester **syntaxiquement valide** pour Ruby (Ruby parse tout le fichier avant de l'exécuter). C'est le cas : les chaînes ouvertes/fermées avec `q='''...` et `r="..."` se referment bien, et les `1//...` sont des expressions valides.

### Bash

En Bash, la ligne 1 ouvre une chaîne double. Le `\` en fin de ligne 1 est une continuation de ligne à l'intérieur de la chaîne. La ligne 2 contient `";` : le premier `"` ferme la chaîne.

Bash essaie donc d'exécuter une commande dont le nom est le contenu de la chaîne (`#{puts ...}`) : elle n'existe pas, Bash écrit une erreur sur stderr (ignoré par `server.py`, qui redirige stderr vers `/dev/null`) et continue.

Ligne 3 :

```bash
x=1;1//1/x; q='''xy'; r="
```

Bash comprend :

- `x=1` : affectation ;
- `1//1/x` : commande inexistante (stderr ignoré) ;
- `q='''xy'` : affectation `q=xy` (les deux premiers `'` forment une chaîne vide, puis `'xy'` est une chaîne simple) ;
- `r="` : ouvre une chaîne double qui va avaler les lignes 4 à 7 jusqu'au prochain guillemet.

À la ligne 7 :

```bash
1//1#"; echo 16; exit # /
```

Le `"` ferme la chaîne de `r=...`. Bash voit alors :

- `r="..."` : affectation ;
- `echo 16` : affiche `16` sur stdout ;
- `exit` : termine Bash immédiatement (le reste `# /` est un commentaire).

Pourquoi `16` est-il correct ? Parce que le token généré par `server.py` fait toujours 16 caractères :

```python
token = random.choice(string.ascii_lowercase) + "".join(
    random.choices(string.ascii_lowercase + string.digits, k=15))
```

1 + 15 = 16, et le mélange `random.sample` conserve la longueur.

### Python 3

Ligne 1-2 : la chaîne double avec continuation `\` est une simple expression inerte (l'interpolation `#{...}` n'existe pas en Python).

Ligne 3 :

```python
x=1;1//1/x; q='''xy'; r="
...
```

En Python :

- `x=1` puis `1//1/x` valide (1 // 1 / 1.0) ;
- `q='''` ouvre une chaîne triple-simple qui contient tout ce qui suit jusqu'à la ligne 6.

Ligne 6 :

```python
1//;''' ; import sys; print(sys.stdin.read().strip()[::-1])
```

La partie avant `'''` est dans la chaîne ; le `'''` referme la chaîne triple. Le Python exécute ensuite :

```python
import sys; print(sys.stdin.read().strip()[::-1])
```

qui lit le token, retire le retour à la ligne et affiche l'inverse. La ligne 7 `1//1#"; echo 16; exit # /` commence par une expression `1//1` puis `#` démarre un commentaire Python qui masque tout le reste, y compris le `"` qui a refermé la chaîne Bash/Ruby.

### Node.js

Ligne 1-2 : chaîne JS avec continuation, sans effet (le `#{...}` est du texte).

Ligne 3 :

```javascript
x=1;1//1/x; q='''xy'; r="
```

JavaScript tokenise `x=1;1` puis voit `//` : c'est un commentaire de ligne qui avale tout le reste de la ligne 3.

Ligne 4 :

```javascript
console.log(require('fs').readFileSync(0,'utf8').trim().toUpperCase()); /*
```

Node exécute ce code : lecture de stdin (`fd 0`), suppression du `\n`, passage en majuscules, affichage. Puis `/*` ouvre un commentaire bloc.

Ligne 5 :

```text
#*/
```

Le `#` est à l'intérieur du commentaire bloc, puis `*/` referme le commentaire.

Ligne 6 et ligne 7 commencent par `1//` : JavaScript voit l'expression `1` puis un commentaire de ligne qui avale le reste, y compris le code Python et la commande Bash. Node ne plante donc pas sur la syntaxe Python.

## Test local

Avant d'envoyer sur le service, on peut tester le fichier avec les quatre interpréteurs :

```bash
TOKEN='qlfwoxd2clqc76ze'

printf '%s\n' "$TOKEN" | python3 polyglot_payload.txt
# ez67cqlc2dxowflq

printf '%s\n' "$TOKEN" | node polyglot_payload.txt
# QLFWOXD2CLQC76ZE

printf '%s\n' "$TOKEN" | ruby polyglot_payload.txt
# qlfwoxd2clqc76zeqlfwoxd2clqc76ze

printf '%s\n' "$TOKEN" | bash polyglot_payload.txt
# 16
```

On peut aussi vérifier la syntaxe :

```bash
python3 -c "import ast; ast.parse(open('polyglot_payload.txt').read()); print('python ok')"
ruby -c polyglot_payload.txt
bash -n polyglot_payload.txt
# Pour Node, copier en .js car --check refuse une extension inconnue :
cp polyglot_payload.txt /tmp/p.js && node --check /tmp/p.js
```

## Envoi au service

Le service affiche `file (base64):`, on envoie le fichier encodé en base64 :

```bash
python3 challenges/misc/polyglot/solve.py <host>
```

Sortie observée :

```text
token: 55qmo43r1vk3akko
python3  -> reversed
node     -> uppercase
ruby     -> twice
bash     -> length
file (base64):

  [v] python3  okka3kv1r34omq55
  [v] node     55QMO43R1VK3AKKO
  [v] ruby     55qmo43r1vk3akko55qmo43r1vk3akko
  [v] bash     16

[+] Everyone understood you: shellmates{0n3_f1l3_f0ur_t0ngu3s_r34l_p0lygl0t}
```

## Erreur de débutant rencontrée

La première version utilisait `$(...)` en Bash avec une redirection vers `/proc/$$/fd/1` et un `kill -9 $$` pour éviter que Bash ne continue dans le reste du fichier. En local cela fonctionnait, mais sur l'instance distante la sortie Bash revenait vide (accès/écriture via `/proc` ou timing du sous-shell différent selon l'environnement). La solution propre a été de laisser Bash rester dans une chaîne double multi-ligne (lignes 3 à 7) puis de fermer cette chaîne juste avant `echo 16; exit`, sans `$(...)`, sans `/proc` et sans `kill`. C'est aussi plus lisible et plus robuste.

## Flag

```text
shellmates{0n3_f1l3_f0ur_t0ngu3s_r34l_p0lygl0t}
```

## Ce qu'il faut retenir

- Un polyglotte repose sur les différences de lexing : commentaires (`//`, `#`, `/* */`), chaînes multi-lignes (`\` + newline), chaînes triples, interpolations (`#{}` Ruby), quotes BASH.
- Penser à la différence entre **parser tout le fichier** (Python, Ruby, Node) et **exécuter ligne par ligne** (Bash) : Bash peut faire `exit` avant de lire le reste, à condition que la ligne courante soit syntaxiquement complète.
- Il est souvent plus simple d'utiliser des constructions naturelles (ici `"...#{...}"` Ruby et la chaîne multi-ligne Bash) que des astuces fragiles dépendant de `/proc` ou de sous-shells.
