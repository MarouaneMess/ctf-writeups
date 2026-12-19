# Polyglot — Misc (id 99)

> You put "polyglot programmer" on your CV.
> Time to prove it.
>
> **Author:** t4k1

Le service fourni avec le challenge ne fait pas de magie noire : il prend un fichier texte unique, le passe successivement à quatre interpréteurs (Python 3, Node.js, Ruby et Bash) et vérifie que chacun produit une sortie différente à partir du même token aléatoire lu sur l'entrée standard. Le fichier n'a pas d'extension et ne doit pas dépasser 4 096 octets ; chaque exécution dispose de 3 secondes de CPU. Il faut donc écrire un vrai polyglotte, à la fois valide et fonctionnel dans les quatre langages.

## Le service et ses quatre interpréteurs

Le code de `server.py` génère d'abord un token de 16 caractères, puis le mélange avant de le passer sur `stdin` à chaque interpréteur. Le tableau `LANGS` définit la transformation attendue pour chacun :

| Interpréteur | Commande | Transformation attendue |
|---|---|---|
| Python 3 | `python3 <fichier>` | token inversé (`reversed`) |
| Node.js | `node <fichier>` | token en majuscules (`uppercase`) |
| Ruby | `ruby <fichier>` | token répété deux fois (`twice`) |
| Bash | `bash <fichier>` | longueur du token en décimal (`length`) |

L'extrait central du serveur montre le mécanisme de vérification :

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

Le token généré fait toujours exactement 16 caractères, c'est ce qui rend la réponse Bash prévisible (`echo 16`). Le serveur redirige `stderr` vers `/dev/null`, compare `stdout` après `strip()` et exécute chaque interpréteur avec `nobody` dans un répertoire temporaire. Une erreur de syntaxe ou une exception non rattrapée dans l'un des langages élimine le fichier, mais des messages sur `stderr` ou des commandes Bash introuvables sont sans conséquence tant que le code continue et que `stdout` finit par contenir la bonne valeur.

## Construire un fichier qui change de langue

L'astuce consiste à empiler des constructions dont le découpage lexical diffère selon le langage, pour que chaque interpréteur « voie » un programme différent dans le même texte. Plusieurs propriétés se combinent ici :

- une chaîne multi-ligne terminée par un antislash `\` en fin de ligne est valide à la fois en Python, en JavaScript, en Ruby et en Bash ;
- les délimiteurs de commentaire ne sont pas les mêmes : `//` est un commentaire de ligne en JavaScript, une division entière en Python et un début de regex ou d'expression en Ruby ; `/* ... */` est un commentaire bloc en JavaScript ; `#` commente en Python, Ruby et Bash mais pas en JavaScript ;
- `'''` ouvre une chaîne triple en Python, alors qu'en Ruby et en Bash on peut le lire comme deux chaînes simples vides accolées à une chaîne simple ;
- `#{ ... }` déclenche une interpolation exécutée en Ruby, mais reste du texte inerte dans une chaîne Python, JavaScript ou Bash ;
- en Bash, un guillemet double non refermé ouvre une chaîne qui peut traverser plusieurs lignes et avaler tout le reste du fichier jusqu'au guillemet suivant. Une fois la chaîne fermée, Bash peut exécuter une commande simple comme `echo 16; exit`.

L'idée directrice est simple : Ruby exécute son interpolation dès la première ligne et sort immédiatement ; Python ouvre une chaîne triple qui masque le code JavaScript et ne reprend la main qu'à la ligne 6 ; Node ignore la ligne 3 derrière `//`, exécute son `console.log` à la ligne 4 puis se débarrasse du reste dans un commentaire bloc ; Bash, lui, reste dans une chaîne double ouverte à la ligne 3 et ne la referme qu'à la ligne 7, juste avant `echo 16; exit`.

## Le payload final

Le fichier envoyé au service est stocké dans `challenges/misc/polyglot/polyglot_payload.txt` et contient exactement sept lignes :

```text
"#{puts STDIN.read.strip*2; exit}\
";
x=1;1//1/x; q='''xy'; r="
console.log(require('fs').readFileSync(0,'utf8').trim().toUpperCase()); /*
#*/
1//;''' ; import sys; print(sys.stdin.read().strip()[::-1])
1//1#"; echo 16; exit # /
```

Chaque langage en tire une interprétation cohérente, sans que le fichier change d'un octet.

## Ce que voit chaque interpréteur

### Ruby

La première ligne commence par une chaîne double qui s'étend sur deux lignes grâce au `\` final :

```ruby
"#{puts STDIN.read.strip*2; exit}\
"
```

Ruby évalue l'interpolation `#{...}` au moment où il construit la chaîne. `STDIN.read.strip` lit le token et retire le saut de ligne, `*2` le duplique, `puts` l'affiche et `exit` termine le processus immédiatement. Ruby a donc déjà gagné avant d'avoir lu la suite. Il faut tout de même que le reste du fichier reste syntaxiquement valide, car Ruby analyse l'ensemble du programme avant de l'exécuter : c'est le cas, les chaînes ouvertes par `q='''...` et `r="..."` se referment correctement et les expressions `1//...` sont valides.

### Bash

En Bash, la ligne 1 ouvre une chaîne double ; le `\` en fin de ligne est une continuation à l'intérieur de la chaîne. La ligne 2 contient `";` : le guillemet ferme la chaîne et le point-virgule termine la commande. Bash tente alors d'exécuter comme nom de commande le contenu de la chaîne (`#{puts ...}`), qui n'existe pas ; il écrit une erreur sur `stderr`, que le serveur ignore, puis continue.

La ligne 3 déroule ensuite plusieurs instructions :

```bash
x=1;1//1/x; q='''xy'; r="
```

Bash comprend l'affectation `x=1`, une commande inexistante `1//1/x` (encore une erreur sur `stderr`), l'affectation `q='''xy'` (les deux premiers `'` forment une chaîne vide, suivie de la chaîne simple `xy`), puis `r="` qui ouvre une chaîne double multi-ligne. Cette chaîne avale les lignes 4 à 7 jusqu'au prochain guillemet. À la ligne 7 :

```bash
1//1#"; echo 16; exit # /
```

Le `"` referme la chaîne de `r=...` ; Bash exécute l'affectation, puis `echo 16` qui écrit `16` sur `stdout`, puis `exit` qui termine le shell. Le reste `# /` est un commentaire. Pourquoi `16` est-il toujours la bonne réponse ? Parce que `server.py` construit le token avec un premier caractère alphabétique puis quinze caractères alphanumériques :

```python
token = random.choice(string.ascii_lowercase) + "".join(
    random.choices(string.ascii_lowercase + string.digits, k=15))
```

soit 1 + 15 = 16 caractères, et le `random.sample` qui suit conserve cette longueur.

### Python 3

Les lignes 1 et 2 forment en Python une simple expression de chaîne avec continuation, sans effet : `#{...}` n'est pas une interpolation. À la ligne 3 :

```python
x=1;1//1/x; q='''xy'; r="
...
```

Python exécute `x=1`, puis `1//1/x` (valide), puis atteint `q='''` qui ouvre une chaîne triple-simple. Cette chaîne englobe tout ce qui suit jusqu'à la ligne 6. Sur cette ligne :

```python
1//;''' ; import sys; print(sys.stdin.read().strip()[::-1])
```

Le `'''` referme la chaîne triple ; tout ce qui précède fait partie de la chaîne, et Python enchaîne avec `import sys; print(sys.stdin.read().strip()[::-1])`. Le token est lu, débarrassé de son saut de ligne et affiché à l'envers. La ligne 7 commence par `1//1` puis par `#`, qui ouvre un commentaire Python masquant le reste de la ligne, y compris le `"` qui refermait la chaîne Bash et Ruby.

### Node.js

Pour JavaScript, les lignes 1 et 2 sont une chaîne avec continuation, sans aucun effet (l'interpolation `#{...}` reste du texte). La ligne 3 :

```javascript
x=1;1//1/x; q='''xy'; r="
```

JavaScript lit `x=1;1`, puis rencontre `//` : c'est un commentaire de ligne qui avale toute la fin de la ligne 3. La ligne 4 est alors exécutée telle quelle :

```javascript
console.log(require('fs').readFileSync(0,'utf8').trim().toUpperCase()); /*
```

Node lit `stdin` via le descripteur `0`, retire le saut de ligne, passe le token en majuscules et l'affiche. Le `/*` en fin de ligne ouvre un commentaire bloc. La ligne 5 :

```text
#*/
```

contient le `#` à l'intérieur du commentaire bloc, puis `*/` le referme. Les lignes 6 et 7 commencent toutes deux par `1//` : JavaScript voit l'expression `1` suivie d'un commentaire de ligne qui masque le code Python et la commande Bash. Node ne bute donc sur aucune syntaxe étrangère.

## Tester en local

Avant d'envoyer quoi que ce soit au service, on peut reproduire les quatre exécutions avec un token de test :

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

On peut aussi vérifier la syntaxe de chacun sans exécuter le flux :

```bash
python3 -c "import ast; ast.parse(open('polyglot_payload.txt').read()); print('python ok')"
ruby -c polyglot_payload.txt
bash -n polyglot_payload.txt
# Pour Node, copier en .js car --check refuse une extension inconnue :
cp polyglot_payload.txt /tmp/p.js && node --check /tmp/p.js
```

## Envoyer le fichier au service

Le service affiche `file (base64):` ; il suffit de lui envoyer le payload encodé en base64. Le script `solve.py` s'occupe de la connexion TLS, de l'envoi et de l'extraction du flag dans la réponse :

```bash
python3 challenges/misc/polyglot/solve.py <host>
```

La sortie observée lors de la validation ressemble à ceci :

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

Une première version du payload utilisait `$(...)` en Bash, avec une redirection vers `/proc/$$/fd/1` et un `kill -9 $$` pour empêcher Bash de continuer dans le reste du fichier. En local, cela semblait fonctionner, mais sur l'instance distante la sortie Bash revenait vide : l'accès à `/proc` et le timing du sous-shell différaient selon l'environnement. La version finale, qui laisse simplement Bash rester dans une chaîne double multi-ligne puis referme celle-ci juste avant `echo 16; exit`, est à la fois plus lisible et plus robuste, sans dépendance à `/proc` ni à un sous-shell.

## Le script complet

```python
#!/usr/bin/env python3
"""
Polyglot (misc, id 99) — solveur automatique.

Le service exécute le MÊME fichier avec python3, node, ruby et bash, en lui
passant sur stdin un token de 16 caractères ; chaque interpréteur doit produire
une transformation différente :
  python3 -> token inversé
  node    -> token en MAJUSCULES
  ruby    -> token deux fois
  bash    -> longueur du token (toujours 16)

Le fichier `polyglot_payload.txt` (à côté de ce script) est un polyglotte
4 langages construit avec des délimiteurs de chaînes/commentaires propres à
chaque langage. On le lit, on l'envoie en base64 au service TLS et on récupère
le flag.

Usage : python3 solve.py <host>   (host donné par docker_status, port 443 TLS)
"""
import base64
import os
import re
import socket
import ssl
import sys

HOST = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("HOST", "")
if not HOST:
    raise SystemExit("Usage: solve.py <host>")
PORT = 443

PAYLOAD_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "polyglot_payload.txt")


def main():
    payload = open(PAYLOAD_PATH, "rb").read()
    assert len(payload) < 4096
    ctx = ssl.create_default_context()
    s = ctx.wrap_socket(socket.create_connection((HOST, PORT), timeout=15), server_hostname=HOST)
    s.settimeout(2)

    banner = b""
    while b"file (base64):" not in banner:
        chunk = s.recv(4096)
        if not chunk:
            break
        banner += chunk
    print(banner.decode(errors="replace"))

    s.sendall(base64.b64encode(payload) + b"\n")
    out = b""
    while True:
        try:
            chunk = s.recv(4096)
            if not chunk:
                break
            out += chunk
        except socket.timeout:
            break
    text = out.decode(errors="replace")
    print(text)
    m = re.search(r"shellmates\{[^}]+\}", text)
    if m:
        print("FLAG:", m.group(0))
    else:
        raise SystemExit("Flag introuvable dans la réponse")


if __name__ == "__main__":
    main()
```

## Le flag

```text
shellmates{0n3_f1l3_f0ur_t0ngu3s_r34l_p0lygl0t}
```
