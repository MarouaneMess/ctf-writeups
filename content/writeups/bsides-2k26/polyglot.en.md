# Polyglot — Misc (id 99)

> You put "polyglot programmer" on your CV.
> Time to prove it.
>
> **Author:** t4k1

The service shipped with the challenge performs no black magic: it takes a single text file, feeds it to four interpreters in turn (Python 3, Node.js, Ruby and Bash), and checks that each one produces a different output from the same random token read on standard input. The submitted file has no extension and must stay under 4,096 bytes; each run gets 3 seconds of CPU. We need a genuine polyglot that is both valid and functional in all four languages.

## The service and its four interpreters

`server.py` first generates a 16-character token, shuffles it, and then passes it on `stdin` to each interpreter. The `LANGS` table defines the expected transformation for each:

| Interpreter | Command | Expected transformation |
|---|---|---|
| Python 3 | `python3 <file>` | reversed token (`reversed`) |
| Node.js | `node <file>` | uppercase token (`uppercase`) |
| Ruby | `ruby <file>` | token repeated twice (`twice`) |
| Bash | `bash <file>` | decimal length of the token (`length`) |

The core of the server shows the verification loop:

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

The generated token always has exactly 16 characters, which is what makes the Bash answer predictable (`echo 16`). The server sends `stderr` to `/dev/null`, compares `stdout` after `strip()`, and runs each interpreter as `nobody` in a temporary directory. A syntax error or uncaught exception in any language rejects the file, but messages on `stderr` or missing Bash commands are harmless as long as the code keeps going and `stdout` eventually contains the right value.

## Building a single file that speaks four languages

The trick is to stack constructs whose lexical rules differ between languages, so each interpreter "sees" a different program in the same text. Several properties combine here:

- a multiline string continued by a trailing backslash `\` is valid in Python, JavaScript, Ruby and Bash;
- comment delimiters do not match: `//` starts a line comment in JavaScript, performs integer division in Python, and begins a regex or expression in Ruby; `/* ... */` is a block comment in JavaScript; `#` starts a comment in Python, Ruby and Bash but not in JavaScript;
- `'''` opens a triple-quoted string in Python, while in Ruby and Bash it can be read as two empty single-quoted strings concatenated with a single-quoted string;
- `#{ ... }` triggers an executed interpolation in Ruby, but stays inert text inside a Python, JavaScript or Bash string;
- in Bash, an unterminated double quote opens a string that can span multiple lines and swallow the rest of the file until the next quote. Once the string closes, Bash can run a simple command such as `echo 16; exit`.

The guiding idea is straightforward: Ruby evaluates its interpolation on the first line and exits immediately; Python opens a triple-quoted string that hides the JavaScript and only regains control on line 6; Node comments out line 3 with `//`, runs its `console.log` on line 4, then discards the rest inside a block comment; Bash stays inside a double-quoted string opened on line 3 and only closes it on line 7, just before `echo 16; exit`.

## The final payload

The file sent to the service lives in `challenges/misc/polyglot/polyglot_payload.txt` and contains exactly seven lines:

```text
"#{puts STDIN.read.strip*2; exit}\
";
x=1;1//1/x; q='''xy'; r="
console.log(require('fs').readFileSync(0,'utf8').trim().toUpperCase()); /*
#*/
1//;''' ; import sys; print(sys.stdin.read().strip()[::-1])
1//1#"; echo 16; exit # /
```

Each language derives a coherent interpretation from it without changing a single byte.

## What each interpreter sees

### Ruby

The first line starts a double-quoted string extending over two lines thanks to the trailing `\`:

```ruby
"#{puts STDIN.read.strip*2; exit}\
"
```

Ruby evaluates the `#{...}` interpolation while constructing the string. `STDIN.read.strip` reads the token and drops the newline, `*2` duplicates it, `puts` prints it, and `exit` terminates the process immediately. Ruby has already won before reading the rest. The remainder still has to be syntactically valid, because Ruby parses the whole program before executing it: it is, since the strings opened by `q='''...` and `r="..."` close properly and the `1//...` expressions are valid.

### Bash

In Bash, line 1 opens a double-quoted string; the trailing `\` is a line continuation inside the string. Line 2 contains `";`, so the quote closes the string and the semicolon ends the command. Bash then tries to execute the string contents (`#{puts ...}`) as a command name, which does not exist; it writes an error to `stderr`, which the server ignores, and moves on.

Line 3 then runs several statements:

```bash
x=1;1//1/x; q='''xy'; r="
```

Bash reads the assignment `x=1`, a nonexistent command `1//1/x` (another `stderr` error), the assignment `q='''xy'` (the first two `'` form an empty string followed by the single-quoted string `xy`), and then `r="`, which opens a multiline double-quoted string. That string swallows lines 4 through 7 up to the next double quote. On line 7:

```bash
1//1#"; echo 16; exit # /
```

The `"` closes the string for `r=...`; Bash performs the assignment, then executes `echo 16` writing `16` to `stdout`, then `exit` terminating the shell. The trailing `# /` is a comment. Why is `16` always the right answer? Because `server.py` builds the token from one leading letter plus fifteen alphanumeric characters:

```python
token = random.choice(string.ascii_lowercase) + "".join(
    random.choices(string.ascii_lowercase + string.digits, k=15))
```

That is 1 + 15 = 16 characters, and the following `random.sample` preserves the length.

### Python 3

For Python, lines 1 and 2 form a plain continued string expression with no effect: `#{...}` is not an interpolation. On line 3:

```python
x=1;1//1/x; q='''xy'; r="
...
```

Python executes `x=1`, then `1//1/x` (valid), then reaches `q='''`, which opens a triple-single-quoted string. That string spans everything up to line 6. On that line:

```python
1//;''' ; import sys; print(sys.stdin.read().strip()[::-1])
```

The `'''` closes the triple-quoted string; everything before it belongs to the string, and Python continues with `import sys; print(sys.stdin.read().strip()[::-1])`. The token is read, stripped of its newline and printed backwards. Line 7 begins with `1//1` followed by `#`, starting a Python comment that hides the rest of the line, including the `"` that closed the Bash and Ruby string.

### Node.js

For JavaScript, lines 1 and 2 are a continued string with no effect (the `#{...}` interpolation is just text). Line 3:

```javascript
x=1;1//1/x; q='''xy'; r="
```

JavaScript reads `x=1;1`, then encounters `//`: a line comment swallowing the rest of line 3. Line 4 is then executed as written:

```javascript
console.log(require('fs').readFileSync(0,'utf8').trim().toUpperCase()); /*
```

Node reads `stdin` through file descriptor `0`, trims the newline, uppercases the token and prints it. The trailing `/*` opens a block comment. Line 5:

```text
#*/
```

has the `#` inside the block comment, then `*/` closes it. Lines 6 and 7 both start with `1//`, so JavaScript sees the expression `1` followed by a line comment that hides the Python code and the Bash command. Node never trips over any foreign syntax.

## Testing locally

Before sending anything to the service, we can reproduce all four runs with a test token:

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

We can also syntax-check each one without running the stream:

```bash
python3 -c "import ast; ast.parse(open('polyglot_payload.txt').read()); print('python ok')"
ruby -c polyglot_payload.txt
bash -n polyglot_payload.txt
# Pour Node, copier en .js car --check refuse une extension inconnue :
cp polyglot_payload.txt /tmp/p.js && node --check /tmp/p.js
```

## Sending the file to the service

The service prints `file (base64):`; all we have to do is send the payload encoded in base64. `solve.py` handles the TLS connection, submission and extraction of the flag from the response:

```bash
python3 challenges/misc/polyglot/solve.py <host>
```

The output observed during validation looks like this:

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

An early version of the payload used `$(...)` in Bash, with a redirection to `/proc/$$/fd/1` and a `kill -9 $$` to stop Bash from continuing into the rest of the file. It worked locally, but on the remote instance the Bash output came back empty: `/proc` access and subshell timing differed with the environment. The final version simply leaves Bash inside a multiline double-quoted string and closes it just before `echo 16; exit`, which is both more readable and more robust, with no dependency on `/proc` or a subshell.

## The complete script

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

## The flag

```text
shellmates{0n3_f1l3_f0ur_t0ngu3s_r34l_p0lygl0t}
```
