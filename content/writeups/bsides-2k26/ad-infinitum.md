# Ad Infinitum (crypto — 500 pts, id 93)

*Ad Infinitum*, écrit par sp1n0z4, ne donne qu'une phrase énigmatique dans l'énoncé : « even a toddler can solve this ». On dispose de `chall.py` et d'un `output.txt` (regroupés dans `challenges/crypto/ad-infinitum/dist.zip`). Le script fabrique une valeur à partir des octets du flag puis imprime une grosse expression contenant une racine carrée. Tout l'enjeu est de reconnaître la structure mathématique cachée derrière ces nombres de plusieurs centaines de chiffres.

Le générateur fourni est très court :

```python
import os
from secrets import randbelow

FLAG = os.environ.get("FLAG", "shellmates{dummy_flag}").encode()

p, P, q, Q = 1, 0, 0, 1
for b in FLAG:
    p, P, q, Q = b * p + P, p, b * q + Q, q

k = 2**19 + randbelow(2**19)
print(f"k*x = ({k * (p - Q)} + sqrt({k * k * ((p - Q) ** 2 + 4 * P * q)})) / {2 * q}")
```

Et la sortie à analyser est :

```
k*x = (22993305040496212199564251251573930464567674964013546756728123073588512993022890 + sqrt(528839188471066188227542804370988365759087220331191080206978715915846347139240578943759960784661257541235863795329623797791163245679374361601756155950431149300)) / 706011670521438915259813557152980065292957205939401745313997755293994406
```

## La boucle qui cache une fraction continue

La première chose qui saute aux yeux est la mise à jour `p, P = b*p + P, p` (et sa jumelle pour `q, Q`). C'est exactement la récurrence des numérateurs et dénominateurs des convergents d'une fraction continue. Pour une suite de quotients partiels `b0, b1, ..., bn`, les convergents `p_i / q_i` obéissent à :

```
p_i = b_i * p_{i-1} + p_{i-2}
q_i = b_i * q_{i-1} + q_{i-2}
```

avec les conditions initiales `p_{-1}=1, p_{-2}=0, q_{-1}=0, q_{-2}=1`. La boucle initialise justement `p, P, q, Q = 1, 0, 0, 1`, et après chaque octet `b` du flag, `p/q` devient le convergent courant tandis que `P/Q` conserve le précédent. Les quotients partiels `b` sont donc simplement les octets ASCII du flag, lus dans l'ordre.

## Pourquoi l'expression imprimée est un irrationnel quadratique

Après la boucle, `p/q` est le convergent final et `P/Q` le précédent. La grandeur `x` imprimée par le script est la fraction continue **purement périodique** de période `[b0, b1, ..., bn]` :

```
x = [b0; b1, ..., bn, b0, b1, ..., bn, ...]
```

On peut le vérifier en écrivant que cette fraction est égale à elle-même une période plus loin :

```
x = (p*x + P) / (q*x + Q)
=> q*x^2 + Q*x = p*x + P
=> q*x^2 - (p - Q)*x - P = 0
```

La racine positive de cette équation du second degré est :

```
x = ((p - Q) + sqrt((p - Q)^2 + 4*P*q)) / (2*q)
```

Le script n'affiche pourtant pas `x` mais `k*x`. Comme `sqrt(k*k*T) = k*sqrt(T)` pour `k > 0`, on retrouve exactement la forme imprimée :

```
k*x = (k*(p - Q) + k*sqrt((p - Q)^2 + 4*P*q)) / (2*q)
```

L'entier `k` est tiré aléatoirement dans `[2^19, 2^20)` : c'est un simple facteur d'échelle de 20 bits destiné à masquer la valeur de `x`.

## Retrouver le flag à partir de la sortie

Si l'on connaît `k`, on calcule `x = V / k` (où `V` est la valeur numérique de l'expression), puis on développe `x` en fraction continue avec l'algorithme habituel :

```
a0 = floor(x)
x1 = 1 / (x - a0)
a1 = floor(x1)
...
```

La suite obtenue doit commencer par les codes ASCII de `shellmates{`, soit :

```
115, 104, 101, 108, 108, 109, 97, 116, 101, 115, 123, ...
```

puis se répéter avec une période égale à la longueur du flag.

Pour trouver `k`, le plus simple est de balayer les `2^19` valeurs possibles (environ 524 000) : c'est instantané. On peut réduire encore le travail en remarquant que le flag commence par `'s'` (115), donc que `floor(V/k) = 115` ; cela n'accepte qu'une petite fenêtre de `k` autour de `V/115`. Pour chaque candidat, on développe la fraction continue et on vérifie que les termes successifs restent dans la plage ASCII imprimable (32..126).

Un détail pratique est crucial : il faut calculer `V` avec **beaucoup de précision**. `V` est un irrationnel quadratique de grande taille, et chaque étape de la fraction continue amplifie les erreurs d'arrondi. Avec `Decimal` réglé sur 300 chiffres significatifs, les termes deviennent faux au bout de quelques dizaines de quotients partiels. En passant à `getcontext().prec = 1000`, on obtient sans mal plus de 120 termes exacts, ce qui laisse largement voir deux périodes complètes du flag.

## Le script de résolution

Le script ci-dessous, disponible dans `challenges/crypto/ad-infinitum/solve.py`, lit les trois entiers de `output.txt`, calcule `V`, balaie `k`, extrait les quotients partiels et détecte la période avant de reconstruire la chaîne :

```python
#!/usr/bin/env python3
"""Solveur pour Ad Infinitum (crypto, id 93)."""
import re, time
from decimal import Decimal, getcontext
from pathlib import Path

def solve(path='output.txt'):
    s = Path(path).read_text()
    A_s, B_s, C_s = re.findall(r'\d+', s)
    A, B, C = int(A_s), int(B_s), int(C_s)
    getcontext().prec = 1000
    V = (Decimal(A) + Decimal(B).sqrt()) / Decimal(C)  # V = k * x

    for k in range(2**19, 2**20):
        x = V / k
        if int(x) != ord('s'):
            continue
        y = x
        terms = []
        ok = True
        for _ in range(120):
            ai = int(y)
            if not (32 <= ai <= 126):
                ok = False
                break
            terms.append(ai)
            y = 1 / (y - ai)
        if not ok:
            continue
        # vérifie que la suite de termes est périodique (x est un irrationnel
        # quadratique purement périodique dont la période est le flag)
        for period in range(1, len(terms) // 2):
            if all(terms[i] == terms[i + period] for i in range(len(terms) - period)):
                flag = ''.join(chr(c) for c in terms[:period])
                if flag.startswith('shellmates{') and flag.endswith('}'):
                    return k, flag
    return None, None

if __name__ == '__main__':
    import sys
    t0 = time.time()
    path = sys.argv[1] if len(sys.argv) > 1 else 'output.txt'
    k, flag = solve(path)
    print(f'k = {k}')
    print(f'flag = {flag}')
    print(f'({time.time()-t0:.2f}s)')
```

On l'exécute en pointant sur le fichier de sortie décompressé :

```
$ cd challenges/crypto/ad-infinitum
$ python3 solve.py /tmp/opencode/agents/agent_d/adinf/output.txt
k = 566390
flag = shellmates{n0th1ng_n3w_und3r_th3_sun}
(0.46s)
```

Pour `k = 566390`, les premiers quotients partiels obtenus sont :

```
[115, 104, 101, 108, 108, 109, 97, 116, 101, 115, 123, 110, 48, 116, 104, 49, 110,
 103, 95, 110, 51, 119, 95, 117, 110, 100, 51, 114, 95, 116, 104, 51, 95, 115, 117,
 110, 125, 115, 104, 101, ...]
```

On lit bien `shellmates{` au début, `}` au 37e terme, puis la séquence recommence à `115, 104, 101, ...` : la période de longueur 37 se répète comme prévu.

Le flag final est donc :

```
shellmates{n0th1ng_n3w_und3r_th3_sun}
```
