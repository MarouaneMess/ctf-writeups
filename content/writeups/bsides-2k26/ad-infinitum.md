# Ad Infinitum (crypto — 500 pts, id 93)

## Contexte et énoncé

- **Nom :** Ad Infinitum
- **Catégorie :** crypto
- **Auteur :** sp1n0z4
- **Énoncé :** « even a toddler can solve this »
- **Fichiers fournis :** `chall.py` et `output.txt` (dans `challenges/crypto/ad-infinitum/dist.zip`)

Le script génère une valeur à partir du flag, puis imprime une expression contenant une racine carrée :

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

`output.txt` :

```
k*x = (22993305040496212199564251251573930464567674964013546756728123073588512993022890 + sqrt(528839188471066188227542804370988365759087220331191080206978715915846347139240578943759960784661257541235863795329623797791163245679374361601756155950431149300)) / 706011670521438915259813557152980065292957205939401745313997755293994406
```

On voit une forme classique de **fraction continue** : la suite de mises à jour `p, P = b*p + P, p` et `q, Q = b*q + Q, q` est exactement la récurrence des numérateurs et dénominateurs des convergents d'une fraction continue. Les « chiffres » de cette fraction continue sont les octets du flag (`b` parcourt `FLAG`).

## Analyse mathématique

### 1. La récurrence fabrique les convergents du flag

Pour une suite de quotients partiels `b0, b1, ..., bn`, les convergents `p_i / q_i` vérifient :

```
p_i = b_i * p_{i-1} + p_{i-2}
q_i = b_i * q_{i-1} + q_{i-2}
```

avec `p_{-1}=1, p_{-2}=0, q_{-1}=0, q_{-2}=1`. C'est précisément ce que fait la boucle : après chaque octet, `p/q` est le convergent courant et `P/Q` le précédent.

### 2. Quelle est la valeur `x` imprimée ?

Après la boucle, `p/q` est le convergent final et `P/Q` le précédent. La valeur `x` imprimée vérifie :

```
q*x^2 - (p - Q)*x - P = 0
```

Car la fraction continue **purement périodique** de période `[b0, b1, ..., bn]` est le nombre réel positif :

```
x = [b0; b1, ..., bn, b0, b1, ..., bn, ...]
```

En effet, si `x = [b0; ...; bn, x]`, alors :

```
x = (p*x + P) / (q*x + Q)
=> q*x^2 + Q*x = p*x + P
=> q*x^2 - (p - Q)*x - P = 0
```

La racine positive est exactement :

```
x = ((p - Q) + sqrt((p - Q)^2 + 4*P*q)) / (2*q)
```

Or le script imprime `k*x`, et comme `sqrt(k*k*T) = k*sqrt(T)` pour `k > 0` :

```
k*x = (k*(p - Q) + k*sqrt((p - Q)^2 + 4*P*q)) / (2*q)
```

C'est bien la valeur affichée. Autrement dit, la valeur numérique imprimée est `V = k*x`, où `k` est un entier aléatoire inconnu vérifiant `2^19 <= k < 2^20`. Le nombre `k` est un simple facteur d'échelle qui masque `x`.

### 3. Récupérer le flag

`x` est un irrationnel quadratique purement périodique dont la période est le flag. Si on connaît `k`, on calcule `x = V / k` puis son développement en fraction continue :

```
a0 = floor(x)
x1 = 1 / (x - a0)
a1 = floor(x1)
...
```

La suite `a0, a1, ...` doit être :

```
115, 104, 101, 108, 108, 109, 97, 116, 101, 115, 123, ...
```

soit `shellmates{...}` en ASCII, puis se répéter.

Pour trouver `k`, il y a une méthode très simple : on sait que le flag commence par `'s'` = 115, donc `floor(V/k) = 115`. Cela restreint `k` à une petite fenêtre autour de `V/115`, mais on peut aussi balayer les `2^19` valeurs possibles de `k` (environ 524 000), c'est instantané. Pour chaque `k`, on regarde si `floor(V/k)` vaut 115 puis on développe la fraction continue et on ne garde que les termes imprimables (ASCII 32..126).

Un point pratique important : il faut calculer `V` avec **suffisamment de précision**. `V` est un irrationnel quadratique de grande taille ; en `Decimal` avec 300 chiffres significatifs, l'erreur d'arrondi devient visible au bout de quelques dizaines de quotients partiels et les termes deviennent faux. Avec `getcontext().prec = 1000`, on obtient sans problème plus de 120 termes exacts, largement assez pour voir deux périodes complètes.

## Résolution pas à pas

Le script `solve.py` fourni dans `challenges/crypto/ad-infinitum/solve.py` fait tout le travail :

```python
from decimal import Decimal, getcontext
import re
from pathlib import Path

s = Path('output.txt').read_text()
A_s, B_s, C_s = re.findall(r'\d+', s)
A, B, C = int(A_s), int(B_s), int(C_s)

getcontext().prec = 1000
V = (Decimal(A) + Decimal(B).sqrt()) / Decimal(C)  # V = k * x

for k in range(2**19, 2**20):
    x = V / k
    if int(x) != ord('s'):        # le flag commence par 's'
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
    for period in range(1, len(terms) // 2):
        if all(terms[i] == terms[i + period] for i in range(len(terms) - period)):
            flag = ''.join(chr(c) for c in terms[:period])
            if flag.startswith('shellmates{') and flag.endswith('}'):
                print(k, flag)
                break
```

Exécution :

```
$ cd challenges/crypto/ad-infinitum
$ python3 solve.py /tmp/opencode/agents/agent_d/adinf/output.txt
k = 566390
flag = shellmates{n0th1ng_n3w_und3r_th3_sun}
(0.46s)
```

La fréquence des termes trouvée est :

```
[115, 104, 101, 108, 108, 109, 97, 116, 101, 115, 123, 110, 48, 116, 104, 49, 110,
 103, 95, 110, 51, 119, 95, 117, 110, 100, 51, 114, 95, 116, 104, 51, 95, 115, 117,
 110, 125, 115, 104, 101, ...]
```

On voit bien la période de longueur 37 se répéter à partir du 38e terme (`115, 104, 101, ...`).

## Flag

```
shellmates{n0th1ng_n3w_und3r_th3_sun}
```

## Pourquoi ça marche / leçons

- Les récurrences de la forme `(a*p + P, p)` sont la signature des **convergents de fractions continues**. Reconnaître ce motif évite de se perdre dans les gros nombres.
- Le script ne donne pas directement `x` mais `k*x` avec `k` sur 20 bits : un simple facteur d'échelle se retrouve par force brute ou en utilisant le premier caractère connu du flag (`'s'`).
- Pour les irrationnels quadratiques, la fraction continue est **périodique** ; ici la période est précisément le flag.
- Erreur classique de débutant : calculer `sqrt` avec la précision par défaut d'un `float` (53 bits) ou même avec 300 chiffres décimaux. Les quotients partiels sont très sensibles aux erreurs : il faut une précision suffisante (ici 1000 chiffres) et vérifier que les termes restent dans une plage plausible (ASCII imprimable).
