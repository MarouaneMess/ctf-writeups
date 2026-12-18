# Trails (id 123) — Crypto (500 pts)

> Version corrigée/relancée du challenge Trails (id 52). Cette fois l'archive ne
> contient plus le vrai `flag.txt` par erreur, mais `chall.py` et `output.txt` avec
> `g`, `t`, `n`, `e` et `ct`. Il faut réellement retrouver `x, y, z`, reconstruire
> `p` et `q`, puis déchiffrer le RSA.

## Fichiers fournis

`chall.py` :

```python
import random
import secrets
from hashlib import sha256
from Crypto.Util.number import bytes_to_long
from sympy import nextprime

g = 340282366920938463463374607431768211841
e = 65537
LOW, HIGH = 2**78, 2**80

def getPrime(label, x, y, z, bits=512):
    seed = int.from_bytes(sha256(f"{label}_{x}_{y}_{z}".encode()).digest(), "big")
    return nextprime(random.Random(seed).getrandbits(bits))

with open("flag.txt", "rb") as f:
    m = bytes_to_long(f.read().strip())

x, y, z = (secrets.randbelow(HIGH - LOW) + LOW for _ in range(3))

t = [
    (3 * x) % g,
    (3 * x**2 + 6 * y * z) % g,
    (3 * x**3 + 18 * x * y * z + 3 * y**3 + 3 * z**3) % g,
]

p = getPrime("p", x, y, z)
q = getPrime("q", x, y, z)
n = p * q
ct = pow(m, e, n)
```

`output.txt` :

```text
g = 340282366920938463463374607431768211841
t = [1573774622753281292798223, 208489083042661493832810407294868647962, 162298418763932843645562192717655660118]
n = 61448171081179270546059219264325625746683433375261331831808630898170447816727883320094491165562454408811714300208624065104843281864177166441793831037005240087547802352397754162571973003783870077216849073024882751103549639972101671738289822124850677842029455765418393214719079937589692557055570797078464665289
e = 65537
ct = 2193313983829099201212733989366472237624025663360618426640410520363775122179953454535169215376291053916951298888850216765788169457757673541739986210151790315922670260178208486912592241284329400980767337863139875253951713527491060374426580857383813192819923625686832130482833125400826556115981512102512985585
```

Ici, `p` et `q` ne sont pas tirés au hasard de façon indépendante : ils sont générés
de façon **déterministe** à partir de `x, y, z` via
`random.Random(int(sha256(f"{label}_{x}_{y}_{z}").digest()))`. Si on retrouve
`x, y, z`, on retrouve `p` et `q` — et donc la clé privée RSA. Le but des valeurs `t`
est de permettre de retrouver `x, y, z` sans les connaître.

## Analyse des équations

On travaille modulo `g = 2^128 + 385 = 340282366920938463463374607431768211841`.
Ce nombre est premier (vérifiable par un test de primalité ; c'est important pour la
suite, notamment pour les racines carrées modulaires). Les inconnues `x, y, z` sont
chacune dans l'intervalle `[2^78, 2^80)`.

### Étape 1 : récupérer `x` directement

```
t[0] = 3x mod g
```

Or `0 < x < 2^80`, donc `3x < 3 * 2^80 ≈ 2^81.6`, ce qui est **très inférieur à
`g ≈ 2^128`**. Il n'y a donc aucune réduction modulo `g` : `t[0] = 3x` exactement.

```python
x = t[0] // 3
# x = 524591540917760430932741  (79 bits, bien dans [2^78, 2^80))
```

### Étape 2 : récupérer `yz mod g`

```
t[1] = 3x^2 + 6 y z  (mod g)
```

Comme `g` est impair et non divisible par 3, `6` est inversible modulo `g` :

```python
A = (t[1] - 3*x*x) * inv(6, g) % g
# A = 196700529653159478502853702857738061678
```

Donc `y z ≡ A (mod g)`.

### Étape 3 : récupérer `y^3 + z^3 mod g`

```
t[2] = 3x^3 + 18x y z + 3y^3 + 3z^3  (mod g)
```

On divise par 3 (inversible modulo `g`) :

```
t[2] / 3 = x^3 + 6x (yz) + y^3 + z^3  (mod g)
```

En utilisant `yz ≡ A (mod g)` :

```python
B = (t[2] * inv(3, g) - x**3 - 6*x*A) % g
# B = 4344659042579102404438978474016915545
```

Donc `y^3 + z^3 ≡ B (mod g)`.

### Étape 4 : équation cubique en `s = y + z`

Posons `s = y + z` et `p_yz = yz`. L'identité classique donne

```
y^3 + z^3 = (y+z)^3 - 3 yz (y+z) = s^3 - 3 p_yz s.
```

Modulo `g`, comme `p_yz ≡ A` et `y^3+z^3 ≡ B` :

```
s^3 - 3 A s - B ≡ 0  (mod g).
```

C'est un polynôme de degré 3 modulo le nombre premier `g`. On peut le résoudre
directement dans `F_g`. Comme `g` est un grand premier, on ne peut pas tester toutes les
valeurs ; on utilise l'algorithme standard :

1. calculer `h(X) = X^g - X mod f(X)` par exponentiation rapide (polynômes modulo `f`) ;
2. calculer `PGCD(f(X), h(X))` : c'est le produit des facteurs linéaires de `f`, donc
   des racines dans `F_g` (théorème de Fermat) ;
3. factoriser ce produit de degré ≤ 3 en facteurs linéaires (Cantor-Zassenhaus :
   `PGCD(h, a^{(g-1)/2} - 1)` avec des polynômes aléatoires `a`).

Le script `solve.py` implémente toute cette arithmétique polynômiale (multiplication,
division euclidienne, PGCD, exponentiation modulaire) sans dépendre de Sage.

On obtient une unique racine :

```
s = 721836643226565293702312
```

Elle est de 80 bits et dans l'intervalle attendu `[2^79, 2^81)`. Comme `0 < s < g`, la
racine modulo `g` coïncide avec la vraie valeur entière `s = y + z`. (Les éventuelles
autres racines modulo `g` ne sont pas dans la plage de taille attendue.)

### Étape 5 : retrouver `d = y - z` par racine carrée modulaire

On sait que `y` et `z` sont les racines de `T^2 - s T + p_yz = 0`, et que le
discriminant vaut

```
d^2 = (y - z)^2 = s^2 - 4 y z.
```

Modulo `g`, `yz ≡ A`, donc

```
d^2 ≡ s^2 - 4 A  (mod g).
```

On calcule la racine carrée modulo le premier `g` avec **Tonelli-Shanks** (ici
`g % 4 = 1`, donc il faut la version générale). Le script obtient deux racines
opposées modulo `g` :

```
d1 = 340282366920938366331313819981223692141  (≈ 128 bits)
d2 = g - d1 = 97132060787450544519700          (77 bits)
```

Comment choisir ? On sait que `y` et `z` sont dans `[2^78, 2^80)`, donc
`|y - z| < 2^80`, extrêmement petit devant `g ≈ 2^128`. De plus, pour que
`y = (s+d)/2` et `z = (s-d)/2` soient entiers avec le bon produit, il faut que
`s^2 - d^2` soit divisible par 4 et que `p_yz = (s^2-d^2)/4 > 0`.

Seule la petite racine `d = 97132060787450544519700` convient. On obtient :

```
y = (s + d) / 2 = 409484352007007919111006   (79 bits)
z = (s - d) / 2 = 312352291219557374591306   (79 bits)
p_yz = yz = 127903375567944680852346249979818716476096513836
```

Vérifications immédiates :

- `y, z ∈ [2^78, 2^80)` ;
- `y + z = s` ;
- `yz ≡ A (mod g)` ;
- `y^3 + z^3 ≡ B (mod g)` et les trois valeurs `t` se reproduisent exactement.

### Étape 6 : reconstruire `p` et `q`

Le générateur du challenge est :

```python
def getPrime(label, x, y, z, bits=512):
    seed = int.from_bytes(sha256(f"{label}_{x}_{y}_{z}".encode()).digest(), "big")
    return nextprime(random.Random(seed).getrandbits(bits))
```

On calcule donc pour `label = "p"` puis `"q"` avec les `x, y, z` retrouvés :

```python
p = getPrime("p", x, y, z)
q = getPrime("q", x, y, z)
```

Résultat (l'ordre `(x, y, z)` est important, car il entre dans la chaîne hachée ; on
vérifie `p*q == n`, ce qui confirme l'ordre et les valeurs) :

```
p = 11201528414094558542140374817707752417586301602972907293298841970850381817444772957379928516957126098141218617891883361228319829930067200295681835314066409  (512 bits)
q = 5485695238148110026453175564931732681599859872266185280509326134972409165543480433209157529475378135432710690437571017131832512156785871296369036003172321  (511 bits)
p * q == n  →  OK
```

(On peut vérifier que `p` et `q` ont bien les tailles 512/511 bits attendues et que
leur produit est exactement le `n` fourni.)

### Étape 7 : déchiffrer le RSA

On calcule classiquement :

```python
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)
m = pow(ct, d, n)
flag = m.to_bytes((m.bit_length() + 7) // 8, 'big')
```

On obtient :

**Flag : `shellmates{f3272c9f33b998f0c8b270486ef2cd46}`**

## Vérification complète

Le script `solve.py` effectue et affiche les contrôles suivants :

- `x, y, z` sont dans `[2^78, 2^80)` et `t[0] == 3x mod g` ;
- `(3x^2 + 6yz) % g == t[1]` et `(3x^3 + 18xyz + 3y^3 + 3z^3) % g == t[2]` ;
- `p*q == n` avec les `p, q` reconstruits par les graines SHA-256 ;
- `pow(m, e, n) == ct` après déchiffrement, et le message est un ASCII valide
  `shellmates{...}` terminé par `}`.

Tout passe, le flag est donc vérifié par déchiffrement et recoupement complet.

## Leçons et pièges

- **Ne pas oublier les bornes des inconnues** : c'est parce que `3x < g` que `x = t[0]/3`
  sans obstacle ; c'est aussi parce que `|y-z| < 2^80 << g` qu'on choisit la petite
  racine carrée parmi les deux racines modulo `g`.
- **Utiliser les bonnes identités symétriques** : passer par `s = y+z` et `p = yz`
  transforme deux inconnues en une équation cubique modulo `g`, que l'on sait résoudre
  pour un petit degré.
- **`g` est premier** : c'est ce qui permet de résoudre l'équation cubique dans `F_g`
  (via `X^g - X` et Cantor-Zassenhaus) et d'utiliser Tonelli-Shanks pour la racine
  carrée. Si `g` avait été composé, il aurait fallu factoriser `g`.
- **Attention au signe/à l'ordre** : pour reconstruire `p` et `q`, la graine contient
  `x, y, z` dans l'ordre exact où ils ont été générés. On vérifie donc `p*q == n` pour
  valider l'ordre (et on peut tester `(y, z)` puis `(z, y)`).
- **`random.Random(seed)` est déterministe** : le Mersenne Twister de Python produit la
  même suite pour une graine donnée, ce qui rend `p` et `q` entièrement recalculables à
  partir de `x, y, z`. C'est la faiblesse de conception du challenge : les nombres
  premiers ne doivent jamais être générés par un PRNG dont la graine dépend de secrets
  potentiellement récupérables.
- **Erreur d'implémentation à éviter** : dans une division euclidienne de polynômes, il
  faut bien retirer les coefficients de tête nuls après chaque soustraction, sinon la
  boucle `while len(a) >= len(b)` peut ne jamais progresser (c'est arrivé lors de la
  première version du solveur, avant correction).
- **Version corrigée** : contrairement à l'archive du challenge id 52 qui contenait
  directement `flag.txt`, celle-ci ne contient que `output.txt` ; l'attaque
  cryptographique complète ci-dessus est donc bien celle attendue ici.
