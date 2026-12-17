# Gauloises (crypto — 500 pts, id 49)

## Contexte et énoncé

- **Nom :** Gauloises
- **Catégorie :** crypto
- **Auteur :** krypt00
- **Énoncé :** « Izouss would have loved this challenge »
- **Connexion :** `nc crypto-gauloises.challenges.bsides.shellmates.club 11104`
- **Fichier fourni :** `server.py` (dans `challenges/crypto/gauloises/dist.zip`)

Le serveur génère deux nombres premiers de 512 bits `p` et `q`, calcule `n = p*q`, puis avec `e = 17` :

```python
e = 17
while True:
    p, q = getPrime(512), getPrime(512)
    if (p - 1) % e and (q - 1) % e:
        break

n = p * q
dp, dq = pow(e, -1, p - 1), pow(e, -1, q - 1)

M = (1 << 32) - 1
P = [(p >> (32 * i)) & M for i in range(16)]
Q = [(q >> (32 * i)) & M for i in range(16)]
DP = [(dp >> (32 * i)) & M for i in range(16)]
DQ = [(dq >> (32 * i)) & M for i in range(16)]

w = [
    (P[i] ^ (DP[i] >> 3)) + ((Q[i] ^ DQ[i]) << 8) + (P[i] & Q[i])
    for i in range(16)
]

print(f"n = {n}")
print(f"e = {e}")
print(f"w = {w}", flush=True)

start = time.time()
ans_p = int(input("p = ").strip())
ans_q = int(input("q = ").strip())
if time.time() - start > 5:
    print("Too slow")
elif {ans_p, ans_q} == {p, q}:
    print(f"Well done here is your flag: {flag}")
else:
    print("Wrong")
```

Le serveur imprime `n`, `e = 17` et 16 entiers `w[i]` d'environ 40 bits, puis demande `p` et `q`. **Il faut répondre en moins de 5 secondes.** C'est le cœur du challenge : il n'est pas possible de lancer un solveur lourd (Z3 sur 512 bits, etc.) après avoir reçu les paramètres ; il faut une reconstruction directe et rapide.

## Analyse

### 1. Que contient chaque `w[i]` ?

`P[i]`, `Q[i]`, `DP[i]`, `DQ[i]` sont les mots de 32 bits (en base `B = 2^32`) de `p`, `q`, `dp`, `dq`. Le challenge mélange ces mots avec des XOR, ET et décalages :

```
w[i] = (P[i] XOR (DP[i] >> 3)) + ((Q[i] XOR DQ[i]) << 8) + (P[i] AND Q[i])
```

Un `w[i]` fait jusqu'à 41 bits (le terme `(Q^DQ)<<8` monte jusqu'à 40 bits, plus une retenue). On a 16 mots, soit environ 16 × 41 = 656 bits d'information, pour un secret `p` de 512 bits (car `q = n/p` une fois `p` connu). C'est donc largement assez, mais l'information est mélangée.

### 2. Les relations exactes entre `p` et `dp`, `q` et `dq`

Comme `e = 17` est petit et que `dp = 17^{-1} mod (p-1)` :

```
17 * dp = kp * (p - 1) + 1 = kp * p - kp + 1
```

avec `kp` un entier tel que `1 <= kp <= 16`. De même :

```
17 * dq = kq * q - kq + 1,   1 <= kq <= 16
```

Il n'y a que `16 × 16 = 256` couples `(kp, kq)` possibles. Pour un couple fixé, **le mot `DP[i]` est entièrement déterminé par le mot `P[i]` et une petite retenue**, et `DQ[i]` par `Q[i]` et une petite retenue.

Dérivons la récurrence. Posons `c_0 = kp - 1`. Après avoir traité les mots `0..i-1`, on maintient une retenue `c_i` telle que :

```
17 * (somme des DP[0..i-1] * B^j) - kp * (somme des P[0..i-1] * B^j) - (1 - kp) = c_i * B^i
```

Pour que l'égalité finale soit exacte, il faut choisir `DP[i]` tel que :

```
c_i + 17*DP[i] - kp*P[i] ≡ 0  (mod B)
```

Donc, puisque 17 est inversible modulo `2^32` :

```
DP[i] = 17^{-1} * (kp * P[i] - c_i)  mod 2^32
c_{i+1} = (c_i + 17*DP[i] - kp*P[i]) / 2^32
```

La retenue `c_i` reste minuscule (de l'ordre de -16 à 17). À la fin, il faut `c_16 = 0`. Exactement la même formule s'applique à `q`/`dq` avec `kq` et une retenue `d_i`.

### 3. La multiplication `p*q = n` relie `Q[i]` à `P[i]`

Notons `n_i` les mots de 32 bits de `n = p*q`. Lorsqu'on multiplie `p` et `q` en base `B`, le mot de poids `i` du produit est :

```
S_i = carry_i + sum_{a+b=i} P[a]*Q[b]
```

et on doit avoir `S_i ≡ n_i (mod B)`, avec `carry_{i+1} = S_i // B`.

Si on connaît déjà tous les mots de poids `< i` de `p` et `q`, la congruence au rang `i` s'écrit :

```
P[0]*Q[i] + P[i]*Q[0] + milieu(i) + carry_i ≡ n_i (mod B)
```

`P[0]` est impair (car `p` est premier impair), donc inversible modulo `2^32`. Pour un `P[i]` donné :

```
Q[i] = P[0]^{-1} * (n_i - carry_i - milieu(i) - P[i]*Q[0])  mod 2^32
```

Autrement dit, **pour un couple `(kp,kq)` et des mots précédents connus, tout le mot `Q[i]` est une fonction affine de `P[i]` modulo `2^32`**, et `DP[i]`, `DQ[i]` aussi.

### 4. Reconstruction mot par mot, bit par bit

On a donc, pour chaque mot `i`, une seule inconnue de 32 bits (`P[i]`) et une contrainte `w[i]` de 41 bits. On peut retrouver `P[i]` par **DFS sur les bits, du poids faible au poids fort** :

- Les opérations `XOR`, `AND`, l'addition et les multiplications par des constantes modulo `2^k` sont compatibles avec le passage aux bits de poids faible : connaître `P[i] mod 2^k` détermine `Q[i] mod 2^k`, `DP[i] mod 2^k`, `DQ[i] mod 2^k`.
- Attention au décalage `DP[i] >> 3` : pour vérifier les `m` bits de poids faible de `w[i]`, il faut connaître `DP[i]` sur `m+3` bits, donc `P[i]` sur `m+3` bits. Concrètement, après avoir choisi `k+1` bits de `P[i]`, on peut vérifier `m = (k+1) - 3` bits de `w[i]`. Les 12 bits de poids fort de `w[i]` (au-delà des 29 bits vérifiés) sont contrôlés une fois les 32 bits de `P[i]` obtenus.
- Le bit 0 de `P[0]` est forcé à 1 (p impair). Pour `i = 0`, `Q[0] = n_0 * P[0]^{-1} mod 2^32` (l'inverse 2-adique est aussi bit-à-bit).

À chaque bit, la contrainte `w` élimine environ la moitié des branches : le nombre de candidats reste minuscule. On essaie les 256 couples `(kp, kq)`, on reconstruit le mot 0, puis les mots 1 à 15 en enchaînant les retenues `c_i`, `d_i` et `carry_i`, et on vérifie à la fin `p*q == n`.

En pratique, tout le solve tourne en **0,1 à 0,2 seconde**, bien en dessous de la limite de 5 secondes.

## Résolution

Le script complet est dans `challenges/crypto/gauloises/solve.py`. Il contient :

- `find_candidates_word(...)` : le DFS bit-à-bit pour un mot donné ;
- `solve(n, w)` : boucle sur `kp, kq` puis sur les 16 mots ;
- `local_test()` : auto-test local avec un `p,q` aléatoire ;
- `remote()` : connexion au service, récupération de `n` et `w`, résolution, envoi de `p` et `q`.

Test local :

```
$ cd challenges/crypto/gauloises
$ python3 solve.py test
[0.113s] 1 solution(s), p,q corrects: True
```

Attaque du service distant :

```
$ python3 solve.py
n = 145553103388818771045024551894592604324815200526873603333659376928501325673633044379273872173104447150023570600095877684916772389988322344379013010306947449036466361521753656424703148767502580672944873147636993332087991472180902447506988281829074418145097274270588000426844029608027646624009539488850968820013
e = 17
w = [853708399994, 714913437050, ...]
p = 
[+] p,q trouves en 0.150s (1 solution)
q = Well done here is your flag: shellmates{4f02cb4cdb34fdd82694cc260a153fcc}
```

Le flag est affiché directement par le serveur après réception de `p` et `q`.

## Flag

```
shellmates{4f02cb4cdb34fdd82694cc260a153fcc}
```

## Pourquoi ça marche / leçons

- **Les petits exposants RSA sont pratiques** : ici `e = 17` implique `17*dp = kp*(p-1)+1` avec un `kp` entre 1 et 16 seulement. C'est ce qui permet de relier `DP[i]` à `P[i]` localement, avec de petites retenues, sans inversion modulaire globale.
- **Travailler en base `2^32`** transforme une équation sur 512 bits en 16 équations locales reliées par des retenues de quelques bits. C'est le même genre d'idée que les attaques « bit-à-bit » / Hensel.
- **Le timeout de 5 secondes** est un indice fort : un solveur générique (SMT) serait trop lent, il faut une attaque structurée. Ici le solveur bit-à-bit est quasi instantané.
- Erreur de débutant à éviter : vouloir inverser directement la formule de `w[i]`. `w[i]` est une somme avec retenues de trois termes mélangés par XOR/AND ; isoler `P[i]` ou `Q[i]` est impossible sans utiliser à la fois `n = p*q` et la relation `e*dp ≡ 1 (mod p-1)`. C'est la combinaison des trois contraintes (`w`, produit `p*q`, relation `e*dp`) qui rend la reconstruction unique et rapide.
- Penser à tenir compte du décalage `DP[i] >> 3` : les bits de poids fort de `w[i]` ne peuvent être vérifiés qu'à la toute fin du mot.
