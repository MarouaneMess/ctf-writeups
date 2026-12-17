# The Rains of Castamere — crypto (id 51, 500 pts)

**Statut : résolu**
**Flag : `shellmates{dcd4eac106f7ec1c93aebae019fe8068}`**

## 1. Comprendre le challenge

Le serveur génère un secret à partir de quatre entiers aléatoires `W = (W0, W1, W2, W3)` de tailles respectives **43, 52, 61 et 70 bits**. Il les concatène pour former un secret de 226 bits :

```python
secret = W[0] | (W[1] << 43) | (W[2] << 95) | (W[3] << 156)
```

Ce secret donne la clé AES-256 qui chiffre le flag en AES-ECB. On nous donne `M`, une matrice 4×4 triangulaire supérieure à diagonale 1 et coefficients aléatoires dans `1..6`, ainsi que le chiffré.

Le serveur définit aussi :

```python
T = M * W                # produit matrice-vecteur, M triangulaire supérieure
b = secrets.randbelow(mod)   # masque aléatoire de 127 bits
mod = 2**127 - 1
```

Puis on a droit à **5 hints maximum**. Chaque hint tire un vecteur aléatoire `a` de quatre coefficients modulo `p = 2^127 - 1` et renvoie :

```python
val  = (a · T + b) % p
hint = (val >> 31) & ((1 << 59) - 1)
```

Autrement dit, on obtient les **bits 31 à 89** d'une combinaison linéaire de `T`, masquée par `b`.

L'énoncé dit : *« The server hints a little bit too much but it is okay right? »*. Le mot « trop » est la clé : les 5 hints contiennent plus d'information qu'il n'y paraît.

## 2. Première analyse (et pourquoi elle est trompeuse)

On connaît `T` par la relation `T = M * W`, donc trouver `W` (226 bits) suffit.

Chaque hint révèle 59 bits d'un nombre de 127 bits : les bits bas 0..30 (31 bits) et les bits hauts 90..126 (37 bits) restent inconnus. Naïvement, on compte :

- inconnues : `W` (226 bits) + le masque `b` (127 bits) = **353 bits** ;
- information : 5 × 59 = **295 bits**.

Il semble donc manquer 58 bits... **Mais c'est un mauvais comptage** : `b` est le même pour tous les hints ! En soustrayant deux hints, `b` s'élimine complètement.

## 3. Le point clé : éliminer le masque `b`

Pour `i ≥ 1`, posons :

```
x_i = (a_i - a_0) · T mod p
    = (val_i - val_0) mod p
```

Si on écrit `val_i = H_i·2^90 + h_i·2^31 + L_i` avec `h_i` la valeur du hint (59 bits connus), `0 ≤ L_i < 2^31` et `0 ≤ H_i < 2^37`, alors les bits 31..89 de `x_i` sont reliés à `h_i - h_0` à un tout petit décalage près (une retenue de 0 ou 1 due à la soustraction des bits bas) :

```
bits_31..89(x_i) = (h_i - h_0 + δ_i) mod 2^59,   δ_i ∈ {0, 1}
```

On a donc **4 équations indépendantes** (pour i = 1..4) qui portent uniquement sur `T`, soit ~236 bits d'information sur `W` (226 bits). Le déficit apparent disparaît : `b` ne coûte rien une fois éliminé.

## 4. Mise en équation entière

Pour chaque `i = 1..4`, on écrit `x_i` sous la forme :

```
x_i = H_i · 2^90 + c_i · 2^31 + L_i
```

où `c_i` est le milieu connu (à δ_i près), `H_i < 2^37` et `L_i < 2^31` sont **petits**. Et comme `x_i = (a_i - a_0)·T mod p` avec `T = M·W`, il existe un quotient entier `q_i` tel que :

```
Σ_j (b_i M)_j W_j  −  H_i·2^90  −  L_i  −  p·q_i  =  c_i·2^31
```

avec `b_i = a_i - a_0`.

C'est un **système linéaire entier** de 4 équations à 16 inconnues bornées :

| Inconnue | Nombre | Taille |
|---|---:|---:|
| `W_j` | 4 | 43, 52, 61, 70 bits |
| `H_i` | 4 | 37 bits |
| `L_i` | 4 | 31 bits |
| `q_i` | 4 | ~73 bits |

Le système est sur-contraint : 4 × 127 = 508 bits d'équations pour ~498 bits d'inconnues. La solution est unique et « petite » par rapport aux coefficients (le module `p` fait 127 bits, les coefficients `a_i` aussi). C'est le cadre idéal d'une attaque par **réseau euclidien (LLL / CVP)**.

## 5. Résolution par CVP (fpylll)

On centre chaque variable (`W_j − 2^(D_j−1)`, `H_i − 2^36`, `L_i − 2^30`) pour que les inconnues soient signées et bornées par une puissance de deux. On construit ensuite un réseau de dimension 20 :

- une ligne par variable `k` : `[2^(S−b_k)·e_k | A_col_k · Wt]`, où `b_k` est le nombre de bits de la borne et `Wt` un poids qui rend toute violation d'équation coûteuse ;
- 4 lignes de padding `λ·e_r` avec `λ` énorme pour compléter le réseau ;
- la cible est `[0,...,0 | t'·Wt]`, où `t'` est le membre de droite après centrage.

On réduit par LLL, puis on cherche le vecteur le plus proche de la cible avec `CVP.closest_vector`. Le vecteur trouvé donne directement `W`. On essaie les 16 combinaisons de `δ_i ∈ {0,1}` ; en pratique la bonne est `(0,0,0,0)` et on la vérifie en re-chiffrant le flag (ou en vérifiant que le texte déchiffré commence par `shellmates{`).

Le solveur complet est disponible dans `challenges/crypto/the-rains-of-castamere/solve.py`. Extrait essentiel :

```python
# Pour chaque i = 1..4 :
# A[row][0..3]  = coefficients de W (b_i * M)
# A[row][4+r]   = -2^90     (H_i)
# A[row][8+r]   = -1        (L_i)
# A[row][12+r]  = -p        (q_i)
# t[row]        = c_i * 2^31

B[k, k] = 1 << (S - bbits[k])
B[k, n+row] = A[row][k] * Wt
...
LLL.reduction(B, delta=0.99)
v = CVP.closest_vector(B, target)
```

Résultat obtenu :

```
W = [676422168451, 3339859926605182, 1606437915810705325, 1093160481172834153493]
déchiffré : shellmates{dcd4eac106f7ec1c93aebae019fe8068}
```

## 6. Vérification

- On reconstruit `secret` à partir de `W` avec la concaténation de l'énoncé, on dérive `sha256(long_to_bytes(secret))` et on déchiffre le ciphertext AES-ECB : on obtient `shellmates{dcd4eac106f7ec1c93aebae019fe8068}` suivi du padding PKCS#7 valide (`\x04\x04\x04\x04`).
- Le re-chiffrement du bloc donne exactement le chiffré du serveur.
- Aucun flag n'a été soumis à la plateforme (consigne de l'utilisateur).

**Flag :** `shellmates{dcd4eac106f7ec1c93aebae019fe8068}`

## 7. Leçons

- En cryptanalyse, **ne jamais compter l'entropie sans regarder la structure des inconnues**. Ici `b` semble coûter 127 bits, mais c'est un masque additif commun : la soustraction de deux échantillons l'annule.
- Un problème de « bits du milieu » n'est pas un HNP classique (bits de poids fort ou faible). En écrivant explicitement le nombre comme `H·2^90 + c·2^31 + L`, on transforme le problème en un système linéaire entier avec petites inconnues, attaquable par réseau.
- Penser à traiter les retenues (`δ_i ∈ {0,1}`) : elles sont négligeables et on peut les énumérer (16 cas).
- `p = 2^127 - 1` et des tailles de variables bien choisies rendent le réseau de petite dimension (20) : LLL + CVP passe en moins d'une seconde.
