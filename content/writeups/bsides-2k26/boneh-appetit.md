# Boneh Appetit (crypto — 500 pts, id 94)

## Contexte et énoncé

- **Nom :** Boneh Appetit
- **Catégorie :** crypto
- **Auteur :** sp1n0z4
- **Énoncé :** « well, that's on you »
- **Connexion :** `nc crypto-boneh-appetit.challenges.bsides.shellmates.club 11101`
- **Fichier fourni :** `server.py` (dans `challenges/crypto/boneh-appetit/dist.zip`)

Le serveur :

```python
FLAG = os.environ.get("FLAG", "shellmates{dummy_flag}").encode()
assert len(FLAG) <= 36
N = getPrime(512) * getPrime(512)
g, a = 4, randbelow(N)
f = [randbelow(N) for _ in range(4)]
lucky = sum(c * bytes_to_long(FLAG) ** i for i, c in enumerate(f)) % N
print(f"{N = }\n{g = }\nA = {pow(g, a, N)}\n{f = }")

print("Alice hides her lucky number f(flag) behind our Diffie-Hellman secret. Try your luck!")
for _ in range(32):
    X = int(input("your public key > "))
    assert 1 < X < N - 1
    print(f"ticket = {lucky * pow(X, a, N) % N / N}")
```

Le serveur n'affiche jamais le flag : il joue le rôle d'un **oracle** pendant 32 requêtes. Il faut donc retrouver `lucky = f(flag) mod N`, puis résoudre `f(flag) ≡ lucky (mod N)` pour le petit entier `flag` (≤ 36 octets, donc < 2^288).

## Analyse

### 1. Comprendre l'oracle de Diffie-Hellman

On connaît `N`, `g = 4`, `A = g^a mod N`, et les coefficients `f[0..3]`. Pour chaque requête, on choisit une clé publique `X` et le serveur nous renvoie :

```
ticket = (lucky * X^a mod N) / N
```

C'est un **nombre flottant** entre 0 et 1. En Python, la division `/` de deux entiers produit un `float` IEEE 754 double précision (~53 bits de mantisse). Donc `ticket` nous révèle les **~53 bits de poids fort** du résidu `lucky * X^a mod N`, avec une erreur relative d'au plus `2^-53`.

La difficulté est que `X^a mod N` dépend du secret `a`, inconnu. Mais on peut choisir astucieusement `X` en utilisant `A = g^a mod N` :

Si on choisit `X = g^r mod N` pour un `r` connu, alors :

```
X^a = (g^r)^a = g^(a*r) = (g^a)^r = A^r  (mod N)
```

Or `A^r mod N` est **calculable localement** ! On choisit donc pour chaque requête un `r_i` aléatoire, on envoie `X_i = g^{r_i} mod N`, et on note `alpha_i = A^{r_i} mod N`. Le serveur renvoie approximativement :

```
ticket_i ≈ (lucky * alpha_i mod N) / N
```

On est ramené à un **Hidden Number Problem (HNP) avec oracle de bits de poids fort** : on connaît `alpha_i` et les bits de poids fort de `lucky * alpha_i mod N`, pour 32 échantillons. C'est un problème classique (Boneh–Venkatesan), qui se résout par réduction de réseau (LLL). Le nom du challenge y fait d'ailleurs allusion.

### 2. Pourquoi 32 échantillons suffisent

`N` fait 1024 bits. Chaque ticket révèle ~53 bits du produit modulaire. Avec `m = 32` échantillons, on connaît environ `32 × 53 = 1696` bits d'information, soit bien plus que les 1024 bits de `lucky`. C'est pour cela que 32 requêtes sont accordées.

### 3. Construction du réseau (HNP)

Notons `u_i = round(ticket_i * N)` l'approximation entière de `lucky * alpha_i mod N`. L'erreur est bornée :

```
|lucky * alpha_i - k_i*N - u_i| <= E,    avec E ≈ N / 2^52
```

On construit un réseau de dimension `m + 2 = 34` engendré par les lignes de la matrice suivante :

```
[ N*S  0    ... 0    0   0 ]   (lignes 0..m-1, une par échantillon)
[ 0    N*S  ... 0    0   0 ]
[ ...                      ]
[ alpha_0*S alpha_1*S ... alpha_{m-1}*S   1    0 ]
[ u_0*S     u_1*S     ... u_{m-1}*S       0    N ]
```

avec un facteur d'échelle `S = 2^54`.

La combinaison `lucky * (ligne alpha) - (ligne u) - somme k_i*(lignes N*S)` donne le vecteur :

```
( (lucky*alpha_0 - k_0*N - u_0)*S, ..., (lucky*alpha_{m-1} - k_{m-1}*N - u_{m-1})*S,
  lucky,  -N )
```

Chaque coordonnée d'erreur multipliée par `S = 2^54` est de l'ordre de `N`. La coordonnée `lucky` vaut `lucky`, de l'ordre de `N`. La coordonnée constante vaut `N`. Ce vecteur est donc très court comparé aux vecteurs génériques du réseau, et **LLL le fait apparaître** parmi les vecteurs réduits. On récupère `lucky` dans l'avant-dernière coordonnée du vecteur court, puis on vérifie que `alpha_i * lucky mod N` est bien proche de `u_i` pour les 32 échantillons.

En pratique, on utilise `fpylll` (`pip install fpylll cysignals`). Le format `ticket = ...` est parsé par expression régulière et chaque flottant est converti en entier via `round(ticket * N)`.

### 4. Retrouver le flag : racine de polynôme de petit degré

Une fois `lucky` connu, on a :

```
f[0] + f[1]*m + f[2]*m^2 + f[3]*m^3 ≡ lucky  (mod N)
```

où `m = bytes_to_long(flag)`. Comme `len(flag) <= 36`, on a `m < 2^288`. Or `N` fait 1024 bits, donc :

```
m < 2^288 ≈ N^(0.281) < N^(1/3)
```

C'est exactement le domaine d'application du **théorème de Coppersmith** pour trouver une petite racine d'un polynôme de degré 3 modulo `N` (borne `N^(1/3)`). On rend le polynôme unitaire en multipliant par `f[3]^{-1} mod N` :

```
F(x) = f[3]^{-1} * (f[0] + f[1]*x + f[2]*x^2 + f[3]*x^3 - lucky) mod N
```

On construit le réseau de Coppersmith standard avec `m = 4`, `t = 1` :

- pour `i = 0..m-1` et `j = 0..d-1` : `x^j * N^{m-i} * F(x)^i`
- pour `j = 0..t-1` : `x^j * F(x)^m`

avec `d = 3`, puis on remplace chaque coefficient de `x^k` par `coeff * X^k` avec `X = 2^288` (la borne sur la racine). Après réduction LLL, le vecteur court redonne un polynôme entier `h(x)` qui s'annule en `m` sur `Z`. On extrait les racines entières avec `flint.fmpz_poly(coeffs).roots()` (`pip install python-flint`), et on vérifie `F(racine) ≡ 0 mod N` puis on convertit en octets.

Avec `m = 4, t = 1`, la dimension du réseau est `m*d + t = 13` et la réduction LLL est quasi instantanée (~0,07 s). Des paramètres plus grands (`m=5, t=1`, etc.) fonctionnent aussi mais sont plus lents ; `m=4, t=1` suffit pour une racine de 288 bits.

## Résolution

Le script complet est dans `challenges/crypto/boneh-appetit/solve.py`. Il :

1. se connecte au service et lit `N`, `g`, `A`, `f` ;
2. effectue 32 requêtes avec `X = g^r mod N` et stocke `alpha = A^r mod N` et `ticket` ;
3. applique LLL sur la matrice HNP pour retrouver `lucky` ;
4. applique Coppersmith pour retrouver `m = bytes_to_long(flag)` ;
5. affiche le flag.

Exécution :

```
$ cd challenges/crypto/boneh-appetit
$ python3 solve.py
[+] N bits=1024, g=4, f=[92350220524765105789062880190649878956338858158181052184743365586934871932028542779673883498370406324035099587307550993855565271236966826865897684292169446137567901013327272051241695603204608754398043314999250388794851810533002870455773686050406835410200019462591793747071104973442874733894343640113126862037, ...]
[+] collected 32 tickets
[+] lucky recovered: True
shellmates{3v3n_th3_w4lls_h4v3_34rs}
```

## Flag

```
shellmates{3v3n_th3_w4lls_h4v3_34rs}
```

## Pourquoi ça marche / leçons

- **Choisir `X = g^r` transforme un oracle DH en oracle HNP** : sans cela, `X^a` n'est pas calculable et le ticket semble inutilisable. C'est l'astuce centrale : `X^a = (g^r)^a = (g^a)^r = A^r`.
- **La division entière `/` en Python sur des gros entiers renvoie un `float`**, donc fuite de ~53 bits de poids fort. C'est un piège classique : un simple `print(a*b % N / N)` est une fuite d'information massive.
- **HNP se résout par LLL** : connaître les bits de poids fort de produits modulaires aléatoires permet de retrouver le secret avec assez d'échantillons. Ici 32 × 53 > 1024 bits.
- **Coppersmith complète l'attaque** : le flag est petit (≤ 36 octets) devant un modulus de 1024 bits, donc c'est une petite racine d'un polynôme de degré 3 modulo `N`. Sans Coppersmith, résoudre un cubique modulo un `N` RSA sans factorisation est difficile.
- Détail d'implémentation : le facteur d'échelle `S` dans la matrice HNP doit être choisi pour équilibrer l'erreur (`E*S ≈ N`) et la coordonnée `lucky` ; ici `S = 2^54` fonctionne bien car l'erreur du flottant est bornée par `N/2^52`. On peut vérifier le candidat en testant les 32 congruences avant de lancer Coppersmith.
- Pour extraire les racines du polynôme LLL, `sympy.nroots` sur des polynômes à coefficients gigantesques peut être très lent ; `flint.fmpz_poly(...).roots()` est beaucoup plus adapté et quasi instantané.
