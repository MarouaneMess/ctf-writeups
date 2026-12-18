# Four Of A Kind — Crypto (500 pts)

## Énoncé et fichier fourni

Le challenge nous donne une archive `dist.zip` qui contient un unique fichier `server.py` :

```python
import os
import signal
from hashlib import sha256

signal.alarm(120)
FLAG = os.environ.get("FLAG", "shellmates{dummy_flag}")
salt = os.urandom(8)
H = lambda x: int.from_bytes(sha256(salt + x).digest()[:8], "big")

print(f"salt = {salt.hex()}")
xs = [bytes.fromhex(input(f"card {i} > ")) for i in range(4)]
hs = [H(x) for x in xs]
if len(set(hs)) == 4 and hs[0] ^ hs[1] ^ hs[2] ^ hs[3] == 0:
    print(FLAG)
else:
    print("no hand")
```

On se connecte en TCP sur `crypto-four-of-a-kind.challenges.bsides.shellmates.club:11103`.
Le serveur tire un `salt` aléatoire de 8 octets à chaque connexion, nous demande quatre
« cartes » encodées en hexadécimal, calcule pour chacune une empreinte tronquée de
SHA-256 sur 64 bits, puis vérifie deux conditions :

1. les quatre empreintes sont deux à deux distinctes ;
2. leur XOR vaut zéro.

Le tout doit être fait en moins de 120 secondes (`signal.alarm(120)`).

## Analyse

La fonction `H(x)` renvoie les 8 premiers octets de `SHA-256(salt || x)`, interprétés en
gros-boutiste : c'est donc un nombre de **64 bits**. On cherche quatre entrées
distinctes `x0, x1, x2, x3` telles que

```
H(x0) ^ H(x1) ^ H(x2) ^ H(x3) = 0
```

et telles que les quatre valeurs `H(xi)` soient distinctes.

Comme `salt` change à chaque connexion, on ne peut pas précalculer les empreintes : il
faut les calculer pendant les 120 secondes de la session.

### Pourquoi une attaque par anniversaire simple ne suffit pas

Trouver une collision classique `H(a) = H(b)` demanderait environ `2^32` calculs, ce qui
est déjà limite. Ici on veut un **4-XOR** sur 64 bits. Une approche naïve consisterait à
calculer toutes les sommes deux à deux, mais il y a environ `N^2` paires, donc impossible
à stocker pour `N = 2^32`.

C'est le cadre typique de l'attaque de **Wagner** (generalized birthday attack) pour un
`k`-XOR avec `k = 4` et `n = 64` bits. Sa complexité est de l'ordre de
`2^(n / (log2(4) + 1)) = 2^(64/3) ≈ 2^21.33` éléments par liste, ce qui est très
raisonnable.

### Principe de l'algorithme de Wagner pour 4-XOR

On coupe les 64 bits en deux parties : les `B = 22` bits de poids faible et les 42 bits
restants.

1. On construit quatre listes `L0, L1, L2, L3` de `N = 4 000 000` empreintes chacune.
   Pour garantir que les entrées finales seront distinctes, on ajoute un octet de
   domaine différent à chaque liste : `0x41`, `0x42`, `0x43`, `0x44`, suivi d'un
   compteur sur 4 octets. Chaque entrée fait donc 8 octets et est convertie en hexadécimal
   pour être envoyée au serveur.
2. On fusionne `L0` et `L1` : on ne garde que les paires dont les empreintes ont les
   **22 mêmes bits de poids faible**. Le XOR de ces deux empreintes a alors ses 22 bits
   de poids faible à zéro. Le nombre de paires attendu est
   `N^2 / 2^22 ≈ 3.81 millions`.
3. On fait de même avec `L2` et `L3`.
4. On dispose maintenant de deux listes `M01` et `M23` d'environ 3.81 millions de
   valeurs dont les 22 bits de poids faible sont nuls. Il suffit de trier les deux listes
   et de chercher une valeur égale dans les deux : si
   `(H(x0) ^ H(x1)) = (H(x2) ^ H(x3))`, alors le XOR des quatre vaut zéro.

Le nombre de solutions attendu est
`M01 * M23 / 2^(64 - 22) ≈ (3.81e6)^2 / 2^42 ≈ 3.4`, donc la quasi-totalité des
connexions aboutit du premier coup. En pratique on obtient une solution dès le premier
match trouvé.

## Implémentation

Le calcul de 16 millions de SHA-256 et les tris de millions d'éléments sont beaucoup
plus confortables en C++. Le solveur complet est dans
`challenges/crypto/four-of-a-kind/four_solver.cpp`. Les points importants :

```cpp
static const int B = 22;
static const uint64_t MASK = (1ULL << B) - 1;
static const uint32_t N = 4000000;

static inline uint64_t H(int tag, uint32_t idx) {
    uint8_t msg[16];
    memcpy(msg, saltb, 8);
    msg[8] = (uint8_t)(0x41 + tag);
    msg[9] = (idx >> 24) & 0xff;
    msg[10] = (idx >> 16) & 0xff;
    msg[11] = (idx >> 8) & 0xff;
    msg[12] = idx & 0xff;
    msg[13] = msg[14] = msg[15] = 0;
    unsigned char d[SHA256_DIGEST_LENGTH];
    SHA256(msg, 16, d);
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | d[i];
    return v;
}
```

Chaque liste est triée par `h & MASK`, puis on parcourt les groupes de même clé pour
produire toutes les paires croisées :

```cpp
sort(v.begin(), v.end(), [](const Item& a, const Item& b) {
    return (a.h & MASK) < (b.h & MASK);
});
```

Enfin, après tri par hash complet des deux listes fusionnées, on cherche les égalités.
Pour chaque candidat on recalcule les quatre empreintes à partir des indices et on vérifie
explicitement :

- `h0 ^ h1 ^ h2 ^ h3 == 0` ;
- les quatre hashes sont distincts (`len(set(hs)) == 4`).

Le solveur C++ est piloté par `solve_four.py`, qui ouvre la connexion, lit le salt, lance
`four_solver`, envoie les quatre cartes hexadécimales et lit le flag.

Compilation :

```bash
g++ -O3 -march=native -o four_solver four_solver.cpp -lcrypto
```

## Déroulement et résultat

Un exemple de session :

```
$ python3 solve_four.py
salt = 5eea983295aee0c1
card 0 >
[*] building lists N=4000000 B=22...
[*] list0 done 4.76129s
[*] M12 size=3816393 time=4.47257s
[*] M34 size=3812808 time=10.362s
[*] sorted merged lists time=1.60587s
[+] found after checking 1 matches, total 21.2202s
4100147959000000
42000db526000000
43000a3443000000
44002d85bc000000
card 1 > card 2 > card 3 >
FINAL RESPONSE: shellmates{th3_4byss_g4z3s_b4ck}
```

Tout tient largement dans les 120 secondes (environ 21 secondes ici).

Vérification indépendante des quatre cartes en Python :

```python
from hashlib import sha256
salt = bytes.fromhex('5eea983295aee0c1')
xs = [bytes.fromhex(x) for x in
      ['4100147959000000', '42000db526000000',
       '43000a3443000000', '44002d85bc000000']]
hs = [int.from_bytes(sha256(salt + x).digest()[:8], 'big') for x in xs]
assert len(set(hs)) == 4
assert hs[0] ^ hs[1] ^ hs[2] ^ hs[3] == 0
```

**Flag : `shellmates{th3_4byss_g4z3s_b4ck}`**

## Pourquoi ça marche / leçons

- La troncature à 64 bits est précisément ce qui rend le 4-XOR faisable. Sans
  troncature, le problème serait hors de portée.
- L'attaque de Wagner exploite le fait qu'on peut éliminer des bits progressivement :
  on paie `2^(n/3)` au lieu de `2^(n/2)` ou pire.
- Attention à la condition `len(set(hs)) == 4` : deux cartes identiques ou deux hashes
  égaux ne suffisent pas, il faut vérifier explicitement les quatre valeurs.
- Erreur de débutant évitée : attendre que `H(x0) ^ H(x1) = 0` (collision deux à deux).
  Ici on veut que le XOR des **quatre** soit nul ; les paires intermédiaires n'ont pas
  besoin d'être égales entre elles, seulement leurs XOR respectifs.
- Le `signal.alarm(120)` impose de choisir un langage raisonnablement rapide. Une
  implémentation C++ avec OpenSSL met ~20 s ; une version Python naïve aurait été
  beaucoup trop lente pour 16 millions de SHA-256 et les tris.
