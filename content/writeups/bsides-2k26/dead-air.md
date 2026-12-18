# Dead Air — Misc (id 120)

## Énoncé

> A city signal gateway received 64 slow HTTP connections in about a minute. Nothing went down, so the incident was closed as a failed slow-header attack.
>
> Some of those connections were never part of an attack. Recover the phrase they carried.
>
> **Author:** L'coach

Le brief précise :

> `capture.pcap` was taken on the gateway, 192.0.2.80, port 80.
>
> The slow clients all run the same software and ask for the same thing. Compare them anyway.

Les références données sont :

- RFC 9113 sections 4.3 (compression d'en-tête HPACK) et 6.10 (frames `CONTINUATION`) ;
- l'article sur les attaques *Slow DoS* et « Delays have Dangerous Ends » (slow HTTP/2) ;
- un survey sur les canaux couverts « pattern-based » ;
- Cabuk & al., *IP Covert Timing Channels: Design and Detection*.

Autrement dit : il y a un faux air d'attaque slow-header HTTP/2, mais certaines connexions servent en réalité de canal covert temporel.

---

## 1. Séparer les deux populations de trafic

Un premier tour dans `tshark` montre deux types de clients :

- 40 connexions HTTP/1.1 « normales » depuis `198.51.100.27/.41/.58/.73/.96`, avec l'User-Agent `ops-dashboard/4.0`, qui interrogent `/v1/status`, `/v1/incidents`, `/v1/intersections` et `/v1/intersections/17` à un rythme très régulier (~2 s). Leurs réponses JSON sont fixes : `{"online":48,"degraded":0}`, etc. C'est du trafic légitime de couverture, pas le canal caché.
- 64 connexions HTTP/2 « lentes » depuis `203.0.113.20` à `203.0.113.35`, avec l'User-Agent `signal-sync/2.1`, qui demandent toutes la même chose : `GET /v1/intersections`.

Ces 64 connexions lentes sont celles qui nous intéressent. Chacune envoie **4 requêtes** successives (streams HTTP/2 1, 3, 5, 7), et chaque requête est découpée en :

- une frame `HEADERS` (petit fragment HPACK de 5 octets) ;
- **9 frames `CONTINUATION`** de 6 octets chacune, la dernière portant le flag `END_HEADERS`.

Le bloc d'en-têtes HPACK complet fait 59 octets. Envoyer le bloc d'en-tête en tout petits morceaux, avec des pauses entre les frames `CONTINUATION`, est exactement le mécanisme d'une attaque slow-header HTTP/2 : le serveur garde la requête en mémoire tant que `END_HEADERS` n'est pas reçu.

```bash
tshark -r capture.pcap -Y 'http2 && ip.src==203.0.113.0/24 && tcp.len>0' \
  -T fields -E separator='|' \
  -e frame.number -e frame.time_epoch -e tcp.stream \
  -e http2.type -e http2.flags -e http2.streamid
```

Sur une requête, on observe par exemple :

```text
frame  type  flags  stream  taille
75     1     0x00   1       HEADERS (payload HPACK = 5 octets)
77     9     0x00   1       CONTINUATION (6 octets)
79     9     0x00   1       CONTINUATION
...
100    9     0x04   1       CONTINUATION + END_HEADERS
```

---

## 2. « Compare them anyway » : le seul en-tête qui diffère

Toutes les requêtes ont l'air identiques. Pourtant, si on laisse `tshark` décoder HPACK et qu'on regarde tous les noms d'en-têtes, on voit apparaître un en-tête custom :

```bash
tshark -r capture.pcap -Y 'http2 && ip.src==203.0.113.0/24' \
  -T fields -E separator='|' \
  -e tcp.stream -e http2.header.name -e http2.header.value | grep x-row-index
```

```text
5|...|x-row-index|03
5|...|x-row-index|03
...
7|...|x-row-index|02
```

Les blocs HPACK sont identiques octet pour octet **sauf le dernier**, qui contient `x-row-index`. Ses valeurs sont `00` à `07`, et chaque valeur apparaît exactement 8 fois parmi les 64 connexions. C'est le premier indice fort : on a 8 « lignes » (rows), chacune contenant 8 connexions.

Pour chaque connexion, on peut extraire :

1. son `x-row-index` (0..7) ;
2. ses 4 requêtes ;
3. pour chaque requête, les délais entre les frames `CONTINUATION`.

Petit détail de découpage : entre `HEADERS` et la première `CONTINUATION`, il y a un délai fixe d'environ 50 ms (avec du bruit). Les délais utiles sont les **8 délais entre les 9 frames `CONTINUATION`** : dans notre solveur, on prend `gaps[1:]` sur les 10 frames `HEADERS + 9 CONT`.

On obtient donc 4 × 8 = **32 délais par connexion**, soit 64 × 32 = 2048 délais au total.

---

## 3. Repérer les 8 connexions qui ne sont pas l'attaque

Si on regarde les 32 délais d'une connexion « slow-header » banale, ils suivent une loi uniforme sur `[15, 65]` ms (avec un peu de gigue de mesure). Une attaque slow-header classique choisit en effet des pauses aléatoires pour ne pas paraître trop régulière.

Mais en traçant l'histogramme des délais agrégés par connexion, on remarque que 8 connexions — **exactement une par valeur de `x-row-index`** — ont un comportement très différent :

- leurs délais ne se répartissent pas continûment sur `[15, 65]` ;
- ils tombent dans **quatre bandes disjointes** séparées par des zones presque vides autour de 25 ms, 40 ms et 56 ms.

En regroupant les valeurs des connexions concernées, les trous sont flagrants :

```text
bande 0 : ~12 à 24 ms   -> symbole 0  (00 en binaire)
bande 1 : ~27 à 38 ms   -> symbole 1  (01)
bande 2 : ~42 à 53 ms   -> symbole 2  (10)
bande 3 : ~58 à 68 ms   -> symbole 3  (11)

bandes interdites : ~23-27 ms, ~38-42 ms, ~53-58 ms
```

Une connexion de couverture `Uniform(15, 65)` place en moyenne

```text
32 * (4 + 4 + 5) / 50 ≈ 8,3
```

valeurs dans ces trois bandes interdites. Les connexions du canal covert, elles, n'en placent presque aucune (0 à 2, uniquement à cause de la gigue aux bords des bandes).

On choisit donc, pour chaque `x-row-index` de 0 à 7, la connexion qui minimise le nombre de délais dans les bandes interdites. On trouve :

| x-row-index | tcp.stream | moyenne des 32 délais | valeurs dans les bandes interdites |
|---:|---:|---:|---:|
| 0 | 79  | 30.45 ms | 0 |
| 1 | 23  | 47.62 ms | 0 |
| 2 | 26  | 32.77 ms | 0 |
| 3 | 82  | 37.76 ms | 1 |
| 4 | 42  | 32.89 ms | 0 |
| 5 | 35  | 45.73 ms | 2 |
| 6 | 83  | 39.01 ms | 0 |
| 7 | 58  | 46.24 ms | 1 |

Ce sont nos 8 porteuses du canal. Les 56 autres connexions sont le bruit de l'attaque slow-header.

> Remarque : on peut aussi repérer ces connexions par un test KS contre `Uniform(15, 65)` ou simplement en observant que leur moyenne/leur écart-type s'écarte des autres. Mais le critère « évite les 3 bandes interdites » est beaucoup plus net, et il explique aussi **comment le message est encodé**.

---

## 4. Décoder le canal quaternaire

Chaque délai covert ne code donc pas 1 bit (deux niveaux) mais **2 bits** (quatre niveaux) : c'est un canal temporel à quantification quaternaire, typique des canaux « pattern-based » où l'on choisit un intervalle parmi plusieurs pour représenter un symbole.

On quantifie chaque délai en symbole `0..3` avec les seuils :

```python
edges = (25.0, 40.0, 55.5)   # en ms
symbole = 0 si d < 25
          1 si 25 <= d < 40
          2 si 40 <= d < 55.5
          3 si d >= 55.5
```

Il reste à comprendre l'ordre de lecture. Les 8 connexions sont étiquetées par `x-row-index = 0..7` : elles jouent le rôle de **8 lignes parallèles**. Pour une requête `r` (0..3) et une position de délai `p` (0..7) :

- on prend le symbole émis par la ligne 0, puis la ligne 1, ..., puis la ligne 7 ;
- chaque symbole fournit 2 bits (MSB puis LSB), donc 8 symboles = 16 bits = **2 octets** ;
- on répète pour les 8 positions `p`, puis pour les 4 requêtes `r`.

Cela donne :

```text
4 requêtes × 8 positions × 16 bits = 512 bits = 64 octets
```

En Python, la lecture est donc :

```python
for req in range(4):
    for pos in range(8):
        for row in range(8):
            s = symboles[row][req][pos]
            bits += [(s >> 1) & 1, s & 1]   # MSB puis LSB
```

En regroupant les bits par paquets de 8 (MSB d'abord), on obtient 64 octets :

```text
.Z.#th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts.....TV....$<......y.Y.s.
```

Les octets 0 à 3 et 39 à 63 sont du remplissage aléatoire (le buffer fait 64 octets), mais **les octets 4 à 38 contiennent la phrase en clair** :

```text
th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts
```

En leet speak : *the gaps speak louder than the bits* — « les intervalles parlent plus fort que les bits ». Le clin d'œil est parfait : le message n'était pas dans les bits des en-têtes HPACK, mais dans les délais entre les frames `CONTINUATION`.

---

## 5. Solveur et sortie

Le solveur complet est disponible dans [`solve.py`](../../challenges/misc/dead-air/solve.py). Il :

1. extrait les frames HTTP/2 clientes avec `tshark` ;
2. reconstruit les 4 requêtes (HEADERS + 9 CONTINUATION) par connexion ;
3. calcule les 32 délais inter-CONTINUATION ;
4. repère, pour chaque `x-row-index`, la connexion qui évite les 3 bandes interdites ;
5. quantifie les délais en symboles 0..3 et reconstruit les 64 octets.

```text
$ python3 solve.py
[+] 64 connexions lentes analysees
    x-row-index=0: stream= 79 mean=30.45 ms  valeurs dans les bandes interdites=0
    x-row-index=1: stream= 23 mean=47.62 ms  valeurs dans les bandes interdites=0
    x-row-index=2: stream= 26 mean=32.77 ms  valeurs dans les bandes interdites=0
    x-row-index=3: stream= 82 mean=37.76 ms  valeurs dans les bandes interdites=1
    x-row-index=4: stream= 42 mean=32.89 ms  valeurs dans les bandes interdites=0
    x-row-index=5: stream= 35 mean=45.73 ms  valeurs dans les bandes interdites=2
    x-row-index=6: stream= 83 mean=39.01 ms  valeurs dans les bandes interdites=0
    x-row-index=7: stream= 58 mean=46.24 ms  valeurs dans les bandes interdites=1
[+] 64 octets extraits :
    .Z.#th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts.....TV....$<......y.Y.s.
[+] phrase (octets 4..38) : th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts
[+] flag probable : shellmates{th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts}
```

## 6. Flag

```text
shellmates{th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts}
```

---

## Pourquoi ça marche / leçons

- **Un en-tête HPACK peut cacher une métadonnée structurante.** Toutes les requêtes se ressemblent, mais `x-row-index` donne l'ordre des 8 lignes du canal. Sans décoder HPACK (RFC 9113 §4.3), on passe à côté.
- **Les frames `CONTINUATION` (RFC 9113 §6.10) sont un support idéal de canal temporel** : elles sont nombreuses, petites, et l'attaquant slow-header contrôle déjà leur rythme.
- **Un canal covert n'est pas forcément binaire.** Ici, chaque intervalle encode un symbole base 4 (4 bandes de ~12 ms séparées par des gardes de ~4 ms). Chercher naïvement un seuil binaire à 40 ms ne donne que du bruit.
- **Comparer les connexions entre elles est indispensable.** Les 56 connexions d'attaque suivent `Uniform(15, 65)` ; les 8 connexions covert ont une distribution en 4 bandes. C'est le « trou » dans l'histogramme agrégé qui trahit le canal.
- **Les lignes parallèles faut lire dans le bon ordre.** Les 8 clients `x-row-index = 0..7` fournissent chacun 2 bits par position ; il faut lire `requête -> position -> ligne` pour reconstituer les octets.
- **Ne pas se laisser distraire par le trafic HTTP/1.1 légitime** (`ops-dashboard/4.0`) ni par les réponses JSON fixes : le message est dans la couche timing des connexions lentes HTTP/2.
- Le nom du challenge « Dead Air » et la phrase finale (*the gaps speak louder than the bits*) rappellent le principe du canal temporel de Cabuk : l'information est portée par les silences/délais entre paquets, pas par le contenu des paquets.
