# Dead Air — Misc (id 120)

> A city signal gateway received 64 slow HTTP connections in about a minute. Nothing went down, so the incident was closed as a failed slow-header attack.
>
> Some of those connections were never part of an attack. Recover the phrase they carried.
>
> **Author:** L'coach

Le brief accompagne la capture d'une précision utile :

> `capture.pcap` was taken on the gateway, 192.0.2.80, port 80.
>
> The slow clients all run the same software and ask for the same thing. Compare them anyway.

Les références fournies orientent vers RFC 9113 sections 4.3 (compression d'en-tête HPACK) et 6.10 (frames `CONTINUATION`), les articles sur les attaques *Slow DoS* / « Delays have Dangerous Ends » (slow HTTP/2), un survey sur les canaux couverts « pattern-based », et Cabuk & al., *IP Covert Timing Channels: Design and Detection*. Tout suggère un faux air d'attaque slow-header HTTP/2, avec certaines connexions qui servent en réalité de canal covert temporel.

## Un faux air d'attaque slow-header

Un premier passage dans `tshark` sépare rapidement deux populations. D'un côté, 40 connexions HTTP/1.1 « normales » depuis `198.51.100.27/.41/.58/.73/.96`, avec l'User-Agent `ops-dashboard/4.0`, qui interrogent `/v1/status`, `/v1/incidents`, `/v1/intersections` et `/v1/intersections/17` à un rythme très régulier (~2 s). Leurs réponses JSON sont fixes (`{"online":48,"degraded":0}`, etc.) : c'est du trafic légitime de couverture, pas le canal caché.

De l'autre côté, 64 connexions HTTP/2 « lentes » depuis `203.0.113.20` à `203.0.113.35`, avec l'User-Agent `signal-sync/2.1`, qui demandent toutes la même chose : `GET /v1/intersections`. Ce sont elles qui nous intéressent. Chacune envoie **4 requêtes** successives (streams HTTP/2 1, 3, 5, 7), et chaque requête est découpée en :

- une frame `HEADERS` (petit fragment HPACK de 5 octets) ;
- **9 frames `CONTINUATION`** de 6 octets chacune, la dernière portant le flag `END_HEADERS`.

Le bloc d'en-têtes HPACK complet fait 59 octets. Envoyer le bloc en tout petits morceaux, avec des pauses entre les frames `CONTINUATION`, est exactement le mécanisme d'une attaque slow-header HTTP/2 : le serveur garde la requête en mémoire tant que `END_HEADERS` n'est pas reçu.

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

## Ce que révèle le découpage HPACK

Toutes les requêtes ont l'air identiques. Pourtant, si on laisse `tshark` décoder HPACK et qu'on regarde tous les noms d'en-têtes, un en-tête custom apparaît :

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

Les blocs HPACK sont identiques octet pour octet **sauf le dernier**, qui contient `x-row-index`. Ses valeurs sont `00` à `07`, et chaque valeur apparaît exactement 8 fois parmi les 64 connexions. On tient le premier indice fort : il y a 8 « lignes » (rows), chacune contenant 8 connexions.

Pour chaque connexion, on peut donc extraire son `x-row-index` (0..7), ses 4 requêtes, et pour chaque requête les délais entre les frames `CONTINUATION`. Petit détail de découpage : entre `HEADERS` et la première `CONTINUATION`, il y a un délai fixe d'environ 50 ms (avec du bruit). Les délais utiles sont les **8 délais entre les 9 frames `CONTINUATION`** ; dans le solveur, on prend `gaps[1:]` sur les 10 frames `HEADERS + 9 CONT`. On obtient ainsi 4 × 8 = **32 délais par connexion**, soit 64 × 32 = 2048 délais au total.

## Séparer les huit porteuses du bruit

Les 32 délais d'une connexion « slow-header » banale suivent une loi uniforme sur `[15, 65]` ms, à un peu de gigue de mesure près : une attaque slow-header classique choisit des pauses aléatoires pour ne pas paraître trop régulière.

En traçant l'histogramme des délais agrégés par connexion, on remarque cependant que 8 connexions — **exactement une par valeur de `x-row-index`** — se comportent très différemment. Leurs délais ne se répartissent pas continûment sur `[15, 65]` ; ils tombent dans **quatre bandes disjointes** séparées par des zones presque vides autour de 25 ms, 40 ms et 56 ms. En regroupant les valeurs des connexions concernées, les trous sont flagrants :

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

valeurs dans ces trois bandes interdites. Les connexions du canal covert, elles, n'en placent presque aucune (0 à 2, uniquement à cause de la gigue aux bords des bandes). On choisit donc, pour chaque `x-row-index` de 0 à 7, la connexion qui minimise le nombre de délais dans les bandes interdites :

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

Ce sont nos 8 porteuses du canal ; les 56 autres connexions sont le bruit de l'attaque slow-header. On pourrait aussi repérer ces connexions par un test KS contre `Uniform(15, 65)` ou en observant que leur moyenne et leur écart-type s'écartent des autres, mais le critère « évite les trois bandes interdites » est beaucoup plus net — et il explique aussi comment le message est encodé.

## Quatre symboles par intervalle, deux bits par symbole

Chaque délai covert ne code pas 1 bit (deux niveaux) mais **2 bits** (quatre niveaux) : c'est un canal temporel à quantification quaternaire, typique des canaux « pattern-based » où l'on choisit un intervalle parmi plusieurs pour représenter un symbole. On quantifie chaque délai en symbole `0..3` avec les seuils :

```python
edges = (25.0, 40.0, 55.5)   # en ms
symbole = 0 si d < 25
          1 si 25 <= d < 40
          2 si 40 <= d < 55.5
          3 si d >= 55.5
```

Il reste à comprendre l'ordre de lecture. Les 8 connexions sont étiquetées par `x-row-index = 0..7` : elles jouent le rôle de **8 lignes parallèles**. Pour une requête `r` (0..3) et une position de délai `p` (0..7), on prend le symbole émis par la ligne 0, puis la ligne 1, ..., puis la ligne 7 ; chaque symbole fournit 2 bits (MSB puis LSB), donc 8 symboles = 16 bits = **2 octets**. On répète pour les 8 positions `p`, puis pour les 4 requêtes `r` :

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

## Reconstituer les 64 octets

En regroupant les bits par paquets de 8 (MSB d'abord), on obtient 64 octets :

```text
.Z.#th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts.....TV....$<......y.Y.s.
```

Les octets 0 à 3 et 39 à 63 sont du remplissage aléatoire (le buffer fait 64 octets), mais **les octets 4 à 38 contiennent la phrase en clair** :

```text
th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts
```

En leet speak : *the gaps speak louder than the bits* — « les intervalles parlent plus fort que les bits ». Le clin d'œil est parfait : le message n'était pas dans les bits des en-têtes HPACK, mais dans les délais entre les frames `CONTINUATION`.

## Le script de résolution

Le solveur complet est `challenges/misc/dead-air/solve.py`. Il extrait les frames HTTP/2 clientes avec `tshark`, reconstruit les 4 requêtes (HEADERS + 9 CONTINUATION) par connexion, calcule les 32 délais inter-CONTINUATION, repère pour chaque `x-row-index` la connexion qui évite les trois bandes interdites, quantifie les délais en symboles 0..3 et reconstruit les 64 octets.

```python
#!/usr/bin/env python3
"""
Solveur du challenge misc/dead-air (BSides Algiers 2k26).

Principe :
- 64 connexions HTTP/2 lentes (clients 203.0.113.20..35) envoient chacune
  4 requetes GET /v1/intersections, decoupees en 1 HEADERS + 9 CONTINUATION.
- 56 connexions sont l'attaque slow-header de couverture : leurs 8 delais
  inter-CONTINUATION par requete suivent Uniform(15, 65) ms.
- 8 connexions (une par valeur de l'en-tete HPACK `x-row-index`, 00..07)
  portent le canal covert : leurs delais sont tires dans QUATRE bandes
  disjointes (symboles quaternaires 0..3), ce qui laisse trois bandes
  interdites autour de 25, 40 et 55 ms.
- On identifie ces 8 connexions, on quantifie leurs 256 delais en symboles
  base 4, puis on lit les symboles dans l'ordre :
      requete (0..3) -> position du delai (0..7) -> x-row-index (0..7)
  Chaque symbole donne 2 bits (MSB puis LSB), soit 64 octets. La phrase
  se trouve aux octets 4..38.

Usage : python3 solve.py [capture.pcap]
"""

import subprocess
import sys
from collections import defaultdict
from pathlib import Path

PCAP = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("capture.pcap")

# Bornes des 4 bandes du canal covert (en ms), estimees sur les 8 connexions.
# Bande 0 : ~12-24 ms  -> 00
# Bande 1 : ~27-38 ms  -> 01
# Bande 2 : ~42-53 ms  -> 10
# Bande 3 : ~58-68 ms  -> 11
BAND_EDGES = (25.0, 40.0, 55.5)
# Bandes interdites (gaps entre les 4 bandes) utilisees pour reperer
# les connexions covert parmi les 64 connexions lentes.
GUARD_BANDS = ((23.0, 27.0), (38.0, 42.0), (53.0, 58.0))


def run_tshark(args):
    cmd = ["tshark", "-r", str(PCAP)] + args
    return subprocess.check_output(cmd, text=True)


def get_client_frames():
    """Retourne {tcp.stream: [(t, type, flags, streamid, payload), ...]} pour les clients lents."""
    out = run_tshark([
        "-Y", "http2 && ip.src==203.0.113.0/24 && tcp.len>0",
        "-T", "fields", "-E", "separator=|",
        "-e", "frame.number",
        "-e", "frame.time_epoch",
        "-e", "tcp.stream",
        "-e", "http2.type",
        "-e", "http2.flags",
        "-e", "http2.streamid",
    ])
    conns = defaultdict(list)
    for line in out.splitlines():
        f = line.split("|")
        if len(f) < 6:
            continue
        _, t, st, typ, flags, sid = f[:6]
        if not typ:
            continue
        conns[int(st)].append({
            "frame": int(f[0]),
            "t": float(t),
            "type": int(typ.split(",")[0]),
            "flags": flags.split(",")[0],
            "sid": int(sid.split(",")[0]) if sid else 0,
        })
    return conns


def get_row_indexes():
    """Extrait x-row-index par tcp.stream depuis le decodage HPACK de tshark."""
    out = run_tshark([
        "-Y", "http2 && ip.src==203.0.113.0/24",
        "-T", "fields", "-E", "separator=|",
        "-e", "tcp.stream",
        "-e", "http2.header.name",
        "-e", "http2.header.value",
    ])
    xri = {}
    for line in out.splitlines():
        f = line.split("|")
        if len(f) < 3:
            continue
        st, names, vals = f[0], f[1].split(","), f[2].split(",")
        for name, val in zip(names, vals):
            if name.strip().lower() == "x-row-index":
                try:
                    xri[int(st)] = int(val)
                except ValueError:
                    pass
    return xri


def extract_requests(frames):
    """Pour chaque requete (HEADERS suivi de 9 CONTINUATION), calcule les 8 delais
    entre frames CONTINUATION consecutives (on ignore le HEADERS->CONT1 ~50 ms)."""
    frames = sorted(frames, key=lambda x: x["t"])
    requests = []
    cur = None
    for fr in frames:
        if fr["type"] == 1:  # HEADERS
            if cur is not None:
                requests.append(cur)
            cur = [fr]
        elif fr["type"] == 9 and cur is not None:  # CONTINUATION
            cur.append(fr)
    if cur is not None:
        requests.append(cur)
    # On ne garde que les requetes completes (HEADERS + 9 CONT)
    gaps = []
    for req in requests:
        if len(req) != 10:
            continue
        times = [f["t"] for f in req]
        d = [(times[i + 1] - times[i]) * 1000.0 for i in range(len(times) - 1)]
        gaps.append(d[1:])  # 8 delais inter-CONTINUATION
    return gaps


def main():
    frames = get_client_frames()
    xri = get_row_indexes()

    # Pour chaque connexion lente, recuperer ses 4 requetes et ses 32 delais.
    conns = []
    for st, frs in frames.items():
        if st not in xri:
            continue
        reqs = extract_requests(frs)
        if len(reqs) != 4:
            continue
        flat = [x for req in reqs for x in req]
        guard_hits = sum(
            1 for x in flat
            if any(lo <= x <= hi for lo, hi in GUARD_BANDS)
        )
        conns.append({
            "stream": st,
            "xri": xri[st],
            "reqs": reqs,
            "guard_hits": guard_hits,
            "mean": sum(flat) / len(flat),
        })

    print(f"[+] {len(conns)} connexions lentes analysees")

    # Une connexion covert par x-row-index : celle qui evite le mieux les
    # trois bandes interdites (0 ou presque, contre ~9 pour une connexion cover).
    by_row = defaultdict(list)
    for c in conns:
        by_row[c["xri"]].append(c)
    selected = []
    for row in range(8):
        cand = sorted(by_row[row], key=lambda c: (c["guard_hits"], c["mean"]))[0]
        selected.append(cand)
        print(f"    x-row-index={row}: stream={cand['stream']:3d} "
              f"mean={cand['mean']:5.2f} ms  valeurs dans les bandes interdites={cand['guard_hits']}")

    # Quantification en symboles quaternaires 0..3
    # A[r][req][pos] pour r = x-row-index
    symbols = []
    for c in selected:
        conn_syms = []
        for req in c["reqs"]:
            row = []
            for x in req:
                if x < BAND_EDGES[0]:
                    row.append(0)
                elif x < BAND_EDGES[1]:
                    row.append(1)
                elif x < BAND_EDGES[2]:
                    row.append(2)
                else:
                    row.append(3)
            conn_syms.append(row)
        symbols.append(conn_syms)

    # Lecture : requete -> position du delai -> x-row-index -> 2 bits par symbole
    bits = []
    for req_i in range(4):
        for pos_i in range(8):
            for row_i in range(8):
                s = symbols[row_i][req_i][pos_i]
                bits.append((s >> 1) & 1)  # MSB
                bits.append(s & 1)         # LSB

    out = bytearray()
    for i in range(0, len(bits), 8):
        v = 0
        for b in bits[i:i + 8]:
            v = (v << 1) | b
        out.append(v)

    printable = "".join(chr(v) if 32 <= v < 127 else "." for v in out)
    print(f"[+] {len(out)} octets extraits :")
    print(f"    {printable}")
    phrase = out[4:39].decode("ascii")
    print(f"[+] phrase (octets 4..38) : {phrase}")
    print(f"[+] flag probable : shellmates{{{phrase}}}")


if __name__ == "__main__":
    main()
```

La sortie du solveur :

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

## Le flag

Phrase récupérée aux octets 4 à 38 : `th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts`, d'où le flag :

```text
shellmates{th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts}
```
