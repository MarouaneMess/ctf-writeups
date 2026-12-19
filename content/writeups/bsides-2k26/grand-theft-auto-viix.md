# Grand Theft Auto VIIX — forensics (id 84)

On nous donne deux fichiers : `v2x-client.core`, un core dump Linux x86-64 du processus `/opt/mta/bin/v2x-client`, et `v2x-client.log`, le journal de ce même client. L'énoncé explique qu'un système de détection de mauvais comportements V2X a signalé des changements de lampes inhabituels chez l'un des véhicules du réseau. Ce véhicule est suspecté d'être compromis et de faire fuiter des données, et on nous demande de trouver ce qui est exfiltré. L'exécutable n'est pas fourni, pas plus que ses symboles, et l'on précise que d'autres stations émettaient en même temps sur le réseau.

Le titre du challenge et la mention des **lampes** (`exteriorLights` dans le vocabulaire V2X) sont les premiers gros indices : un message CAM (*Cooperative Awareness Message*) transporte un conteneur basse fréquence qui décrit notamment l'état des feux extérieurs d'un véhicule. C'est un endroit idéal pour glisser un canal couvert.

## Ce que le journal laisse entrevoir

`v2x-client.log` fait 1226 lignes. On y lit le démarrage de `v2x-client 4.2.1 (vanetza 12eb84d)`, l'utilisation du codec `uper` avec les modules `EN302637-2v141-CAM` et `TS102894-2v131-CDD`, puis le chargement de `7 tickets` d'autorisation. Un peu plus loin, le client attache `aux-telemetry 0.4.1` avec le profil 1 sur le canal `aux0`, ouvre `/opt/mta/etc/aux.d/profile.bin`, puis supprime la source. Ce module auxiliaire et la disparition immédiate de son fichier sentent déjà le détournement.

Le reste du journal est très répétitif : 1212 lignes `received packet from <MAC> (<n> bytes)` provenant de cinq adresses MAC voisines (`02:1a:9c:40:11:20` à `...:24`), ponctuées par six rotations de ticket (`authorisation ticket rotated (pool index 1..6), station ID reassigned by pseudonym manager`). Les charges utiles des paquets n'apparaissent pas dans le log, mais on a le contexte : sept pseudonymes pour le véhicule, un module CAM, et un profil auxiliaire injecté puis retiré.

## Fouiller le core dump

`readelf -n` sur `v2x-client.core` montre les modules chargés, dont les deux modules vanetza déjà vus, ainsi que les segments mémoire. Le tas du processus est le segment situé à l'adresse virtuelle `0x55f3b5716000`, de taille `0x52000`. En cherchant des chaînes dans le dump, on retrouve des lignes du journal et surtout les arguments passés au client :

```text
--tx-ring 640
--decoded-retain 6
--rx-cache 96
--aux-profile /opt/mta/etc/aux.d/profile.bin
--station-id 2040966425
```

`2040966425` vaut `0x79a6ad19` en hexadécimal : c'est l'identifiant de station initial du véhicule. Les options `--tx-ring 640` et `--rx-cache 96` sont une bonne nouvelle : le tas contient des anneaux de trames CAM conservées en mémoire, y compris celles qui ont été émises avant que le profil auxiliaire ne soit supprimé.

## Reconstruire les messages CAM en UPER

Les CAM sont encodés en **UPER** (*Unaligned Packed Encoding Rules*, ASN.1). Le journal nous donne gratuitement les deux fichiers de spécification à utiliser : `EN302637-2v141-CAM` (ETSI EN 302 637-2 v1.4.1) et `TS102894-2v131-CDD` (ETSI TS 102 894-2 v1.3.1). On les récupère par exemple depuis le dépôt Vanetza, puis on les compile avec `asn1tools` :

```bash
pip install asn1tools
python3 - <<'PY'
import asn1tools
spec = asn1tools.compile_files(
    ["EN302637-2v141-CAM.asn", "TS102894-2v131-CDD.asn"], "uper"
)
PY
```

L'en-tête ITS PDU d'un CAM est simple : `protocolVersion = 2` sur un octet, `messageID = 2` (cam) sur un octet, puis `stationID` sur quatre octets en big-endian. On peut donc scanner les segments du core à la recherche du motif `02 02` et tenter de décoder chaque occurrence comme un `CAM`. Le script en décode **809** au total, la grande majorité dans le tas. Voici à quoi ressemble un message décodé :

```python
{
 'header': {'protocolVersion': 2, 'messageID': 2, 'stationID': 2040966425},
 'cam': {
   'generationDeltaTime': 44357,
   'camParameters': {
     'basicContainer': {
        'stationType': 5,
        'referencePosition': {
           'latitude': 531083063, 'longitude': 87290836, ...
        }
     },
     'highFrequencyContainer': ('basicVehicleContainerHighFrequency', {...}),
     'lowFrequencyContainer': (
        'basicVehicleContainerLowFrequency',
        {
          'vehicleRole': 'default',
          'exteriorLights': (b'\x83', 8),
          'pathHistory': [...]
        }
     )
   }
 }
}
```

Le champ qui nous intéresse est défini ainsi dans le dictionnaire CDD :

```asn1
BasicVehicleContainerLowFrequency ::= SEQUENCE {
    vehicleRole      VehicleRole,
    exteriorLights   ExteriorLights,
    pathHistory      PathHistory
}
ExteriorLights ::= BIT STRING {
    lowBeamHeadlightsOn      (0),
    highBeamHeadlightsOn     (1),
    leftTurnSignalOn         (2),
    rightTurnSignalOn        (3),
    daytimeRunningLightsOn   (4),
    reverseLightOn           (5),
    fogLightOn               (6),
    parkingLightsOn          (7)
} (SIZE(8))
```

## Sept pseudonymes pour un seul véhicule

En regroupant les CAM décodés par `stationID`, deux populations très nettes apparaissent. D'un côté, cinq stations ont un `exteriorLights` **toujours égal à `0x80`** et n'ont émis que 10 à 26 CAM chacune : ce sont les autres stations du réseau, avec un état de feux fixe. De l'autre, sept identifiants de station concentrent beaucoup plus de messages et leurs `exteriorLights` varient entre `0x80` et `0x8f`. Ce sont les **sept pseudonymes** du véhicule compromis, un par ticket d'autorisation.

| stationID | plage génération | nb CAM uniques |
|---|---:|---:|
| `0x79a6ad19` | 35954 → 44457 | 77 |
| `0x61784f50` | 44557 → 55461 | 110 |
| `0x48010d4d` | 55561 → 65464 puis 28 → 928 | 110 |
| `0x3e3ceb2e` | 1028 → 11932 | 110 |
| `0x3ca0024c` | 12032 → 22935 | 110 |
| `0x3fd1259e` | 23035 → 33939 | 110 |
| `0x505670eb` | 34039 → 35939 | 20 |

L'identifiant initial du journal, `0x79a6ad19`, est bien le premier de la liste ; les rotations de tickets expliquent le passage aux six autres. Il faut ensuite remettre les messages dans l'ordre chronologique : `generationDeltaTime` est un compteur de millisecondes modulo 65536, il boucle donc et ne peut pas être trié naïvement par valeur croissante. En partant de `generationDeltaTime = 35954` (début du pseudonyme initial) et en calculant l'écart modulo 65536, on reconstitue une trajectoire continue, avec des latitudes et longitudes qui avancent d'environ 1,5 mètre tous les 100 ms. Au total, cela donne **647 CAM uniques**.

Le tas contient plusieurs copies des mêmes messages, à cause des anneaux et des caches. Trois copies situées au voisinage des rotations de ticket étaient corrompues (`exteriorLights = 0x00` et longitude incohérente) ; on garde la copie non nulle et cohérente avec la trajectoire. Il manque aussi quelques CAM tout au début de la fenêtre du pseudonyme initial, écrasés ou perdus dans le ring, mais le message étant émis en boucle, cela ne gêne pas la récupération.

## Le canal caché dans exteriorLights

Toutes les valeurs `exteriorLights` du véhicule compromis sont de la forme `0x8X` : le bit 0 (feux de croisement) reste allumé, tandis que les quatre bits de poids faible varient. En prenant le demi-octet bas de chaque CAM dans l'ordre chronologique et en l'écrivant en hexadécimal, on obtient :

```python
hex_stream = "".join(format(lights & 0x0F, "x") for lights in ordered_lights)
```

En regroupant ces caractères hexadécimaux deux par deux et en décodant chaque paire comme un octet, on tombe directement sur de l'ASCII :

```text
73 68 65 6c 6c 6d 61 74 65 73 7b 67 72 34 6e 64 5f ...
 s  h  e  l  l  m  a  t  e  s  {  g  r  4  n  d  _  ...
```

Le message complet est :

```text
shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+}
```

Il est répété en boucle toutes les **142 CAM** : 130 CAM pour les 65 caractères du flag (chaque CAM porte un chiffre hexadécimal, donc deux CAM pour un caractère ASCII), suivis de 12 CAM qui encodent six octets binaires `9c be aa 55 01 41` servant de séparateur. Sur les 647 CAM ordonnés, on retrouve trois copies complètes du flag aux indices 118, 260 et 402, identiques, plus des copies partielles au début et à la fin à cause de la fenêtre circulaire du ring.

## Le script de résolution

Le fichier `challenges/forensics/grand-theft-auto-viix/solve.py` télécharge les fichiers ASN.1 s'ils ne sont pas déjà dans le dossier `asn1/`, scanne le core, déduplique et ordonne les CAM, puis reconstruit le flux hexadécimal et extrait le flag :

```python
#!/usr/bin/env python3
"""Solveur Grand Theft Auto VIIX (forensics, id 84).

Décode les CAM UPER (EN 302 637-2 v1.4.1 / TS 102 894-2 v1.3.1) présents
dans le core dump, isole les 7 pseudonymes du véhicule compromis et lit le
canal caché dans exteriorLights (lowFrequencyContainer).
"""
import collections
import re
import struct
import sys
import urllib.request
import zlib
from pathlib import Path

try:
    import asn1tools
except ImportError:
    sys.exit("pip install asn1tools")

HERE = Path(__file__).parent
CORE = HERE / "v2x-client.core"
ASN_DIR = HERE / "asn1"
ASN_FILES = ["EN302637-2v141-CAM.asn", "TS102894-2v131-CDD.asn"]
BASE_URL = "https://raw.githubusercontent.com/riebl/vanetza/master/asn1/"

for name in ASN_FILES:
    p = ASN_DIR / name
    if not p.exists():
        ASN_DIR.mkdir(exist_ok=True)
        print(f"[*] téléchargement {name}")
        urllib.request.urlretrieve(BASE_URL + name, p)

spec = asn1tools.compile_files([str(ASN_DIR / n) for n in ASN_FILES], "uper")
core = CORE.read_bytes()

# Segments PT_LOAD du core.
e_phoff = struct.unpack_from("<Q", core, 32)[0]
e_phentsize, e_phnum = struct.unpack_from("<HH", core, 54)
segments = []
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    p_type, p_flags = struct.unpack_from("<II", core, off)
    p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from("<QQQQQQ", core, off + 8)
    if p_type == 1:
        segments.append((p_vaddr, core[p_offset:p_offset + p_filesz]))

# Scan des CAM : en-tête ITS PDU 02 02 (protocolVersion=2, messageID=cam(2)).
cams = []
for vaddr, seg in segments:
    for m in re.finditer(rb"\x02\x02", seg):
        off = m.start()
        try:
            v = spec.decode("CAM", seg[off:off + 400])
            cp = v["cam"]["camParameters"]
            lfc = cp.get("lowFrequencyContainer")
            if not lfc:
                continue
            lfc = lfc[1]
            lights = lfc["exteriorLights"][0][0]
            rp = cp["basicContainer"]["referencePosition"]
            cams.append(
                {
                    "seg": vaddr,
                    "off": off,
                    "sid": v["header"]["stationID"],
                    "gen": v["cam"]["generationDeltaTime"],
                    "station_type": cp["basicContainer"]["stationType"],
                    "lights": lights,
                    "lat": rp["latitude"],
                    "lon": rp["longitude"],
                }
            )
        except Exception:
            continue
print(f"[*] {len(cams)} CAM décodés dans les segments du core")

# Le véhicule compromis est celui dont les feux varient (0x80..0x8f).
# Les autres stations (RSU/voisins) ont exteriorLights == 0x80 en permanence.
by_sid = collections.defaultdict(list)
for c in cams:
    by_sid[c["sid"]].append(c)
own_sids = {}
for sid, lst in by_sid.items():
    distinct = {c["lights"] for c in lst}
    if len(distinct) >= 4 and any(c["lights"] & 0x0F for c in lst):
        own_sids[sid] = lst
print(f"[*] pseudonymes du véhicule (rotation de tickets) : {[hex(s) for s in sorted(own_sids)]}")

# Déduplication (le heap contient des copies ring/cache). Quelques copies
# corrompues ont exteriorLights=0x00 ; on garde la version non nulle.
chosen = {}
for sid, lst in own_sids.items():
    grouped = collections.defaultdict(list)
    for c in lst:
        grouped[(sid, c["gen"])].append(c)
    for key, copies in grouped.items():
        nz = [c for c in copies if c["lights"] != 0]
        chosen[key] = (nz or copies)[0]

# L'identifiant de station initial du log est 2040966425 = 0x79a6ad19.
initial_sid = 2040966425
start_gen = min(c["gen"] for (sid, g), c in chosen.items() if sid == initial_sid)
seq = []
for (sid, gen), c in chosen.items():
    t = (gen - start_gen) % 65536
    seq.append((t, sid, gen, c["lights"]))
seq.sort()
print(f"[*] {len(seq)} CAM uniques ordonnés à partir de generationDeltaTime={start_gen}")

# Les 4 bits bas de exteriorLights sont des chiffres hexadécimaux (ASCII hex).
hex_stream = "".join(format(x[3] & 0x0F, "x") for x in seq)
cyc = hex_stream + hex_stream
pat = b"shellmates{".hex()
starts = [i for i in range(len(hex_stream)) if cyc.startswith(pat, i)]
flags = []
for st in starts:
    seg = cyc[st:st + 300]
    q = next((j for j in range(0, min(len(seg) - 1, 200), 2) if seg[j:j + 2] == "7d"), None)
    if q is None:
        continue
    try:
        msg = bytes.fromhex(seg[:q + 2]).decode("ascii")
    except Exception:
        continue
    if msg not in flags:
        flags.append(msg)
    print(f"[+] copie complète @ index {st}: {msg} (séparateur suivant: {seg[q+2:q+14]})")

assert len(flags) == 1, flags
print("FLAG:", flags[0])
```

Son exécution donne :

```text
[*] 809 CAM décodés dans les segments du core
[*] pseudonymes du véhicule (rotation de tickets) :
    ['0x3ca0024c', '0x3e3ceb2e', '0x3fd1259e', '0x48010d4d',
     '0x505670eb', '0x61784f50', '0x79a6ad19']
[*] 647 CAM uniques ordonnés à partir de generationDeltaTime=35954
[+] copie complète @ index 118: shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+} (séparateur suivant: 9cbeaa550141)
[+] copie complète @ index 260: shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+} (séparateur suivant: 9cbeaa550141)
[+] copie complète @ index 402: shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+} (séparateur suivant: 9cbeaa550141)
FLAG: shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+}
```

Petit détail qui peut surprendre dans le flag : le `+` final avant l'accolade. Le flux contient bien `... 52 33 53 50 33 43 54 2b 7d` (`R3SP3CT+}`), immédiatement suivi du séparateur `9cbeaa550141`. Le `+` (`0x2b`) fait donc partie intégrante du flag, il n'est pas collé par l'affichage.

## Le flag

```text
shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+}
```
