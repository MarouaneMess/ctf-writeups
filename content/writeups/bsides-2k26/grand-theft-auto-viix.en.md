# Grand Theft Auto VIIX — forensics (id 84)

We are given two files: `v2x-client.core`, a Linux x86-64 core dump of the `/opt/mta/bin/v2x-client` process, and `v2x-client.log`, the client's log. The challenge says a V2X misbehaviour detection system flagged unusual lamp behaviour on one of the vehicles on the network. That vehicle is suspected of being compromised and leaking data, and we need to find out what is being leaked. The executable is not provided, nor are its symbols, and we are told that other stations were transmitting on the network at the same time.

The challenge title and the mention of **lamps** (`exteriorLights` in V2X terminology) are the first big hints: a CAM (*Cooperative Awareness Message*) carries a low-frequency container that describes, among other things, the vehicle's exterior light status. That is a perfect place to hide a covert channel.

## What the log lets slip

`v2x-client.log` is 1226 lines long. It shows `v2x-client 4.2.1 (vanetza 12eb84d)` starting up, the `uper` codec with the `EN302637-2v141-CAM` and `TS102894-2v131-CDD` modules, and the loading of `7 tickets`. A little further on, the client attaches `aux-telemetry 0.4.1` with profile 1 on channel `aux0`, opens `/opt/mta/etc/aux.d/profile.bin`, then deletes the source. That auxiliary module and the immediate removal of its file already smell like tampering.

The rest of the log is very repetitive: 1212 `received packet from <MAC> (<n> bytes)` lines coming from five neighbouring MAC addresses (`02:1a:9c:40:11:20` through `...:24`), interspersed with six ticket rotations (`authorisation ticket rotated (pool index 1..6), station ID reassigned by pseudonym manager`). The packet payloads do not appear in the log, but we do get the context: seven pseudonyms for the vehicle, a CAM module, and an auxiliary profile injected and then removed.

## Digging into the core dump

`readelf -n` on `v2x-client.core` lists the loaded modules, including the two vanetza modules already seen, as well as the memory segments. The process heap is the segment at virtual address `0x55f3b5716000`, with size `0x52000`. Searching the dump for strings turns up log lines and, more importantly, the arguments passed to the client:

```text
--tx-ring 640
--decoded-retain 6
--rx-cache 96
--aux-profile /opt/mta/etc/aux.d/profile.bin
--station-id 2040966425
```

`2040966425` is `0x79a6ad19` in hexadecimal: that is the vehicle's initial station ID. The `--tx-ring 640` and `--rx-cache 96` options are good news: the heap contains rings of retained CAM frames, including the ones transmitted before the auxiliary profile was removed.

## Rebuilding the CAM messages in UPER

CAM messages are encoded in **UPER** (*Unaligned Packed Encoding Rules*, ASN.1). The log conveniently tells us which two specification files to use: `EN302637-2v141-CAM` (ETSI EN 302 637-2 v1.4.1) and `TS102894-2v131-CDD` (ETSI TS 102 894-2 v1.3.1). We can fetch them, for instance from the Vanetza repository, then compile them with `asn1tools`:

```bash
pip install asn1tools
python3 - <<'PY'
import asn1tools
spec = asn1tools.compile_files(
    ["EN302637-2v141-CAM.asn", "TS102894-2v131-CDD.asn"], "uper"
)
PY
```

The ITS PDU header of a CAM is straightforward: `protocolVersion = 2` on one byte, `messageID = 2` (cam) on one byte, then `stationID` on four big-endian bytes. So we can scan the core segments for the `02 02` pattern and try to decode each hit as a `CAM`. The script decodes **809** of them in total, the vast majority in the heap. Here is what a decoded message looks like:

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

The field we care about is defined as follows in the CDD dictionary:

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

## Seven pseudonyms for a single vehicle

Grouping the decoded CAMs by `stationID` reveals two very distinct populations. On one side, five stations have an `exteriorLights` value of **always `0x80`** and only emitted 10 to 26 CAMs each: those are the other stations on the network, with a fixed light state. On the other side, seven station IDs carry far more messages and their `exteriorLights` vary between `0x80` and `0x8f`. Those are the **seven pseudonyms** of the compromised vehicle, one per authorisation ticket.

| stationID | generation range | unique CAMs |
|---|---:|---:|
| `0x79a6ad19` | 35954 → 44457 | 77 |
| `0x61784f50` | 44557 → 55461 | 110 |
| `0x48010d4d` | 55561 → 65464 then 28 → 928 | 110 |
| `0x3e3ceb2e` | 1028 → 11932 | 110 |
| `0x3ca0024c` | 12032 → 22935 | 110 |
| `0x3fd1259e` | 23035 → 33939 | 110 |
| `0x505670eb` | 34039 → 35939 | 20 |

The initial ID from the log, `0x79a6ad19`, is indeed the first in the list; the ticket rotations explain the switch to the six others. Next we need to put the messages back in chronological order: `generationDeltaTime` is a millisecond counter modulo 65536, so it wraps and cannot simply be sorted by increasing value. Starting from `generationDeltaTime = 35954` (the beginning of the initial pseudonym) and computing the offset modulo 65536, we reconstruct a continuous trajectory, with latitude and longitude advancing by roughly 1.5 metres every 100 ms. All in all, that gives **647 unique CAMs**.

The heap holds several copies of the same messages because of the rings and caches. Three copies near the ticket rotations were corrupted (`exteriorLights = 0x00` and an inconsistent longitude); we keep the non-zero copy consistent with the trajectory. A few CAMs are also missing right at the start of the initial pseudonym's window, overwritten or lost in the ring, but since the message is sent in a loop, it does not hinder recovery.

## The hidden channel in exteriorLights

Every `exteriorLights` value of the compromised vehicle has the form `0x8X`: bit 0 (low beam headlights) stays on, while the four low-order bits vary. Taking the low nibble of each CAM in chronological order and formatting it as hex yields:

```python
hex_stream = "".join(format(lights & 0x0F, "x") for lights in ordered_lights)
```

Grouping these hex characters two by two and decoding each pair as a byte lands us straight on ASCII:

```text
73 68 65 6c 6c 6d 61 74 65 73 7b 67 72 34 6e 64 5f ...
 s  h  e  l  l  m  a  t  e  s  {  g  r  4  n  d  _  ...
```

The full message is:

```text
shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+}
```

It repeats in a loop every **142 CAMs**: 130 CAMs for the flag's 65 characters (each CAM carries one hex digit, so two CAMs per ASCII character), followed by 12 CAMs encoding six binary bytes `9c be aa 55 01 41` that act as a separator. Across the 647 ordered CAMs, we find three complete, identical copies of the flag at indices 118, 260 and 402, plus partial copies at the start and end because of the ring's circular window.

## The solution script

The file `challenges/forensics/grand-theft-auto-viix/solve.py` downloads the ASN.1 files if they are not already in the `asn1/` folder, scans the core, deduplicates and orders the CAMs, then rebuilds the hex stream and extracts the flag:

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

Running it produces:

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

One small detail that might be surprising in the flag: the trailing `+` before the closing brace. The stream really contains `... 52 33 53 50 33 43 54 2b 7d` (`R3SP3CT+}`), immediately followed by the `9cbeaa550141` separator. So the `+` (`0x2b`) is genuinely part of the flag and not an artefact of the output.

## The flag

```text
shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+}
```
