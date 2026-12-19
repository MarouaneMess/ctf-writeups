# Dead Air — Misc (id 120)

> A city signal gateway received 64 slow HTTP connections in about a minute. Nothing went down, so the incident was closed as a failed slow-header attack.
>
> Some of those connections were never part of an attack. Recover the phrase they carried.
>
> **Author:** L'coach

The brief includes a useful note about the capture:

> `capture.pcap` was taken on the gateway, 192.0.2.80, port 80.
>
> The slow clients all run the same software and ask for the same thing. Compare them anyway.

The references point to RFC 9113 sections 4.3 (HPACK header compression) and 6.10 (`CONTINUATION` frames), articles on *Slow DoS* attacks / "Delays have Dangerous Ends" (slow HTTP/2), a survey on pattern-based covert channels, and Cabuk & al., *IP Covert Timing Channels: Design and Detection*. Everything suggests a fake slow-header HTTP/2 attack, with some of the connections actually carrying a covert timing channel.

## The look of a slow-header attack

A first pass through `tshark` quickly separates two populations. On one side, 40 "normal" HTTP/1.1 connections from `198.51.100.27/.41/.58/.73/.96`, using the `ops-dashboard/4.0` User-Agent, querying `/v1/status`, `/v1/incidents`, `/v1/intersections` and `/v1/intersections/17` at a very regular pace (~2 s). Their JSON responses are fixed (`{"online":48,"degraded":0}`, etc.): this is legitimate cover traffic, not the hidden channel.

On the other side, 64 "slow" HTTP/2 connections from `203.0.113.20` through `203.0.113.35`, using the `signal-sync/2.1` User-Agent, all requesting the same thing: `GET /v1/intersections`. These are the ones that matter. Each sends **4 successive requests** (HTTP/2 streams 1, 3, 5, 7), and every request is split into:

- one `HEADERS` frame (a small 5-byte HPACK fragment);
- **9 `CONTINUATION` frames** of 6 bytes each, the last one carrying the `END_HEADERS` flag.

The complete HPACK header block is 59 bytes. Sending the header block in tiny pieces, with pauses between the `CONTINUATION` frames, is exactly how a slow-header HTTP/2 attack works: the server keeps the request in memory until `END_HEADERS` arrives.

```bash
tshark -r capture.pcap -Y 'http2 && ip.src==203.0.113.0/24 && tcp.len>0' \
  -T fields -E separator='|' \
  -e frame.number -e frame.time_epoch -e tcp.stream \
  -e http2.type -e http2.flags -e http2.streamid
```

For one request we see something like:

```text
frame  type  flags  stream  taille
75     1     0x00   1       HEADERS (payload HPACK = 5 octets)
77     9     0x00   1       CONTINUATION (6 octets)
79     9     0x00   1       CONTINUATION
...
100    9     0x04   1       CONTINUATION + END_HEADERS
```

## What the HPACK split reveals

Every request looks the same. Yet if we let `tshark` decode HPACK and inspect all header names, a custom header shows up:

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

The HPACK blocks are byte-for-byte identical **except for the last one**, which contains `x-row-index`. Its values run from `00` to `07`, and each value appears exactly 8 times among the 64 connections. That is the first strong clue: there are 8 "rows", each containing 8 connections.

For each connection we can therefore extract its `x-row-index` (0..7), its 4 requests, and for each request the delays between the `CONTINUATION` frames. One small parsing detail: between `HEADERS` and the first `CONTINUATION` there is a fixed delay of about 50 ms (with some noise). The useful delays are the **8 delays between the 9 `CONTINUATION` frames**; in the solver we take `gaps[1:]` from the 10 frames `HEADERS + 9 CONT`. That gives 4 × 8 = **32 delays per connection**, or 64 × 32 = 2048 delays in total.

## Separating the eight carriers from the noise

The 32 delays of an ordinary "slow-header" connection follow a uniform distribution over `[15, 65]` ms, up to a little measurement jitter: a classic slow-header attack picks random pauses so it does not look too regular.

Plotting the histogram of delays aggregated per connection, however, shows that 8 connections — **exactly one per `x-row-index` value** — behave very differently. Their delays are not spread continuously over `[15, 65]`; they fall into **four disjoint bands** separated by almost empty gaps around 25 ms, 40 ms and 56 ms. Grouping the values from these connections makes the holes obvious:

```text
band 0 : ~12 to 24 ms   -> symbol 0  (00 in binary)
band 1 : ~27 to 38 ms   -> symbol 1  (01)
band 2 : ~42 to 53 ms   -> symbol 2  (10)
band 3 : ~58 to 68 ms   -> symbol 3  (11)

forbidden bands : ~23-27 ms, ~38-42 ms, ~53-58 ms
```

A cover connection following `Uniform(15, 65)` puts on average

```text
32 * (4 + 4 + 5) / 50 ≈ 8.3
```

values into these three forbidden bands. The covert channel connections put almost none there (0 to 2, only because of jitter at the band edges). So for each `x-row-index` from 0 to 7 we pick the connection that minimizes the number of delays inside the forbidden bands:

| x-row-index | tcp.stream | mean of the 32 delays | values in forbidden bands |
|---:|---:|---:|---:|
| 0 | 79  | 30.45 ms | 0 |
| 1 | 23  | 47.62 ms | 0 |
| 2 | 26  | 32.77 ms | 0 |
| 3 | 82  | 37.76 ms | 1 |
| 4 | 42  | 32.89 ms | 0 |
| 5 | 35  | 45.73 ms | 2 |
| 6 | 83  | 39.01 ms | 0 |
| 7 | 58  | 46.24 ms | 1 |

These are our 8 channel carriers; the other 56 connections are the noise of the slow-header attack. We could also spot these connections with a KS test against `Uniform(15, 65)`, or simply by noticing that their mean and standard deviation stand out from the rest, but the "avoids the three forbidden bands" criterion is much cleaner — and it also explains how the message is encoded.

## Four symbols per interval, two bits per symbol

Each covert delay does not encode 1 bit (two levels) but **2 bits** (four levels): this is a quaternary timing channel, typical of pattern-based channels where one of several intervals is chosen to represent a symbol. We quantize each delay into a symbol `0..3` using the thresholds:

```python
edges = (25.0, 40.0, 55.5)   # in ms
symbol = 0 if d < 25
         1 if 25 <= d < 40
         2 if 40 <= d < 55.5
         3 if d >= 55.5
```

The remaining question is the reading order. The 8 connections are labelled by `x-row-index = 0..7`: they act as **8 parallel rows**. For a request `r` (0..3) and a delay position `p` (0..7), we take the symbol emitted by row 0, then row 1, ..., then row 7; each symbol yields 2 bits (MSB then LSB), so 8 symbols = 16 bits = **2 bytes**. We repeat for the 8 positions `p`, then for the 4 requests `r`:

```text
4 requests × 8 positions × 16 bits = 512 bits = 64 bytes
```

In Python the loop is:

```python
for req in range(4):
    for pos in range(8):
        for row in range(8):
            s = symboles[row][req][pos]
            bits += [(s >> 1) & 1, s & 1]   # MSB then LSB
```

## Rebuilding the 64 bytes

Grouping the bits into bytes (MSB first) yields 64 bytes:

```text
.Z.#th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts.....TV....$<......y.Y.s.
```

Bytes 0 to 3 and 39 to 63 are random padding (the buffer is 64 bytes), but **bytes 4 through 38 contain the plaintext phrase**:

```text
th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts
```

In leetspeak: *the gaps speak louder than the bits*. A fitting wink: the message was not in the bits of the HPACK headers, but in the delays between the `CONTINUATION` frames.

## The solver script

The complete solver is `challenges/misc/dead-air/solve.py`. It extracts the client HTTP/2 frames with `tshark`, reconstructs the 4 requests (HEADERS + 9 CONTINUATION) per connection, computes the 32 inter-CONTINUATION delays, finds for each `x-row-index` the connection that avoids the three forbidden bands, quantizes the delays into symbols 0..3 and rebuilds the 64 bytes.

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

The solver output:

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

## The flag

The phrase recovered from bytes 4 through 38 is `th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts`, hence the flag:

```text
shellmates{th3_g4ps_sp34k_l0ud3r_th4n_th3_b1ts}
```
