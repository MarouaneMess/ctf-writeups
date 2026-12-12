# AlphaCTF 2026 — bhop (Forensics, 1000 pts)

**Author:** graychi  
**Category:** Forensics  
**Points:** 1000  
**Flag format:** `Alphactf{...}`  
**Status:** partial — parts 2 and 3 confirmed, first part not recovered

> This is an honest, work-in-progress writeup. It documents the path, the confirmed
> flag fragments, the dead ends, and the candidates that were rejected. It is not a
> “clean” solution writeup because the first fragment was never confirmed.

---

## TL;DR

The challenge is a live Counter-Strike 1.6 deathmatch server:

```text
connect 5.182.33.151:27015
```

Two flag fragments are directly recoverable from the game server:

- **Part 2:** `_4R3_4_KZ` — from the server's `A2S_RULES` response, custom cvar
  `wiretap_part2`, and also broadcast as a connectionless print.
- **Part 3:** `_Pl4y3r_0r_M4yB3_Bh0P!?!?!?_Pl4yer!}` — from a scripted bot
  conversation, sent through the custom `AdminChat` user message.

The first fragment was not recovered. Several plausible candidates were tested
against the platform and rejected (see “What was tried”). The strongest remaining
lead is the custom `sound/dust2pro/welcome.wav` resource, whose full ASR
transcription is the repeated line “I’m sorry…”, suggesting a first fragment such
as `1m_s0rry` or `_1m_s0rry` — but this is unconfirmed.

Known pieces so far:

```text
Alphactf{<UNKNOWN FIRST PART>_4R3_4_KZ_Pl4y3r_0r_M4yB3_Bh0P!?!?!?_Pl4yer!}
```

---

## 1. Initial recon

The host is `5.182.33.151`. A quick scan showed more than just the game server:

```text
21/tcp   ftp
22/tcp   ssh
554/tcp  rtsp
1337/tcp nginx
7777/tcp custom “Windows EVTX Triage” service
8554/tcp rtsp-alt
27015/udp Counter-Strike 1.6
```

Only `27015/udp` is the actual challenge service described in the task. The other
services appear to belong to the shared challenge infrastructure/other forensics
tasks:

- `554/8554` reset immediately on TCP connect.
- `1337` is an nginx/Flask gate that answers `{"error":"unknown campaign"}` to
  POST `/gate`.
- `7777` asks for a “team token” and is labelled
  `Windows EVTX Triage — Incident Debrief (DESKTOP-9H6ND5Q)`.
- `21` resets; `22` is a normal OpenSSH banner.

None of those produced the missing CS 1.6 flag fragment.

---

## 2. Querying the game server

The standard GoldSrc query protocol is on `27015/udp`.

### A2S_INFO

Request:

```text
ff ff ff ff 54 53 6f 75 72 63 65 20 45 6e 67 69 6e 65 20 51 75 65 72 79 00
```

Response identifies:

- server name: `AlphaCTF`
- map: `de_dust2`
- folder: `cstrike`
- game: `Counter-Strike`
- port: `27015`
- players: 2 bots (`admin_1`, `admin_2`)

### A2S_PLAYER

`U` query returned the two bots:

```text
admin_1
admin_2
```

Both are server bots. A2S_PLAYER does not expose their userinfo, only names,
scores and connection times.

### A2S_RULES — part 2

The rules query is `V`, but the server expects the usual challenge dance:
first send `V` with `ff ff ff ff` as a dummy challenge, then resend `V` with the
returned challenge. The response is split over two UDP packets and must be
reassembled.

Among the normal cvars was:

```text
wiretap_part2 = _4R3_4_KZ
```

This is the second flag fragment.

The server also repeatedly sends a connectionless print to the client:

```text
ff ff ff ff 00 Second part of the flag : _4R3_4_KZ
```

That OOB packet arrives every few seconds after `connect`/`new`, which makes it
very easy to notice.

---

## 3. Part 3 — the bot conversation

After joining the server and spawning, a scripted conversation runs on a timer.
The relevant lines seen in chat were:

```text
admin_1 :  yo, you there?
admin_2 :  yeah. ops asked me to pass you the third part of the flag
admin_1 :  not here, everyone on the server can read this chat
admin_2 :  ok, sending it on our admin channel
admin_1 :  got it. thanks
```

The actual fragment is sent through the custom user message `AdminChat`, which
the server registers as message ID **148** during signon. Captured payload:

```text
94 47 02 61 64 6d 69 6e 5f 32 00
Third part of the flag : _Pl4y3r_0r_M4yB3_Bh0P!?!?!?_Pl4yer!}
00
```

So:

```text
Part 3 = _Pl4y3r_0r_M4yB3_Bh0P!?!?!?_Pl4yer!}
```

The loop repeats roughly every 50 seconds. The `AdminChat` message is why a
vanilla CS16Client/Xash3D client can crash with:

```text
CL_ParseUserMessage: No pfn AdminChat 148
```

The engine can be patched to ignore unknown user messages, or the payload can be
captured with a small custom client.

---

## 4. The missing first part

Everything else in the server was checked for a first fragment.

### 4.1 Custom map resources

The server's resource list is not stock `de_dust2`. It includes a `dust2pro`
pack:

```text
gfx/dust2pro/logo.bmp             8502 bytes
sound/dust2pro/welcome.wav       82731 bytes
sound/dust2pro/round_start.wav   10517 bytes
sound/dust2pro/round_end.wav     15476 bytes
```

The `.bsp` itself is the stock `de_dust2.bsp` (same MD5 as the normal map), so
the map geometry is not custom. The custom part is the logo/audio pack.

These can be requested with the GoldSrc file-download command:

```text
dlfile gfx/dust2pro/logo.bmp
dlfile sound/dust2pro/welcome.wav
dlfile sound/dust2pro/round_start.wav
dlfile sound/dust2pro/round_end.wav
```

A minimal client using the correct ReUnion-compatible userinfo is enough; a full
spawn is not required.

### 4.2 Logo

`logo.bmp` is a 128×64 8-bit BMP showing the text:

```text
DUST2 PRO
```

Nothing hidden was found in the palette, pixel LSBs, or appended data. This is
probably just the map pack's logo, not a fragment.

### 4.3 Welcome audio

`welcome.wav` is 7.5 seconds of 8-bit mono PCM at 11025 Hz. This is the most
interesting artifact, but also the most ambiguous one.

Two different ASR passes produced different results:

- A chunk-by-chunk Whisper pass over the first seconds produced:
  `3, 2, 1, 2, 1` / `Yeah, yeah, yeah, yeah` / `It's engineering, it's engineering` / `I'm sorry, I'm sorry, I'm sorry`.
- A full-file transcription by a separate solver produced only:
  `I'm sorry, I'm sorry, I'm sorry, I'm sorry, I'm sorry.`

The audio is low-quality/noisy enough that ASR is not reliable. Spectrogram
analysis showed voiced harmonics and short tone-like sections, but no obvious
text or DTMF/Morse encoding that decoded to a clear flag fragment. LSB extraction
from the PCM samples only produced random-looking bytes.

Because the full transcription repeatedly says “I’m sorry”, the current best
guess for the first fragment is:

```text
1m_s0rry
```

or, following the leading-underscore style of parts 2 and 3:

```text
_1m_s0rry
```

This was not confirmed.

### 4.4 Round start / round end sounds

`round_start.wav` (0.95 s) and `round_end.wav` (1.4 s) are short custom sounds.

- `round_start` has a few beeps/tones around ~1.4 kHz and ~1.9 kHz.
- `round_end` has four short descending tones.

They look like map pack sound effects (round start/end jingles), not text or a
clean Morse message. No flag fragment was recovered from them.

### 4.5 MOTD and server files

The MOTD is the standard Counter-Strike MOTD:

```text
You are playing Counter-Strike v1.6
Visit the official CS web site @
www.counter-strike.net
```

`server.cfg`, `plugins.ini`, `.log` files and `.amxx` plugins cannot be downloaded
through `dlfile`: the ReHLDS download filter only allows exactly one dot and a
3-character extension, and explicitly blocks `.cfg`, `.ini`, `.log`, `.so`,
`.dll`, `.exe`, `.bat`, etc. Path traversal (`..`) is also blocked.

Attempts to get admin/RCON access failed:

- `amx_who`, `amx_plugins`, `amx_cvar`, `amx_map`, `changelevel` all answered
  “You have no access”.
- Common `setinfo _pw` guesses did not authenticate.
- Common RCON passwords produced no response.
- The AMX “Commands Menu” allowed only public actions such as Pause/Restart
  Round, not map changes or cvar reads.

So the first fragment could not be read from a hidden server cvar or log.

### 4.6 Voice / private admin channel

The bot script says “not here, everyone on the server can read this chat” and
“ok, sending it on our admin channel”. Part 3 is delivered through `AdminChat`.
It is possible that the first fragment is delivered through another private
channel:

- a server-to-bot message we do not receive,
- actual voice data (`svc_voicedata`),
- a player-specific admin message,
- or a message sent before/at map start.

A normal client receives only messages addressed to it. Intercepting the bots'
private traffic would require either being the first client after a restart, being
in the right player slot, or a real network tap. This remains the most likely
intended direction and the reason the challenge is marked 0 solves at the time of
writing.

---

## 5. What was tried (and rejected)

All of these were submitted with both `Alphactf{...}` and `AlphaCTF{...}` where
relevant, and were rejected:

| Candidate first part | Basis | Result |
|---|---|---|
| `W3` | “We are a KZ player…” sentence logic / “We” from welcome | rejected |
| `_W3` | same, with the leading underscore used by parts 2/3 | rejected |
| `32121` | countdown heard in welcome audio | rejected |
| `3_2_1_2_1` | same countdown with spoken separators | rejected |
| `W1r3T4p` | `wiretap` plugin/cvar name | rejected |

Current untested/pending candidates:

| Candidate | Basis |
|---|---|
| `1m_s0rry` | full-file ASR of `welcome.wav` |
| `_1m_s0rry` | same, in the `_part` style |
| `DU57_2_PR0` / `DU5T2_PR0` | custom `DUST2 PRO` logo |
| `bhop` | challenge title |
| `5.182.33.151:27015` | server address, matching the author’s 2024 IP:port flag style |
| `wiretap` | plugin/cvar theme |

The `Alphactf` vs `AlphaCTF` prefix confusion is worth noting: the challenge page
shows `Alphactf{...}`, while older AlphaCTF writeups use `AlphaCTF{...}`. Both
prefixes were tried with the confirmed parts.

---

## 6. Repro notes

### Query part 2

```python
import socket, struct, time

HOST, PORT = "5.182.33.151", 27015

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.sendto(b"\xff\xff\xff\xffV\xff\xff\xff\xff", (HOST, PORT))
challenge = s.recvfrom(2048)[0][5:9]
s.sendto(b"\xff\xff\xff\xffV" + challenge, (HOST, PORT))

parts = {}
end = time.time() + 4
while time.time() < end:
    try:
        p, _ = s.recvfrom(65535)
    except socket.timeout:
        break
    if p[:4] == b"\xfe\xff\xff\xff" and len(p) >= 9:
        parts[p[8] >> 4] = p[9:]

blob = b"".join(parts[i] for i in sorted(parts))
# Parse the zero-terminated cvar name/value pairs from offset 7.
```

### Observe part 2 OOB

After connecting and sending `new`, the server sends:

```text
ff ff ff ff 00 Second part of the flag : _4R3_4_KZ
```

### Observe part 3

Join the server, spawn, and wait for the bot loop. The `AdminChat` user message
contains:

```text
Third part of the flag : _Pl4y3r_0r_M4yB3_Bh0P!?!?!?_Pl4yer!}
```

### Fetch custom resources

A small GoldSrc client can send:

```text
clc_stringcmd: dlfile sound/dust2pro/welcome.wav
```

and collect the fragmented `st=1` file transfer stream. The server's userinfo
must be ReUnion-compatible; a minimal example is:

```text
connect 48 <challenge> "\prot\2\unique\-1\raw\000...\cdkey\000..." "\name\x\topcolor\0\bottomcolor\0\rate\25000\cl_updaterate\101\model\leet\cl_lw\1\cl_lc\1"
```

---

## 7. Conclusion / next steps

Confirmed fragments:

```text
Part 2: _4R3_4_KZ
Part 3: _Pl4y3r_0r_M4yB3_Bh0P!?!?!?_Pl4yer!}
```

The first fragment was not recovered. The strongest remaining theories are:

1. **`_1m_s0rry`** — the welcome audio's full transcription is repeatedly
   “I’m sorry”, and the first part may be that phrase in leetspeak.
2. A private/server-to-bot message, voice packet, or map-start message that a
   normal client does not receive.
3. A hidden server-side file/cvar that is blocked by the download filter or
   requires admin/RCON.

A real CS 1.6 client, a packet capture while connected at the moment the server
starts, or a way to observe the bots' private admin channel would likely close
the last gap.
