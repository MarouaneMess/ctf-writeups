# Space Miner — Reverse (500 pts)

- **ID:** 64
- **Category:** Reverse
- **Author:** H4ds
- **Provided file:** `dist.zip` (contains `spaceminer`, an x86-64 ELF, and `LICENSE`)
- **Service:** `reverse-spaceminer.challenges.bsides.shellmates.club:11500`

> *Deep-space mining shift*

The zip contains a stripped 64-bit Linux binary `spaceminer` and an MIT license indicating that it's the open-source game *Space Miner* by James William Fletcher. The binary uses GLFW/OpenGL: it's a small game where you pilot a ship, mine asteroids, and have to reach 1000 points to win.

There are two ways in: actually play the game — awkward in a headless environment and slow — or figure out how the game validates victory and fetches the flag. Obviously the second one is the more interesting, and faster.

## The strings that talk before the game does

We start by unpacking the archive and running the binary through the usual tools:

```bash
unzip dist.zip
file spaceminer
strings -a -n 5 spaceminer | grep -iE 'shellmates|flag|score|mine|mission|server|http|token'
```

We find in particular:

```text
Space Miner | Mission complete | %s
MINE 1000 TO WIN
MISSION COMPLETE
SCORE %u
SPACEMINER_SERVER
/score
flag
http://reverse-spaceminer.challenges.bsides.shellmates.club:11500
/token
GET
POST
score=%u
Authorization: Bearer %s
UPLINK: STANDBY
UPLINK: READY
UPLINK: OK
UPLINK: DENIED
```

So an HTTP server handles the score and the flag:

- `/token` endpoint, GET;
- `/score` endpoint, POST, body `score=%u`, header `Authorization: Bearer <token>`;
- `SPACEMINER_SERVER` environment variable to override the default URL.

Those few strings already give us almost the entire protocol. What's left is confirming how the client uses them and, above all, which score value it sends.

## What the client actually sends

Since the binary is stripped, we locate the string addresses in `.rodata` using `objdump -s -j .rodata` or `strings -t x`, then look for their references in the disassembly.

### Fetching a token

Around `0xfc70`, we see a function that:

1. calls an HTTP helper with method `GET`, path `/token`, no body and no token;
2. checks that the HTTP status code is `200` (`cmp eax, 0xc8`);
3. extracts the JSON field `"token"` from the response (function `0xf4e0`).

In short:

```text
GET /token   ->   {"token": "<hex string>"}
```

### Submitting the score

Another function, around `0xfcf0`, does:

```c
snprintf(body, sizeof(body), "score=%u", score);
http_request("POST", "/score", token, body, response, sizeof(response));
if (status == 200) {
    extract_json_string(response, "flag", flag_buffer, flag_size);
}
```

The request format is right there in `.rodata`:

```text
POST /score HTTP/1.1
Host: ...
Authorization: Bearer <token>
Content-Type: application/x-www-form-urlencoded
Content-Length: ...
...
score=1000
```

The expected response is a JSON object with a `flag` field.

### The victory condition

The function around `0xf410` contains this test:

```asm
cmp    r12d, 0x3e7      ; 0x3e7 = 999
jbe    ...              ; if score <= 999, do nothing
```

In other words, the client only reports the score if **score > 999**, i.e. from 1000 onwards. The rest of the code (timer, game state, etc.) has nothing to do with the value sent: the server simply receives the score and the token.

The binary displays `MISSION COMPLETE` when the score reaches 1000. But nothing stops us from talking directly to the server with the same protocol, since the score is sent as-is in a form body and the server performs no game-side validation.

## Talking to the server without playing

We start by asking for a token:

```bash
curl -s http://reverse-spaceminer.challenges.bsides.shellmates.club:11500/token
```

Response:

```json
{"token": "eecfaa85eda28b3b063b5a81d2712ff9000000006b268f9898c3f14a5c6c80acc27ed4562d716e9b4c218728cfeaa492328ac0c076d8523"}
```

Then we mimic the binary's request exactly with `score=1000`, the minimum value the client accepts:

```bash
TOKEN=$(curl -s http://...:11500/token | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -s -i -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data 'score=1000' \
  http://reverse-spaceminer.challenges.bsides.shellmates.club:11500/score
```

Response:

```http
HTTP/1.1 200 OK
Server: SpaceMinerMission/1.0 Python/3.12.16
Content-Type: application/json
Content-Length: 54

{"flag": "shellmates{m1n3_1000_1s_just_4_sugg3st10n}"}
```

The flag comes straight back in the JSON, and the pun in it ("mining 1000 is just a suggestion") confirms the analysis: the 1000 threshold is a client-side convention, while the server happily accepts the reported score.

## The solve script

The `solve.py` script in `challenges/Reverse/space-miner/` automates both requests: `GET /token`, then `POST /score` with `Authorization: Bearer <token>` and `score=1000`, and finally parses the JSON and prints the flag. The server can be changed via the `SPACEMINER_SERVER` environment variable, just like in the original binary.

```bash
cd challenges/Reverse/space-miner
python3 solve.py
```

Observed output (also saved in `terminal_capture.txt` next to the script):

```text
[*] token obtenu : 05d654176233c4aed418c07e12d18fd5000000006b269026532ac3576707473b03e6b76d9dbc363beecd2d3b7b98c39c093863d25fcaa559
[*] réponse /score : {"flag": "shellmates{m1n3_1000_1s_just_4_sugg3st10n}"}
[+] FLAG : shellmates{m1n3_1000_1s_just_4_sugg3st10n}
```

The full code:

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solveur du challenge Reverse/space-miner (id 64).

Le binaire est un jeu GLFW « Space Miner ». Dans son code réseau :
  - GET /token          -> renvoie {"token": "..."}
  - POST /score         -> en-tête Authorization: Bearer <token>,
                            corps application/x-www-form-urlencoded: score=1000
Le binaire considère la mission réussie si score > 999 (cmp r12d, 0x3e7 / jbe)
et affiche le champ JSON "flag" de la réponse.

Le serveur ne vérifie pas que le score vient réellement d'une partie : on
reproduit donc la requête HTTP du client avec score=1000.
"""
import json
import os
import urllib.parse
import urllib.request

DEFAULT_SERVER = "http://reverse-spaceminer.challenges.bsides.shellmates.club:11500"
SERVER = os.environ.get("SPACEMINER_SERVER", DEFAULT_SERVER).rstrip("/")


def main() -> None:
    # 1) Demande d'un token (GET /token)
    with urllib.request.urlopen(f"{SERVER}/token", timeout=10) as r:
        token_body = r.read()
    token = json.loads(token_body)["token"]
    print(f"[*] token obtenu : {token}")

    # 2) Rapport de score (POST /score, formule du binaire : score=%u)
    body = urllib.parse.urlencode({"score": 1000}).encode()
    req = urllib.request.Request(
        f"{SERVER}/score",
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "User-Agent": "SpaceMiner",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        resp_body = r.read().decode(errors="replace")
    print(f"[*] réponse /score : {resp_body}")
    data = json.loads(resp_body)
    print(f"[+] FLAG : {data['flag']}")


if __name__ == "__main__":
    main()
```

## The flag

```text
shellmates{m1n3_1000_1s_just_4_sugg3st10n}
```
