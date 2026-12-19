# rock paper scammed — warmup (id 72)

> i swear this mf is looking at my hand

**Auteur :** bl0rph
**Service :** https://warmup-rock-paper-scammed.challenges.bsides.shellmates.club

Le service est un pierre-feuille-ciseaux contre « the house ». Il faut enchaîner **7 victoires d'affilée** pour obtenir le flag.

## Un leurre dans le HTML

Comme pour l'autre warmup, la page contient un leurre invisible en caractères Unicode *Tags* : `shellmates{rps_t4bl3_p4g3_r34d_wh0l3s4l3}` traîne dans le HTML, et d'autres variantes dans les réponses JSON. Ce n'est pas le vrai flag, juste un piège pour qui s'arrête au premier `shellmates{...}` venu.

Le client stocke un cookie `match` signé qui contient l'état de la manche. En explorant les fichiers servis, on tombe sur une page `spectate` et son script `/static/spectate.js`. Ce script interroge :

```http
GET /api/spectate
```

et la réponse contient un objet `pending` avec le coup que la maison s'apprête à jouer :

```json
{
  "best": 0,
  "goal": 7,
  "history": [],
  "pending": { "house": "paper", "player": null, "round": 1 },
  "round": 1,
  "streak": 0
}
```

C'est la faille : la « vue spectateur » utilise **notre propre cookie de match** et divulgue le coup de la maison avant qu'on joue. L'énoncé « i swear this mf is looking at my hand » est une blague sur l'inverse : c'est nous qui pouvons regarder la main de la maison.

## Gagner sept manches d'affilée

Le déroulement est simple une fois l'oracle identifié. On commence par `GET /api/match` pour obtenir un cookie `match` et démarrer une partie. À chaque manche :

1. `GET /api/spectate` pour lire `pending.house` ;
2. on choisit le coup qui le bat : `rock` → `paper`, `paper` → `scissors`, `scissors` → `rock` ;
3. `POST /api/play` avec `{"move": "<coup>"}`.

On répète jusqu'à `streak == 7` ; la réponse du 7e coup contient le flag. La session HTTP doit conserver le cookie `match` entre tous les appels, c'est lui qui relie `/api/spectate` et `/api/play` à la même partie.

## Le script de résolution

Le solveur `challenges/warmup/rock-paper-scammed/solve.py` automatise la boucle avec une `requests.Session` :

```python
#!/usr/bin/env python3
"""rock paper scammed (id 72) — solveur.

La vue spectateur /api/spectate divulgue le coup en attente de la maison
(pending.house) pour notre propre cookie de match. On contre ce coup a
chaque round pour gagner 7 fois de suite et obtenir le flag.
"""
import requests, urllib3, sys
urllib3.disable_warnings()

BASE = sys.argv[1] if len(sys.argv) > 1 else "https://warmup-rock-paper-scammed.challenges.bsides.shellmates.club"
s = requests.Session(); s.verify = False; s.headers.update({"Connection": "close"})
beats = {"rock": "paper", "paper": "scissors", "scissors": "rock"}
print("[*] match:", s.get(BASE + "/api/match").json())
while True:
    sp = s.get(BASE + "/api/spectate").json()
    house = sp.get("pending", {}).get("house")
    if not house:
        break
    move = beats[house]
    r = s.post(BASE + "/api/play", json={"move": move}).json()
    print(f"[*] round {sp['round']}: house={house} -> play {move} -> {r.get('result')} streak={r.get('streak')}")
    if r.get("flag"):
        print("[+] FLAG:", r["flag"])
        break
```

On le lance avec :

```bash
python3 challenges/warmup/rock-paper-scammed/solve.py
```

Extrait de sortie :

```text
[*] round 1: house=paper -> play scissors -> win streak=1
...
[*] round 7: house=scissors -> play rock -> win streak=7
[+] FLAG: shellmates{1_CAME_T0_PLAY_R0CK_PAPER_SC1SS0RS_AND_LEFT_W1TH_A_DEGREE_1N_F1NANC1AL_FRAUD}
```

## Le flag

```text
shellmates{1_CAME_T0_PLAY_R0CK_PAPER_SC1SS0RS_AND_LEFT_W1TH_A_DEGREE_1N_F1NANC1AL_FRAUD}
```
