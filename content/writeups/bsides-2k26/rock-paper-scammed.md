# rock paper scammed — warmup (id 72)

## Contexte et énoncé

> i swear this mf is looking at my hand

**Auteur :** bl0rph  
**Service :** https://warmup-rock-paper-scammed.challenges.bsides.shellmates.club

Le jeu est un pierre-feuille-ciseaux contre « the house ». Il faut enchaîner **7 victoires d'affilée** pour obtenir le flag.

## Analyse

Comme pour l'autre warmup, la page contient un leurre invisible en caractères Unicode *Tags* (`shellmates{rps_t4bl3_p4g3_r34d_wh0l3s4l3}` dans le HTML, et d'autres variantes dans les réponses JSON). Ce n'est pas le vrai flag.

Le client stocke un cookie `match` signé contenant l'état de la manche. Le jeu possède une page `spectate` et un script `/static/spectate.js`. En lisant ce script, on voit qu'il interroge :

```http
GET /api/spectate
```

et que la réponse contient un objet `pending` avec le coup que la maison s'apprête à jouer :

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

## Résolution pas à pas

1. `GET /api/match` pour obtenir un cookie `match` et démarrer une partie.
2. À chaque manche :
   - `GET /api/spectate` → lire `pending.house`,
   - choisir le coup qui le bat :
     - `rock` → `paper`
     - `paper` → `scissors`
     - `scissors` → `rock`
   - `POST /api/play` avec `{"move": "<coup>"}`.
3. Répéter jusqu'à `streak == 7` : la réponse du 7e coup contient le flag.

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

## Flag

```
shellmates{1_CAME_T0_PLAY_R0CK_PAPER_SC1SS0RS_AND_LEFT_W1TH_A_DEGREE_1N_F1NANC1AL_FRAUD}
```

## Pourquoi ça marche / leçons débutant

- Un endpoint « spectateur » qui expose l'état d'une partie en cours peut devenir un oracle si l'adversaire n'est pas encore fixé.
- Ici, le coup de la maison est décidé **avant** le `POST /api/play` et stocké dans le cookie/état de match ; `/api/spectate` le renvoie sans vérifier qu'on est réellement spectateur.
- Toujours tester les fonctionnalités annexes (vue spectateur, API de statut) pendant la reconnaissance.
