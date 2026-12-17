# mechanical keyboard — warmup (id 71)

## Contexte et énoncé

> my keyboard has a gaming mode so this should be easy

**Auteur :** bl0rph  
**Service :** https://warmup-mechanical-keyboard.challenges.bsides.shellmates.club

Le site est un petit jeu de frappe : on charge un passage via `/api/race`, on tape le texte, et le client envoie le résultat à `/api/result`. Le leaderboard affiche un record à **50 000 wpm** ; il faut le battre pour obtenir le flag.

## Analyse

En ouvrant la page, on trouve vite un piège : un long texte invisible composé de caractères Unicode de la zone *Tags* (U+E0000–U+E007F) est caché dans le HTML, par exemple après « leaderboard » :

```bash
python3 - <<'PY'
data = open("kb.html", encoding="utf-8").read()
print("".join(chr(ord(c)-0xE0000) for c in data
              if 0xE0000 <= ord(c) <= 0xE007F and 0x20 <= ord(c)-0xE0000 <= 0x7e))
PY
# shellmates{mk_l34d3rb04rd_r34d_wh0l3s4l3}
```

Ce n'est **pas** le vrai flag : c'est un leurre pour les lecteurs automatiques (le même type de leurre existe sur d'autres pages de l'événement). Le vrai jeu est dans l'application.

Le JavaScript `static/game.js` révèle le fonctionnement :

- `GET /api/race` renvoie un passage et un jeton signé `race` ;
- quand le texte est entièrement tapé, le client fait :

```js
fetch("/api/result", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ race, text: typed, duration_ms: durationMs }),
});
```

Le serveur recalcule les WPM à partir de `text` et de `duration_ms`. Le commentaire du code client dit même : « Once finished, round the time the same way the submission does ». Autrement dit, **la durée est fournie par le client** et le serveur ne vérifie pas qu'elle correspond à un temps réel d'écriture.

Pour un passage de 238 caractères (sans espaces comptés différemment : 47,6 « mots » de 5 caractères), avec `duration_ms = 57` :

```
wpm = (238 / 5) / (57 / 60000) ≈ 50 105 wpm
```

C'est juste au-dessus du record de 50 000 wpm.

## Résolution pas à pas

```bash
python3 challenges/warmup/mechanical-keyboard/solve.py
```

Le script :

1. récupère `/api/race` (texte + jeton signé),
2. poste le texte exact avec `duration_ms: 57`,
3. lit le flag dans la réponse.

Réponse du serveur :

```json
{
  "beat": true,
  "flag": "shellmates{MY_KEYB04RD_H4S_M0RE_H0RSEP0WER_THAN_Y0UR_ENT1RE_GAM1NG_SETUP}",
  "message": "New record. thock_prophet has been informed.",
  "record": 50000,
  "wpm": 50105
}
```

## Flag

```
shellmates{MY_KEYB04RD_H4S_M0RE_H0RSEP0WER_THAN_Y0UR_ENT1RE_GAM1NG_SETUP}
```

## Pourquoi ça marche / leçons débutant

- **Ne jamais faire confiance à une mesure envoyée par le client** (ici `duration_ms`) pour valider un score ou débloquer une récompense.
- Les textes invisibles en Unicode *Tags* sont des leurres : il faut les repérer, mais pas les confondre avec le flag renvoyé par la logique applicative.
- Le flag est vérifié par la réponse directe du serveur (`beat: true` + `flag`), pas deviné.
