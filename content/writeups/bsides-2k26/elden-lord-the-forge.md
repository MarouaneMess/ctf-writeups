# Elden Lord: The Forge — web (id 113, dynamic)

## Contexte et énoncé

> Arise now, ye Tarnished, ye dead who yet live.
> Win the iron too great to be called a sword in Caelid, wring a thief's forgotten oath
> from his silence, and fell the Fell Omen at Stormveil's gate. Forge the three fragments into one.

**Auteur :** al coach  
**Service :** https://web-elden-lord.challenges.bsides.shellmates.club

L'application est un RPG web thématisé Elden Ring / Berserk. Après inscription et un prologue, on explore une carte (`/home`), un marchand (`/murkwater` : Patches), une forge (`/hewg`), le Roundtable (`/roundtable`) et un boss (`/margit`). L'objectif est de récupérer trois **fragments** (des mots en leetspeak) puis de les forger en un seul flag.

## Reconnaissance

- `/register` puis `/prologue` ; `POST /api/prologue/complete` marque le prologue comme vu.
- Les pages et scripts client révèlent les endpoints :
  - `/game/caelid-client.js` + `/game/caelid-sim.js` : simulation Caelid ;
  - `/api/patches/menu`, `/api/patches/line/<id>` : dialogue de Patches ;
  - `/api/hewg/hone` : forge de l'épée ;
  - `/api/margit/provoke`, `/api/margit/strike` : combat de Margit ;
  - `/api/roundtable/redeem` : échange des mots du Roundtable ;
  - `/api/rune/submit` : soumission de Great Runes (hors périmètre de ce flag).

## Étape 1 — Caelid : gagner le Greatsword (Fragment I)

`/api/caelid/begin` renvoie un `runId` et un `seed`. Le serveur rejoue ensuite le fichier **`/game/caelid-sim.js`** (le même que le client) avec les entrées fournies à `/api/caelid/finish`. Le commentaire du fichier le dit explicitement :

```js
// This file is the whole game *logic*. The browser runs it to play; the server
// runs the very same file to replay a submitted run and decide whether the
// Greatsword is earned.
```

La simulation est déterministe à partir du `seed` (PRNG mulberry32) et le client n'envoie que les boutons tenus à chaque tick (log RLE + hash d'état). On peut donc exécuter **le même module JS dans Node**, mais avec un avantage : on voit l'état interne `sim.atk` (temps du saut `leap`/`strike`, côté, etc.) au lieu de seulement entendre les grognements.

Scripts sauvegardés :

- `challenges/web/elden-lord-the-forge/caelid-sim.mjs` : copie du module serveur/client ;
- `challenges/web/elden-lord-the-forge/caelid_solve.mjs` : solveur local.

Stratégie de `caelid_solve.mjs` :

- sprinter tant que l'endurance le permet ;
- quand une attaque est en cours, déclencher le roll pour que `s.roll` soit dans les i-frames au tick `strike` (on vise `strike - 8`, soit 7 ticks de roll au moment de l'impact), avec la direction `needed(kind, side)` (chien : roll à l'opposé ; corbeau : roll vers lui ; feintes gérées automatiquement puisqu'on lit `a.strike`) ;
- au coffre, alterner `ACT` (rising edge) pour mâcher 18 fois avant la fin du timer ;
- au boss final, presser `ACT` au tick `leap + 4` pour que `strike - swing` soit dans la fenêtre `[8, 26]` (cleave).

Le serveur vérifie aussi que **le temps réel écoulé** est cohérent avec le nombre de ticks joués (60 Hz). La première tentative sans attendre a donné :

```json
{"ok":false,"error":"Time ran too fast in Caelid. The grace does not answer haste."}
```

Il suffit donc d'attendre `ticks / 60 + 2` secondes avant de poster `/api/caelid/finish` :

```json
{"ok":true,"ticks":2128,"hp":100,"firstTime":true,"fragment":1,"words":"dr4g0n_sl4y3r"}
```

→ **Fragment I : `dr4g0n_sl4y3r`**

## Étape 2 — L'oath de Patches (Fragment II)

Patches, dans `/murkwater`, ment et se dérobe. `GET /api/patches/line/7` révèle un dialogue spécial avec trois questions (lore Berserk / Guts) :

```json
{
  "id": 7,
  "questions": [
    "The woman who lifted thee out of the mire, beneath the hanging tree. What name did she give thee?",
    "The mercenaries carried a name of thee to every battlefield. A blade as black as thy temper. What do they call thee?",
    "The knight's house had a saying. He whispered it to the very end. 'Thou who art born of death, art...' Finish it."
  ]
}
```

Le client n'utilise que `GET /api/patches/line/7`, mais un `OPTIONS` montre que la route accepte aussi **`POST`**. Le POST attend `{"answers": [...]}` (les indices renvoyés par une requête vide aident : `{"hint":"{ \"answers\": ? }"}`).

Les réponses attendues (le prologue VTT donne la troisième : *« Thou who art born of death, art chosen »*) :

1. `Guts`
2. `Black Swordsman`
3. `chosen`

```http
POST /api/patches/line/7
{"answers":["Guts","Black Swordsman","chosen"]}
```

Réponse :

```json
{
  "id": 7, "ok": true, "fragment": 2, "words": "b0rn_ch0s3n",
  "text": "... Take it anyway: a stone keeps ... The merchants of the Roundtable hold it now, and they will ask thee for a word before they part with it. These words."
}
```

→ **Fragment II : `b0rn_ch0s3n`**

## Étape 3 — Réclamer les objets au Roundtable et forger chez Hewg

La route `POST /api/roundtable/redeem` accepte `{"code": "<mot>"}` avec un cooldown d'environ 5 secondes entre deux requêtes (« The Husks are still listening to thy last word. ») :

1. `dr4g0n_sl4y3r` → donne le **Greatsword** :

```json
{"ok":true,"item":"Greatsword","again":false,"text":"The Twin Maiden Husks bow. The Greatsword is brought from the carriage, and laid in thy keeping."}
```

2. Après ~6 s, `b0rn_ch0s3n` → donne l'**Ancient Dragon Smithing Stone** :

```json
{"ok":true,"item":"Ancient Dragon Smithing Stone","again":false,...}
```

3. Ensuite `POST /api/hewg/hone` avec `{}` forge l'épée en `+25` et débloque Margit :

```json
{"ok":true,"honed":true,"text":"A dragon's stone. I've not struck one in an age... Plus twenty-five ... It wants blood, Tarnished, not an anvil. Bear it to the Fell Omen at Stormveil's gate..."}
```

La page `/margit` passe de `data-state="locked"` à `data-state="open"`.

## Étape 4 — Margit, le Fell Omen (Fragment III)

Le commentaire de `/js/margit.js` explique la mécanique (et la faille) :

```
// This page is an HONEST duel: one provoke opens his guard for a single strike,
// and he is made whole the moment thou provokest again — so clicking fair, one
// blow at a time, never fells him. ...
// His guard yields only to blows that land FASTER than one opening should allow:
// the stagger is checked, then the blade bites, and nothing binds the two.
// Strike him in parallel and every blow in that one breath lands.
```

Expérimentalement :

- `POST /api/margit/provoke` remet les PV à 500 et passe `staggered: true` ;
- un `POST /api/margit/strike` inflige 180 dégâts puis repasse `staggered: false` ;
- re-provoquer remet les PV à 500.

Il faut donc envoyer **plusieurs strikes en parallèle** juste après un `provoke`, pendant que la garde est encore considérée ouverte par les handlers concurrents. On utilise 12 threads synchronisés par une `Barrier` :

```python
r = s.post(BASE + "/api/margit/provoke", json={})
# ... 12 threads font POST /api/margit/strike simultanément ...
```

Résultats réels : plusieurs requêtes voient encore `staggered=true` et appliquent leurs dégâts ; l'une renvoie :

```json
{"ok":true,"done":true,"won":true,"hp":0,"fragment":3,"words":"f3ll_0m3n","text":"Whoever bears this sword, know that it was not forged for thee alone. The last of what was promised is written here: the note, gone sticky and red, falls open in thy hand."}
```

→ **Fragment III : `f3ll_0m3n`**

Le script complet `challenges/web/elden-lord-the-forge/solve.py` enchaîne toutes les étapes (inscription, prologue, Caelid avec attente, oath Patches, redeem, hone, race Margit).

## Assemblage final

Le profil (`/profile`, section « Fragments of the Forge ») affiche les trois fragments dans l'ordre :

| Fragment | Source | Mots |
|---|---|---|
| I | The carriage in Caelid | `dr4g0n_sl4y3r` |
| II | Patches, keeping an oath | `b0rn_ch0s3n` |
| III | The note, opened on Margit at Stormveil | `f3ll_0m3n` |

L'énoncé demande de « forger les trois fragments en un seul » : on les concatène dans l'ordre I → II → III avec `_` comme séparateur, dans le format standard `shellmates{...}` :

```
shellmates{dr4g0n_sl4y3r_b0rn_ch0s3n_f3ll_0m3n}
```

## Flag

```
shellmates{dr4g0n_sl4y3r_b0rn_ch0s3n_f3ll_0m3n}
```

## Pourquoi ça marche / leçons débutant

- **Simulation côté client = code réutilisable côté serveur** : quand le serveur rejoue le même fichier JS pour valider, on peut l'exécuter localement et utiliser l'état interne (non visible par un joueur normal) pour calculer une séquence gagnante optimale. Le seed fourni par le serveur ne protège pas contre ça.
- **Le temps réel minimal** est une vérification à ne pas oublier : un run instantané est rejeté.
- **Les routes cachées existent** : un `OPTIONS` sur `/api/patches/line/7` révèle le POST qui accepte les réponses, alors que le client ne fait que des GET.
- **Race condition** : le serveur vérifie `staggered` puis applique les dégâts sans transaction/verrou ; des requêtes concurrentes passent toutes. En environnement réel, il faudrait une mise à jour atomique conditionnelle (ex. `UPDATE ... SET hp = hp - 180 WHERE staggered = true`).
- **Cooldown** : `/api/roundtable/redeem` limite les appels rapprochés ; il faut attendre entre deux codes.
