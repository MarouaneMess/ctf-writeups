# shellbox — contourner le paywall et lire ce que les polices cachent

- **Challenge** : shellbox (`misc`, id 122, 500 pts, dynamic)
- **Auteur** : y8w3ly
- **Connexion** : https://misc-shellbox.challenges.bsides.shellmates.club
- **Flag** : `shellmates{guessy_nah?}`

## 1. Contexte et énoncé

Le service se présente comme une petite plateforme de streaming vidéo avec un
niveau premium :

> A tiny video streaming service with a premium tier. Free videos play
> normally, while premium videos are locked behind a subscription paywall.
> Find a way around the paywall and recover what the premium videos are
> hiding.

Deux objectifs se cachent derrière cette description :

1. **Contourner le paywall** pour accéder aux vidéos premium.
2. **Récupérer ce que ces vidéos cachent** : autrement dit, même une fois la
   vidéo récupérée, le flag n'est probablement pas juste affiché à l'écran.

Le bouton « Subscribe » affiche côté client un simple toast
`Payments are disabled in this demo`. Il n'y a donc pas de paiement à
contourner : toute la logique d'autorisation est côté serveur… ou du moins,
elle devrait l'être.

## 2. Reconnaissance : le front parle plus que le serveur

La page d'accueil charge `/static/app.js`. Deux endpoints importants
apparaissent immédiatement :

- `GET /api/videos` : le catalogue, qui liste les vidéos avec leur `id`,
  `title`, `duration_seconds`, `premium`, `thumbnail_url`.
- `/video/{id}/stream` : le flux complet, utilisé par le lecteur pour les
  vidéos gratuites.

Un petit `curl` sur le catalogue montre 9 vidéos, dont 3 marquées
`"premium": true` :

| Titre | ID | Durée | Premium |
|---|---|---:|---|
| The Vault: Director's Cut | `7f4c2b1e-9d3a-4e6f-b8c2-1a5d9e7f3c77` | 48 s | oui |
| Aurora: Behind the Scenes | `c2a8e5d1-3f7b-4c9a-a4e6-8d1b2f5c7a88` | 33 s | oui |
| The Secret Signal | `6b3d9f7a-1e5c-4a2d-b7f8-4c9e1a3d6b99` | 51 s | oui |

Pour une vidéo premium, `/video/<id>/stream` renvoie bien un 403 :

```http
HTTP/1.1 403 Forbidden
content-type: application/json

{"error":"Premium subscription required"}
```

Jusque-là, rien d'anormal. Mais en lisant `app.js`, on remarque une fonction
`attachHoverPreview()` qui est attachée à **toutes** les cartes vidéo, y
compris les cartes premium. Lorsqu'on laisse la souris sur une carte, le front
calcule une fenêtre de 15 secondes au hasard et appelle :

```js
fetch(`/video/seek-preview/${encodeURIComponent(video.id)}`, {
  method: "GET",
  headers: {
    "X-Seek-Start": String(start),
    "X-Seek-End": String(end)
  },
  ...
});
```

Le serveur n'a donc pas seulement prévu un endpoint de flux complet : il
expose aussi un endpoint de **prévisualisation** qui renvoie un extrait de
15 secondes. Et le front l'appelle pour tout le monde, sans jeton
d'abonnement.

## 3. Analyse de `/video/seek-preview`

On teste l'endpoint sur une vidéo premium :

```bash
curl -sk -D - -o preview.webm \
  -H 'X-Seek-Start: 0' -H 'X-Seek-End: 15' \
  https://misc-shellbox.challenges.bsides.shellmates.club/video/seek-preview/7f4c2b1e-9d3a-4e6f-b8c2-1a5d9e7f3c77
```

Réponse :

```http
HTTP/1.1 200 OK
x-video-duration: 48
x-preview-start: 0
x-preview-end: 15
cache-control: no-store
content-type: video/webm
content-length: 465786
```

L'extrait est bien servi pour une vidéo premium. Le serveur renvoie même la
durée totale dans `x-video-duration`, ce qui facilite la découpe.

Le seul garde-fou visible est sur la taille de l'intervalle. Si l'on demande
plus de 15 secondes :

```bash
curl -sk -H 'X-Seek-Start: 0' -H 'X-Seek-End: 48' \
  https://misc-shellbox.challenges.bsides.shellmates.club/video/seek-preview/7f4c2b1e-9d3a-4e6f-b8c2-1a5d9e7f3c77
# {"error":"Preview interval must not exceed 15 seconds"}
```

Et un intervalle invalide donne :

```json
{"error":"Invalid preview interval: require 0 <= start < end"}
```

Mais rien n'empêche de demander **toutes** les fenêtres de 15 secondes
successives. Pour une vidéo de 51 secondes :

- `0 → 15`
- `15 → 30`
- `30 → 45`
- `45 → 51`

On obtient ainsi l'intégralité de chaque vidéo premium, morceau par
morceau. C'est déjà le contournement du paywall : la limite de 15 secondes
est une contrainte de fonctionnalité, pas une frontière de sécurité.

Le script `solve.py` fourni dans le dossier du challenge fait cette récupération
pour les 3 vidéos premium :

```bash
python3 /home/marouane/Downloads/bsidesCTF/challenges/misc/shellbox/solve.py
```

Sortie (extrait) :

```text
[*] 3 videos premium dans le catalogue
[*] The Vault: Director's Cut (7f4c2b1e-..., 48 s)
    4 morceaux telecharges via /video/seek-preview
[*] Aurora: Behind the Scenes (c2a8e5d1-..., 33 s)
    3 morceaux telecharges via /video/seek-preview
[*] The Secret Signal (6b3d9f7a-..., 51 s)
    4 morceaux telecharges via /video/seek-preview
```

## 4. Ce que les vidéos premium cachent réellement

Une fois les morceaux récupérés, on ne se contente pas de regarder l'image :
on inspecte le conteneur avec `ffprobe`.

Pour *The Vault* et *Aurora*, on trouve uniquement deux pistes : VP9 (vidéo)
et Opus (audio). Un passage d'OCR sur les images et l'examen des
spectrogrammes audio ne révèlent rien de particulier : ce sont des vidéos
d'ambiance normales.

En revanche, chaque morceau de *The Secret Signal* contient des pistes
supplémentaires :

```text
[STREAM]
codec_name=vp9
codec_type=video

[STREAM]
codec_name=opus
codec_type=audio

[STREAM]
codec_name=ass
codec_type=subtitle
TAG:language=eng
TAG:title=Signal transcript

[STREAM]
codec_name=ttf
codec_type=attachment
TAG:filename=ShellboxBlank.ttf
TAG:mimetype=application/x-truetype-font

[STREAM]
codec_name=ttf
codec_type=attachment
TAG:filename=ShellboxSignal1.ttf
TAG:mimetype=application/x-truetype-font
```

Le champ `DESCRIPTION` du fichier reprend d'ailleurs l'énigme :

> An isolated relay station picks up a transmission it was never meant to
> receive. **Some signals only make sense in the right type.**

Ce dernier indice est un jeu de mots sur *type* : il faut lire le signal dans
la bonne **police de caractères** (*typeface*), et plus largement dans le bon
type de piste.

Les autres morceaux contiennent le même couple de polices, avec
`ShellboxSignal2.ttf`, `ShellboxSignal3.ttf` et `ShellboxSignal4.ttf`.

### 4.1. Le sous-titre et la police « Blank »

Extraction du sous-titre du premier morceau :

```bash
ffmpeg -y -i seg_000_015.webm -map 0:s:0 -c:s copy seg_000_015.ass
```

Le fichier ASS contient notamment :

```ini
[V4+ Styles]
Style: Default,Shellbox Blank,28,&H00FFFFFF,...,1,2,0,2,10,10,36,1

[Events]
Dialogue: 0,0:00:03.01,0:00:09.01,Default,,0,0,0,,X
```

Le sous-titre affiche donc le caractère `X` entre 3 et 9 secondes avec la
police `Shellbox Blank`.

Cette police est en réalité une version de DejaVu Sans dans laquelle tous les
glyphes ont été vidés :

```python
from fontTools.ttLib import TTFont
ft = TTFont("ShellboxBlank.ttf")
print(ft["maxp"].numGlyphs)          # 6253
g = ft["glyf"][ft.getBestCmap()[ord("X")]]
print(g.numberOfContours)            # 0  -> le glyphe X est vide
```

Le sous-titre `X` ne dessine donc rien. C'est une piste volontairement
invisible dans le lecteur.

### 4.2. Les polices « Signal » dessinent le flag dans le glyphe X

Chaque morceau attache aussi une police `ShellboxSignalN.ttf`, minuscule
(1,2 Ko). En l'ouvrant avec `fontTools` :

```python
from fontTools.ttLib import TTFont
ft = TTFont("ShellboxSignal1.ttf")
print(ft.getGlyphOrder())            # ['.notdef', 'X']
print(ft.getBestCmap())              # {88: 'X'}
g = ft["glyf"]["X"]
print(g.numberOfContours, g.xMax)    # 7 6584   (largeur de l'avance : 6758)
```

Contrairement à la police *Blank*, le glyphe `X` de `ShellboxSignalN` est
rempli de contours. Il ne représente pas une lettre unique : c'est un glyphe
géant qui contient plusieurs caractères mis bout à bout. La somme des
avances (`hmtx`) est d'ailleurs énorme (~6758 unités pour un em de 2048).

Il suffit de rendre le caractère `X` avec chacune de ces polices, puis de
concaténer les images dans l'ordre des morceaux. On obtient :

![Rendu du glyphe X avec les quatre polices ShellboxSignal](img/bsides/shellbox-signal-fonts.png)

Pour automatiser proprement le décodage, `solve.py` ne se repose pas sur un
OCR (qui confond facilement `u` avec `Y` et `s` avec `5`). Il exploite le fait
que les contours des polices `ShellboxSignal` sont des copies exactes des
glyphes de DejaVu Sans, simplement translatés horizontalement :

```python
# Principe (voir solve.py pour la version complète)
# 1. On extrait les contours du glyphe 'X' de la police signal.
# 2. On regroupe les contours qui se chevauchent en x : chaque groupe = un caractère.
# 3. Pour chaque groupe, on compare l'ensemble des points (relatifs à x_min)
#    à ceux des glyphes de DejaVuSans.ttf.
# 4. On lit le caractère correspondant dans la cmap.
```

Les quatre morceaux donnent :

| Morceau | Police | Texte dessiné |
|---|---|---|
| 0–15 s | `ShellboxSignal1.ttf` | `shellm` |
| 15–30 s | `ShellboxSignal2.ttf` | `ates{g` |
| 30–45 s | `ShellboxSignal3.ttf` | `uessy_` |
| 45–51 s | `ShellboxSignal4.ttf` | `nah?}` |

En concaténant dans l'ordre chronologique :

```text
shellm + ates{g + uessy_ + nah?}  =  shellmates{guessy_nah?}
```

## 5. Vérification du flag

Le flag `shellmates{guessy_nah?}` est vérifié par plusieurs recoupements :

- il est reconstitué à partir des **4 polices** extraites des **4 morceaux**
  successifs de *The Secret Signal* ;
- chaque glyphe est décodé par correspondance exacte de contours avec DejaVu
  Sans, et le rendu visuel des 4 polices concaténées se lit sans ambiguïté ;
- le format respecte le préfixe `shellmates{...}` et les accolades sont
  équilibrées ;
- les vidéos *The Vault* et *Aurora* ne contiennent pas d'autre piste cachée
  (uniquement VP9 + Opus), et les bips audio de *The Secret Signal* sont un
  simple motif répété de trois tonalités (880 Hz, 1180 Hz, 980 Hz), pas un
  encodage.

Le contenu `guessy_nah?` est très probablement un clin d'œil de l'auteur :
« guessy ? nah » — autrement dit, ce n'était pas un challenge à deviner, il
fallait juste regarder le bon type de piste.

**Flag final :**

```text
shellmates{guessy_nah?}
```

## 6. Pourquoi ça marche / leçons pour débutants

1. **Ne jamais faire confiance à une vérification côté client.** Le front
   masque le lecteur premium, mais il n'est pas une barrière de sécurité. Le
   serveur doit vérifier l'autorisation sur *chaque* endpoint qui touche à la
   ressource, pas seulement sur `/stream`.
2. **Une limite de taille n'est pas un contrôle d'accès.** Limiter
   `/seek-preview` à 15 secondes empêche de tout récupérer en une requête,
   mais permet de tout récupérer en plusieurs. C'est le même principe que les
  Range requests ou les téléchargements morcelés : si chaque morceau est
   autorisé, l'ensemble l'est aussi.
3. **Regarder le conteneur multimédia, pas seulement l'image.** Un WebM/MKV
   peut contenir des pistes audio, des sous-titres et des pièces jointes
   (polices, images, fichiers). `ffprobe -show_streams` doit devenir un
   réflexe dès qu'un fichier vidéo est fourni.
4. **Les polices sont des données.** Une police personnalisée peut dessiner
   n'importe quoi, y compris plusieurs lettres dans un seul glyphe. Ici, le
   sous-titre pointe vers `Shellbox Blank` (invisible), tandis que les
   pièces jointes fournissent la « bonne police » qui révèle le message.
5. **Attention aux pièges de l'outillage.**
   - `ffmpeg -f concat -c copy` échoue à remuxer les morceaux de
     *The Secret Signal* en WebM : le format WebM n'accepte que VP8/VP9/AV1,
     Vorbis/Opus et WebVTT, pas les sous-titres ASS ni les pièces jointes
     TTF. Il faut soit traiter chaque morceau séparément, soit remuxer
     uniquement vidéo+audio dans un MKV (`-map 0:v -map 0:a -f matroska`).
   - L'OCR est pratique pour un premier aperçu mais peu fiable sur un flag
     (`u` lu comme `Y`, `s` comme `5`). Ici, la comparaison exacte des
     contours avec DejaVu Sans lève toute ambiguïté.
6. **Les leurres existent.** Les deux autres vidéos premium sont des leurres
   crédibles. En CTF, il faut chercher les anomalies (pistes ou métadonnées
   inhabituelles) plutôt que de perdre du temps à analyser chaque pixel de
   chaque fichier.

## 7. Fichiers produits

- Solveur : `/home/marouane/Downloads/bsidesCTF/challenges/misc/shellbox/solve.py`
- Rendu des polices : `/home/marouane/Downloads/bsidesCTF/writeups/assets/bsides/shellbox-signal-fonts.png`
- Ce writeup : `/home/marouane/Downloads/bsidesCTF/writeups/misc/shellbox.md`
- Résultat : `/home/marouane/Downloads/bsidesCTF/results/agent_o.json`
