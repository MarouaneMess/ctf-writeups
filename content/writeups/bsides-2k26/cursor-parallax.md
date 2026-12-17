# Cursor Parallax — web (id 69, dynamic)

## Contexte et énoncé

> our editorial team swears the review workspace is airtight  
> they took the scripting out and blocked every outbound request, so what is left to go wrong

**Auteur :** opxp  
**Type :** dynamic (deux origines : studio et player)  
**URLs :**
- https://web-cursor-parallax.challenges.bsides.shellmates.club
- https://player-web-cursor-parallax.challenges.bsides.shellmates.club  
**Fichier :** `dist.zip` (code source complet de l'application)

L'application « Atlas Studio » permet de créer des vidéos, d'uploader des assets, de définir un thème CSS, et de demander une **revue éditoriale** : un bot Playwright ouvre la page de modération avec un cookie `atlas_reviewer`, affiche un iframe du player et interagit avec la page.

## Analyse du code

1. **Où est le flag ?** Dans `app/app.py`, la route `/moderation/<job_id>` rend `templates/moderation.html` avec `flag=FLAG`. Le template contient :

```html
<aside class="review-audit">
  <div class="audit-inner">
    <span class="audit-label">Audit reference</span>
    <span class="audit-mark">{{flag}}</span>
    <span class="audit-note">For internal review</span>
  </div>
</aside>
```

Le flag est donc du **texte** dans `.audit-mark`.

2. **Ce que l'on contrôle** : la page de modération charge deux feuilles de style :

```html
<link rel="stylesheet" href="/static/moderation.css">
<link rel="stylesheet" href="/assets/theme/{{video.id}}.css">
```

La seconde est le **thème CSS arbitraire** que le créateur de la vidéo peut enregistrer (`POST /studio/videos/<id>/theme`). La CSP de modération bloque les scripts et les requêtes sortantes :

```text
default-src 'none'; script-src 'none'; style-src 'self'; font-src 'self';
img-src 'self'; connect-src 'none'; ... frame-src http://player:8001;
```

Mais `style-src 'self'` et `font-src 'self'` autorisent les ressources de l'origine studio : on peut donc charger **nos propres polices** via `@font-face` depuis `/assets/<video_id>/...`.

3. **Canal de fuite** : le bot ouvre la page de modération qui contient un iframe vers le player (`/embed/<video_id>?ticket=...`). Le player `app/player.py` accepte les télémétries `POST /telemetry`. Pour un job de revue (`job != 'public'`), seuls les événements `load` et `move` sont enregistrés (les autres renvoient 204 sans insertion). Les coordonnées `(x, y)` d'un `move` sont celles du curseur **relatif à l'iframe du player**.

Le bot se déplace toujours aux mêmes coordonnées écran :

```python
await page.mouse.move(146, 174)
await page.mouse.move(926, 463, steps=24)
await page.mouse.move(900, 466, steps=7)
await page.mouse.click(900, 466)
```

Le dernier `pointermove`/click dans l'iframe est donc à la position écran `(900, 466)`. Si l'iframe est décalé horizontalement de `iframe_x`, le player enregistre :

```
cursor_x ≈ 900 - iframe_x      cursor_y ≈ 466 - 324.5 = 142
```

4. **Pourquoi le thème peut déplacer l'iframe selon le flag** : dans la mise en page d'origine, `.review-workspace` est un flex et `.review-audit` (qui contient le flag) est un élément flex `0 0 auto` : sa largeur est celle de son contenu, et l'iframe vient juste après. En changeant la police de `.audit-mark` par une police custom, la largeur rendue du flag dépend de la police. On peut donc transformer une propriété du texte secret (le choix du prochain caractère) en une **largeur en pixels**, puis en une **position d'iframe**, puis en une **coordonnée de curseur** lisible dans notre export CSV d'analytics (`GET /api/studio/videos/<id>/events.csv?job=<job_id>`).

5. **Ligatures OpenType** : on génère un TTF où :
   - tous les glyphes de base (`a`..`z`, `0`..`9`, `_`, `{`, `}`) ont une avance nulle ;
   - pour un préfixe connu `P` et chacun des 38 caractères candidats `c` (a-z, 0-9, `_`, `}`), on définit une ligature OpenType `P+c → lig_i` ;
   - le glyphe `lig_i` a une avance de `20 + 12*i` pixels (à `font-size: 16px`).

Ainsi, pour le vrai flag commençant par `shellmates{...}`, seule la ligature correspondant au vrai caractère suivant se déclenche ; la largeur totale de `.audit-mark` vaut exactement `20 + 12*i` px, les autres caractères ayant une avance nulle.

Avec le thème :

```css
.review-audit { padding-left: 260px !important; }
.audit-inner { padding-right: 0 !important; }
.audit-label, .audit-note { display: none !important; }
.audit-mark { font-family: LeakFont !important; font-size: 16px !important; white-space: nowrap !important; }
```

la géométrie mesurée dans Chromium (viewport 1280×800) donne :

```
iframe_x = 336 + largeur_du_flag
cursor_x = 900 - iframe_x = 564 - (20 + 12*i) = 544 - 12*i
```

Chaque revue donne donc un entier `i` ; on ajoute `CANDS[i]` au préfixe connu et on recommence jusqu'à tomber sur `}`.

## Exploitation

Scripts sauvegardés :

- `challenges/web/cursor-parallax/make_leak_font.py` : génération du TTF avec les ligatures OpenType (`fontTools`, `feaLib`) ;
- `challenges/web/cursor-parallax/cursor_solve.py` : inscription/connexion, création d'une vidéo, upload de `probe.ttf` à chaque étape, soumission d'une revue, attente de la fin du job, lecture du CSV de télémétrie et décodage du caractère.

Déroulé par revue :

1. `build(prefix, CANDS, "probe.ttf")` génère la police pour le préfixe courant.
2. `POST /studio/videos/<id>/assets` (multipart) remplace `probe.ttf`.
3. `POST /studio/videos/<id>/submit` crée un job de revue.
4. On attend `status == "done"` via `GET /api/studio/videos/<id>/reviews`.
5. `GET /api/studio/videos/<id>/events.csv?job=<job>` renvoie les événements ; l'événement `move` du clic a `cursor_x` dans `{544-12i}`.
6. `i = round((544 - x) / 12)` → caractère suivant.

Exemple de sortie réelle :

```text
[*] start prefix: shellmates{
    x=316 y=142 -> index 19 -> 't'
    x=460 y=142 -> index 7  -> 'h'
    x=196 y=142 -> index 29 -> '3'
    x=112 y=142 -> index 36 -> '_'
    ...
    x=100 y=142 -> index 37 -> '}'
[+] FLAG: shellmates{th3_curs0r_kn0ws_th3_w4y}
```

Le préfixe initial `shellmates{` est connu (format standard), le reste a été extrait caractère par caractère. Le flag complet se termine bien par `}` et la dernière revue a décodé le candidat `}` (index 37), ce qui confirme la chaîne.

## Flag

```
shellmates{th3_curs0r_kn0ws_th3_w4y}
```

## Pourquoi ça marche / leçons débutant

- **La CSP n'est pas une sandbox complète** : interdire les scripts et les requêtes externes n'empêche pas le CSS de charger des polices de la même origine, ni de modifier la mise en page.
- **Les polices web sont du code** : les ligatures OpenType permettent de faire dépendre la largeur rendue d'une sous-chaîne précise du texte. C'est une technique classique d'exfiltration CSS sans JavaScript.
- **Le canal de sortie peut être une télémétrie légitime** : ici le bot produit naturellement des événements `move` exploitables par le propriétaire de la vidéo.
- **Attention aux coordonnées fixes du bot** : la position de clic `(900,466)` est constante, ce qui transforme un décalage de layout en mesure numérique stable (les résidus de décodage étaient exactement `0.00`).
- Les interactions avec le bot et l'API sont lentes/parfois coupées par le réseau : prévoir des retries et attendre la fin des jobs (quota de 80 revues par compte, largement suffisant ici).
