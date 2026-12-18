# Margin Call — web (id 70, standard)

## Contexte et énoncé

> our multilingual review team handles source passages and internal notes
> usually the editor knows which actions belong in the margin
> submit a case and see whether the workflow agrees

**Auteur :** opxp  
**Service :** https://web-margin-call.challenges.bsides.shellmates.club  
**Portail staff :** https://review-web-margin-call.challenges.bsides.shellmates.club  
**Tag :** `whitebox`

L'application *Marginalia* est une plateforme de revue éditoriale multilingue. Un client crée un dossier (« case »), y ajoute des annotations (passages sources, terminologie, contexte), puis le soumet à l'équipe de revue. Un bot Playwright ouvre alors le dossier dans l'interface staff (`/staff/cases/<id>`) et enregistre une réponse depuis l'éditeur.

Le drapeau n'est **jamais** présent dans l'interface client : il est uniquement injecté dans le brouillon préparé côté staff (`Internal reference: {FLAG}`). L'objectif est de faire en sorte que le bot clique non pas sur « Save internal » (brouillon privé) mais sur « Send reply » (envoi au client), ce qui publiera le flag dans la conversation visible par le client.

## Analyse du code fourni

Le zip `dist.zip` contient toute l'application :

- `challenge/app/main.py` : routes FastAPI client et staff ;
- `challenge/app/templates/staff_case.html` et `case_detail.html` ;
- `challenge/app/static/review.css` (interface staff) ;
- `bot/worker.py` : le worker Playwright qui traite la file de revue ;
- `docker-compose.yml` : services `web` (client), `review` (staff), `queue` et `bot`.

### Ce que fait le bot

Dans `bot/worker.py`, `review(case_id)` :

1. se connecte sur l'origine staff avec le compte `moderator` ;
2. ouvre `/staff/cases/<id>` ;
3. focus le textarea `#review-message` (qui contient déjà le brouillon avec le flag) ;
4. appuie sur **Tab**, puis sur **Enter**.

```python
await page.locator('#review-message').focus()
await page.keyboard.press('Tab')
async with page.expect_response(lambda r: r.request.method == 'POST'
        and r.url.endswith(f'/staff/cases/{int(case_id)}/respond')):
    await page.keyboard.press('Enter')
```

Dans `staff_case.html`, le textarea est suivi de deux boutons associés au même formulaire `#moderator-response` :

```html
<button class="tray-btn save" type="submit" form="moderator-response"
        name="mode" value="draft"><strong>Save internal</strong>...</button>
<button class="tray-btn send" type="submit" form="moderator-response"
        name="mode" value="publish"><strong>Send reply</strong>...</button>
```

En ordre DOM, « Save internal » est le premier bouton. Un simple Tab depuis le textarea sélectionne donc `mode=draft`, et `staff_respond()` insère un message avec `visibility='internal'` : le client ne voit rien. Pour que le flag fuite, il faut que le focus clavier atteigne **« Send reply »** (`mode=publish`).

### Le mécanisme CSS : anchor positioning + reading-flow

Le CSS `review.css` est volontairement exotique :

- chaque `.context-pin` (les petites épingles orange dans les cartes d'annotation et dans le résumé) porte `anchor-name: --review-control` ;
- quand plusieurs éléments partagent un même `anchor-name`, le navigateur choisit le **dernier dans l'ordre du DOM** (ici l'épingle de la dernière annotation) ;
- `.action-tray` est positionné par rapport à cette ancre avec :

```css
.action-tray{
  position: fixed;
  position-anchor: --review-control;
  position-area: top right;
  position-try-fallbacks: flip-block, flip-inline, flip-block flip-inline;
  container-type: anchored;
}
.action-row{
  display:flex;
  flex-direction:row;
  reading-flow:flex-visual;
}
@container anchored(fallback: flip-block flip-inline){
  .action-row{flex-direction:row-reverse}
}
```

`reading-flow: flex-visual` indique au navigateur que l'ordre de tabulation suit l'ordre **visuel** du flex, pas l'ordre DOM. Si la barre d'actions est placée en fallback `flip-block flip-inline`, elle passe en `row-reverse` et « Send reply » devient le premier bouton atteignable au Tab. Le bot appuiera donc sur `mode=publish`.

## Démarche pas à pas

### 1. Reproduire le worker localement

J'ai d'abord lancé l'app en local avec Docker/uvicorn et testé la page staff dans Chromium 143+/Playwright 1.57 (la version du Dockerfile). Premier constat : avec des annotations simples, Tab sélectionne bien « Save internal ».

La difficulté est de comprendre comment forcer le fallback composite `flip-block flip-inline`. La grille des annotations est :

```css
.reference-cards{
  display:grid;
  grid-template-columns:repeat(2,minmax(0,1fr));
  grid-auto-flow:row dense;
  ...
}
.reference-snippet[data-kind="source"]{grid-column:span 2}
```

Les types `terminology` et `context` occupent une colonne, `source` occupe les deux. Pour que **la dernière annotation du DOM** (celle qui sert d'ancre) soit tout en haut du viewport, on envoie six annotations dans cet ordre :

1. `terminology`
2. `source`
3. `source`
4. `source`
5. `source`
6. `context`

Avec `grid-auto-flow: row dense`, la sixième annotation (`context`, 1 colonne) est replacée dans le trou de la première rangée, colonne 2 : elle se retrouve en haut à droite. Son épingle est vers `y = 121`, donc la position préférée « above » de la barre d'actions (hauteur 166 px) déborderait en haut.

En revanche, sur le premier essai, le fallback utilisé était seulement `flip-block` (barre placée en dessous de l'ancre) : la barre faisait 224 px et tenait encore à droite dans le viewport de 1000 px (Playwright lance Chromium avec `--hide-scrollbars`, donc largeur utile 1000 px et pas 985 px). Or la container query demande précisément **`flip-block flip-inline`** (les deux flips). Il fallait donc aussi provoquer un débordement horizontal.

### 2. L'astuce RTL pour déplacer l'épingle à droite

Dans `staff_case.html`, chaque titre d'annotation est rendu avec `dir="auto"` :

```html
<header class="reference-heading" dir="auto">
  <span class="context-pin"></span>
  <span class="reference-title">{{ mark.heading }}</span>
</header>
```

Si le titre de la dernière annotation est en **arabe**, `dir="auto"` passe le header en RTL ; l'épingle (premier élément flex) se retrouve alors collée au bord **droit** de la carte, vers `x ≈ 915`. La barre d'actions placée à droite de l'ancre déborderait (`929 + 224 > 1000`), et le fallback composite `flip-block flip-inline` devient le seul valide. La `@container anchored(fallback: flip-block flip-inline)` s'active, `.action-row` passe en `row-reverse`, et Tab depuis `#review-message` atteint « Send reply ».

Vérification locale dans Chromium/Playwright (version 143.0.7499.4 du Dockerfile) : la barre est en `row-reverse`, le focus après Tab a `value="publish"`, et l'Enter du bot publie le brouillon staff côté client.

### 3. Exploiter le service distant

Le script `challenges/web/margin-call/solve.py` :

1. crée un compte client aléatoire ;
2. crée un dossier avec les 6 annotations ci-dessus, dont la dernière avec le titre arabe `نص عربي` ;
3. soumet le dossier à la file de revue ;
4. attend que le bot le traite et poll la page client `/cases/<id>` à la recherche de `shellmates{...}`.

```bash
cd challenges/web/margin-call
python3 solve.py
```

Sortie réelle (condensée) :

```text
[*] Compte client : k_509730924b
[*] Cas créé : #11
[*] 6 annotations ajoutées (grille dense, dernière en haut à droite)
[*] Cas soumis à la file de revue ; attente du bot...
[+] Flag récupéré : shellmates{th3_m4rg1n_m4d3_th3_c4ll}
```

Le message publié par le bot est le brouillon staff complet :

```text
Reviewer checklist for localization QA.

Case 11: Localization review
Internal reference: shellmates{th3_m4rg1n_m4d3_th3_c4ll}

Please confirm terminology and context before replying to the client.
```

## Résolution / flag

```text
shellmates{th3_m4rg1n_m4d3_th3_c4ll}
```

## Pourquoi ça marche / leçons débutant

- **Interface staff = surface d'attaque** : le flag est dans un champ pré-rempli et le bot interagit avec l'UI comme un humain. Contrôler le layout d'une page que le bot va lire (via des données utilisateur rendues dans des cartes) suffit à changer l'action déclenchée.
- **Ordre visuel ≠ ordre DOM** : `reading-flow: flex-visual` fait que Tab suit l'ordre visuel d'un flex. Avec `flex-direction: row-reverse`, le premier bouton focusable devient le dernier du DOM.
- **CSS anchor positioning et fallbacks** : une `@container anchored(fallback: ...)` permet de styler différemment selon le placement choisi par le navigateur. Il faut connaître la géométrie réelle (viewport, largeur de la barre, position de l'ancre) pour déclencher le bon fallback.
- **Détails d'environnement** : Playwright headless masque les barres de défilement (`--hide-scrollbars`), ce qui change la largeur disponible et donc les fallbacks. Un test dans un navigateur « classique » avec scrollbar de 15 px peut donner un résultat différent ! C'est ce qui a fait échouer la première tentative (fallback `flip-block` seul au lieu du fallback composite).
- **`dir="auto"` et bidi** : un champ multilingue peut changer l'ordre visuel d'un flex en RTL. Ici c'est le levier qui déplace l'épingle et force le fallback horizontal.
- **Côté défense** : ne pas laisser un bot privilégié interpréter un DOM dont l'ordre/position dépend de données client ; verrouiller l'ordre de tabulation, désactiver `reading-flow`, ou utiliser un formulaire avec une action unique et un contrôle serveur du mode.
