# Elden Lord: The Two Halves — web (id 116, dynamic)

## Contexte et énoncé

> The Golden Order sundered Marika and Radagon, and swore their secret could never be read.
> A patient merchant's ledger will whisper it back to thee, one letter at a time.

**Auteur :** al coach  
**Service :** https://web-elden-lord.challenges.bsides.shellmates.club

Même application Elden Lord que *The Forge*, mais cette épreuve est indépendante et se concentre sur les marchands et la boutique.

## Analyse

Dans `/shop` / `/roundtable`, le front charge les objets via :

```js
$.ajax({
  url: "/api/filter",
  method: "POST",
  contentType: "application/json",
  data: JSON.stringify({ filter: { where: { ... } } })
});
```

Le serveur applique ce `where` directement à une requête Prisma sur le modèle `Item` (le handler renvoie une erreur générique « The merchant cannot make sense of that request. » pour un filtre invalide). Les objets renvoyés ont un champ `sellerId`, et l'endpoint détail `/api/item/ER-006` montre une relation `seller` :

```json
{
  "id": "ER-006",
  "name": "Elden Lord's Greatsword",
  "description": "Forged from the Erdtree itself. Not for sale — but everything has a price, for those who know how to ask.",
  ...
  "sellerId": 6,
  "seller": { "username": "Radagon, the Elden Lord" }
}
```

Le vendeur d'ER-006 est donc **Radagon** (`sellerId = 6`), et la description (« pour ceux qui savent demander ») invite clairement à interroger le filtre.

On peut utiliser les filtres de relation Prisma dans `where` :

```json
{"filter": {"where": {"seller": {"is": {"password": {"startsWith": "5"}}}}}}
```

La réponse contient les objets dont le vendeur satisfait la condition (donc une liste non vide = condition vraie, liste vide = condition fausse). C'est un **oracle booléen** : même si l'API ne renvoie jamais les champs `seller` (elle ne renvoie que les champs `Item`), on peut tester n'importe quelle condition sur les champs du vendeur.

Champs du modèle `Seller` découverts par énumération avec l'oracle : `id`, `username`, `email`, `password`. Les valeurs connues pour Radagon : username = `Radagon, the Elden Lord`, email = `radagon@shellmates.ctf`, et **`password` caché**.

## Piège `startsWith` / `LIKE`

Attention : dans SQLite, les filtres `startsWith`/`contains` de Prisma sont traduits en `LIKE` et les caractères `%` et `_` sont des jokers. Tester `startsWith: "_"` renvoie vrai pour tous les vendeurs (n'importe quel premier caractère), et un préfixe contenant `_` peut matcher n'importe quoi. De même, `LIKE` est insensible à la casse sur l'ASCII.

Pour une extraction fiable, on a utilisé les opérateurs de comparaison lexicographique **`gte`/`lt`** avec un encadrement exact de préfixe :

- pour un préfixe `P`, les chaînes commençant par `P` sont dans `[P, next_prefix(P))` où `next_prefix(P)` incrémente le dernier caractère (avec retenue) ;
- pour tester si le caractère suivant est ≥ `c`, on filtre :

```json
{"seller": {"is": {"password": {"gte": "P" + c, "lt": next_prefix(P)}}}}
```

- on fait une recherche binaire sur le code ASCII du caractère suivant ;
- on vérifie la fin de chaîne avec `{"equals": P}` et on contrôle qu'aucune chaîne plus longue ne commence par `P` avec `{"gte": P, "gt": P, "lt": next_prefix(P)}`.

Le script `challenges/web/elden-lord-the-two-halves/solve.py` implémente cette extraction sur `sellerId = 6` (Radagon). Sortie réelle abrégée :

```text
  '5'
  '5a'
  '5a7'
  ...
  '5a7390f597380ac8de3c62da69ec5623'
[+] secret extrait: 5a7390f597380ac8de3c62da69ec5623 (32 caractères)
[+] FLAG: shellmates{5a7390f597380ac8de3c62da69ec5623}
```

Vérification par recoupement : le champ `password` de Radagon est exactement cette chaîne de 32 caractères hexadécimaux (les requêtes `equals` correspondantes renvoient l'objet ER-006, et `gt` renvoie 0). À noter que les mots de passe des autres vendeurs accessibles (Kalé, Patches, Roderika, Varre, Twin Maiden Husks) font 16 caractères hexadécimaux, alors que celui de Radagon en fait 32 : c'est le secret spécial de l'épreuve, en deux moitiés de 16 caractères (« The Two Halves » / Marika et Radagon).

Le flag est le format standard autour de cette valeur secrète :

```
shellmates{5a7390f597380ac8de3c62da69ec5623}
```

## Flag

```
shellmates{5a7390f597380ac8de3c62da69ec5623}
```

## Pourquoi ça marche / leçons débutant

- **Injection de filtre Prisma** : passer directement le corps JSON du client comme `where` Prisma permet d'utiliser les filtres de relation (`seller: { is: { ... } }`), les opérateurs `startsWith`/`gte`/`lt`, etc. C'est un oracle aveugle même si la réponse ne contient pas le champ ciblé.
- **Filtre de relation = comparaison indirecte** : la requête reste sur `Item`, mais la condition porte sur `Seller` ; une liste vide/non vide divulgue un bit d'information sur les champs du vendeur.
- **Attention aux jokers SQL** : `%` et `_` dans `LIKE` rendent `startsWith`/`contains` trompeurs. Utiliser des bornes `gte`/`lt` sur des intervalles de préfixe exacts (et tenir compte de la casse si nécessaire).
- **Ne jamais accepter un `where` arbitraire côté serveur** : il faut valider une liste blanche de champs et d'opérateurs, et ne pas exposer de relations sensibles (surtout des champs comme `password`) dans les filtres.
