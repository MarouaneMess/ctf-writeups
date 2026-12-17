# LibraryVault — web (id 111, docker)

## Contexte et énoncé

> The Head Librarian swears the vault is airtight

**Auteur :** Sh3rl0ck  
**Type :** docker  
**Fichier :** `LibraryVault.zip` (code source Flask complet)

### Énoncé / objectif

LibraryVault est une petite application Flask de catalogue de livres avec un compte `admin`. Le flag est lu par la route `/admin` :

```python
with open(current_app.config["FLAG_PATH"]) as f:
    flag = f.read().strip()
```

Seul l'utilisateur dont la session Flask vaut `username == "admin"` peut accéder à `/admin`.

## Analyse du code

- Au démarrage, `setup_db.py` crée un utilisateur `admin` avec un mot de passe aléatoire de la forme `EMP-#########` (9 chiffres), stocké en **MD5** :

```python
("admin", hashlib.md5(f"EMP-{secrets.randbelow(10**9):09d}".encode()).hexdigest())
```

- `/login` limite les tentatives à une toutes les 5 secondes par IP : impossible de brute-forcer en ligne.
- `/api/register` permet de créer des comptes avec un mot de passe valide (≥8 car., une majuscule, un chiffre). Il n'y a pas de limitation de nombre de comptes.

Le point intéressant est l'API `/api/catalog` :

```python
@api_bp.route("/catalog")
def catalog():
    table = request.args.get("table", "books")
    sort  = request.args.get("sort",  "year")
    if not _IDENT.match(table) or not _IDENT.match(sort):
        return jsonify({"error": "invalid parameters"}), 400
    ...
    if sort not in table_columns(conn, table):
        return jsonify({"error": "invalid sort"}), 400
    ...
    result = catalog_query(conn, table, sort, ...)
```

`catalog_query` construit alors :

```python
rows = conn.execute(
    f"SELECT * FROM {table} {clause} ORDER BY {sort} ASC", params
).fetchall()
cfg = conn.execute("SELECT exposecols FROM apimeta WHERE tablename=?", (table,)).fetchone()
if cfg:
    expose = set(cfg["exposecols"].split(","))
    return [{k: v for k, v in dict(r).items() if k in expose} for r in rows]
```

Pour `table=users`, `apimeta` indique `exposecols = "id,username"` : `passwordhash` n'est **jamais renvoyé**. MAIS `sort` peut être n'importe quelle colonne existante, y compris `passwordhash` :

```bash
curl -k 'https://<instance>/api/catalog?table=users&sort=passwordhash'
```

répond :

```json
[{"id":1,"username":"admin"},{"id":2,"username":"..."}, ...]
```

L'ordre des utilisateurs renvoyés est donc trié par `passwordhash` croissant, alors que les hash sont masqués. C'est un **oracle d'ordre** : en créant des utilisateurs dont on connaît le mot de passe (donc le MD5), on peut comparer le hash de `admin` aux nôtres et réduire son intervalle.

## Stratégie d'extraction

On note `N = 10^9` l'espace des mots de passe `EMP-000000000` … `EMP-999999999`.

On maintient un intervalle ouvert `(lo, hi)` en espace de hash MD5 (128 bits, comparaison lexicographique hexadécimale = comparaison numérique des 128 bits) contenant le hash `T` de l'admin.

À chaque tour :

1. On cherche un mot de passe « sonde » valide (on utilise `A1` + 12 chiffres, soit `A1xxxxxxxxxxxx`) dont le MD5 `H` tombe strictement dans `(lo, hi)`. On le trouve par force brute C multi-thread (`probe_find`).
2. On enregistre un utilisateur avec ce mot de passe sonde via `POST /api/register`.
3. On interroge `/api/catalog?table=users&sort=passwordhash` : si `admin` apparaît **avant** la sonde, alors `T < H` (on remplace `hi = H`) ; sinon `T > H` (on remplace `lo = H`).
4. On s'arrête quand l'intervalle contient en moyenne ~24 candidats de l'espace `EMP-#########`.

On lance alors une recherche exhaustive des `10^9` mots de passe `EMP-#########` (`scan_target`, 4 threads, MD5 d'un bloc optimisé) pour collecter tous les candidats dont le MD5 est dans `(lo, hi)`. Lors de notre run, il y avait 19 candidats.

Dernière étape : on enregistre chacun de ces 19 mots de passe comme utilisateur (avec un nom distinct). SQLite trie les égalités par `rowid` croissant ; comme `admin` a `id=1`, il apparaît **avant** tout autre utilisateur ayant le même hash. Dans la liste triée filtrée sur `admin` + les 19 candidats, le nombre de candidats placés avant `admin` est exactement l'indice du vrai hash dans la liste triée par hash :

```text
[*] filtered order: ['cd...0', 'cd...1', ..., admin at index 15, ...]
[+] admin password = EMP-472847481
[+] logged in as admin -> /admin
[+] FLAG: shellmates{s0rt3d_by_h4sh_l34ks_th3_h34d_l1br4r14n}
```

Logs détaillés : `challenges/web/libraryvault/solve.py` (orchestrateur Python), `md5fast.h`, `probe_find.c`, `scan_target.c` (outils C).

## Flag

```
shellmates{s0rt3d_by_h4sh_l34ks_th3_h34d_l1br4r14n}
```

Vérifié en se connectant réellement en `admin` puis en lisant `/admin` (HTTP 200, 16 975 octets).

## Pourquoi ça marche / leçons débutant

- **Un champ caché mais utilisable dans un `ORDER BY` fuit de l'information.** L'API ne renvoie jamais `passwordhash`, mais permet de trier par cette colonne : c'est un canal auxiliaire d'ordre.
- Même un secret aléatoire de 30 bits (`EMP-#########`) peut être retrouvé par comparaisons successives si on peut choisir des valeurs de référence : ici on génère les sondes, on compare, puis on fait une seule passe exhaustive de `10^9` MD5 (≈ 1 minute avec un C optimisé multi-thread) pour trouver les candidats restants.
- Attention au `LIKE`/wildcards et aux égalités : le tri SQLite départage les égalités par `rowid`, ce qui permet de distinguer le bon candidat.
- **Ne jamais exposer un tri sur une colonne sensible** : valider que `sort` appartient à une liste blanche *publique* (par ex. `id,title,author,year`) et pas à toutes les colonnes de la table.
