# Space Miner — Reverse (500 pts)

- **ID** : 64
- **Catégorie** : Reverse
- **Auteur** : H4ds
- **Fichier fourni** : `dist.zip` (contient `spaceminer`, ELF x86-64, et `LICENSE`)
- **Service** : `reverse-spaceminer.challenges.bsides.shellmates.club:11500`
- **Flag** : `shellmates{m1n3_1000_1s_just_4_sugg3st10n}`

---

## 1. Contexte et énoncé

> *Deep-space mining shift*

Le zip contient un binaire Linux 64 bits `spaceminer` (sans symboles) et une licence MIT indiquant qu'il s'agit du jeu open-source *Space Miner* de James William Fletcher. Le binaire utilise GLFW/OpenGL : c'est un petit jeu où l'on pilote un vaisseau, on mine des astéroïdes, et où il faut atteindre 1000 points pour gagner.

Deux approches sont possibles :

1. jouer réellement au jeu (compliqué en environnement sans écran, et long) ;
2. comprendre comment le jeu valide la victoire et récupère le flag.

C'est évidemment la deuxième qui est la plus intéressante — et la plus rapide.

---

## 2. Premières chaînes utiles

```bash
unzip dist.zip
file spaceminer
strings -a -n 5 spaceminer | grep -iE 'shellmates|flag|score|mine|mission|server|http|token'
```

On trouve notamment :

```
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

Un serveur HTTP est donc utilisé pour le score et le flag :
- endpoint `/token` (GET) ;
- endpoint `/score` (POST, corps `score=%u`, en-tête `Authorization: Bearer <token>`) ;
- variable d'environnement `SPACEMINER_SERVER` pour surcharger l'URL par défaut.

---

## 3. Reverse du code de validation

Le binaire étant strippé, on repère les adresses des chaînes dans `.rodata` (`objdump -s -j .rodata` / `strings -t x`), puis on cherche leurs références dans le désassemblage.

### 3.1 `GET /token` et récupération du token

Vers `0xfc70`, on voit une fonction qui :

1. appelle une fonction HTTP avec la méthode `GET`, le chemin `/token`, aucun corps et aucun token ;
2. vérifie que le code de statut HTTP vaut `200` (`cmp eax, 0xc8`) ;
3. extrait le champ JSON `"token"` de la réponse (fonction `0xf4e0`).

En gros :

```
GET /token   ->   {"token": "<chaîne hexadécimale>"}
```

### 3.2 Envoi du score

Une autre fonction (vers `0xfcf0`) fait :

```c
snprintf(body, sizeof(body), "score=%u", score);
http_request("POST", "/score", token, body, response, sizeof(response));
if (status == 200) {
    extract_json_string(response, "flag", flag_buffer, flag_size);
}
```

Avec le format remarqué dans `.rodata` :

```
POST /score HTTP/1.1
Host: ...
Authorization: Bearer <token>
Content-Type: application/x-www-form-urlencoded
Content-Length: ...
...
score=1000
```

La réponse attendue au format JSON contient un champ `flag`.

### 3.3 La condition de victoire dans le jeu

La fonction vers `0xf410` contient le test suivant :

```asm
cmp    r12d, 0x3e7      ; 0x3e7 = 999
jbe    ...              ; si score <= 999, on ne fait rien
```

Autrement dit, le client n'envoie le rapport de score que si **score > 999**, donc à partir de 1000. Le reste du code (timer, état de partie, etc.) n'a aucun rapport avec la valeur envoyée : le serveur reçoit simplement le score et le token.

Le binaire affiche `MISSION COMPLETE` quand le score atteint 1000. Mais rien n'empêche de parler directement au serveur avec le même protocole…

---

## 4. Interaction avec le serveur

On commence par demander un token :

```bash
curl -s http://reverse-spaceminer.challenges.bsides.shellmates.club:11500/token
```

Réponse :

```json
{"token": "eecfaa85eda28b3b063b5a81d2712ff9000000006b268f9898c3f14a5c6c80acc27ed4562d716e9b4c218728cfeaa492328ac0c076d8523"}
```

Puis on imite exactement la requête du binaire avec `score=1000` (la valeur minimale acceptée par le client) :

```bash
TOKEN=$(curl -s http://...:11500/token | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -s -i -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data 'score=1000' \
  http://reverse-spaceminer.challenges.bsides.shellmates.club:11500/score
```

Réponse :

```http
HTTP/1.1 200 OK
Server: SpaceMinerMission/1.0 Python/3.12.16
Content-Type: application/json
Content-Length: 54

{"flag": "shellmates{m1n3_1000_1s_just_4_sugg3st10n}"}
```

Le flag est donc :

```
shellmates{m1n3_1000_1s_just_4_sugg3st10n}
```

Le jeu de mots du flag (« miner 1000 n'est qu'une suggestion ») confirme l'analyse : le seuil de 1000 est une convention côté client, le serveur accepte directement le score rapporté.

---

## 5. Script solveur

Le script `solve.py` dans `challenges/Reverse/space-miner/` automatise tout :

1. `GET /token` ;
2. `POST /score` avec `Authorization: Bearer <token>` et `score=1000` ;
3. lecture du JSON et affichage du flag.

```bash
cd challenges/Reverse/space-miner
python3 solve.py
```

Sortie :

```
[*] token obtenu : 05d654176233c4aed418c07e12d18fd5000000006b269026532ac3576707473b03e6b76d9dbc363beecd2d3b7b98c39c093863d25fcaa559
[*] réponse /score : {"flag": "shellmates{m1n3_1000_1s_just_4_sugg3st10n}"}
[+] FLAG : shellmates{m1n3_1000_1s_just_4_sugg3st10n}
```

Le serveur peut être changé via la variable d'environnement `SPACEMINER_SERVER` (comme dans le binaire d'origine).

---

## 6. Leçons / erreurs de débutant

- **Ne pas se laisser impressionner par un gros binaire de jeu** : ici, la logique utile tient dans deux petites fonctions réseau (`0xfc70` et `0xfcf0`) et une comparaison `score > 999`. Les chaînes du type `Authorization: Bearer`, `/token`, `/score` sont de gros indices.
- **Penser à `strings -t x` puis chercher les xrefs** dans le désassemblage : c'est la méthode la plus rapide sur un binaire strippé.
- **Reproduire exactement la requête du client** : méthode HTTP, en-têtes, encodage `application/x-www-form-urlencoded`, extraction du token JSON.
- **Piège classique** : lancer le binaire dans un environnement sans affichage et croire qu'il « ne marche pas » (GLFW a besoin d'un serveur X/Wayland). Le reverse statique + requêtes HTTP contourne complètement le problème.
- **Vérification** : la réponse JSON du serveur contient directement le flag, et la valeur `1000` correspond pile au test `score > 999` (`cmp r12d, 0x3e7; jbe`) du binaire.

Fichiers produits dans `challenges/Reverse/space-miner/` :

- `solve.py` : solveur HTTP commenté ;
- `terminal_capture.txt` : trace de son exécution.
