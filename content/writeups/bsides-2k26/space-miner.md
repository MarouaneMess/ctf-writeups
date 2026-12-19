# Space Miner — Reverse (500 pts)

- **ID** : 64
- **Catégorie** : Reverse
- **Auteur** : H4ds
- **Fichier fourni** : `dist.zip` (contient `spaceminer`, ELF x86-64, et `LICENSE`)
- **Service** : `reverse-spaceminer.challenges.bsides.shellmates.club:11500`

> *Deep-space mining shift*

Le zip contient un binaire Linux 64 bits `spaceminer` (sans symboles) et une licence MIT indiquant qu'il s'agit du jeu open-source *Space Miner* de James William Fletcher. Le binaire utilise GLFW/OpenGL : c'est un petit jeu où l'on pilote un vaisseau, on mine des astéroïdes, et où il faut atteindre 1000 points pour gagner.

Deux approches sont possibles : jouer réellement au jeu, ce qui est compliqué en environnement sans écran et long, ou comprendre comment le jeu valide la victoire et récupère le flag. C'est évidemment la deuxième qui est la plus intéressante — et la plus rapide.

## Les chaînes qui parlent avant le jeu

On commence par déballer l'archive et passer le binaire au crible :

```bash
unzip dist.zip
file spaceminer
strings -a -n 5 spaceminer | grep -iE 'shellmates|flag|score|mine|mission|server|http|token'
```

On trouve notamment :

```text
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

- endpoint `/token` en GET ;
- endpoint `/score` en POST, corps `score=%u`, en-tête `Authorization: Bearer <token>` ;
- variable d'environnement `SPACEMINER_SERVER` pour surcharger l'URL par défaut.

Ces quelques chaînes donnent déjà presque tout le protocole. Reste à confirmer comment le client les utilise et surtout quelle valeur de score il envoie.

## Ce que le client envoie vraiment

Le binaire étant strippé, on repère les adresses des chaînes dans `.rodata` avec `objdump -s -j .rodata` ou `strings -t x`, puis on cherche leurs références dans le désassemblage.

### Récupérer un token

Vers `0xfc70`, on voit une fonction qui :

1. appelle une fonction HTTP avec la méthode `GET`, le chemin `/token`, aucun corps et aucun token ;
2. vérifie que le code de statut HTTP vaut `200` (`cmp eax, 0xc8`) ;
3. extrait le champ JSON `"token"` de la réponse (fonction `0xf4e0`).

En résumé :

```text
GET /token   ->   {"token": "<chaîne hexadécimale>"}
```

### Envoyer le score

Une autre fonction, vers `0xfcf0`, fait :

```c
snprintf(body, sizeof(body), "score=%u", score);
http_request("POST", "/score", token, body, response, sizeof(response));
if (status == 200) {
    extract_json_string(response, "flag", flag_buffer, flag_size);
}
```

Le format de la requête se lit directement dans `.rodata` :

```text
POST /score HTTP/1.1
Host: ...
Authorization: Bearer <token>
Content-Type: application/x-www-form-urlencoded
Content-Length: ...
...
score=1000
```

La réponse attendue est un JSON contenant un champ `flag`.

### La condition de victoire

La fonction vers `0xf410` contient le test suivant :

```asm
cmp    r12d, 0x3e7      ; 0x3e7 = 999
jbe    ...              ; si score <= 999, on ne fait rien
```

Autrement dit, le client n'envoie le rapport de score que si **score > 999**, donc à partir de 1000. Le reste du code (timer, état de partie, etc.) n'a aucun rapport avec la valeur envoyée : le serveur reçoit simplement le score et le token.

Le binaire affiche `MISSION COMPLETE` quand le score atteint 1000. Mais rien n'empêche de parler directement au serveur avec le même protocole, puisque la valeur du score est envoyée telle quelle dans un formulaire et que le serveur ne fait aucune vérification côté jeu.

## Parler au serveur sans jouer

On commence par demander un token :

```bash
curl -s http://reverse-spaceminer.challenges.bsides.shellmates.club:11500/token
```

Réponse :

```json
{"token": "eecfaa85eda28b3b063b5a81d2712ff9000000006b268f9898c3f14a5c6c80acc27ed4562d716e9b4c218728cfeaa492328ac0c076d8523"}
```

Puis on imite exactement la requête du binaire avec `score=1000`, la valeur minimale acceptée par le client :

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

Le flag sort directement dans le JSON, et le jeu de mots (« miner 1000 n'est qu'une suggestion ») confirme l'analyse : le seuil de 1000 est une convention côté client, tandis que le serveur accepte le score rapporté sans broncher.

## Le script de résolution

Le script `solve.py` dans `challenges/Reverse/space-miner/` automatise les deux requêtes : `GET /token`, puis `POST /score` avec `Authorization: Bearer <token>` et `score=1000`, et enfin lecture du JSON et affichage du flag. Le serveur peut être changé via la variable d'environnement `SPACEMINER_SERVER`, comme dans le binaire d'origine.

```bash
cd challenges/Reverse/space-miner
python3 solve.py
```

Sortie observée (également conservée dans `terminal_capture.txt` à côté du script) :

```text
[*] token obtenu : 05d654176233c4aed418c07e12d18fd5000000006b269026532ac3576707473b03e6b76d9dbc363beecd2d3b7b98c39c093863d25fcaa559
[*] réponse /score : {"flag": "shellmates{m1n3_1000_1s_just_4_sugg3st10n}"}
[+] FLAG : shellmates{m1n3_1000_1s_just_4_sugg3st10n}
```

Le code complet :

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solveur du challenge Reverse/space-miner (id 64).

Le binaire est un jeu GLFW « Space Miner ». Dans son code réseau :
  - GET /token          -> renvoie {"token": "..."}
  - POST /score         -> en-tête Authorization: Bearer <token>,
                            corps application/x-www-form-urlencoded: score=1000
Le binaire considère la mission réussie si score > 999 (cmp r12d, 0x3e7 / jbe)
et affiche le champ JSON "flag" de la réponse.

Le serveur ne vérifie pas que le score vient réellement d'une partie : on
reproduit donc la requête HTTP du client avec score=1000.
"""
import json
import os
import urllib.parse
import urllib.request

DEFAULT_SERVER = "http://reverse-spaceminer.challenges.bsides.shellmates.club:11500"
SERVER = os.environ.get("SPACEMINER_SERVER", DEFAULT_SERVER).rstrip("/")


def main() -> None:
    # 1) Demande d'un token (GET /token)
    with urllib.request.urlopen(f"{SERVER}/token", timeout=10) as r:
        token_body = r.read()
    token = json.loads(token_body)["token"]
    print(f"[*] token obtenu : {token}")

    # 2) Rapport de score (POST /score, formule du binaire : score=%u)
    body = urllib.parse.urlencode({"score": 1000}).encode()
    req = urllib.request.Request(
        f"{SERVER}/score",
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "User-Agent": "SpaceMiner",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        resp_body = r.read().decode(errors="replace")
    print(f"[*] réponse /score : {resp_body}")
    data = json.loads(resp_body)
    print(f"[+] FLAG : {data['flag']}")


if __name__ == "__main__":
    main()
```

## Le flag

```text
shellmates{m1n3_1000_1s_just_4_sugg3st10n}
```
