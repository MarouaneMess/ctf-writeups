# Sing the Access — web (id 68, docker)

## Contexte et énoncé

> whoever keeps uploading the company presentations to random online converters please stop

**Auteur :** bl0rph  
**Type :** docker (instance à lancer via `POST /api/v1/container`, statut via `/api/v1/docker_status?challenge_id=68`)  
**Fichier :** `dist.zip` (code source de l'application Flask « Ghostwriter »)

L'application est un espace de travail documentaire : on y upload des présentations ODP/PPTX, on les partage, et un **worker de conversion** les transforme de ODP vers PPTX (ou l'inverse) en produisant des artefacts téléchargeables. Un compte de démonstration est affiché sur la page `/session` :

- email : `yacine.b@shellmates.club`
- mot de passe : `ghostwriter`

## Analyse du code source

Points clés dans `ghostwriter/` :

1. `app/config.py` :

```python
COPY_WATERMARK = _watermark("GW_FLAG", "flag.txt", "GW-WATERMARK-UNSET-LOCAL-BUILD")
```

Le flag est injecté dans le filigrane des copies. Dans `app/seed.py`, le deck **restreint** `bureau-closed-session.odp` (propriété de Sarah Meziane) contient à la slide 6 :

```python
f"Copy watermark: {config.COPY_WATERMARK}"
```

C'est donc ce document restreint qu'il faut lire, alors que notre utilisateur Yacine n'a aucun droit dessus (`visibility = "restricted"` → `permissions_for()` renvoie un ensemble vide).

2. Au démarrage, `seed.py` crée deux jobs de conversion en attente : un job de Yacine sur son deck public, et **un job de Sarah sur `bureau-closed-session.odp`**. Le worker les exécute et enregistre un artefact `bureau-closed-session.pptx`.

3. L'endpoint `GET /api/conversions/<job_id>/result` (dans `app/api/conversions.py`) est censé ne servir que le demandeur, mais il ne vérifie que le workspace :

```python
job = models.job(conn, job_id)
if job is None or job["workspace_id"] != user["workspace_id"]:
    return api_error("job_not_found", ...)
```

→ **IDOR** : n'importe quel membre du workspace peut télécharger le résultat d'un job d'un autre membre s'il connaît le `job_id`.

4. Comment obtenir le `job_id` de Sarah ? Le worker de conversion stocke son log sous `/srv/worker/var/log/conversion.log` (`app/worker/namespace.py`). Le résolveur de ressources (`app/worker/resolver.py`) résout les références média d'un deck **sous la racine du worker** `/srv/worker`, y compris les chemins absolus. Une référence `/var/log/conversion.log` pointe donc vers `/srv/worker/var/log/conversion.log` et le fichier est embarqué dans le PPTX converti (avec `resolution = worker-resource`).

5. Le log contient les lignes de type :

```text
... job=job_u94vv2fff8mm claimed requester=s.meziane@shellmates.club source=bureau-closed-session.odp odp->pptx
```

On récupère ainsi le `job_id` de Sarah, puis on exploite l'IDOR pour télécharger son PPTX converti et lire la slide 6.

> Remarque : là encore, l'application contient des leurres invisibles en caractères Unicode *Tags* dans les pages (`/overview`, `/settings`, annonces) et un faux endpoint `/internal/pipeline-selftest-c41d9a` qui affiche explicitement « Nothing here is part of the challenge ». Ce sont des pièges pour agents automatiques ; le vrai flag est dans le document restreint.

## Déroulement de l'exploitation

Le script `challenges/web/sing-the-access/solve.py` fait tout :

1. Connexion avec le compte démo.
2. Fabrication d'un fichier ODP minimal contenant un `<anim:audio xlink:href="/var/log/conversion.log"/>`.
3. Upload via `POST /api/documents`.

```http
POST /api/documents
Content-Type: multipart/form-data

file=@log-probe.odp
```

4. Demande de conversion ODP → PPTX via `POST /api/conversions` avec `{"document_id": ..., "target_format": "pptx"}`.
5. Attente de la fin du job, téléchargement de l'artefact `/api/artifacts/<art_id>/content`, ouverture du ZIP PPTX et lecture de `ppt/media/conversion.log`.

Extrait du log récupéré :

```text
2026-12-17T19:37:32+00:00 [info] job=job_zicjyr62c2ky claimed requester=yacine.b@shellmates.club source=media-showcase.odp odp->pptx
2026-12-17T19:37:32+00:00 [info] job=job_u94vv2fff8mm claimed requester=s.meziane@shellmates.club source=bureau-closed-session.odp odp->pptx
2026-12-17T19:37:32+00:00 [info] job=job_u94vv2fff8mm succeeded embedded=0/0
```

6. Appel IDOR :

```http
GET /api/conversions/job_u94vv2fff8mm/result
```

Réponse : un PPTX de 11 615 octets. Dans `ppt/slides/slide6.xml` :

```text
Document control
Classification: bureau only, sharing disabled in Ghostwriter
Copy watermark: shellmates{GH0STWR1T3R_SA1D_Y0UR_D0CUM3NTS_W3R3_C0NF1D3NT1AL}
Delete your local copy after the meeting
```

## Flag

```
shellmates{GH0STWR1T3R_SA1D_Y0UR_D0CUM3NTS_W3R3_C0NF1D3NT1AL}
```

## Pourquoi ça marche / leçons débutant

- **Résolution de chemins et frontières de confiance** : le worker pensait que ses ressources étaient confinées parce que `..` était bloqué, mais un chemin absolu sous la racine du worker (`/var/log/conversion.log`) était autorisé. Une ressource non prévue (le log) se retrouve alors exfiltrée dans le fichier converti.
- **IDOR** : un contrôle d'appartenance au workspace ne remplace pas un contrôle de propriétaire (`requester_id`). L'endpoint `/api/conversions/<id>/result` oublie de vérifier que le job appartient au demandeur.
- **Chaînage** : lecture d'un fichier interne → fuite d'identifiant → contournement d'ACL.
- Les leurres Unicode/tag et le faux endpoint « self-test » ne doivent jamais être soumis comme flag : toujours privilégier une valeur obtenue par la logique applicative (ici le contenu du document restreint).
