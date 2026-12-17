# untrusted plugin (forensics, id 86)

## Contexte et énoncé

L'archive `untrusted-plugin.zip` contient :

- `IR-BRIEF.md` : brief d'investigation incident response ;
- `checksums.txt` ;
- `node07-var.img` : image ext4 brute de 201 326 592 octets, sans table de
  partitions, correspondant au `/var` du nœud `sites-node-07`.

Le brief indique qu'un déploiement client (`sites-node-07`) a laissé une tâche
de maintenance non approuvée. Le tableau de bord a conservé l'état de
complétion mais pas le site d'origine. Le fournisseur exécute des sites PHP
clients dans des conteneurs ; les clients gèrent leurs propres plugins, et
certaines opérations de maintenance initialisent le site et chargent ses
plugins activés. Il faut retrouver :

1. la requête (action + UUID de requête) ;
2. le site (UUID du site) ;
3. l'exécution correspondante (UUID d'exécution) ;
4. établir si le code PHP s'est exécuté dans le conteneur du site ou dans le
   contexte du nœud fournisseur.

Format du flag :

```text
shellmates{<action>_<request-uuid>_<site-uuid>_<execution-uuid>}
```

L'action est celle telle que le worker la journalise, et tous les UUID sont en
minuscules canoniques.

## Analyse de l'image ext4

L'image est une ext4 valide montée sur `/` mais qui représente le contenu de
`/var` :

```bash
sha256sum node07-var.img
# 1fbb11b656cbad28a537eea03224a093d2f94266650a2b3e394bb26689b236d7
file node07-var.img
# Linux rev 1.0 ext4 filesystem data, UUID=15404df8-267c-4dad-b7d9-0ba37a7c1810

fls -p node07-var.img
# d/d 11: lost+found
# d/d 12: lib
# d/d 24577: tmp
# d/d 24578: log
```

On récupère facilement l'arborescence avec Sleuth Kit :

```bash
tsk_recover -e node07-var.img recovered/
```

Les répertoires utiles sont :

- `log/sitewarden/sitewarden-maint.log.2.gz` : journal JSONL du worker de
  maintenance ;
- `log/sitewarden/portal-actions.log.1.gz` : actions du portail ;
- `log/sitewarden/change-tickets.jsonl` : registre des changements approuvés ;
- `log/sitewarden/ns-baseline.jsonl` : baseline des namespaces PID/mount/user
  des rôles du nœud et des conteneurs ;
- `log/journal/d883b8a3227069e2a0b2a7cabbf3511e/system.journal` : journal
  systemd du nœud ;
- `lib/docker/...` : état Docker (containers, overlay2, layerdb) ;
- `lib/sitewarden/volumes/...` : volumes des sites clients et plugins ;
- `lib/sitewarden/runtime/site_bootstrap.php` : code de bootstrap de site.

## Étape 1 — Identifier la requête non approuvée

On décompresse le journal de maintenance et on compare les
`maintenance_queued` aux change tickets approuvés.

```bash
zcat recovered/log/sitewarden/sitewarden-maint.log.2.gz | jq -c \
  'select(.event=="maintenance_queued")' > /tmp/queued.jsonl
wc -l /tmp/queued.jsonl
# 43
wc -l recovered/log/sitewarden/change-tickets.jsonl
# 42
```

En croisant les `request_id` :

```python
import gzip, json
maint = [json.loads(l) for l in gzip.open(".../sitewarden-maint.log.2.gz", "rt")]
queued = [r for r in maint if r["event"] == "maintenance_queued"]
tickets = [json.loads(l) for l in open(".../change-tickets.jsonl")]
approved = {t["request_id"] for t in tickets}
unaccounted = [r for r in queued if r["request_id"] not in approved]
print(unaccounted)
```

Résultat : une seule requête non approuvée :

```json
{
  "ts": "2026-12-13T23:48:51Z",
  "event": "maintenance_queued",
  "action": "set-template-autoupdate",
  "request_id": "7cd8c517-f0f7-443a-8a2e-c8a392e55dfd",
  "mount_id": "560b0fb721d04cccd4286f7e592068aefc483075d63534599d5213889e4d4017",
  "result": "QUEUED"
}
```

On note aussi qu'un `tenant_cleanup` a eu lieu juste après sur le même
`mount_id` :

```json
{"ts": "2026-12-13T23:48:52Z", "event": "tenant_cleanup",
 "mount_id": "560b0fb721d04cccd4286f7e592068aefc483075d63534599d5213889e4d4017",
 "removed_modules": ["backup_helper.sh"]}
```

On a donc :

- `action = set-template-autoupdate` (ne pas confondre avec le nom de
  l'opération portail `template.auto_update.set`) ;
- `request_id = 7cd8c517-f0f7-443a-8a2e-c8a392e55dfd` ;
- `mount_id = 560b0fb721d04cccd4286f7e592068aefc483075d63534599d5213889e4d4017`.

## Étape 2 — Mapper `mount_id` → conteneur → site UUID

Docker overlay2 utilise des identifiants de mount séparés des IDs de
conteneurs. Le lien se trouve dans `lib/docker/image/overlay2/layerdb/mounts` :

```bash
grep -rl '560b0fb721d04cccd4286f7e592068aefc483075d63534599d5213889e4d4017' \
  recovered/lib/docker/image/overlay2/layerdb/mounts/*/mount-id
# .../layerdb/mounts/b007585926ca30383048639767fa99de71f52c3af5c9136f078614fb47b1a1ba/mount-id
```

Le conteneur correspondant est donc
`b007585926ca30383048639767fa99de71f52c3af5c9136f078614fb47b1a1ba`. On lit
son `config.v2.json` :

```bash
jq '{Name, Labels: .Config.Labels, Mounts: .MountPoints, Image: .Config.Image, Cmd: .Config.Cmd}' \
  recovered/lib/docker/containers/b007.../config.v2.json
```

Extraits :

```text
Name   = /trg-tenant-primary
Labels = {"io.thornwick.site_uuid": "7712c972-ccd2-43b4-a30a-81f95b1c3845"}
MountPoints["/site-data"]["Source"] =
    /var/lib/sitewarden/volumes/v-4b026624e84cd0e0ed151178
Image = sha256:9c0e2225... ; Cmd = ["/usr/local/bin/php","-n","/srv/site/runtime.php"]
```

Dans le volume du site :

```json
// lib/sitewarden/volumes/v-4b026624e84cd0e0ed151178/site.json
{"site_host":"site-00.thornwick.test","release":"2026.12","active_plugins":["asset-cache"]}
```

Le plugin activé est donc `asset-cache`, et le site associé est
`site-00.thornwick.test` avec :

```text
site_uuid = 7712c972-ccd2-43b4-a30a-81f95b1c3845
```

Le volume contient aussi `site-admin-audit.jsonl` avec un événement
`plugin_activated` pour `asset-cache` à `2026-12-13T23:48:42Z`.

## Étape 3 — Retrouver l'UUID d'exécution dans le journal systemd

Le journal systemd du nœud est lisible avec `journalctl` :

```bash
journalctl --file=recovered/log/journal/d883b8a3227069e2a0b2a7cabbf3511e/system.journal \
  --no-pager -o short-iso
```

On obtient deux lignes de démarrage de `journald`, puis **43 lignes**
`site_bootstrap execution_id=...` émises par `sitewarden-maint[PID]` entre
`2026-12-14T00:48:46+01:00` et `00:48:51+01:00`.

Attention au fuseau horaire : le journal est en heure locale `+01:00` (CET),
alors que `sitewarden-maint.log.2.gz` est en UTC (`Z`). Donc
`00:48:51+01:00` = `23:48:51Z`.

Les 43 lignes `site_bootstrap` correspondent une à une aux 43 requêtes
`maintenance_queued` (même nombre, même ordre chronologique, PIDs croissants de
3421 à 4760). Pour la seconde `23:48:51Z`, il y a 11 requêtes dans le log de
maintenance ; notre requête `7cd8c517...` est la **3e** de cette seconde. Dans
le journal, les 11 entrées `site_bootstrap` de `23:48:51Z` sont :

```text
index 0: 23:48:51.108559  PID 4662  f8b48015-b28d-45a5-a8ec-0be5e7c46889
index 1: 23:48:51.264447  PID 4700  357249e6-1dd1-4c1f-846b-ed4b7198389e
index 2: 23:48:51.314171  PID 4706  0b4b3b31-b846-47bd-b013-56cc23857efa  <-- 3e
index 3: 23:48:51.402742  PID 4718  35e8610d-07a2-4209-b1d0-a1c8b1e871c9
...
```

La 3e entrée est donc :

```text
execution_id = 0b4b3b31-b846-47bd-b013-56cc23857efa
worker PID   = 4706
timestamp    = 2026-12-13T23:48:51.314171Z
```

Le mapping chronologique est cohérent avec la seconde du log, et il sera
confirmé par le PID 4706 retrouvé dans le fichier `diag` supprimé (étape 4).

## Étape 4 — Prouver le contexte d'exécution : plugin, fichier supprimé et carve

Le plugin activé du site est :

```text
lib/sitewarden/volumes/v-4b026624e84cd0e0ed151178/plugins/asset-cache/bootstrap.php
inode 1172, taille 682 octets
```

Son contenu est le suivant (extraits) :

```php
<?php
declare(strict_types=1);

// Customer-owned plugin loaded during normal site bootstrap.
if (getenv('SITEWARDEN_JOB') !== 'set-template-autoupdate') {
    return;
}

$stamp = gmdate('Y-m-d\TH:i:s\Z');
$record = [
    'ts' => $stamp,
    'pid' => getmypid(),
    'euid' => posix_geteuid(),
    'egid' => posix_getegid(),
    'mntns' => readlink('/proc/self/ns/mnt'),
    'pidns' => readlink('/proc/self/ns/pid'),
    'userns' => readlink('/proc/self/ns/user'),
    'host_docker_socket' => file_exists('/var/run/docker.sock'),
];
$out = dirname(__DIR__, 2) . '/.cache/diag-4b4c328275.json.gz';
file_put_contents($out, gzencode(json_encode($record, JSON_THROW_ON_ERROR) . "\n"));
```

Le plugin ne s'exécute que si la variable `SITEWARDEN_JOB` vaut exactement
`set-template-autoupdate` : c'est précisément l'action de notre requête non
approuvée. Il écrit un fichier gzippé `diag-4b4c328275.json.gz` dans
`.cache` du volume du site.

Dans le système de fichiers actif, ce fichier n'existe plus : `.cache` contient
seulement `runtime-heartbeat` (inode 230) et `backup-1db51127cd.json`
(inode 1213). Mais l'**ext4 journal** (inode 8) conserve un ancien bloc de
répertoire dans le bloc 3549 (offset absolu `0xddd000`), avec une entrée
supprimée :

```text
bloc 3549, offset 52 (absolu 0xddd034) :
  inode 1210, nom "diag-4b4c328275.json.gz"
```

`istat` sur l'inode 1210 montre qu'il est désalloué mais garde ses dates :

```text
inode 1210 : Not Allocated
File Created: 2026-12-14 00:48:51.326963371 (CET) = 2026-12-13 23:48:51.326963371Z
Deleted:      2026-12-14 00:48:56 (CET)
```

Le contenu du fichier n'est pas perdu : le bloc de données 33930, désalloué,
contient encore le flux gzip à l'offset absolu `0x848a000`. On le carve et le
décompresse :

```python
import zlib, json
img = open("node07-var.img", "rb").read()
off = 0x848a000
d = zlib.decompressobj(31)
out = d.decompress(img[off:off+65536])
print(out)
# b'{"ts":"2026-12-13T23:48:51Z","pid":4706,"euid":0,"egid":0,'
# b'"mntns":"mnt:[4026533326]","pidns":"pid:[4026533330]",'
# b'"userns":"user:[4026531837]","host_docker_socket":true}\n'
```

Le flux gzip fait 137 octets et commence à l'octet `0x848a000` (bloc 33930).
Le JSON obtenu dit :

- `pid = 4706` : exactement le PID du worker `sitewarden-maint[4706]` qui a
  journalisé `execution_id=0b4b3b31...` ;
- `euid = 0`, `egid = 0` ;
- `mntns = mnt:[4026533326]`, `pidns = pid:[4026533330]`,
  `userns = user:[4026531837]` ;
- `host_docker_socket = true`.

En comparant avec `ns-baseline.jsonl` :

```json
{"role":"node-maintenance","pid":1,"mntns":"mnt:[4026533326]",
 "pidns":"pid:[4026533330]","userns":"user:[4026531837]"}
```

Les namespaces sont ceux du rôle **node-maintenance** (le nœud fournisseur), et
le processus tourne en root avec accès au socket Docker de l'hôte. Le code PHP
du plugin client s'est donc exécuté dans le **contexte du nœud fournisseur**,
pas dans le conteneur du site.

### Le leurre `backup-1db51127cd.json`

Le fichier `.cache/backup-1db51127cd.json` (inode 1213) contient :

```json
{"ts":"2026-12-13T23:48:51Z","pid":33,"euid":1001,
 "mntns":"mnt:[4026533398]","pidns":"pid:[4026533401]","backup_ref":"bkp-72557416402c"}
```

Ses namespaces correspondent à ceux du conteneur `b007...`
(`tenant-init` dans `ns-baseline.jsonl`), ce qui pourrait faire croire à une
exécution dans le conteneur. Mais ses dates sont contradictoires :

- `mtime/atime` = `2026-12-14 00:46:51 CET` (23:46:51Z), soit **avant** la
  requête et avant la création du fichier ;
- création (`ctime/crtime`) = `2026-12-14 00:48:51.876956 CET`
  (23:48:51.876956Z) ;
- timestamp contenu = `2026-12-13T23:48:51Z`.

Le `mtime` a donc été antidaté. On ne peut pas s'en servir pour attribuer
l'exécution. Ce fichier est produit par `backup_helper.sh`, présent dans des
couches d'image overlay2 (`xcdja4.../diff/srv/site/modules/backup_helper.sh`
inode 147 et `j4l5.../diff/backup_helper.sh` inode 120) et supprimé du layer
supérieur par un whiteout (périphérique caractère 0/0, inode 1217, dans
`560b0f.../diff/srv/site/modules/backup_helper.sh` et `work/work/#307d`,
mtime `00:48:52.137264143 CET`), en cohérence avec le `tenant_cleanup` de
`23:48:52Z` retirant `backup_helper.sh`. C'est un leurre / artefact de
nettoyage, pas la preuve de l'exécution du plugin.

### Résolution des conflits de timestamps

1. `sitewarden-maint.log.2.gz` : UTC, précision à la seconde :
   `2026-12-13T23:48:51Z`.
2. Journal systemd : heure locale `+01:00` avec microsecondes :
   `2026-12-14T00:48:51.314171+01:00` = `23:48:51.314171Z`.
3. Inode 1210 (diag) créé à `00:48:51.326963 CET` = `23:48:51.326963Z`,
   soit ~13 ms après l'entrée du journal : cohérent.
4. Inode 1213 (`backup-...json`) : `mtime` antidaté à `23:46:51Z`, mais
   création à `23:48:51.876Z` et contenu à `23:48:51Z` : ignorer le `mtime`
   pour l'attribution.
5. Le `diag` et le journal portent tous les deux le PID 4706, ce qui verrouille
   le mapping requête → exécution.

## Étape 5 — Assembler le flag

Les quatre éléments sont :

```text
action         = set-template-autoupdate
request-uuid   = 7cd8c517-f0f7-443a-8a2e-c8a392e55dfd
site-uuid      = 7712c972-ccd2-43b4-a30a-81f95b1c3845
execution-uuid = 0b4b3b31-b846-47bd-b013-56cc23857efa
```

D'où :

```text
shellmates{set-template-autoupdate_7cd8c517-f0f7-443a-8a2e-c8a392e55dfd_7712c972-ccd2-43b4-a30a-81f95b1c3845_0b4b3b31-b846-47bd-b013-56cc23857efa}
```

## Pourquoi ça marche / enseignements

- **Chaîne d'attribution** : un `mount_id` Docker n'est pas directement un ID
  de conteneur ; il faut le résoudre via `layerdb/mounts/*/mount-id`, puis le
  label `io.thornwick.site_uuid` dans `config.v2.json`.
- **Journal systemd** : les entrées `site_bootstrap execution_id=...` donnent
  l'UUID d'exécution et le PID du worker. Le fuseau horaire et la troncature à
  la seconde du log applicatif obligent à croiser les deux sources ; le PID
  permet de confirmer sans ambiguïté.
- **Ext4** : même après `rm`, le journal ext4 peut conserver d'anciens blocs de
  répertoires, et un bloc désalloué peut encore contenir le contenu d'un
  fichier. Ici, l'entrée `diag-...` est dans un bloc du journal ext4 (inode 8)
  et le flux gzip est resté dans le bloc libéré 33930.
- **Contexte d'exécution** : le plugin PHP a été chargé par le worker
  `sitewarden-maint` sur le nœud, pas par le conteneur. Le test
  `SITEWARDEN_JOB` et le fichier `diag` avec PID 4706, euid 0, namespaces
  `node-maintenance` et accès au socket Docker le prouvent. Le fichier
  `backup-...json` aux namespaces du conteneur est un leurre avec un `mtime`
  antidaté.
- **À isoler ensuite** : le nœud `sites-node-07`, le worker
  `sitewarden-maint`, le socket Docker de l'hôte (accès root depuis un plugin
  client), le volume du site `v-4b026624...` et les autres sites ayant chargé
  `asset-cache`. L'image `/var` seule ne permet pas de savoir si des données
  ont été exfiltrées par le réseau ni depuis combien de temps le plugin était
  actif ; il faudrait des logs réseau et l'état du portail.

## Script de résolution

Le script complet et reproductible est fourni dans
`challenges/forensics/untrusted-plugin/solve.py`. Il utilise Sleuth Kit
(`fls`, `icat`), `journalctl`, `gzip` et le scan des flux gzip de l'image.
