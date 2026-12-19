# untrusted plugin (forensics, id 86)

L'archive `untrusted-plugin.zip` nous met dans la peau d'un analyste incident response. On y trouve `IR-BRIEF.md`, un fichier `checksums.txt`, et surtout `node07-var.img`, une image ext4 brute de 201 326 592 octets sans table de partitions qui correspond au contenu de `/var` du nœud `sites-node-07`.

Le brief raconte qu'un déploiement client sur `sites-node-07` a laissé derrière lui une tâche de maintenance non approuvée. Le tableau de bord a bien conservé l'état de complétion, mais il a perdu le site d'origine. Le fournisseur exécute les sites PHP de ses clients dans des conteneurs ; les clients gèrent eux-mêmes leurs plugins, et certaines opérations de maintenance initialisent le site en chargeant ses plugins activés. Notre mission est de retrouver quatre éléments : l'action et l'UUID de la requête, l'UUID du site, l'UUID de l'exécution correspondante, puis de déterminer si le code PHP s'est exécuté dans le conteneur du site ou dans le contexte du nœud fournisseur.

Le format attendu est :

```text
shellmates{<action>_<request-uuid>_<site-uuid>_<execution-uuid>}
```

L'action doit être écrite telle que le worker la journalise, et tous les UUID sont en minuscules canoniques.

## Ce que contient réellement l'image

Le fichier se présente comme un système ext4 classique, mais monté sur `/` il joue le rôle de `/var` :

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

On récupère l'arborescence complète avec Sleuth Kit :

```bash
tsk_recover -e node07-var.img recovered/
```

Quelques répertoires attirent immédiatement l'attention. Dans `log/sitewarden/`, on trouve le journal JSONL du worker de maintenance `sitewarden-maint.log.2.gz`, les actions du portail `portal-actions.log.1.gz`, le registre des changements approuvés `change-tickets.jsonl`, ainsi que `ns-baseline.jsonl`, une baseline des namespaces PID/mount/user des rôles du nœud et des conteneurs. Le journal systemd du nœud est rangé dans `log/journal/d883b8a3227069e2a0b2a7cabbf3511e/system.journal`. Enfin, `lib/docker/...` contient l'état Docker (conteneurs, overlay2, layerdb), `lib/sitewarden/volumes/...` les volumes des sites clients et leurs plugins, et `lib/sitewarden/runtime/site_bootstrap.php` le code de bootstrap d'un site.

## Isoler la requête qui n'a jamais été approuvée

On décompresse le journal de maintenance et on compte les événements `maintenance_queued`, puis on les compare aux tickets de changement approuvés :

```bash
zcat recovered/log/sitewarden/sitewarden-maint.log.2.gz | jq -c \
  'select(.event=="maintenance_queued")' > /tmp/queued.jsonl
wc -l /tmp/queued.jsonl
# 43
wc -l recovered/log/sitewarden/change-tickets.jsonl
# 42
```

Il y a donc 43 requêtes mises en file pour seulement 42 tickets. En croisant les `request_id` en Python :

```python
import gzip, json
maint = [json.loads(l) for l in gzip.open(".../sitewarden-maint.log.2.gz", "rt")]
queued = [r for r in maint if r["event"] == "maintenance_queued"]
tickets = [json.loads(l) for l in open(".../change-tickets.jsonl")]
approved = {t["request_id"] for t in tickets}
unaccounted = [r for r in queued if r["request_id"] not in approved]
print(unaccounted)
```

Il reste une seule requête non approuvée :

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

Juste après, un événement `tenant_cleanup` vise le même `mount_id` :

```json
{"ts": "2026-12-13T23:48:52Z", "event": "tenant_cleanup",
 "mount_id": "560b0fb721d04cccd4286f7e592068aefc483075d63534599d5213889e4d4017",
 "removed_modules": ["backup_helper.sh"]}
```

On tient déjà trois informations : `action = set-template-autoupdate` (à ne pas confondre avec le nom de l'opération côté portail, `template.auto_update.set`), `request_id = 7cd8c517-f0f7-443a-8a2e-c8a392e55dfd`, et le fameux `mount_id` qu'il va falloir rattacher à un conteneur.

## Du mount_id Docker jusqu'au site UUID

Docker overlay2 sépare l'identifiant de mount des IDs de conteneurs ; le lien se trouve dans `lib/docker/image/overlay2/layerdb/mounts`. On cherche le `mount_id` dans les fichiers `mount-id` :

```bash
grep -rl '560b0fb721d04cccd4286f7e592068aefc483075d63534599d5213889e4d4017' \
  recovered/lib/docker/image/overlay2/layerdb/mounts/*/mount-id
# .../layerdb/mounts/b007585926ca30383048639767fa99de71f52c3af5c9136f078614fb47b1a1ba/mount-id
```

Le conteneur correspondant est donc `b007585926ca30383048639767fa99de71f52c3af5c9136f078614fb47b1a1ba`. On ouvre son `config.v2.json` :

```bash
jq '{Name, Labels: .Config.Labels, Mounts: .MountPoints, Image: .Config.Image, Cmd: .Config.Cmd}' \
  recovered/lib/docker/containers/b007.../config.v2.json
```

Les champs utiles sont :

```text
Name   = /trg-tenant-primary
Labels = {"io.thornwick.site_uuid": "7712c972-ccd2-43b4-a30a-81f95b1c3845"}
MountPoints["/site-data"]["Source"] =
    /var/lib/sitewarden/volumes/v-4b026624e84cd0e0ed151178
Image = sha256:9c0e2225... ; Cmd = ["/usr/local/bin/php","-n","/srv/site/runtime.php"]
```

Le volume monté sur `/site-data` correspond, dans l'image (qui est le `/var`), à `lib/sitewarden/volumes/v-4b026624e84cd0e0ed151178`. Son fichier `site.json` indique :

```json
// lib/sitewarden/volumes/v-4b026624e84cd0e0ed151178/site.json
{"site_host":"site-00.thornwick.test","release":"2026.12","active_plugins":["asset-cache"]}
```

On apprend ainsi que le plugin activé est `asset-cache`, que le site est `site-00.thornwick.test` et que :

```text
site_uuid = 7712c972-ccd2-43b4-a30a-81f95b1c3845
```

Le volume contient également `site-admin-audit.jsonl`, où l'on retrouve un événement `plugin_activated` pour `asset-cache` daté de `2026-12-13T23:48:42Z`.

## Retrouver l'execution_id dans le journal systemd

Le journal systemd se lit directement avec `journalctl` :

```bash
journalctl --file=recovered/log/journal/d883b8a3227069e2a0b2a7cabbf3511e/system.journal \
  --no-pager -o short-iso
```

On y voit deux lignes de démarrage de `journald`, puis **43 lignes** `site_bootstrap execution_id=...` émises par `sitewarden-maint[PID]` entre `2026-12-14T00:48:46+01:00` et `00:48:51+01:00`.

Attention au décalage de fuseau horaire : le journal systemd est en heure locale `+01:00` (CET), tandis que `sitewarden-maint.log.2.gz` est en UTC (`Z`). Ainsi `00:48:51+01:00` correspond bien à `23:48:51Z`.

Les 43 lignes `site_bootstrap` font face aux 43 requêtes `maintenance_queued` : même nombre, même ordre chronologique, et des PID croissants de 3421 à 4760. Pour la seconde `23:48:51Z`, le journal de maintenance contient 11 requêtes et la nôtre (`7cd8c517...`) est la **3e**. Dans le journal systemd, les entrées `site_bootstrap` de cette même seconde sont :

```text
index 0: 23:48:51.108559  PID 4662  f8b48015-b28d-45a5-a8ec-0be5e7c46889
index 1: 23:48:51.264447  PID 4700  357249e6-1dd1-4c1f-846b-ed4b7198389e
index 2: 23:48:51.314171  PID 4706  0b4b3b31-b846-47bd-b013-56cc23857efa  <-- 3e
index 3: 23:48:51.402742  PID 4718  35e8610d-07a2-4209-b1d0-a1c8b1e871c9
...
```

La 3e entrée nous donne donc :

```text
execution_id = 0b4b3b31-b846-47bd-b013-56cc23857efa
worker PID   = 4706
timestamp    = 2026-12-13T23:48:51.314171Z
```

Ce rattachement chronologique est cohérent avec la seconde du log applicatif, et il sera confirmé plus loin par le PID 4706 retrouvé dans le fichier `diag` supprimé.

## Le plugin, le fichier supprimé et le carve

Le plugin activé du site se trouve dans le volume :

```text
lib/sitewarden/volumes/v-4b026624e84cd0e0ed151178/plugins/asset-cache/bootstrap.php
inode 1172, taille 682 octets
```

Son contenu, en extrait, est très parlant :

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

Tout s'emboîte : le plugin ne fait quelque chose que si `SITEWARDEN_JOB` vaut exactement `set-template-autoupdate`, c'est-à-dire l'action de notre requête non approuvée. Dans ce cas il écrit un fichier gzippé `diag-4b4c328275.json.gz` dans le dossier `.cache` du volume.

Dans le système de fichiers actif, ce fichier n'existe plus : `.cache` ne contient plus que `runtime-heartbeat` (inode 230) et `backup-1db51127cd.json` (inode 1213). Mais le **journal ext4** (inode 8) garde un ancien bloc de répertoire dans le bloc 3549 (offset absolu `0xddd000`) où figure une entrée supprimée :

```text
bloc 3549, offset 52 (absolu 0xddd034) :
  inode 1210, nom "diag-4b4c328275.json.gz"
```

Un `istat` sur l'inode 1210 confirme qu'il est désalloué tout en conservant ses dates :

```text
inode 1210 : Not Allocated
File Created: 2026-12-14 00:48:51.326963371 (CET) = 2026-12-13 23:48:51.326963371Z
Deleted:      2026-12-14 00:48:56 (CET)
```

Le contenu n'est pas perdu pour autant : le bloc de données 33930, lui aussi désalloué, contient encore le flux gzip à l'offset absolu `0x848a000`. On le carve et on le décompresse :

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

Le flux gzip fait 137 octets et commence à l'octet `0x848a000` (bloc 33930). Le JSON obtenu est une pièce à conviction décisive :

- `pid = 4706` : exactement le PID du worker `sitewarden-maint[4706]` qui a journalisé `execution_id=0b4b3b31...` ;
- `euid = 0`, `egid = 0` ;
- `mntns = mnt:[4026533326]`, `pidns = pid:[4026533330]`, `userns = user:[4026531837]` ;
- `host_docker_socket = true`.

En comparant avec `ns-baseline.jsonl` :

```json
{"role":"node-maintenance","pid":1,"mntns":"mnt:[4026533326]",
 "pidns":"pid:[4026533330]","userns":"user:[4026531837]"}
```

On voit que les namespaces sont ceux du rôle **node-maintenance**, c'est-à-dire du nœud fournisseur. Le processus tourne en root et a accès au socket Docker de l'hôte. Le code PHP du plugin client s'est donc exécuté dans le **contexte du nœud fournisseur**, et non dans le conteneur du site.

## Le leurre backup-1db51127cd.json et la question des timestamps

Le fichier `.cache/backup-1db51127cd.json` (inode 1213) contient pourtant :

```json
{"ts":"2026-12-13T23:48:51Z","pid":33,"euid":1001,
 "mntns":"mnt:[4026533398]","pidns":"pid:[4026533401]","backup_ref":"bkp-72557416402c"}
```

Ses namespaces sont ceux du conteneur `b007...` (`tenant-init` dans `ns-baseline.jsonl`), ce qui pourrait laisser croire à une exécution dans le conteneur. Ses dates sont heureusement incohérentes :

- `mtime/atime` = `2026-12-14 00:46:51 CET` (23:46:51Z), soit **avant** la requête et avant la création du fichier ;
- création (`ctime/crtime`) = `2026-12-14 00:48:51.876956 CET` (23:48:51.876956Z) ;
- timestamp contenu = `2026-12-13T23:48:51Z`.

Le `mtime` a donc été antidaté et ce fichier ne peut pas servir à attribuer l'exécution. On comprend d'ailleurs d'où il vient : `backup_helper.sh` est présent dans des couches d'image overlay2 (`xcdja4.../diff/srv/site/modules/backup_helper.sh`, inode 147, et `j4l5.../diff/backup_helper.sh`, inode 120) et a été supprimé du layer supérieur par un whiteout (périphérique caractère 0/0, inode 1217, dans `560b0f.../diff/srv/site/modules/backup_helper.sh` et `work/work/#307d`, avec un mtime à `00:48:52.137264143 CET`). Cela colle parfaitement au `tenant_cleanup` de `23:48:52Z` qui retire `backup_helper.sh`. C'est un leurre ou un simple artefact de nettoyage, pas la preuve de l'exécution du plugin.

Si l'on remet toutes les horloges côte à côte, la chronologie devient limpide :

1. `sitewarden-maint.log.2.gz` est en UTC, à la seconde près : `2026-12-13T23:48:51Z`.
2. Le journal systemd est en heure locale `+01:00` avec les microsecondes : `2026-12-14T00:48:51.314171+01:00` = `23:48:51.314171Z`.
3. L'inode 1210 (`diag`) a été créé à `00:48:51.326963 CET` = `23:48:51.326963Z`, soit environ 13 ms après l'entrée du journal : c'est cohérent.
4. L'inode 1213 (`backup-...json`) a un `mtime` antidaté à `23:46:51Z`, mais une création à `23:48:51.876Z` et un contenu à `23:48:51Z` : on ignore donc son `mtime` pour l'attribution.
5. Le `diag` et le journal portent tous les deux le PID 4706, ce qui verrouille définitivement le mapping requête → exécution.

## Le script complet et le flag

Le script reproductible est fourni dans `challenges/forensics/untrusted-plugin/solve.py`. Il s'appuie sur Sleuth Kit (`fls`, `icat`), `journalctl`, `gzip` et un scan des flux gzip de l'image pour refaire toute la chaîne d'attribution :

```python
#!/usr/bin/env python3
"""Solveur untrusted-plugin (forensics, id 86).

Analyse l'image ext4 /var de sites-node-07 avec The Sleuth Kit :
  1) croise le journal de maintenance et les change tickets ;
  2) mappe mount_id -> conteneur -> label site_uuid ;
  3) mappe la requête au site_bootstrap du journal systemd ;
  4) carve le fichier diag supprimé pour prouver le contexte d'exécution.
"""
import gzip
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

HERE = Path(__file__).parent
ZIP = HERE / "untrusted-plugin.zip"


def get_image(tmp: Path) -> Path:
    env = os.environ.get("IMG")
    if env:
        return Path(env)
    img = tmp / "node07-var.img"
    if not img.exists():
        with zipfile.ZipFile(ZIP) as zf:
            member = next(n for n in zf.namelist() if n.endswith("node07-var.img"))
            print(f"[*] extraction de {member} ...")
            with zf.open(member) as src, open(img, "wb") as dst:
                while True:
                    b = src.read(1 << 20)
                    if not b:
                        break
                    dst.write(b)
    return img


def build_inodes(img: Path):
    out = subprocess.check_output(["fls", "-r", "-p", str(img)], text=True)
    mapping = {}
    for line in out.splitlines():
        m = re.match(r"^(\S+)\s+(\d+):\t(.*)$", line)
        if m:
            mapping[m.group(3)] = int(m.group(2))
    return mapping


def main():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        img_path = get_image(tmp)
        img = img_path.read_bytes()
        inodes = build_inodes(img_path)

        def read_path(path: str) -> bytes:
            return subprocess.check_output(["icat", str(img_path), str(inodes[path])])

        # 1) Maintenance : une requête absente du registre des changements.
        maint_path = "log/sitewarden/sitewarden-maint.log.2.gz"
        maint = [json.loads(l) for l in gzip.decompress(read_path(maint_path)).splitlines()]
        tickets_path = "log/sitewarden/change-tickets.jsonl"
        tickets = [json.loads(l) for l in read_path(tickets_path).splitlines()]
        approved = {t["request_id"] for t in tickets}
        queued = [r for r in maint if r["event"] == "maintenance_queued"]
        unaccounted = [r for r in queued if r["request_id"] not in approved]
        assert len(unaccounted) == 1, unaccounted
        req = unaccounted[0]
        print("[+] requête non approuvée :", json.dumps(req))
        action = req["action"]
        request_id = req["request_id"]
        mount_id = req["mount_id"]

        # 2) mount_id -> conteneur Docker -> label site_uuid.
        container = None
        for path in inodes:
            if re.search(r"/image/overlay2/layerdb/mounts/[^/]+/mount-id$", path):
                if read_path(path).decode().strip() == mount_id:
                    container = path.split("/")[-2]
        assert container
        cfg_path = f"lib/docker/containers/{container}/config.v2.json"
        cfg = json.loads(read_path(cfg_path))
        site_uuid = cfg["Config"]["Labels"]["io.thornwick.site_uuid"]
        site_volume = cfg["MountPoints"]["/site-data"]["Source"]
        volume_rel = site_volume.lstrip("/")
        if volume_rel.startswith("var/"):
            volume_rel = volume_rel[4:]  # l'image est montée sur /var
        site = json.loads(read_path(f"{volume_rel}/site.json"))
        print(f"[+] conteneur={container} ({cfg['Name']}) site_uuid={site_uuid}")
        print(f"[+] volume={site_volume} site={site['site_host']} plugins={site['active_plugins']}")

        # 3) Journal systemd : 43 sites_bootstrap ; le 3e de 23:48:51Z est PID 4706.
        journal_path = next(p for p in inodes if p.endswith("/system.journal"))
        jtmp = tmp / "system.journal"
        jtmp.write_bytes(read_path(journal_path))
        jout = subprocess.check_output(
            ["journalctl", "--file", str(jtmp), "--no-pager", "-o", "json"], text=True
        )
        entries = []
        for line in jout.splitlines():
            j = json.loads(line)
            if "site_bootstrap" in j.get("MESSAGE", ""):
                import datetime

                dt = datetime.datetime.fromtimestamp(
                    int(j["__REALTIME_TIMESTAMP"]) / 1e6, datetime.timezone.utc
                )
                entries.append(
                    {
                        "dt": dt,
                        "sec": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "pid": int(j["_PID"]),
                        "exec": re.search(r"execution_id=([0-9a-f-]+)", j["MESSAGE"]).group(1),
                    }
                )
        entries.sort(key=lambda e: e["dt"])
        same_sec = [r for r in queued if r["ts"] == req["ts"]]
        ordinal = same_sec.index(req)
        jsame = [e for e in entries if e["sec"] == req["ts"]]
        assert len(jsame) == len(same_sec), (len(jsame), len(same_sec))
        ex = jsame[ordinal]
        execution_id = ex["exec"]
        worker_pid = ex["pid"]
        print(f"[+] execution_id={execution_id} pid={worker_pid} ts={ex['dt'].isoformat()}")

        # 4) Carve du fichier diag supprimé : flux gzip dans le bloc 33930.
        baselines = [json.loads(l) for l in read_path("log/sitewarden/ns-baseline.jsonl").splitlines()]
        node_ns = next(b for b in baselines if b["role"] == "node-maintenance")
        carved = []
        pos = 0
        while True:
            pos = img.find(b"\x1f\x8b\x08", pos)
            if pos < 0:
                break
            d = zlib.decompressobj(31)
            try:
                out = d.decompress(img[pos:pos + 65536])
                if d.eof and b"host_docker_socket" in out:
                    consumed = 65536 - len(d.unused_data)
                    carved.append((pos, consumed, out))
            except Exception:
                pass
            pos += 1
        assert carved
        for off, consumed, out in carved:
            rec = json.loads(out)
            print(f"[+] gzip carved @ image offset 0x{off:x} (bloc {off // 4096}), {consumed} octets -> {rec}")
            if rec.get("pid") == worker_pid:
                record = rec
                carve_off = off
        assert record["euid"] == 0 and record["host_docker_socket"] is True
        assert record["mntns"] == node_ns["mntns"] and record["pidns"] == node_ns["pidns"]
        print("[+] le plugin a tourné dans le contexte node-maintenance (pas le conteneur tenant)")
        print(f"    diag timestamp={record['ts']} inode 1210 créé 00:48:51.326963 CET (23:48:51.326963Z)")

        flag = f"shellmates{{{action}_{request_id}_{site_uuid}_{execution_id}}}"
        print("FLAG:", flag)


if __name__ == "__main__":
    main()
```

Avec les quatre éléments réunis :

```text
action         = set-template-autoupdate
request-uuid   = 7cd8c517-f0f7-443a-8a2e-c8a392e55dfd
site-uuid      = 7712c972-ccd2-43b4-a30a-81f95b1c3845
execution-uuid = 0b4b3b31-b846-47bd-b013-56cc23857efa
```

on assemble le flag :

```text
shellmates{set-template-autoupdate_7cd8c517-f0f7-443a-8a2e-c8a392e55dfd_7712c972-ccd2-43b4-a30a-81f95b1c3845_0b4b3b31-b846-47bd-b013-56cc23857efa}
```
