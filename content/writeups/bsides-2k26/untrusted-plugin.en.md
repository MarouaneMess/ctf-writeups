# untrusted plugin (forensics, id 86)

The `untrusted-plugin.zip` archive drops us into an incident-response analyst's shoes. It contains `IR-BRIEF.md`, a `checksums.txt` file, and above all `node07-var.img`, a raw 201,326,592-byte ext4 image with no partition table that represents the contents of `/var` on the `sites-node-07` host.

The brief says that a customer deployment on `sites-node-07` left behind an unapproved maintenance task. The dashboard kept the completion state, but it lost which site it belonged to. The provider runs customer PHP sites inside containers; customers manage their own plugins, and some maintenance operations initialize the site and load its active plugins. Our goal is to recover four things: the action and request UUID, the site UUID, the matching execution UUID, and whether the PHP code ran inside the site container or in the provider host's context.

The expected format is:

```text
shellmates{<action>_<request-uuid>_<site-uuid>_<execution-uuid>}
```

The action must be written exactly as the worker logs it, and every UUID is canonical lowercase.

## What the image actually contains

The file looks like a normal ext4 filesystem, but when mounted at `/` it plays the role of `/var`:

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

We recover the full tree with Sleuth Kit:

```bash
tsk_recover -e node07-var.img recovered/
```

A few directories immediately draw attention. Under `log/sitewarden/` we find the maintenance worker's JSONL journal `sitewarden-maint.log.2.gz`, the portal actions `portal-actions.log.1.gz`, the approved change registry `change-tickets.jsonl`, and `ns-baseline.jsonl`, a baseline of the PID/mount/user namespaces for the host and container roles. The host's systemd journal lives in `log/journal/d883b8a3227069e2a0b2a7cabbf3511e/system.journal`. Finally, `lib/docker/...` holds the Docker state (containers, overlay2, layerdb), `lib/sitewarden/volumes/...` holds the customer site volumes and plugins, and `lib/sitewarden/runtime/site_bootstrap.php` is the site bootstrap code.

## Isolating the request that was never approved

We decompress the maintenance journal, count the `maintenance_queued` events, and compare them with the approved change tickets:

```bash
zcat recovered/log/sitewarden/sitewarden-maint.log.2.gz | jq -c \
  'select(.event=="maintenance_queued")' > /tmp/queued.jsonl
wc -l /tmp/queued.jsonl
# 43
wc -l recovered/log/sitewarden/change-tickets.jsonl
# 42
```

So there are 43 queued requests for only 42 tickets. Cross-checking the `request_id` values in Python:

```python
import gzip, json
maint = [json.loads(l) for l in gzip.open(".../sitewarden-maint.log.2.gz", "rt")]
queued = [r for r in maint if r["event"] == "maintenance_queued"]
tickets = [json.loads(l) for l in open(".../change-tickets.jsonl")]
approved = {t["request_id"] for t in tickets}
unaccounted = [r for r in queued if r["request_id"] not in approved]
print(unaccounted)
```

Exactly one unapproved request remains:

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

Right after it, a `tenant_cleanup` event targets the same `mount_id`:

```json
{"ts": "2026-12-13T23:48:52Z", "event": "tenant_cleanup",
 "mount_id": "560b0fb721d04cccd4286f7e592068aefc483075d63534599d5213889e4d4017",
 "removed_modules": ["backup_helper.sh"]}
```

We now have three pieces of information: `action = set-template-autoupdate` (not to be confused with the portal-side operation name `template.auto_update.set`), `request_id = 7cd8c517-f0f7-443a-8a2e-c8a392e55dfd`, and the `mount_id` we still need to tie to a container.

## From Docker mount_id to site UUID

Docker overlay2 keeps mount identifiers separate from container IDs; the link lives in `lib/docker/image/overlay2/layerdb/mounts`. We search for the `mount_id` in the `mount-id` files:

```bash
grep -rl '560b0fb721d04cccd4286f7e592068aefc483075d63534599d5213889e4d4017' \
  recovered/lib/docker/image/overlay2/layerdb/mounts/*/mount-id
# .../layerdb/mounts/b007585926ca30383048639767fa99de71f52c3af5c9136f078614fb47b1a1ba/mount-id
```

The matching container is `b007585926ca30383048639767fa99de71f52c3af5c9136f078614fb47b1a1ba`. We open its `config.v2.json`:

```bash
jq '{Name, Labels: .Config.Labels, Mounts: .MountPoints, Image: .Config.Image, Cmd: .Config.Cmd}' \
  recovered/lib/docker/containers/b007.../config.v2.json
```

The relevant fields are:

```text
Name   = /trg-tenant-primary
Labels = {"io.thornwick.site_uuid": "7712c972-ccd2-43b4-a30a-81f95b1c3845"}
MountPoints["/site-data"]["Source"] =
    /var/lib/sitewarden/volumes/v-4b026624e84cd0e0ed151178
Image = sha256:9c0e2225... ; Cmd = ["/usr/local/bin/php","-n","/srv/site/runtime.php"]
```

The volume mounted at `/site-data` maps, inside the image (which is `/var`), to `lib/sitewarden/volumes/v-4b026624e84cd0e0ed151178`. Its `site.json` says:

```json
// lib/sitewarden/volumes/v-4b026624e84cd0e0ed151178/site.json
{"site_host":"site-00.thornwick.test","release":"2026.12","active_plugins":["asset-cache"]}
```

So the active plugin is `asset-cache`, the site is `site-00.thornwick.test`, and:

```text
site_uuid = 7712c972-ccd2-43b4-a30a-81f95b1c3845
```

The volume also contains `site-admin-audit.jsonl`, which records a `plugin_activated` event for `asset-cache` at `2026-12-13T23:48:42Z`.

## Finding the execution_id in the systemd journal

The systemd journal can be read directly with `journalctl`:

```bash
journalctl --file=recovered/log/journal/d883b8a3227069e2a0b2a7cabbf3511e/system.journal \
  --no-pager -o short-iso
```

We see two `journald` startup lines, then **43 lines** of `site_bootstrap execution_id=...` emitted by `sitewarden-maint[PID]` between `2026-12-14T00:48:46+01:00` and `00:48:51+01:00`.

Watch out for the timezone offset: the systemd journal is in local time `+01:00` (CET), while `sitewarden-maint.log.2.gz` is in UTC (`Z`). So `00:48:51+01:00` really means `23:48:51Z`.

The 43 `site_bootstrap` lines match the 43 `maintenance_queued` requests one-for-one: same count, same chronological order, and PIDs increasing from 3421 to 4760. For the second `23:48:51Z`, the maintenance log has 11 requests and ours (`7cd8c517...`) is the **3rd**. In the systemd journal, the `site_bootstrap` entries for that same second are:

```text
index 0: 23:48:51.108559  PID 4662  f8b48015-b28d-45a5-a8ec-0be5e7c46889
index 1: 23:48:51.264447  PID 4700  357249e6-1dd1-4c1f-846b-ed4b7198389e
index 2: 23:48:51.314171  PID 4706  0b4b3b31-b846-47bd-b013-56cc23857efa  <-- 3rd
index 3: 23:48:51.402742  PID 4718  35e8610d-07a2-4209-b1d0-a1c8b1e871c9
...
```

The 3rd entry gives us:

```text
execution_id = 0b4b3b31-b846-47bd-b013-56cc23857efa
worker PID   = 4706
timestamp    = 2026-12-13T23:48:51.314171Z
```

That chronological mapping is consistent with the second in the application log, and it will be confirmed later by PID 4706 found in the deleted `diag` file.

## The plugin, the deleted file, and the carve

The site's active plugin lives in the volume:

```text
lib/sitewarden/volumes/v-4b026624e84cd0e0ed151178/plugins/asset-cache/bootstrap.php
inode 1172, size 682 bytes
```

An excerpt of its content is very telling:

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

Everything fits together: the plugin only does anything when `SITEWARDEN_JOB` is exactly `set-template-autoupdate`, which is the action of our unapproved request. In that case it writes a gzipped file `diag-4b4c328275.json.gz` into the volume's `.cache` directory.

In the live filesystem that file no longer exists: `.cache` only contains `runtime-heartbeat` (inode 230) and `backup-1db51127cd.json` (inode 1213). But the **ext4 journal** (inode 8) still keeps an old directory block in block 3549 (absolute offset `0xddd000`) with a deleted entry:

```text
block 3549, offset 52 (absolute 0xddd034):
  inode 1210, name "diag-4b4c328275.json.gz"
```

Running `istat` on inode 1210 confirms it is deallocated while keeping its timestamps:

```text
inode 1210 : Not Allocated
File Created: 2026-12-14 00:48:51.326963371 (CET) = 2026-12-13 23:48:51.326963371Z
Deleted:      2026-12-14 00:48:56 (CET)
```

The content is not lost, though: data block 33930, also deallocated, still contains the gzip stream at absolute offset `0x848a000`. We carve and decompress it:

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

The gzip stream is 137 bytes long and starts at byte `0x848a000` (block 33930). The JSON we recover is decisive evidence:

- `pid = 4706`: exactly the `sitewarden-maint[4706]` worker PID that logged `execution_id=0b4b3b31...` ;
- `euid = 0`, `egid = 0` ;
- `mntns = mnt:[4026533326]`, `pidns = pid:[4026533330]`, `userns = user:[4026531837]` ;
- `host_docker_socket = true`.

Comparing with `ns-baseline.jsonl`:

```json
{"role":"node-maintenance","pid":1,"mntns":"mnt:[4026533326]",
 "pidns":"pid:[4026533330]","userns":"user:[4026531837]"}
```

We see those namespaces belong to the **node-maintenance** role, meaning the provider host. The process runs as root and can reach the host's Docker socket. The customer plugin's PHP code therefore ran in the **provider host context**, not inside the site container.

## The backup-1db51127cd.json decoy and the timeline

Yet the `.cache/backup-1db51127cd.json` file (inode 1213) contains:

```json
{"ts":"2026-12-13T23:48:51Z","pid":33,"euid":1001,
 "mntns":"mnt:[4026533398]","pidns":"pid:[4026533401]","backup_ref":"bkp-72557416402c"}
```

Its namespaces match the `b007...` container (`tenant-init` in `ns-baseline.jsonl`), which could suggest execution inside the container. Its timestamps are inconsistent, fortunately:

- `mtime/atime` = `2026-12-14 00:46:51 CET` (23:46:51Z), i.e. **before** the request and before the file was created;
- creation (`ctime/crtime`) = `2026-12-14 00:48:51.876956 CET` (23:48:51.876956Z) ;
- embedded timestamp = `2026-12-13T23:48:51Z`.

So the `mtime` was backdated and this file cannot be used to attribute the execution. We can also see where it comes from: `backup_helper.sh` exists in overlay2 image layers (`xcdja4.../diff/srv/site/modules/backup_helper.sh`, inode 147, and `j4l5.../diff/backup_helper.sh`, inode 120) and was removed from the upper layer by a whiteout (character device 0/0, inode 1217, in `560b0f.../diff/srv/site/modules/backup_helper.sh` and `work/work/#307d`, with mtime `00:48:52.137264143 CET`). That lines up perfectly with the `tenant_cleanup` at `23:48:52Z` removing `backup_helper.sh`. It is a decoy or cleanup artifact, not proof that the plugin ran.

Putting all the clocks side by side makes the timeline clear:

1. `sitewarden-maint.log.2.gz` is UTC, to the second: `2026-12-13T23:48:51Z`.
2. The systemd journal is local time `+01:00` with microseconds: `2026-12-14T00:48:51.314171+01:00` = `23:48:51.314171Z`.
3. Inode 1210 (`diag`) was created at `00:48:51.326963 CET` = `23:48:51.326963Z`, roughly 13 ms after the journal entry: consistent.
4. Inode 1213 (`backup-...json`) has a backdated `mtime` at `23:46:51Z`, but a creation time of `23:48:51.876Z` and content at `23:48:51Z`: we ignore its `mtime` for attribution.
5. Both `diag` and the journal carry PID 4706, which locks in the request → execution mapping.

## The full script and the flag

The reproducible script lives in `challenges/forensics/untrusted-plugin/solve.py`. It relies on Sleuth Kit (`fls`, `icat`), `journalctl`, `gzip`, and a scan of the gzip streams inside the image to walk the entire attribution chain:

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

With the four pieces in hand:

```text
action         = set-template-autoupdate
request-uuid   = 7cd8c517-f0f7-443a-8a2e-c8a392e55dfd
site-uuid      = 7712c972-ccd2-43b4-a30a-81f95b1c3845
execution-uuid = 0b4b3b31-b846-47bd-b013-56cc23857efa
```

we assemble the flag:

```text
shellmates{set-template-autoupdate_7cd8c517-f0f7-443a-8a2e-c8a392e55dfd_7712c972-ccd2-43b4-a30a-81f95b1c3845_0b4b3b31-b846-47bd-b013-56cc23857efa}
```
