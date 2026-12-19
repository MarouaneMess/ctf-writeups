# The BSides Secret — Blockchain (id 88)

A message has been hidden in the BSides Algiers blockchain oracle, and we are asked to uncover it and prove that it belongs to us. The challenge gives us two Solidity contracts, `Setup.sol` and `BSidesSecret.sol`, along with a web portal that spins up a per-player Anvil instance, exposes a Proof-of-Work and a `/flag` endpoint. The author is `0xkryvon`.

## Two contracts and one win condition

The `BSidesSecret` contract holds two private values and one rather peculiar entry point:

```solidity
contract BSidesSecret {
    bytes32 private encryptedFlag;
    bytes32 private hashedFlag;
    address public solver;

    event Voice(uint256 indexed severity);

    constructor(bytes32 encryptedFlag_, bytes32 hashedFlag_) {
        encryptedFlag = encryptedFlag_;
        hashedFlag = hashedFlag_;
    }

    function talk(bytes32 key) external {
        bytes32 flag = key ^ encryptedFlag;
        if (keccak256(abi.encode(flag)) == hashedFlag) {
            solver = msg.sender;
            emit Voice(5);
        } else {
            emit Voice(block.timestamp % 5);
        }
    }

    function whisperLegacyABI(
        string memory voter,
        string memory support,
        string memory weight
    ) external returns (bool) {
        emit WhisperLegacyABI(voter, support, weight);
        return true;
    }
}
```

On the other side, `Setup` deploys that contract and remembers the player's address:

```solidity
contract Setup {
    BSidesSecret public immutable TARGET;
    address public immutable PLAYER;

    constructor(bytes32 encryptedFlag_, bytes32 hashedFlag_, address playerAddress) {
        require(playerAddress != address(0), "Invalid player");
        TARGET = new BSidesSecret(encryptedFlag_, hashedFlag_);
        PLAYER = playerAddress;
    }

    function isSolved() external view returns (bool) {
        return TARGET.solver() == PLAYER;
    }
}
```

The win condition is therefore straightforward: `BSidesSecret.solver` has to equal our `PLAYER` address. To get there we simply need to call `talk(key)` with a key such that `key ^ encryptedFlag` hashes to `hashedFlag`. The source comments ("Legacy ABI note", "Archived RPC note", "accessor order is reversed") are lore and misdirection; the deployed bytecode actually matches the provided code, so we can reason directly on it.

## Opening the gate: Proof-of-Work and instance launch

The portal exposes several routes that are easy to spot in the page's JavaScript:

- `GET /challenge` returns `{"challenge":"s.<b64 d>.<b64 x>"}`;
- `POST /solution` accepts the PoW solution;
- `POST /launch` creates the Anvil instance and returns the credentials;
- there are also `POST /kill`, `GET /status`, `GET /data` and `GET /flag`.

The PoW is the pwn.red challenge. The string contains an integer `d` encoded on 4 big-endian bytes (here `10000`) and a 1279-bit `x`. We need to iterate:

```text
for i from 0 to d-1:
    x = 1 XOR pow(x, 2^1277, 2^1279 - 1)
```

Then answer with `s.` followed by `base64(x)` over 160 bytes. In Python with `gmpy2`, the 10,000 iterations take about 7.7 seconds; with the built-in `pow`, expect roughly 91 seconds. Once `/solution` is accepted we get:

```json
{"message":"Challenge solved successfully"}
```

`POST /launch` returns the instance credentials, with an RPC URL carrying a per-session token:

```json
{
  "0": {
    "RPC_URL": "https://blockchain-bsides-secret.challenges.bsides.shellmates.club/<uuid>?token=<token>",
    "WS_URL": "ws://{ORIGIN}/<uuid>/ws?token=<token>"
  },
  "1": {"PRIVKEY": "<player wallet private key>"},
  "2": {"SETUP_CONTRACT_ADDR": "0x..."},
  "3": {"WALLET_ADDR": "0x..."}
}
```

Keep the HTTP session cookie safe: it is what lets us call `/flag` at the end.

## What the contract storage tells us

The RPC is a standard Anvil (`eth_chainId` is `0x7a69`, i.e. 31337). The API filters a few potentially dangerous methods — `eth_accounts`, `anvil_nodeInfo` and `rpc_modules` return `Method not allowed` — but the portal already gave us the wallet's private key.

We first query the `Setup` contract with `cast`:

```bash
RPC='https://.../uuid?token=...'
SETUP='0x...'

cast call --rpc-url "$RPC" "$SETUP" 'TARGET()(address)'
# 0xEE5dC8aB994C8A1f06793B570de33B861cf37221

cast call --rpc-url "$RPC" "$SETUP" 'PLAYER()(address)'
# our WALLET_ADDR

cast call --rpc-url "$RPC" "$SETUP" 'isSolved()(bool)'
# false
```

Then we read the first three storage slots of the target contract:

```bash
TARGET='0xEE5dC8aB994C8A1f06793B570de33B861cf37221'

cast storage --rpc-url "$RPC" "$TARGET" 0
# 0x1c1aa3904c1f8735a61e5bbfa63fc4cd023813439c25280d6f1366e24112dccc  -> encryptedFlag

cast storage --rpc-url "$RPC" "$TARGET" 1
# 0x64f1e50dc595df8beb7ba7bde64a40c3fdf604a1795a21245e1475ef75032941  -> hashedFlag

cast storage --rpc-url "$RPC" "$TARGET" 2
# 0x0000000000000000000000004223bc359adf82ee38e671e3a48123dab3d1623c  -> solver (already set!)
```

First surprise: `solver` is not empty. Some other address (`0x4223...`) already called `talk` successfully, but that is not our `PLAYER`, so `Setup.isSolved()` is still `false`. That historical transaction is a very promising lead.

## Two ways to recover the key

### Reading the blocks

We inspect the first blocks on the chain:

```bash
cast block 1 --full --rpc-url "$RPC"
cast block 2 --full --rpc-url "$RPC"
```

Block 1 is the deployment of `Setup`, which itself deploys `BSidesSecret` via `new`. Block 2 contains a transaction sent to `TARGET` with the following input:

```text
0x52eab0fa000000000000000000000000000000000000000000000000000000000000d798
```

The selector `0x52eab0fa` is `talk(bytes32)` and the argument is `0x...d798`. This transaction emitted `Voice(5)` (topic `0x8be939...`, severity 5), which means it was a successful solve that stored the sender in `solver`. The calldata therefore leaks the key directly.

### Brute-forcing all 16 bits

The key is not really a full random `bytes32`: only the last two bytes are non-zero (`0xd798`, or 55192). Even without looking at transactions, we can simply try all 65,536 possible keys:

```python
from Crypto.Hash import keccak

enc = int('1c1aa3904c1f8735a61e5bbfa63fc4cd023813439c25280d6f1366e24112dccc', 16)
hashed = bytes.fromhex('64f1e50dc595df8beb7ba7bde64a40c3fdf604a1795a21245e1475ef75032941')

for k in range(1 << 16):
    flag = (enc ^ k).to_bytes(32, 'big')
    h = keccak.new(digest_bits=256); h.update(flag)
    if h.digest() == hashed:
        print(hex(k), flag.hex())
        break
```

The result comes out immediately:

```text
0xd798
1c1aa3904c1f8735a61e5bbfa63fc4cd023813439c25280d6f1366e241120b54
```

The mechanism is simple: `keccak256(abi.encode(bytes32 flag))` is just Keccak-256 over the 32 bytes of `flag`. The contract stores `encryptedFlag = flag XOR key` and `hashedFlag = keccak256(flag)`. Since the key only has 16 bits of entropy, testing 65,536 candidates with PyCryptodome takes less than a second, and each candidate yields a `flag` that can be hashed and checked.

On another instance launched later, `encryptedFlag` was different (`...12a821`) and so was the key (`0xa375`), yet the recovered `flag` stayed the same (`...120b54`). The key is regenerated randomly over 16 bits for each instance, while the 32-byte secret and `hashedFlag` remain constant.

The recovered "secret" is an unlikely binary `bytes32`, not an ASCII string: it is not the final CTF flag. That one is only served by `/flag` once the contract is marked as solved.

## Taking the solver's seat

We send `talk(bytes32 key)` from our `WALLET_ADDR` using the provided `PRIVKEY`:

```bash
cast send --rpc-url "$RPC" --private-key "$PRIVKEY" \
  "$TARGET" 'talk(bytes32)' 0x000000000000000000000000000000000000000000000000000000000000d798
```

`msg.sender` is our wallet, which is `PLAYER`, so the contract sets `solver = PLAYER` and emits `Voice(5)`. We verify:

```bash
cast call --rpc-url "$RPC" "$SETUP" 'isSolved()(bool)'
# true
```

All that remains is calling the `/flag` endpoint with the session cookie:

```bash
curl -sS -b cookies.txt 'https://blockchain-bsides-secret.challenges.bsides.shellmates.club/flag'
```

The response is:

```json
{"flag":"shellmates{TrUst_bYt3COD3_Not_coMp1LEr_Prom1Ses}","message":"Congratulations!","success":true}
```

## The full script

The script `challenges/blockchain/the-bsides-secret/solve.py` runs the whole journey: PoW, launch, reading storage, 16-bit brute force, cross-checking against on-chain history through the `Voice(5)` logs, sending `talk`, checking `isSolved` and fetching the flag. It was tested end to end on a fresh instance.

```python
#!/usr/bin/env python3
"""
The BSides Secret (blockchain, id 88) — solveur automatique.

Déroulé :
  1. GET /challenge -> challenge PoW pwn.red, on le résout (10 000 itérations
     de x = 1 ^ pow(x, 2^1277, 2^1279-1)).
  2. POST /solution -> débloque le lancement.
  3. POST /launch -> récupère RPC_URL, PRIVKEY, SETUP_CONTRACT_ADDR, WALLET_ADDR.
  4. On lit TARGET() sur Setup, puis encryptedFlag (slot 0) et hashedFlag (slot 1)
     dans le contrat cible.
  5. La clé a seulement 16 bits d'entropie : on brute-force k de 0 à 65535 et on
     garde celui pour lequel keccak256((encryptedFlag ^ k).to_bytes(32,'big'))
     == hashedFlag. (Sur la chaîne, une tx historique appelait déjà talk(0xd798),
     ce qui donne aussi la clé directement.)
  6. On envoie talk(bytes32 key) depuis WALLET_ADDR avec PRIVKEY : le contrat
     passe solver = msg.sender, donc Setup.isSolved() devient true.
  7. GET /flag avec le cookie de session -> flag CTFd.

Prérequis : python3, requests, pycryptodome, gmpy2 (optionnel mais accélère
beaucoup), cast (Foundry) dans le PATH.
"""
import base64
import json
import os
import re
import subprocess
import sys
import time

import requests
from Crypto.Hash import keccak

try:
    import gmpy2
except ImportError:
    gmpy2 = None

BASE = "https://blockchain-bsides-secret.challenges.bsides.shellmates.club"
E_S = (1 << 1279) - 1
E_E = 1 << 1277
VOICE_TOPIC = "0x8be9391af7bcf072cee3c17fdbdfa444b42ad0d498941bcd0eb684da1ebe0d62"


def rpc_call(session, url, method, params):
    r = session.post(url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=30)
    r.raise_for_status()
    data = r.json()
    if "error" in data:
        raise RuntimeError(f"RPC {method}: {data['error']}")
    return data["result"]


def solve_pow(challenge: str) -> str:
    ver, d_b64, x_b64 = challenge.split(".")
    assert ver == "s"
    d = int.from_bytes(base64.b64decode(d_b64), "big")
    x = int.from_bytes(base64.b64decode(x_b64), "big")
    if gmpy2 is not None:
        x = gmpy2.mpz(x)
        e = gmpy2.mpz(E_E)
        mod = gmpy2.mpz(E_S)
        for _ in range(d):
            x = gmpy2.mpz(1) ^ gmpy2.powmod(x, e, mod)
        x = int(x)
    else:
        for _ in range(d):
            x = 1 ^ pow(x, E_E, E_S)
    out = x.to_bytes((1279 + 7) // 8, "big")
    return "s." + base64.b64encode(out).decode()


def cast(*args):
    res = subprocess.run(["cast", *args], capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        raise RuntimeError(f"cast {' '.join(args[:3])} a échoué : {res.stderr.strip()}")
    return res.stdout.strip()


def main():
    session = requests.Session()
    session.headers["User-Agent"] = "Mozilla/5.0"

    print("[1] Récupération du challenge PoW")
    chal = session.get(BASE + "/challenge", timeout=20).json()["challenge"]
    print("    challenge :", chal)
    t0 = time.time()
    sol = solve_pow(chal)
    print(f"    PoW résolu en {time.time() - t0:.1f}s")

    r = session.post(BASE + "/solution", json={"solution": sol}, timeout=30)
    print("[2] /solution :", r.status_code, r.text)
    r.raise_for_status()

    r = session.post(BASE + "/launch", timeout=60)
    print("[3] /launch :", r.status_code)
    r.raise_for_status()
    data = r.json()
    creds = {}
    for k, v in data.items():
        if isinstance(v, dict):
            creds.update(v)
    rpc_url = creds["RPC_URL"].replace("{ORIGIN}", BASE)
    privkey = creds["PRIVKEY"]
    setup = creds["SETUP_CONTRACT_ADDR"]
    wallet = creds["WALLET_ADDR"]
    print("    RPC    :", rpc_url)
    print("    SETUP  :", setup)
    print("    WALLET :", wallet)

    # TARGET() sur Setup
    target = cast("call", "--rpc-url", rpc_url, setup, "TARGET()(address)")
    player = cast("call", "--rpc-url", rpc_url, setup, "PLAYER()(address)")
    print("[4] TARGET =", target, " PLAYER =", player)

    enc = int(cast("storage", "--rpc-url", rpc_url, target, "0"), 16)
    hashed = bytes.fromhex(cast("storage", "--rpc-url", rpc_url, target, "1")[2:])
    print("    encryptedFlag =", enc.to_bytes(32, "big").hex())
    print("    hashedFlag    =", hashed.hex())

    # Recherche de la clé 16 bits : keccak256(flag) == hashedFlag
    print("[5] Brute-force de la clé (65536 candidats)...")
    key = None
    enc_bytes = enc.to_bytes(32, "big")
    for k in range(1 << 16):
        flag = (enc ^ k).to_bytes(32, "big")
        h = keccak.new(digest_bits=256)
        h.update(flag)
        if h.digest() == hashed:
            key = k
            flag_found = flag
            break
    if key is None:
        raise SystemExit("Aucune clé sur 16 bits trouvée : la clé est peut-être plus grande.")

    # Vérification par recoupement avec l'historique on-chain : tx(s) contenant Voice(5)
    logs = rpc_call(session, rpc_url, "eth_getLogs", [{
        "address": target.lower(),
        "fromBlock": "0x0",
        "toBlock": "latest",
        "topics": [VOICE_TOPIC, "0x" + (5).to_bytes(32, "big").hex()],
    }])
    print(f"    clé trouvée = {key} (0x{key:x}) ; logs Voice(5) = {len(logs)}")
    if logs:
        tx = rpc_call(session, rpc_url, "eth_getTransactionByHash", [logs[-1]["transactionHash"]])
        print("    tx historique avec Voice(5) :", logs[-1]["transactionHash"])
        print("    calldata de cette tx        :", tx["input"])
        if tx["input"].endswith(f"{key:064x}"):
            print("    (la calldata de la tx historique confirme la clé)")

    print("    flag secret (bytes32) =", "0x" + flag_found.hex())
    print("    ascii                 =", flag_found.rstrip(b"\x00").decode("latin1", errors="replace"))

    solved = cast("call", "--rpc-url", rpc_url, setup, "isSolved()(bool)")
    if solved != "true":
        print("[6] Appel de talk(key) depuis WALLET pour devenir solver...")
        out = cast("send", "--rpc-url", rpc_url, "--private-key", privkey,
                   target, "talk(bytes32)", "0x" + f"{key:064x}")
        print("    tx talk envoyée :", out.splitlines()[0] if out else "ok")
        solved = cast("call", "--rpc-url", rpc_url, setup, "isSolved()(bool)")
    print("    isSolved =", solved)
    if solved != "true":
        raise SystemExit("Le contrat n'est pas marqué résolu.")

    r = session.get(BASE + "/flag", timeout=30)
    print("[7] /flag :", r.status_code, r.text)
    m = re.search(r"shellmates\{[^}]+\}", r.text)
    if m:
        print("\nFLAG:", m.group(0))
    else:
        print("Pas de flag dans la réponse /flag")


if __name__ == "__main__":
    main()
```

## The flag

```text
shellmates{TrUst_bYt3COD3_Not_coMp1LEr_Prom1Ses}
```
