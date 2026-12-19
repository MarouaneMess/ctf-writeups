# Dull Ride — Blockchain (id 124)

This challenge gives us two Solidity contracts: `DullRide.sol`, which defines a `Guess` contract, and `Setup.sol`, a thin wrapper that exposes a simple `isSolved()`. The portal spins up a per-player Anvil instance behind the usual pwn.red proof-of-work and serves `/flag` as soon as `Setup` reports solved. Underneath that very standard plumbing sits a nice little mathematical riddle.

> *If you don't solve this challenge, I won't author blockchain challenges anymore.*  
> **Author:** 0xkryvon  
> **URL:** https://blockchain-dull-ride.challenges.bsides.shellmates.club/

## The two contracts

The heart of the challenge lives in `DullRide.sol`:

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Guess the famous number.
/// I am the smallest number that can be written as the sum of
/// two positive cubes in two different ways.
contract Guess {
    // keccak256(abi.encode(<the number>)), so the source doesn't give it away
    bytes32 private constant ANSWER =
        0x76771c02f9df833c35efe606b1301d192e9d94d2e76a17acdf31b47424f1a210;

    bool public solved;

    function guess(uint256 n) external {
        require(keccak256(abi.encode(n)) == ANSWER, "nope");
        solved = true;
    }
}
```

Everything else is just scaffolding:

```solidity
import {Guess} from "./DullRide.sol";

contract Setup {
    Guess public guessContract;

    constructor() {
        guessContract = new Guess();
    }

    function isSolved() external view returns (bool) {
        return guessContract.solved();
    }
}
```

So `Guess` stores nothing but the `keccak256(abi.encode(n))` digest of a secret integer. When we call `guess(uint256 n)`, the contract hashes our argument and flips `solved` to `true` if the digest matches `ANSWER`. Since `Setup.isSolved()` merely reads that state and `guess` has no access control at all, any address can validate the challenge: the whole game is figuring out `n`.

## 1729, the number that just fits

The contract comment leaves very little room for doubt:

> *I am the smallest number that can be written as the sum of two positive cubes in two different ways.*

That is the textbook definition of the **taxicab(2) number**, made famous by the Hardy–Ramanujan anecdote: **1729**. A quick mental check confirms it:

```text
1^3  + 12^3 = 1   + 1728 = 1729
9^3  + 10^3 = 729 + 1000 = 1729
```

It really is the smallest positive integer with two distinct representations as the sum of two positive cubes. What we still need is proof that this is the value the contract expects, rather than a guess.

## Checking the hash before anything else

For a `uint256`, `abi.encode(n)` is simply the integer encoded big-endian on 32 bytes. With Foundry we can recompute the digest exactly:

```bash
$ cast abi-encode "f(uint256)" 1729
0x00000000000000000000000000000000000000000000000000000000000006c1

$ cast keccak $(cast abi-encode "f(uint256)" 1729)
0x76771c02f9df833c35efe606b1301d192e9d94d2e76a17acdf31b47424f1a210
```

The output matches the `ANSWER` constant character for character:

```text
0x76771c02f9df833c35efe606b1301d192e9d94d2e76a17acdf31b47424f1a210
```

We get the same result in Python, for instance with PyCryptodome:

```python
from Crypto.Hash import keccak
h = keccak.new(digest_bits=256)
h.update((1729).to_bytes(32, "big"))
print(h.hexdigest())
# 76771c02f9df833c35efe606b1301d192e9d94d2e76a17acdf31b47424f1a210
```

So the answer is definitely `1729`, and the hash gives us solid confirmation before spending any transaction.

## The portal, the PoW, and the Anvil instance

The challenge's `solve.py` walks the entire path. The portal behaves the same way as on the platform's other blockchain challenges:

1. `GET /challenge` returns a string `s.<d_b64>.<x_b64>` with `d = 10000`;
2. we compute `d` iterations of `x = 1 XOR pow(x, 2^1277, 2^1279 - 1)`, then send back `s.` followed by the base64 of `x` encoded on 160 bytes;
3. `POST /solution` validates the PoW and unlocks the instance;
4. `POST /launch` returns the Anvil RPC URL, the player wallet's private key, the `Setup` contract address, and the wallet address.

From there the script reads the `Guess` contract address via `Setup.guessContract()`, checks that `solved()` is still `false`, sends `guess(1729)` from the player wallet, then checks `isSolved()`. Once the contract is solved, a plain `GET /flag` with the portal session cookie returns the flag.

Here is the actual run:

```bash
cd /home/marouane/Downloads/bsidesCTF/challenges/blockchain/dull-ride
python3 solve.py
```

```text
[1] Récupération du challenge PoW
    challenge : s.AAAnEA==.qxRyONtCy/fccnPkN1NS0Q==
    PoW résolu en 7.7s
[2] /solution : 200 {"message":"Challenge solved successfully"}
[3] /launch : 200
    RPC    : https://blockchain-dull-ride.challenges.bsides.shellmates.club/ed706521-...?token=...
    SETUP  : 0x45544cd4B98a3ac888c39AaCDC06c6aa418ad9d6
    WALLET : 0xF68119eef855C0513f3C7D123AFf6dAe78B5AA71
[4] guessContract = 0x7153627Bf9f66e7481dC34a27940f176E9897001
    solved avant = false
[5] Appel de guess(1729) depuis le wallet joueur...
    tx : blockHash            0x1345fea386bb44eab885088a01eceeafa90d3a3527fc0000686aedd1e27a06e0
    isSolved = true
[6] GET /flag ...
    /flag : 200 {"flag":"shellmates{r4m4nuj4n_w0uld_b3_pr0ud}","message":"Congratulations!","success":true}

FLAG: shellmates{r4m4nuj4n_w0uld_b3_pr0ud}
```

If you prefer redoing the steps by hand with `cast`, the equivalent sequence is:

```bash
RPC='https://.../ed706521-...?token=...'
SETUP='0x45544cd4B98a3ac888c39AaCDC06c6aa418ad9d6'

# Fetch the Guess contract address
cast call --rpc-url "$RPC" "$SETUP" 'guessContract()(address)'
# 0x7153627Bf9f66e7481dC34a27940f176E9897001

# Check the initial state
cast call --rpc-url "$RPC" 0x7153627Bf9f66e7481dC34a27940f176E9897001 'solved()(bool)'
# false

# Send the answer 1729 from the player wallet
cast send --rpc-url "$RPC" --private-key "$PRIVKEY" \
  0x7153627Bf9f66e7481dC34a27940f176E9897001 'guess(uint256)' 1729

# Check the result
cast call --rpc-url "$RPC" "$SETUP" 'isSolved()(bool)'
# true
cast storage --rpc-url "$RPC" 0x7153627Bf9f66e7481dC34a27940f176E9897001 0
# 0x...0001  -> bool solved = true
```

## The complete script

```python
#!/usr/bin/env python3
"""
Dull Ride (blockchain, id 124) — solveur automatique.

Énigme du contrat Guess :
  « I am the smallest number that can be written as the sum of two positive
    cubes in two different ways. »
C'est le nombre taxicab(2) de Hardy-Ramanujan : 1729
  = 1^3 + 12^3 = 9^3 + 10^3.
Le contrat vérifie keccak256(abi.encode(1729)) == ANSWER, ce qui correspond
bien au hash stocké (0x76771c...a210). Il suffit d'appeler guess(1729).

Déroulé :
  1. GET /challenge -> PoW pwn.red (d itérations de x = 1 ^ pow(x,2^1277,2^1279-1)).
  2. POST /solution.
  3. POST /launch -> RPC_URL, PRIVKEY, SETUP_CONTRACT_ADDR, WALLET_ADDR.
  4. On lit guessContract() sur Setup.
  5. cast send guess(1729) depuis le wallet joueur.
  6. Vérifie isSolved() == true puis GET /flag.

Prérequis : python3, requests, gmpy2 (optionnel), cast (Foundry).
"""
import base64
import json
import os
import re
import subprocess
import time

import requests

try:
    import gmpy2
except ImportError:
    gmpy2 = None

BASE = "https://blockchain-dull-ride.challenges.bsides.shellmates.club"
E_S = (1 << 1279) - 1
E_E = 1 << 1277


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


def cast(*args, timeout=120):
    res = subprocess.run(["cast", *args], capture_output=True, text=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"cast {' '.join(args[:4])} a échoué :\n{res.stderr}")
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

    r = session.post(BASE + "/launch", timeout=120)
    print("[3] /launch :", r.status_code)
    r.raise_for_status()
    data = r.json()
    print("    réponse launch :", json.dumps(data)[:500])

    creds = {}
    for v in data.values():
        if isinstance(v, dict):
            creds.update(v)
    rpc_url = creds["RPC_URL"].replace("{ORIGIN}", BASE)
    privkey = creds["PRIVKEY"]
    setup = creds["SETUP_CONTRACT_ADDR"]
    wallet = creds["WALLET_ADDR"]
    print("    RPC    :", rpc_url)
    print("    SETUP  :", setup)
    print("    WALLET :", wallet)

    guess_contract = cast("call", "--rpc-url", rpc_url, setup, "guessContract()(address)")
    print("[4] guessContract =", guess_contract)
    print("    solved avant =", cast("call", "--rpc-url", rpc_url, guess_contract, "solved()(bool)"))

    # Nombre taxicab(2) : plus petit entier somme de deux cubes positifs de
    # deux façons différentes.
    answer = 1729
    print(f"[5] Appel de guess({answer}) depuis le wallet joueur...")
    out = cast("send", "--rpc-url", rpc_url, "--private-key", privkey,
               guess_contract, "guess(uint256)", str(answer))
    print("    tx :", out.splitlines()[0] if out else "ok")

    solved = cast("call", "--rpc-url", rpc_url, setup, "isSolved()(bool)")
    print("    isSolved =", solved)
    if solved != "true":
        raise SystemExit("Le contrat n'est pas marqué résolu.")

    print("[6] GET /flag ...")
    r = session.get(BASE + "/flag", timeout=30)
    print("    /flag :", r.status_code, r.text)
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
shellmates{r4m4nuj4n_w0uld_b3_pr0ud}
```
