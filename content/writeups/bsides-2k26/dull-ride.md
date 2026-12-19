# Dull Ride — Blockchain (id 124)

Le challenge nous met face à deux contrats Solidity : `DullRide.sol`, qui définit un contrat `Guess`, et `Setup.sol`, un wrapper qui expose un simple `isSolved()`. Le portail fournit une instance Anvil par joueur, protégée par le PoW pwn.red habituel, et débloque `/flag` dès que `Setup` est marqué résolu. Derrière cette mécanique très classique se cache une devinette mathématique plutôt jolie.

> *If you don't solve this challenge, I won't author blockchain challenges anymore.*  
> **Auteur :** 0xkryvon  
> **URL :** https://blockchain-dull-ride.challenges.bsides.shellmates.club/

## Les deux contrats

Le cœur du challenge tient dans `DullRide.sol` :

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

Le reste est un simple habillage :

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

Le contrat `Guess` ne stocke donc rien d'autre que l'empreinte `keccak256(abi.encode(n))` d'un entier secret. La fonction `guess(uint256 n)` recalcule ce hash à partir de l'argument fourni et, s'il correspond à la constante `ANSWER`, passe `solved` à `true`. Comme `Setup.isSolved()` ne fait que lire cet état, et qu'aucun contrôle d'accès n'encadre `guess`, n'importe quelle adresse peut valider le challenge : toute la difficulté consiste à retrouver le fameux `n`.

## 1729, le nombre qui tombe juste

Le commentaire du contrat ne laisse planer aucun doute :

> *I am the smallest number that can be written as the sum of two positive cubes in two different ways.*

C'est la définition même du **nombre taxicab(2)**, rendu célèbre par l'anecdote de Hardy et Ramanujan : **1729**. On peut le vérifier à la main en deux lignes :

```text
1^3  + 12^3 = 1   + 1728 = 1729
9^3  + 10^3 = 729 + 1000 = 1729
```

Il s'agit bien du plus petit entier positif possédant deux représentations distinctes comme somme de deux cubes positifs. Reste à confirmer que c'est bien ce nombre que le contrat attend, plutôt que de le supposer.

## Vérifier le hash avant d'envoyer quoi que ce soit

Pour un `uint256`, `abi.encode(n)` n'est rien d'autre que l'entier codé en big-endian sur 32 octets. Avec Foundry, on peut retrouver l'empreinte exacte :

```bash
$ cast abi-encode "f(uint256)" 1729
0x00000000000000000000000000000000000000000000000000000000000006c1

$ cast keccak $(cast abi-encode "f(uint256)" 1729)
0x76771c02f9df833c35efe606b1301d192e9d94d2e76a17acdf31b47424f1a210
```

Le résultat correspond caractère pour caractère à la constante `ANSWER` :

```text
0x76771c02f9df833c35efe606b1301d192e9d94d2e76a17acdf31b47424f1a210
```

On obtient le même résultat en Python, par exemple avec PyCryptodome :

```python
from Crypto.Hash import keccak
h = keccak.new(digest_bits=256)
h.update((1729).to_bytes(32, "big"))
print(h.hexdigest())
# 76771c02f9df833c35efe606b1301d192e9d94d2e76a17acdf31b47424f1a210
```

La réponse est donc bien `1729` : le hash nous sert de vérification définitive avant de dépenser la moindre transaction.

## Le portail, le PoW et l'instance Anvil

Le script `solve.py` du dossier challenge déroule tout le parcours. Le portail fonctionne de la même manière que sur les autres challenges blockchain de la plateforme :

1. `GET /challenge` renvoie une chaîne `s.<d_b64>.<x_b64>` avec `d = 10000` ;
2. il faut calculer `d` itérations de `x = 1 XOR pow(x, 2^1277, 2^1279 - 1)`, puis renvoyer `s.` suivi du base64 de `x` codé sur 160 octets ;
3. `POST /solution` valide ce PoW et débloque l'instance ;
4. `POST /launch` renvoie l'URL RPC Anvil, la clé privée du wallet joueur, l'adresse du contrat `Setup` et l'adresse du wallet.

Ensuite, le script lit l'adresse du contrat `Guess` via `Setup.guessContract()`, vérifie que `solved()` vaut encore `false`, envoie `guess(1729)` depuis le wallet joueur, puis contrôle `isSolved()`. Une fois le contrat marqué résolu, un simple `GET /flag` avec le cookie de session du portail renvoie le flag.

Voici la sortie réelle de l'exécution :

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

Si l'on préfère refaire les étapes à la main avec `cast`, le déroulé équivalent est le suivant :

```bash
RPC='https://.../ed706521-...?token=...'
SETUP='0x45544cd4B98a3ac888c39AaCDC06c6aa418ad9d6'

# Récupérer l'adresse du contrat Guess
cast call --rpc-url "$RPC" "$SETUP" 'guessContract()(address)'
# 0x7153627Bf9f66e7481dC34a27940f176E9897001

# Vérifier l'état initial
cast call --rpc-url "$RPC" 0x7153627Bf9f66e7481dC34a27940f176E9897001 'solved()(bool)'
# false

# Donner la réponse 1729 depuis le wallet joueur
cast send --rpc-url "$RPC" --private-key "$PRIVKEY" \
  0x7153627Bf9f66e7481dC34a27940f176E9897001 'guess(uint256)' 1729

# Vérifier le résultat
cast call --rpc-url "$RPC" "$SETUP" 'isSolved()(bool)'
# true
cast storage --rpc-url "$RPC" 0x7153627Bf9f66e7481dC34a27940f176E9897001 0
# 0x...0001  -> bool solved = true
```

## Le script complet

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

## Le flag

```text
shellmates{r4m4nuj4n_w0uld_b3_pr0ud}
```
