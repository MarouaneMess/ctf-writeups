# The BSides Secret — Blockchain (id 88)

Un message a été caché dans l'oracle blockchain de BSides Algiers et on nous demande de le retrouver et de prouver qu'il nous appartient. L'épreuve fournit deux contrats Solidity, `Setup.sol` et `BSidesSecret.sol`, et un portail web qui démarre une instance Anvil par joueur, expose un Proof-of-Work et un endpoint `/flag`. L'auteur est `0xkryvon`.

## Deux contrats et une condition de victoire

Le contrat `BSidesSecret` contient deux valeurs privées et une fonction d'entrée un peu particulière :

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

En face, `Setup` déploie ce contrat et mémorise l'adresse du joueur :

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

La condition de victoire est donc limpide : il faut que `BSidesSecret.solver` contienne notre adresse `PLAYER`. Pour cela, il suffit d'appeler `talk(key)` avec une clé telle que `key ^ encryptedFlag` ait pour hash `hashedFlag`. Les commentaires du source (« Legacy ABI note », « Archived RPC note », « accessor order is reversed ») servent de lore et de misdirection ; le bytecode effectivement déployé correspond bien au code fourni, on peut donc raisonner directement sur ce dernier.

## Ouvrir la porte : Proof-of-Work et lancement de l'instance

Le portail expose plusieurs routes repérables dans le JavaScript de la page :

- `GET /challenge` renvoie `{"challenge":"s.<b64 d>.<b64 x>"}` ;
- `POST /solution` accepte la solution du PoW ;
- `POST /launch` crée l'instance Anvil et retourne les identifiants ;
- on retrouve aussi `POST /kill`, `GET /status`, `GET /data` et `GET /flag`.

Le challenge PoW est celui de pwn.red. La chaîne contient un entier `d` encodé sur 4 octets big-endian (ici `10000`) et un `x` sur 1279 bits. Il faut itérer :

```text
pour i de 0 à d-1 :
    x = 1 XOR pow(x, 2^1277, 2^1279 - 1)
```

Puis répondre `s.` suivi de `base64(x)` sur 160 octets. En Python, avec `gmpy2`, les 10 000 itérations passent en environ 7,7 secondes ; avec le `pow` natif, il faut compter environ 91 secondes. Une fois `/solution` accepté, on lit :

```json
{"message":"Challenge solved successfully"}
```

`POST /launch` renvoie les credentials de l'instance, avec une URL RPC contenant un token propre à la session :

```json
{
  "0": {
    "RPC_URL": "https://blockchain-bsides-secret.challenges.bsides.shellmates.club/<uuid>?token=<token>",
    "WS_URL": "ws://{ORIGIN}/<uuid>/ws?token=<token>"
  },
  "1": {"PRIVKEY": "<clé privée du wallet joueur>"},
  "2": {"SETUP_CONTRACT_ADDR": "0x..."},
  "3": {"WALLET_ADDR": "0x..."}
}
```

On garde précieusement le cookie de session HTTP : c'est lui qui permettra d'appeler `/flag` à la fin.

## Ce que raconte le stockage du contrat

Le RPC est un Anvil classique (`eth_chainId` vaut `0x7a69`, soit 31337). L'API filtre quelques méthodes potentiellement dangereuses — `eth_accounts`, `anvil_nodeInfo` et `rpc_modules` répondent `Method not allowed` — mais nous avons déjà la clé privée du wallet fournie par le portail.

On commence par interroger le contrat `Setup` avec `cast` :

```bash
RPC='https://.../uuid?token=...'
SETUP='0x...'

cast call --rpc-url "$RPC" "$SETUP" 'TARGET()(address)'
# 0xEE5dC8aB994C8A1f06793B570de33B861cf37221

cast call --rpc-url "$RPC" "$SETUP" 'PLAYER()(address)'
# notre WALLET_ADDR

cast call --rpc-url "$RPC" "$SETUP" 'isSolved()(bool)'
# false
```

On lit ensuite les trois premiers slots du contrat cible :

```bash
TARGET='0xEE5dC8aB994C8A1f06793B570de33B861cf37221'

cast storage --rpc-url "$RPC" "$TARGET" 0
# 0x1c1aa3904c1f8735a61e5bbfa63fc4cd023813439c25280d6f1366e24112dccc  -> encryptedFlag

cast storage --rpc-url "$RPC" "$TARGET" 1
# 0x64f1e50dc595df8beb7ba7bde64a40c3fdf604a1795a21245e1475ef75032941  -> hashedFlag

cast storage --rpc-url "$RPC" "$TARGET" 2
# 0x0000000000000000000000004223bc359adf82ee38e671e3a48123dab3d1623c  -> solver (déjà non nul !)
```

Première surprise : `solver` n'est pas vide. Une autre adresse (`0x4223...`) a déjà réussi un appel à `talk`, mais ce n'est pas notre `PLAYER`, donc `Setup.isSolved()` reste `false`. Cette transaction historique est justement une piste intéressante.

## Deux façons de retrouver la clé

### En lisant les blocs

On inspecte les premiers blocs de la chaîne :

```bash
cast block 1 --full --rpc-url "$RPC"
cast block 2 --full --rpc-url "$RPC"
```

Le bloc 1 correspond au déploiement de `Setup`, qui déploie lui-même `BSidesSecret` via `new`. Le bloc 2 contient une transaction adressée à `TARGET` avec l'input suivant :

```text
0x52eab0fa000000000000000000000000000000000000000000000000000000000000d798
```

Le sélecteur `0x52eab0fa` est celui de `talk(bytes32)` et l'argument est `0x...d798`. Cette transaction a émis l'événement `Voice(5)` (topic `0x8be939...`, severity 5) : c'est donc une résolution réussie qui a écrit l'adresse de l'expéditeur dans `solver`. La calldata expose ainsi directement la clé.

### En bruteforçant les 16 bits

La clé n'est en réalité pas un `bytes32` aléatoire complet : seuls les deux derniers octets sont non nuls (`0xd798`, soit 55192). Même sans regarder les transactions, on peut donc tester les 65536 clés possibles :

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

Le résultat tombe immédiatement :

```text
0xd798
1c1aa3904c1f8735a61e5bbfa63fc4cd023813439c25280d6f1366e241120b54
```

Le fonctionnement est simple : `keccak256(abi.encode(bytes32 flag))` est exactement le Keccak-256 des 32 octets de `flag`. Le contrat stocke `encryptedFlag = flag XOR key` et `hashedFlag = keccak256(flag)`. Comme la clé n'a que 16 bits d'entropie, tester 65536 candidats avec PyCryptodome prend moins d'une seconde, et chaque candidat donne directement un `flag` à hacher pour vérifier.

Sur une autre instance lancée plus tard, `encryptedFlag` était différent (`...12a821`) et la clé aussi (`0xa375`), mais le `flag` retrouvé restait le même (`...120b54`). La clé est donc régénérée aléatoirement sur 16 bits à chaque instance, tandis que le secret de 32 octets et `hashedFlag` restent constants.

Ce « secret » récupéré est un `bytes32` binaire improbable, pas une chaîne ASCII : ce n'est pas le flag CTF final. Celui-ci n'est délivré par `/flag` qu'une fois le contrat marqué résolu.

## Prendre la place du solver

On envoie `talk(bytes32 key)` depuis notre `WALLET_ADDR` avec la `PRIVKEY` fournie :

```bash
cast send --rpc-url "$RPC" --private-key "$PRIVKEY" \
  "$TARGET" 'talk(bytes32)' 0x000000000000000000000000000000000000000000000000000000000000d798
```

`msg.sender` est notre wallet, qui est bien `PLAYER` : le contrat exécute donc `solver = PLAYER` et émet `Voice(5)`. On vérifie :

```bash
cast call --rpc-url "$RPC" "$SETUP" 'isSolved()(bool)'
# true
```

Il ne reste plus qu'à interroger l'endpoint `/flag` avec le cookie de session :

```bash
curl -sS -b cookies.txt 'https://blockchain-bsides-secret.challenges.bsides.shellmates.club/flag'
```

La réponse est :

```json
{"flag":"shellmates{TrUst_bYt3COD3_Not_coMp1LEr_Prom1Ses}","message":"Congratulations!","success":true}
```

## Le script complet

Le script `challenges/blockchain/the-bsides-secret/solve.py` enchaîne tout le parcours : PoW, lancement, lecture du stockage, bruteforce sur 16 bits, recoupement avec l'historique on-chain via les logs `Voice(5)`, envoi de `talk`, vérification de `isSolved` et récupération du flag. Il a été testé de bout en bout sur une instance fraîche.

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

## Le flag

```text
shellmates{TrUst_bYt3COD3_Not_coMp1LEr_Prom1Ses}
```
