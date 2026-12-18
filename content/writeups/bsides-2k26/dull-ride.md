# Dull Ride — Blockchain (id 124)

## Énoncé

> If you don't solve this challenge, I won't author blockchain challenges anymore.
>
> - [Play](https://blockchain-dull-ride.challenges.bsides.shellmates.club/)
>
> **Author:** 0xkryvon

Deux contrats sont fournis : `DullRide.sol` (qui définit le contrat `Guess`) et `Setup.sol`. Le portail lance une instance Anvil par joueur, protégée par le même Proof-of-Work pwn.red que les autres challenges blockchain, et expose `/flag` quand le contrat `Setup` est résolu.

## 1. Analyse des contrats

`DullRide.sol` :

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

`Setup.sol` :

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

Le fonctionnement est direct :

1. le contrat `Guess` stocke uniquement le hash `keccak256(abi.encode(n))` d'un nombre secret `n` ;
2. la fonction `guess(n)` vérifie que le hash correspond et, si oui, met `solved = true` ;
3. `Setup.isSolved()` renvoie simplement `guessContract.solved()`.

Il n'y a aucun contrôle d'accès : n'importe quelle adresse peut appeler `guess(n)`. Tout le challenge consiste donc à trouver le nombre `n`.

## 2. L'énigme : le nombre taxicab(2)

L'indice du contrat est explicite :

> « I am the smallest number that can be written as the sum of two positive cubes in two different ways. »

C'est la définition du **nombre taxicab(2)**, rendu célèbre par l'anecdote de Hardy et Ramanujan : **1729**.

On vérifie :

```text
1^3  + 12^3 = 1    + 1728 = 1729
9^3  + 10^3 = 729  + 1000 = 1729
```

C'est bien le plus petit entier positif ayant deux représentations distinctes comme somme de deux cubes positifs.

## 3. Vérification du hash

`abi.encode(n)` pour un `uint256` est simplement l'entier codé sur 32 octets big-endian. Pour `1729 = 0x6c1` :

```bash
$ cast abi-encode "f(uint256)" 1729
0x00000000000000000000000000000000000000000000000000000000000006c1

$ cast keccak $(cast abi-encode "f(uint256)" 1729)
0x76771c02f9df833c35efe606b1301d192e9d94d2e76a17acdf31b47424f1a210
```

On retrouve exactement la constante `ANSWER` du contrat :

```text
0x76771c02f9df833c35efe606b1301d192e9d94d2e76a17acdf31b47424f1a210
```

Équivalent en Python :

```python
from Crypto.Hash import keccak
h = keccak.new(digest_bits=256)
h.update((1729).to_bytes(32, "big"))
print(h.hexdigest())
# 76771c02f9df833c35efe606b1301d192e9d94d2e76a17acdf31b47424f1a210
```

La réponse est donc bien `1729`.

## 4. Résolution sur l'instance distante

Le script `solve.py` du dossier challenge fait tout le parcours. Le portail fonctionne comme pour The BSides Secret / The Casbah Wraith :

1. `GET /challenge` renvoie `s.<d_b64>.<x_b64>` avec `d = 10000` ;
2. on calcule `d` fois `x = 1 XOR pow(x, 2^1277, 2^1279 - 1)` puis on renvoie `s.` + base64 de `x` sur 160 octets ;
3. `POST /solution` débloque l'instance ;
4. `POST /launch` renvoie le RPC Anvil, la clé privée du wallet, l'adresse de `Setup` et l'adresse du wallet.

Exécution réelle :

```bash
cd /home/marouane/Downloads/bsidesCTF/challenges/blockchain/dull-ride
python3 solve.py
```

Sortie (extraits) :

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

Les commandes `cast` équivalentes, si on veut refaire les étapes à la main :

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

# Vérifier
cast call --rpc-url "$RPC" "$SETUP" 'isSolved()(bool)'
# true
cast storage --rpc-url "$RPC" 0x7153627Bf9f66e7481dC34a27940f176E9897001 0
# 0x...0001  -> bool solved = true
```

Puis `GET /flag` avec le cookie de session du portail renvoie le flag.

## 5. Flag

```text
shellmates{r4m4nuj4n_w0uld_b3_pr0ud}
```

## Pourquoi ça marche / leçons

- **Un hash n'est pas un chiffrement.** Le contrat ne cache pas le nombre au sens cryptographique : il en stocke seulement l'empreinte. Si la valeur cherchée appartient à un petit espace ou est un nombre célèbre (ici 1729), il suffit de la retrouver par réflexion, par force brute, ou en vérifiant des candidats connus contre le hash.
- **La réponse est dans l'énoncé.** « Plus petit nombre somme de deux cubes positifs de deux façons différentes » est une définition mathématique classique : le nombre taxicab(2) vaut 1729. Lire attentivement l'énoncé et le commentaire du contrat donne la piste.
- **Vérifier avant d'envoyer une transaction.** Le hash `ANSWER` permet de confirmer que 1729 est bien la bonne réponse : `keccak256(abi.encode(1729)) == ANSWER`. Pas besoin de deviner ni de soumettre à l'aveugle.
- **Aucun contrôle d'accès sur `guess`.** La fonction est publique ; une fois la bonne valeur trouvée, n'importe quel compte peut la fournir. Le wrapper `Setup` sert uniquement à exposer un `isSolved()` standard au portail.
- **Comprendre `abi.encode`.** Pour un `uint256`, l'encodage ABI est le big-endian sur 32 octets, d'où `keccak256(0x00...06c1)`. C'est important pour recalculer le hash avec `cast keccak` ou Python.

## Fichiers

- `challenges/blockchain/dull-ride/solve.py` — solveur complet (PoW, lancement, lecture de `guessContract`, appel `guess(1729)`, vérification `isSolved`, récupération du flag).
