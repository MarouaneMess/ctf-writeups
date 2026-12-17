# The BSides Secret — Blockchain (id 88)

## Énoncé

> A message was hidden in the BSides Algiers blockchain oracle.  
> Can you uncover its secret and prove it belongs to you?
>
> - [Play](https://blockchain-bsides-secret.challenges.bsides.shellmates.club/)
>
> **Author:** 0xkryvon

Deux contrats Solidity sont fournis : `Setup.sol` et `BSidesSecret.sol`. L'interface web de challenge fait tourner une instance Anvil par joueur et expose un portail avec un Proof-of-Work et un endpoint `/flag`.

## Les contrats

`BSidesSecret.sol` (partie utile) :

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

`Setup.sol` :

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

Pour résoudre le challenge, il faut donc que `BSidesSecret.solver` soit égal à notre adresse `PLAYER`, ce qui veut dire appeler `talk(key)` avec la bonne clé. Les commentaires du contrat (« Legacy ABI note », « Archived RPC note », « accessor order is reversed ») sont du lore/misdirection : le bytecode déployé correspond bien au code fourni.

## 1. Résoudre le Proof-of-Work et lancer l'instance

La page `/` charge :

- `GET /challenge` → `{"challenge":"s.<b64 d>.<b64 x>"}`
- `POST /solution` avec `{"solution": "<s.b64...>"}` après calcul du PoW
- `POST /launch` → crée l'instance Anvil et renvoie les credentials
- `POST /kill`, `GET /status`, `GET /data`, `GET /flag`

Le code JS du site montre l'algorithme du PoW pwn.red. Le challenge contient un entier `d` (4 octets big-endian, ici `10000`) et un `x` sur 1279 bits. Il faut calculer :

```text
pour i de 0 à d-1 :
    x = 1 XOR pow(x, 2^1277, 2^1279 - 1)
```

Puis renvoyer `s.` + base64(x, 160 octets). En Python avec `gmpy2`, les 10 000 itérations prennent environ 7,7 secondes (environ 91 s avec `pow` natif de Python).

Une fois `/solution` accepté :

```json
{"message":"Challenge solved successfully"}
```

`POST /launch` renvoie les credentials (l'URL RPC contient un token propre à l'instance) :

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

On garde le cookie de session HTTP pour appeler `/flag` à la fin.

## 2. Inspecter la chaîne

Le RPC est un Anvil (`eth_chainId` = `0x7a69` = 31337). L'API filtre certaines méthodes dangereuses (`eth_accounts`, `anvil_nodeInfo`, `rpc_modules` renvoient `Method not allowed`), mais on a la clé privée du wallet fournie.

On interroge le contrat `Setup` avec `cast` :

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

On lit le stockage du contrat cible :

```bash
TARGET='0xEE5dC8aB994C8A1f06793B570de33B861cf37221'

cast storage --rpc-url "$RPC" "$TARGET" 0
# 0x1c1aa3904c1f8735a61e5bbfa63fc4cd023813439c25280d6f1366e24112dccc  -> encryptedFlag

cast storage --rpc-url "$RPC" "$TARGET" 1
# 0x64f1e50dc595df8beb7ba7bde64a40c3fdf604a1795a21245e1475ef75032941  -> hashedFlag

cast storage --rpc-url "$RPC" "$TARGET" 2
# 0x0000000000000000000000004223bc359adf82ee38e671e3a48123dab3d1623c  -> solver (déjà non nul !)
```

Bonne surprise : `solver` est déjà renseigné, mais par une autre adresse (`0x4223...`), pas par notre `PLAYER`. `Setup.isSolved()` est donc `false`. On comprend qu'une transaction historique a déjà réussi un appel à `talk`.

## 3. Retrouver la clé

Deux indices/chemins donnent la clé :

### a) L'historique de la chaîne

On regarde les blocs :

```bash
cast block 1 --full --rpc-url "$RPC"
cast block 2 --full --rpc-url "$RPC"
```

Le bloc 1 est le déploiement de `Setup` (qui déploie `BSidesSecret` via `new`). Le bloc 2 contient une transaction vers `TARGET` avec l'input :

```text
0x52eab0fa000000000000000000000000000000000000000000000000000000000000d798
```

`0x52eab0fa` est le sélecteur de `talk(bytes32)` et le paramètre est `0x...d798`. Cette transaction a émis l'événement `Voice(5)` (topic `0x8be939...`, severity 5), donc c'est une résolution réussie qui a mis `solver` à l'adresse de l'expéditeur. La calldata fuit donc directement la clé.

### b) Brute-force de la clé (16 bits)

En regardant la calldata, on voit que la clé n'est pas un vrai `bytes32` aléatoire : seuls les deux derniers octets sont non nuls (`0xd798`, soit 55192). On peut aussi le retrouver sans regarder les transactions, simplement en testant les 65536 clés possibles :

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

Résultat :

```text
0xd798
1c1aa3904c1f8735a61e5bbfa63fc4cd023813439c25280d6f1366e241120b54
```

Pourquoi ça marche ? `keccak256(abi.encode(bytes32 flag))` est simplement le Keccak-256 des 32 octets de `flag`. Le contrat stocke `encryptedFlag = flag XOR key` et `hashedFlag = keccak256(flag)`. Si la clé a seulement 16 bits d'entropie, on teste 65536 candidats en moins d'une seconde (avec PyCryptodome).

À noter : sur une autre instance lancée plus tard, `encryptedFlag` différait (`...12a821`), la clé aussi (`0xa375`), mais le résultat `flag` était le même (`...120b54`) : la clé est regénérée aléatoirement sur 16 bits à chaque instance, le secret de 32 octets reste identique et `hashedFlag` est constant.

Le « secret » récupéré est un `bytes32` binaire improbable, pas une chaîne ASCII : ce n'est pas le flag CTF final. Le flag final est délivré par `/flag` une fois le contrat marqué résolu.

## 4. Devenir `solver` et récupérer le flag

On envoie `talk(bytes32 key)` depuis notre `WALLET_ADDR` avec la `PRIVKEY` fournie :

```bash
cast send --rpc-url "$RPC" --private-key "$PRIVKEY" \
  "$TARGET" 'talk(bytes32)' 0x000000000000000000000000000000000000000000000000000000000000d798
```

`msg.sender` est notre wallet = `PLAYER`, donc le contrat fait `solver = PLAYER` et émet `Voice(5)`.

On vérifie :

```bash
cast call --rpc-url "$RPC" "$SETUP" 'isSolved()(bool)'
# true
```

Puis on appelle l'endpoint `/flag` du portail avec le cookie de session :

```bash
curl -sS -b cookies.txt 'https://blockchain-bsides-secret.challenges.bsides.shellmates.club/flag'
```

Réponse :

```json
{"flag":"shellmates{TrUst_bYt3COD3_Not_coMp1LEr_Prom1Ses}","message":"Congratulations!","success":true}
```

Le script `challenges/blockchain/the-bsides-secret/solve.py` fait tout le parcours (PoW, launch, lecture storage, brute-force 16 bits, `cast send`, vérification `isSolved`, `/flag`) et a été testé de bout en bout sur une instance fraîche.

## Flag

```text
shellmates{TrUst_bYt3COD3_Not_coMp1LEr_Prom1Ses}
```

## Pourquoi ça marche / leçons

- **Ne pas se fier au `private` Solidity** : `private` signifie seulement que les autres contrats ne peuvent pas y accéder par le langage ; tout le monde peut lire les slots de stockage via `eth_getStorageAt` (ou `cast storage`).
- **Espace de clés trop petit** : une clé `bytes32` n'est sûre que si elle a réellement 256 bits d'entropie. Ici seuls 16 bits sont utilisés, donc un brute-force de 65536 candidats retrouve la clé en un éclair.
- **Le hash seul ne suffit pas normalement** : retrouver `flag` depuis `keccak256(flag)` serait impossible s'il n'y avait pas la faiblesse de la clé. C'est la combinaison `encryptedFlag`, clé courte et hash qui permet de vérifier chaque candidat.
- **Les transactions historiques parlent** : une transaction réussie qui émet `Voice(5)` laisse sa calldata en clair sur la chaîne. Ici elle contenait directement la clé `0xd798`.
- **Vérifier le contrat déployé** : les commentaires du source sont trompeurs ; c'est le bytecode et le stockage on-chain qui font foi.
- **Récupérer le flag au bon endroit** : le secret on-chain (`bytes32` binaire) n'est pas le flag CTFd ; il faut rendre `Setup.isSolved()` vrai puis demander `/flag`.
