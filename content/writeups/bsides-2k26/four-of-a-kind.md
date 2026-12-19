# Four Of A Kind — Crypto (500 pts)

On nous distribue une petite archive `dist.zip` qui ne contient qu'un fichier, `server.py` :

```python
import os
import signal
from hashlib import sha256

signal.alarm(120)
FLAG = os.environ.get("FLAG", "shellmates{dummy_flag}")
salt = os.urandom(8)
H = lambda x: int.from_bytes(sha256(salt + x).digest()[:8], "big")

print(f"salt = {salt.hex()}")
xs = [bytes.fromhex(input(f"card {i} > ")) for i in range(4)]
hs = [H(x) for x in xs]
if len(set(hs)) == 4 and hs[0] ^ hs[1] ^ hs[2] ^ hs[3] == 0:
    print(FLAG)
else:
    print("no hand")
```

Le service tourne sur `crypto-four-of-a-kind.challenges.bsides.shellmates.club:11103`. À chaque connexion, il tire un `salt` aléatoire de 8 octets, l'affiche en hexadécimal, puis attend quatre « cartes » encodées en hexadécimal. Pour chaque carte, il calcule les 8 premiers octets du SHA-256 de `salt || x`, interprétés comme un entier 64 bits en gros-boutiste, et n'accepte la main que si les quatre empreintes sont deux à deux distinctes et si leur XOR vaut zéro. Tout doit se faire en moins de 120 secondes, puisque `signal.alarm(120)` coupe le processus au bout de ce délai.

## Quatre empreintes de 64 bits à annuler

La fonction `H(x)` est donc une fonction de hachage de 64 bits, paramétrée par le `salt` de session. On cherche quatre entrées `x0, x1, x2, x3` telles que

```text
H(x0) ^ H(x1) ^ H(x2) ^ H(x3) = 0
```

avec les quatre valeurs `H(xi)` distinctes. Comme le sel change à chaque connexion, aucun précalcul n'est possible : tout doit être calculé pendant les deux minutes de la session.

Une collision classique `H(a) = H(b)` demanderait déjà environ `2^32` appels à SHA-256, ce qui est limite dans le temps imparti. Ici, le problème est un **4-XOR** sur 64 bits. L'approche naïve par paires se heurte au nombre de combinaisons : `N^2` paires pour une liste de taille `N`, impossible à garder en mémoire si `N` approche `2^32`.

C'est exactement le terrain de jeu de l'attaque de **Wagner** (generalized birthday attack) pour un `k`-XOR avec `k = 4` et `n = 64`. Sa complexité descend à environ `2^(n / (log2(4) + 1)) = 2^(64/3) ≈ 2^21,33` éléments par liste, ce qui est tout à fait gérable.

## Wagner en pratique : éliminer 22 bits à la fois

On coupe les empreintes de 64 bits en deux morceaux : les `B = 22` bits de poids faible, et les 42 bits du haut. L'idée est de fabriquer d'abord des paires dont le XOR est nul sur ces 22 bits, puis de recombiner deux telles paires pour annuler le reste.

Pour que les quatre cartes finales soient différentes et que les empreintes ne puissent pas coïncider trivialement, on répartit les entrées en quatre listes avec un octet de domaine distinct : `0x41`, `0x42`, `0x43`, `0x44`, suivi d'un compteur sur 4 octets et de trois octets nuls. Chaque carte fait donc 8 octets et s'envoie sous forme hexadécimale de 16 caractères.

Chaque liste contient `N = 4 000 000` empreintes. On trie `L0` et `L1` selon `h & ((1 << 22) - 1)` et on fusionne les groupes qui partagent les mêmes 22 bits de poids faible : le XOR des deux empreintes correspondantes a alors ses 22 bits bas à zéro. Le nombre de paires attendues est `N^2 / 2^22 ≈ 3,81 millions`. On fait de même avec `L2` et `L3`, ce qui donne deux listes `M01` et `M23` d'environ 3,81 millions de valeurs chacune.

Il reste à trier `M01` et `M23` sur l'empreinte XOR complète et à chercher une valeur présente dans les deux listes. Si `H(x0) ^ H(x1) = H(x2) ^ H(x3)`, alors le XOR des quatre est nul. Le nombre de solutions attendues vaut `M01 * M23 / 2^(64 - 22) ≈ (3,81e6)^2 / 2^42 ≈ 3,4`, donc la quasi-totalité des sessions trouve une main dès le premier match. Pour chaque candidat, le solveur recalcule les quatre empreintes à partir des indices et vérifie explicitement que le XOR est nul et que les quatre hashes sont distincts, comme le demande le serveur.

## Un solveur C++ piloté depuis Python

Calculer 16 millions de SHA-256 et trier des millions d'éléments est beaucoup plus confortable en C++. Le cœur du calcul est dans `four_solver.cpp` : il reçoit le sel en argument, construit les quatre listes, effectue les deux fusions et sort les quatre cartes hexadécimales dès qu'une main valide est trouvée.

```cpp
// Four Of A Kind solver: 4-XOR over 64-bit truncated SHA-256 using Wagner's algorithm
#include <bits/stdc++.h>
#include <openssl/sha.h>
using namespace std;

static const int B = 22;                 // bits matched in first merge
static const uint64_t MASK = (1ULL << B) - 1;
static const uint32_t N = 4000000;       // items per initial list

struct Item { uint64_t h; uint32_t idx; };
struct MItem { uint64_t h; uint32_t i1, i2; };

static uint8_t saltb[8];

static inline uint64_t H(int tag, uint32_t idx) {
    // input = 8 bytes: tag byte + 4-byte big-endian index + 3 zero bytes
    uint8_t msg[16];
    memcpy(msg, saltb, 8);
    msg[8] = (uint8_t)(0x41 + tag);
    msg[9] = (idx >> 24) & 0xff;
    msg[10] = (idx >> 16) & 0xff;
    msg[11] = (idx >> 8) & 0xff;
    msg[12] = idx & 0xff;
    msg[13] = msg[14] = msg[15] = 0;
    unsigned char d[SHA256_DIGEST_LENGTH];
    SHA256(msg, 16, d);
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | d[i];
    return v;
}

static string hex_input(int tag, uint32_t idx) {
    uint8_t b[8] = { (uint8_t)(0x41 + tag),
                     (uint8_t)((idx >> 24) & 0xff),
                     (uint8_t)((idx >> 16) & 0xff),
                     (uint8_t)((idx >> 8) & 0xff),
                     (uint8_t)(idx & 0xff), 0, 0, 0 };
    static const char *hx = "0123456789abcdef";
    string s;
    s.resize(16);
    for (int i = 0; i < 8; i++) { s[2*i] = hx[b[i] >> 4]; s[2*i+1] = hx[b[i] & 15]; }
    return s;
}

static void make_list(vector<Item>& v, int tag) {
    v.resize(N);
    for (uint32_t i = 0; i < N; i++) v[i] = { H(tag, i), i };
    sort(v.begin(), v.end(), [](const Item& a, const Item& b) {
        return (a.h & MASK) < (b.h & MASK);
    });
}

static vector<MItem> merge_lists(vector<Item>& A, vector<Item>& Bv) {
    vector<MItem> out;
    size_t expected = (size_t)((long double)N * N / (long double)(1ULL << B) * 1.05L) + 10;
    out.reserve(expected);
    size_t i = 0, j = 0;
    while (i < A.size() && j < Bv.size()) {
        uint64_t ka = A[i].h & MASK, kb = Bv[j].h & MASK;
        if (ka < kb) {
            uint64_t k = ka;
            while (i < A.size() && (A[i].h & MASK) == k) i++;
        } else if (kb < ka) {
            uint64_t k = kb;
            while (j < Bv.size() && (Bv[j].h & MASK) == k) j++;
        } else {
            size_t i2 = i, j2 = j;
            while (i2 < A.size() && (A[i2].h & MASK) == ka) i2++;
            while (j2 < Bv.size() && (Bv[j2].h & MASK) == kb) j2++;
            for (size_t p = i; p < i2; p++)
                for (size_t q = j; q < j2; q++)
                    out.push_back({ A[p].h ^ Bv[q].h, A[p].idx, Bv[q].idx });
            i = i2; j = j2;
        }
    }
    return out;
}

int main(int argc, char** argv) {
    if (argc < 2) { cerr << "usage: four_solver <salt_hex>\n"; return 1; }
    string sh = argv[1];
    if (sh.size() != 16) { cerr << "bad salt\n"; return 1; }
    for (int i = 0; i < 8; i++) saltb[i] = (uint8_t)stoul(sh.substr(2*i,2), nullptr, 16);

    cerr << "[*] building lists N=" << N << " B=" << B << "...\n";
    auto t0 = chrono::steady_clock::now();
    vector<Item> A, Bv;
    make_list(A, 0);
    auto t1 = chrono::steady_clock::now();
    cerr << "[*] list0 done " << chrono::duration<double>(t1-t0).count() << "s\n";
    make_list(Bv, 1);
    auto M12 = merge_lists(A, Bv);
    vector<Item>().swap(A); vector<Item>().swap(Bv);
    auto t2 = chrono::steady_clock::now();
    cerr << "[*] M12 size=" << M12.size() << " time=" << chrono::duration<double>(t2-t1).count() << "s\n";

    make_list(A, 2);
    make_list(Bv, 3);
    auto M34 = merge_lists(A, Bv);
    vector<Item>().swap(A); vector<Item>().swap(Bv);
    auto t3 = chrono::steady_clock::now();
    cerr << "[*] M34 size=" << M34.size() << " time=" << chrono::duration<double>(t3-t2).count() << "s\n";

    sort(M12.begin(), M12.end(), [](const MItem& a, const MItem& b){ return a.h < b.h; });
    sort(M34.begin(), M34.end(), [](const MItem& a, const MItem& b){ return a.h < b.h; });
    auto t4 = chrono::steady_clock::now();
    cerr << "[*] sorted merged lists time=" << chrono::duration<double>(t4-t3).count() << "s\n";

    size_t i = 0, j = 0, checked = 0;
    while (i < M12.size() && j < M34.size()) {
        if (M12[i].h < M34[j].h) { i++; continue; }
        if (M12[i].h > M34[j].h) { j++; continue; }
        uint64_t hh = M12[i].h;
        size_t i2 = i, j2 = j;
        while (i2 < M12.size() && M12[i2].h == hh) i2++;
        while (j2 < M34.size() && M34[j2].h == hh) j2++;
        for (size_t p = i; p < i2; p++) {
            for (size_t q = j; q < j2; q++) {
                uint32_t idx[4] = { M12[p].i1, M12[p].i2, M34[q].i1, M34[q].i2 };
                uint64_t hs[4];
                for (int k = 0; k < 4; k++) hs[k] = H(k, idx[k]);
                checked++;
                if ((hs[0]^hs[1]^hs[2]^hs[3]) == 0 &&
                    hs[0]!=hs[1] && hs[0]!=hs[2] && hs[0]!=hs[3] &&
                    hs[1]!=hs[2] && hs[1]!=hs[3] && hs[2]!=hs[3]) {
                    cerr << "[+] found after checking " << checked << " matches, total "
                         << chrono::duration<double>(chrono::steady_clock::now()-t0).count() << "s\n";
                    for (int k = 0; k < 4; k++) cout << hex_input(k, idx[k]) << "\n";
                    return 0;
                }
            }
        }
        i = i2; j = j2;
    }
    cerr << "[-] no solution found (checked " << checked << ")\n";
    return 2;
}
```

On le compile avec OpenSSL :

```bash
g++ -O3 -march=native -o four_solver four_solver.cpp -lcrypto
```

Le script Python `solve_four.py` se charge de la partie réseau : il ouvre la connexion, récupère le sel, appelle le binaire C++, envoie les quatre cartes une par une et lit la réponse finale.

```python
#!/usr/bin/env python3
import socket, subprocess, re, sys, time

HOST = 'crypto-four-of-a-kind.challenges.bsides.shellmates.club'
PORT = 11103
import os
SOLVER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'four_solver')

def recv_until(s, marker=b'> ', timeout=10):
    s.settimeout(timeout)
    data = b''
    while marker not in data:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    return data

def main():
    s = socket.create_connection((HOST, PORT), timeout=10)
    data = recv_until(s, b'card 0 > ')
    print(data.decode(errors='replace'))
    m = re.search(rb'salt = ([0-9a-fA-F]+)', data)
    salt = m.group(1).decode()
    t0 = time.time()
    out = subprocess.check_output([SOLVER, salt], stderr=subprocess.STDOUT, timeout=110)
    print(out.decode(errors='replace'))
    lines = [l.strip() for l in out.decode().splitlines() if re.fullmatch(r'[0-9a-f]{16}', l.strip())]
    assert len(lines) == 4, lines
    for i, line in enumerate(lines):
        s.sendall(line.encode() + b'\n')
        if i < 3:
            d = recv_until(s, b'> ', timeout=5)
            print(d.decode(errors='replace'), end='')
    s.settimeout(10)
    resp = b''
    try:
        while True:
            c = s.recv(4096)
            if not c: break
            resp += c
    except socket.timeout:
        pass
    print('FINAL RESPONSE:', resp.decode(errors='replace'))
    print('elapsed', time.time()-t0)
    m = re.search(rb'shellmates\{[^}]+\}', resp)
    if m:
        print('FLAG:', m.group(0).decode())

if __name__ == '__main__':
    main()
```

Une session complète ressemble à ceci :

```text
$ python3 solve_four.py
salt = 5eea983295aee0c1
card 0 >
[*] building lists N=4000000 B=22...
[*] list0 done 4.76129s
[*] M12 size=3816393 time=4.47257s
[*] M34 size=3812808 time=10.362s
[*] sorted merged lists time=1.60587s
[+] found after checking 1 matches, total 21.2202s
4100147959000000
42000db526000000
43000a3443000000
44002d85bc000000
card 1 > card 2 > card 3 >
FINAL RESPONSE: shellmates{th3_4byss_g4z3s_b4ck}
```

Tout tient largement dans les 120 secondes : une vingtaine de secondes ici, le premier match tombant directement sur une combinaison valide. On peut vérifier les quatre cartes indépendamment en Python :

```python
from hashlib import sha256
salt = bytes.fromhex('5eea983295aee0c1')
xs = [bytes.fromhex(x) for x in
      ['4100147959000000', '42000db526000000',
       '43000a3443000000', '44002d85bc000000']]
hs = [int.from_bytes(sha256(salt + x).digest()[:8], 'big') for x in xs]
assert len(set(hs)) == 4
assert hs[0] ^ hs[1] ^ hs[2] ^ hs[3] == 0
```

Les quatre empreintes sont bien distinctes et leur XOR est nul, ce qui confirme que le serveur renvoie bien le flag attendu.

**Flag : `shellmates{th3_4byss_g4z3s_b4ck}`**
