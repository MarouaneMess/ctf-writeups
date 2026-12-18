# Patchwork — Misc (id 121)

## Énoncé

> Ten clients trained one model together. Nobody shared a picture, only gradients.
>
> Recover what they trained on.
>
> **Author:** L'coach

On dispose de `patchwork.zip` qui contient :

- `client.py` : le code exécuté par les clients ;
- `global.pt` : les poids du modèle LeNet partagé avant l'entraînement ;
- `updates/*.pt` : dix fichiers (noms aléatoires) contenant chacun la liste des gradients renvoyés par un client.

Le brief du challenge donne trois pistes :

- un gradient calculé sur un seul exemple dit énormément sur cet exemple ;
- il faut comprendre ce que fait la cross-entropy sur la dernière couche, pour la bonne classe et pour les autres ;
- une recherche qui part du bruit n'arrive pas toujours (il faudra parfois relancer l'optimisation avec un autre tirage).

## 1. Comprendre le modèle et les gradients

`client.py` définit un petit LeNet :

```python
class LeNet(nn.Module):
    def __init__(self):
        super().__init__()
        self.body = nn.Sequential(
            nn.Conv2d(1, 12, kernel_size=5, padding=2, stride=2), nn.Sigmoid(),
            nn.Conv2d(12, 12, kernel_size=5, padding=2, stride=2), nn.Sigmoid(),
            nn.Conv2d(12, 12, kernel_size=5, padding=2, stride=1), nn.Sigmoid(),
        )
        self.fc = nn.Sequential(nn.Linear(12 * 8 * 8, POSITIONS))
```

avec `POSITIONS = 10`. Un client possède **un patch** `1x1x32x32` (valeurs dans `[0,1]`) et une **position** `position ∈ {0,…,9}`. Il calcule :

```python
loss = F.cross_entropy(net(patch), torch.tensor([position]))
return list(torch.autograd.grad(loss, net.parameters()))
```

et renvoie la liste des gradients pour tous les paramètres. Aucune image n'est transmise : on a seulement `global.pt` (les poids initiaux, communs) et 10 listes de gradients.

C'est exactement le cadre de l'attaque **DLG (Deep Leakage from Gradients)**, avec l'amélioration **iDLG** pour retrouver le label.

## 2. Retrouver les labels sans optimiser

Pour la cross-entropy, le gradient par rapport au biais de la dernière couche vaut :

$$
\nabla_{b} L = \operatorname{softmax}(z) - e_y
$$

où `y` est la classe correcte et `e_y` le vecteur one-hot. Donc :

- la composante de la bonne classe est négative (proche de `-1`),
- les autres composantes sont positives et somment à `1`.

Il suffit de regarder l'indice du minimum du gradient du biais `fc.0.bias` (le dernier tenseur de la liste) :

```python
delta = target[-1]          # gradient du biais fc
label = int(delta.argmin())
```

En pratique on obtient pour chaque fichier :

| fichier | label (position) |
|---|---:|
| `1027c4d1.pt` | 5 |
| `1e2feb89.pt` | 7 |
| `2265b1f5.pt` | 0 |
| `414c343c.pt` | 6 |
| `7ed4d57b.pt` | 8 |
| `91b7584a.pt` | 1 |
| `c2ce6f44.pt` | 9 |
| `c386bbc4.pt` | 4 |
| `cd613e30.pt` | 3 |
| `d8f16adf.pt` | 2 |

Les labels sont tous distincts : chaque client correspond à une position du puzzle (0 à 9), ce qui confirme l'hypothèse du « patchwork ».

## 3. Récupérer aussi les features exactes

Pour la couche linéaire finale, le gradient des poids est :

$$
\nabla_{W} L = (\operatorname{softmax}(z) - e_y) \, h^\top
$$

où `h` est le vecteur de features de taille 768 sorti du `body` (aplati). Comme on connaît `delta = softmax(z) - e_y` par le gradient du biais, on peut isoler **exactement** `h` sur la ligne de la vraie classe :

```python
feat = target[6][label] / delta[label]   # target[6] = gradient de fc.weight
```

Ce n'est pas strictement nécessaire pour DLG mais ça stabilise énormément l'inversion : on impose à la fois les gradients et les features.

## 4. Inverser le réseau pour retrouver le patch

On cherche une image `x = sigmoid(z) ∈ [0,1]^{1×1×32×32}` telle que, lorsqu'on refait une passe avant + backward sur `LeNet(global.pt)` avec le label connu, on retrouve les mêmes gradients que le client.

On optimise donc `z` avec L-BFGS (float64) en minimisant :

- l'erreur relative sur chaque tenseur de gradient ;
- l'erreur relative sur le vecteur de features `h`.

Le cœur du solveur (voir `solve.py`) :

```python
loss = F.cross_entropy(net.fc(feat_rec), torch.tensor([label]))
grads = torch.autograd.grad(loss, params, create_graph=True)

Lg = sum((((g - t) ** 2).mean() / (t ** 2).mean().clamp_min(1e-16))
         for g, t in zip(grads, target))
Lf = ((feat_rec - feat) ** 2).mean() / (feat ** 2).mean().clamp_min(1e-16)
L = Lg + 5.0 * Lf
```

Initialisation : `z = 0` (donc `x = 0.5` partout) ou bruit gaussien selon le seed. On fait jusqu'à 4 redémarrages si la loss de gradient ne descend pas sous `1e-4`. C'est le sens de la piste « une recherche qui part du bruit n'arrive pas toujours » : sur un ou deux patchs, le premier essai depuis le bruit reste coincé dans un minimum local ; un second seed converge.

Exemples de pertes finales obtenues :

```text
1027c4d1: label=5  loss_grad=6.7e-06  loss_feat=3.4e-07
1e2feb89: label=7  loss_grad=2.2e-05  loss_feat=9.8e-07
2265b1f5: label=0  loss_grad=3.2e-05  loss_feat=1.6e-06
7ed4d57b: label=8  loss_grad=6.5e-05  loss_feat=3.2e-06
...
```

Les gradients reconstruits coïncident à ~1e-5 près avec ceux fournis : les images retrouvées sont donc les vraies (aux pixels saturés près, le fond blanc/noir étant écrasé par la sigmoïde).

## 5. Remettre les patches dans l'ordre

Chaque patch retrouvé est une image 32×32. On les range selon leur position `0..9`.

- En les mettant en grille 5×2 ou 2×5, on obtient des morceaux de lettres sans texte lisible.
- En les plaçant **côte à côte horizontalement** dans l'ordre 0→9, on obtient une bande de 320×32 pixels qui contient le texte :

```text
gr4d13nts_n3v3r_f0rg3t
```

L'image reconstruite est sauvegardée dans `recovered_phrase.png` (et les patches individuels dans `patch_*.png`). Tesseract lit parfois `gr4disnts_ n3v3r_fOrg3t` à cause du lissage, mais l'image agrandie montre bien le `1` de `gr4d13nts` et le `0` de `f0rg3t` (leet speak : *gradients never forget*).

![Phrase reconstruite par inversion des gradients](img/bsides/patchwork-phrase.png)

*Image reconstruite à partir des 10 patchs de gradients : `gr4d13nts_n3v3r_f0rg3t`.*

## 6. Flag

Le flag est la phrase encadrée par le format habituel :

```text
shellmates{gr4d13nts_n3v3r_f0rg3t}
```

## Pourquoi ça marche / leçons

- **Un gradient n'est pas anonyme.** Pour un réseau et un seul exemple, le gradient contient assez d'équations pour reconstruire l'entrée. Le fait que tous les clients partent des mêmes poids `global.pt` rend l'attaque directe.
- **La cross-entropy fuit le label.** Le signe du gradient du biais final donne la classe (`-1` sur la bonne classe), ce qui enlève l'ambiguïté de l'optimisation (iDLG).
- **Le gradient de la couche linéaire donne directement les features**, ce qui aide beaucoup la convergence.
- **Attention aux initialisations** : DLG depuis du bruit peut tomber dans un mauvais minimum local ; plusieurs seeds ou une initialisation à 0.5 évitent ça.
- **Le format du puzzle est une information** : ici les 10 positions fournies par les labels donnaient directement l'ordre de lecture horizontal.

Script complet : [`solve.py`](../../../challenges/misc/patchwork/solve.py).
