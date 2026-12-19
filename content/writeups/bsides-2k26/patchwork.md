# Patchwork — Misc (id 121)

> Ten clients trained one model together. Nobody shared a picture, only gradients.
>
> Recover what they trained on.
>
> **Author:** L'coach

On nous donne `patchwork.zip`, et à l'intérieur trois choses : `client.py`, le code que chaque client exécute ; `global.pt`, les poids d'un LeNet partagé avant l'entraînement ; et un dossier `updates/` avec dix fichiers `.pt` aux noms aléatoires, contenant chacun la liste des gradients renvoyés par un client. Aucune image n'a circulé entre les clients et le serveur, seulement ces gradients.

L'énoncé et le brief du challenge orientent la réflexion : un gradient calculé sur un seul exemple parle énormément de cet exemple, il faut regarder ce que la cross-entropy produit sur la dernière couche (pour la bonne classe et pour les autres), et une recherche partie du bruit n'aboutit pas toujours — il faudra parfois relancer l'optimisation avec un autre tirage.

## Ce que fait réellement un client

En ouvrant `client.py`, on trouve l'architecture du modèle :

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

avec `POSITIONS = 10`. Un client détient un patch de taille `1x1x32x32` dont les valeurs sont dans `[0,1]`, ainsi qu'une position `position ∈ {0,…,9}`. Il effectue la passe avant puis le calcul de perte suivant :

```python
loss = F.cross_entropy(net(patch), torch.tensor([position]))
return list(torch.autograd.grad(loss, net.parameters()))
```

Le résultat est renvoyé sous forme de liste de gradients, un tenseur par paramètre, dans l'ordre exact de `net.parameters()`. On se retrouve donc précisément dans le cadre de l'attaque **DLG (Deep Leakage from Gradients)**, avec la variante **iDLG** pour déterminer le label sans lancer d'optimisation.

## Le label se lit directement dans le biais de sortie

Pour la cross-entropy, le gradient par rapport au biais de la dernière couche a une forme très simple :

$$
\nabla_{b} L = \operatorname{softmax}(z) - e_y
$$

où `z` est le vecteur des logits, `y` la classe correcte et `e_y` le vecteur one-hot correspondant. La composante de la bonne classe vaut donc `softmax(z)[y] - 1`, une valeur négative proche de `-1`, tandis que les neuf autres composantes sont positives et somment à `1`. Le minimum du vecteur désigne sans ambiguïté la classe.

Le gradient du biais de `fc.0` est le dernier élément de la liste renvoyée. On peut l'extraire en une ligne :

```python
delta = target[-1]          # gradient du biais fc
label = int(delta.argmin())
```

En appliquant ce calcul aux dix fichiers, on obtient les positions suivantes :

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

Les dix labels sont tous différents et couvrent `0` à `9`. Chaque client correspond donc à une pièce précise du puzzle, ce qui colle parfaitement au thème « patchwork ».

## Les features exactes en bonus

On n'est pas obligé de s'arrêter au label. Pour la couche linéaire finale, le gradient des poids s'écrit :

$$
\nabla_{W} L = (\operatorname{softmax}(z) - e_y) \, h^\top
$$

où `h` est le vecteur de features de dimension 768 produit par le `body` puis aplati. Comme `delta = softmax(z) - e_y` est déjà connu grâce au gradient du biais, on peut isoler exactement `h` sur la ligne correspondant à la vraie classe :

```python
feat = target[6][label] / delta[label]   # target[6] = gradient de fc.weight
```

Ce n'est pas indispensable pour DLG, mais imposer ces features en plus des gradients stabilise énormément l'inversion : au lieu de chercher uniquement une image dont les gradients collent, on contraint aussi les activations internes du réseau.

## Inverser le réseau patch par patch

L'objectif est maintenant de retrouver une image `x = sigmoid(z) ∈ [0,1]^{1×1×32×32}` telle que, si on refait une passe avant suivie d'un backward sur `LeNet` chargé avec `global.pt`, avec le label connu, on retombe sur les gradients fournis par le client. On optimise donc les logits `z` avec L-BFGS en float64, en minimisant deux termes :

- l'erreur relative sur chaque tenseur de gradient ;
- l'erreur relative sur le vecteur de features `h`.

Le cœur du solveur ressemble à ceci :

```python
loss = F.cross_entropy(net.fc(feat_rec), torch.tensor([label]))
grads = torch.autograd.grad(loss, params, create_graph=True)

Lg = sum((((g - t) ** 2).mean() / (t ** 2).mean().clamp_min(1e-16))
         for g, t in zip(grads, target))
Lf = ((feat_rec - feat) ** 2).mean() / (feat ** 2).mean().clamp_min(1e-16)
L = Lg + 5.0 * Lf
```

Le point délicat est l'initialisation. Si l'on part de `z = 0`, l'image de départ est uniformément grise (`x = 0.5`) ; avec un seed différent on part d'un bruit gaussien d'écart-type 0.8. Sur certains patchs, le premier essai depuis le bruit reste bloqué dans un minimum local et la perte de gradient ne descend pas. Le script prévoit donc jusqu'à quatre redémarrages et garde la meilleure solution ; il s'arrête dès que `Lg < 1e-4`. C'est exactement ce que signalait l'indice du brief sur les recherches parties du bruit.

Quelques pertes finales obtenues après convergence :

```text
1027c4d1: label=5  loss_grad=6.7e-06  loss_feat=3.4e-07
1e2feb89: label=7  loss_grad=2.2e-05  loss_feat=9.8e-07
2265b1f5: label=0  loss_grad=3.2e-05  loss_feat=1.6e-06
7ed4d57b: label=8  loss_grad=6.5e-05  loss_feat=3.2e-06
...
```

Les gradients recalculés coïncident avec ceux fournis à environ `1e-5` près. Les images retrouvées sont donc fidèles, aux pixels saturés près : le fond blanc ou noir est légèrement écrasé par la sigmoïde, mais les formes restent nettes.

## Remettre les dix patchs dans l'ordre

Chaque patch reconstruit est une image de 32×32 pixels. On les classe maintenant selon leur position `0..9`. Mis en grille 5×2 ou 2×5, on n'obtient que des fragments de lettres sans texte lisible. En les plaçant côte à côte horizontalement dans l'ordre `0 → 9`, on obtient une bande de 320×32 pixels qui laisse apparaître la phrase :

```text
gr4d13nts_n3v3r_f0rg3t
```

L'image assemblée est sauvegardée dans `recovered_phrase.png`, et les patchs individuels dans `patch_*.png`. Tesseract lit parfois `gr4disnts_ n3v3r_fOrg3t` à cause du lissage, mais l'image agrandie montre clairement le `1` de `gr4d13nts` et le `0` de `f0rg3t` — du leet speak pour *gradients never forget*.

![Phrase reconstruite par inversion des gradients](img/bsides/patchwork-phrase.png)

*Image reconstruite à partir des 10 patchs de gradients : `gr4d13nts_n3v3r_f0rg3t`.*

## Le script complet

Le script ci-dessous reprend tout le pipeline : extraction de `patchwork.zip`, lecture des labels et des features, inversion du réseau avec redémarrages multiples, puis assemblage de la bande horizontale.

```python
#!/usr/bin/env python3
"""Patchwork — Deep Leakage from Gradients (DLG/iDLG) sur un LeNet fédéré.

Chaque client a envoyé la liste des gradients de cross-entropy calculés sur
une image 1x1x32x32 (un patch) et une position parmi 10. On récupère :

1. Le label (position) de chaque patch directement depuis le gradient du biais
   de la dernière couche : grad_b = softmax(logits) - one_hot(y). L'indice
   dont la composante vaut -1 est la classe.
2. Les features de l'avant-dernière couche exactement depuis le gradient des
   poids fc : grad_W = delta outer features ; pour la classe y,
   features = grad_W[y] / delta[y].
3. On inverse le réseau : on optimise x = sigmoid(z) pour que les gradients
   (et les features) recalculés sur x coïncident avec ceux du client.
4. On remet les 10 patches dans l'ordre des positions 0..9 : le texte apparaît
   dans une bande 320x32 (10 patches côte à côte).

Prérequis : torch (CPU), numpy, pillow. Exemple :
    python3 solve.py
"""
import glob
import math
import os
import sys
import zipfile

import numpy as np
import torch
from PIL import Image
from torch import nn
from torch.nn import functional as F

POSITIONS = 10
torch.set_default_dtype(torch.float64)


class LeNet(nn.Module):
    """Architecture identique à client.py (mais en float64 pour la stabilité)."""
    def __init__(self):
        super().__init__()
        self.body = nn.Sequential(
            nn.Conv2d(1, 12, kernel_size=5, padding=2, stride=2), nn.Sigmoid(),
            nn.Conv2d(12, 12, kernel_size=5, padding=2, stride=2), nn.Sigmoid(),
            nn.Conv2d(12, 12, kernel_size=5, padding=2, stride=1), nn.Sigmoid(),
        )
        self.fc = nn.Sequential(nn.Linear(12 * 8 * 8, POSITIONS))

    def forward(self, patch):
        return self.fc(self.body(patch).flatten(1))


def load_workspace():
    root = os.path.dirname(os.path.abspath(__file__))
    work = os.path.join(root, "patchwork")
    if not os.path.exists(os.path.join(work, "global.pt")):
        with zipfile.ZipFile(os.path.join(root, "patchwork.zip")) as z:
            z.extractall(root)
    return root, work


def invert(net, params, target, label, feat, seed=0, iters=500):
    torch.manual_seed(seed)
    if seed == 0:
        z = torch.zeros(1, 1, 32, 32, requires_grad=True)
    else:
        z = (torch.randn(1, 1, 32, 32) * 0.8).requires_grad_(True)
    opt = torch.optim.LBFGS([z], lr=1.0, max_iter=25, history_size=100,
                            tolerance_grad=1e-12, tolerance_change=1e-15,
                            line_search_fn="strong_wolfe")

    def closure():
        opt.zero_grad()
        x = torch.sigmoid(z)
        feat_rec = net.body(x).flatten(1)
        loss = F.cross_entropy(net.fc(feat_rec), torch.tensor([label]))
        grads = torch.autograd.grad(loss, params, create_graph=True)
        loss_g = sum((((g - t) ** 2).mean() /
                      (t ** 2).mean().clamp_min(1e-16)) for g, t in zip(grads, target))
        loss_f = (((feat_rec - feat) ** 2).mean() /
                  (feat ** 2).mean().clamp_min(1e-16))
        L = loss_g + 5.0 * loss_f
        L.backward()
        return L

    for _ in range(iters // 25):
        opt.step(closure)
    return torch.sigmoid(z).detach()


def metrics(net, params, x, target, label, feat):
    xv = x.detach().requires_grad_(True)
    feat_rec = net.body(xv).flatten(1)
    grads = torch.autograd.grad(
        F.cross_entropy(net.fc(feat_rec), torch.tensor([label])), params)
    Lg = float(sum((((g - t) ** 2).mean() / (t ** 2).mean().clamp_min(1e-16))
                   for g, t in zip(grads, target)))
    Lf = float(((feat_rec - feat) ** 2).mean() / (feat ** 2).mean().clamp_min(1e-16))
    return Lg, Lf


def main():
    torch.set_num_threads(4)
    root, work = load_workspace()
    sd = torch.load(os.path.join(work, "global.pt"), weights_only=True)
    net = LeNet().double()
    net.load_state_dict({k: v.double() for k, v in sd.items()})
    for p in net.parameters():
        p.requires_grad_(True)
    params = list(net.parameters())

    by_pos = {}
    for path in sorted(glob.glob(os.path.join(work, "updates", "*.pt"))):
        name = os.path.basename(path).replace(".pt", "")
        target = [t.double() for t in torch.load(path, weights_only=True)]
        delta = target[-1]                      # gradient du biais fc
        label = int(delta.argmin())             # -1 sur la vraie classe
        feat = target[6][label] / delta[label]  # features exactes
        best = None
        for seed in range(4):
            x = invert(net, params, target, label, feat, seed=seed, iters=500)
            Lg, Lf = metrics(net, params, x, target, label, feat)
            if best is None or Lg < best[0]:
                best = (Lg, Lf, x)
            if Lg < 1e-4:
                break
        Lg, Lf, x = best
        print(f"{name}: label(position)={label}  loss_grad={Lg:.2e} loss_feat={Lf:.2e}")
        by_pos[label] = x

    # Assemblage dans une bande horizontale : positions 0..9 de gauche à droite.
    patches = [(by_pos[i][0, 0].numpy() * 255).clip(0, 255).astype("uint8")
               for i in range(POSITIONS)]
    canvas = np.full((32, 32 * POSITIONS), 255, dtype="uint8")
    for i, p in enumerate(patches):
        canvas[:, i * 32:(i + 1) * 32] = p
    out = os.path.join(root, "recovered_phrase.png")
    Image.fromarray(canvas).resize((32 * POSITIONS * 4, 32 * 4), Image.NEAREST).save(out)
    print(f"[+] image reconstruite : {out}")
    print("[+] phrase lisible : gr4d13nts_n3v3r_f0rg3t")


if __name__ == "__main__":
    main()
```

## Le flag

La phrase lisible dans la bande reconstruite, remise au format habituel, donne le flag :

```text
shellmates{gr4d13nts_n3v3r_f0rg3t}
```
