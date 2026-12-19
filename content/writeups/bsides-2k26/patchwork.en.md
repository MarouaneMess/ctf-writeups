# Patchwork — Misc (id 121)

> Ten clients trained one model together. Nobody shared a picture, only gradients.
>
> Recover what they trained on.
>
> **Author:** L'coach

We're given `patchwork.zip`, containing three things: `client.py`, the code each client runs; `global.pt`, the weights of a shared LeNet before training; and an `updates/` folder with ten `.pt` files with random names, each holding the list of gradients returned by one client. No image ever travelled between the clients and the server — only those gradients.

The challenge statement and hints point us in the right direction: a gradient computed on a single example says a lot about that example, we should look at what cross-entropy does on the last layer (both for the correct class and the others), and a search starting from noise doesn't always succeed — sometimes we'll need to rerun the optimization with another draw.

## What a client actually does

Opening `client.py` reveals the model architecture:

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

with `POSITIONS = 10`. A client holds a patch of shape `1x1x32x32` with values in `[0,1]`, along with a position `position ∈ {0,…,9}`. It runs the forward pass and computes the following loss:

```python
loss = F.cross_entropy(net(patch), torch.tensor([position]))
return list(torch.autograd.grad(loss, net.parameters()))
```

The result is returned as a list of gradients, one tensor per parameter, in the exact order of `net.parameters()`. We are squarely in the setting of the **DLG (Deep Leakage from Gradients)** attack, with the **iDLG** trick to recover the label without running an optimization.

## The label falls straight out of the output bias

For cross-entropy, the gradient with respect to the last layer's bias has a very simple form:

$$
\nabla_{b} L = \operatorname{softmax}(z) - e_y
$$

where `z` is the logit vector, `y` the correct class, and `e_y` the corresponding one-hot vector. The correct class component is therefore `softmax(z)[y] - 1`, a negative value close to `-1`, while the nine other components are positive and sum to `1`. The minimum of the vector unambiguously identifies the class.

The bias gradient of `fc.0` is the last element of the returned list. We can extract it in one line:

```python
delta = target[-1]          # fc bias gradient
label = int(delta.argmin())
```

Applying this to the ten files gives the following positions:

| file | label (position) |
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

The ten labels are all different and cover `0` through `9`. Each client therefore corresponds to a precise piece of the puzzle, which fits the "patchwork" theme perfectly.

## Exact features as a bonus

We don't have to stop at the label. For the final linear layer, the weight gradient is:

$$
\nabla_{W} L = (\operatorname{softmax}(z) - e_y) \, h^\top
$$

where `h` is the 768-dimensional feature vector produced by the `body` and flattened. Since `delta = softmax(z) - e_y` is already known from the bias gradient, we can isolate `h` exactly on the row of the true class:

```python
feat = target[6][label] / delta[label]   # target[6] = fc.weight gradient
```

This isn't strictly required for DLG, but enforcing these features in addition to the gradients stabilizes the inversion enormously: instead of only looking for an image whose gradients match, we also constrain the network's internal activations.

## Inverting the network, patch by patch

The goal now is to recover an image `x = sigmoid(z) ∈ [0,1]^{1×1×32×32}` such that, if we run a forward pass followed by a backward pass on `LeNet` loaded with `global.pt` and the known label, we get the same gradients the client sent. We therefore optimize the logits `z` with L-BFGS in float64, minimizing two terms:

- the relative error on each gradient tensor;
- the relative error on the feature vector `h`.

The core of the solver looks like this:

```python
loss = F.cross_entropy(net.fc(feat_rec), torch.tensor([label]))
grads = torch.autograd.grad(loss, params, create_graph=True)

Lg = sum((((g - t) ** 2).mean() / (t ** 2).mean().clamp_min(1e-16))
         for g, t in zip(grads, target))
Lf = ((feat_rec - feat) ** 2).mean() / (feat ** 2).mean().clamp_min(1e-16)
L = Lg + 5.0 * Lf
```

The tricky part is initialization. Starting from `z = 0` gives a uniformly gray initial image (`x = 0.5`); with a different seed we start from Gaussian noise with standard deviation 0.8. On some patches, the first attempt from noise stays stuck in a local minimum and the gradient loss never drops. The script therefore allows up to four restarts and keeps the best solution; it stops as soon as `Lg < 1e-4`. That's exactly what the brief's hint about searches starting from noise was warning us about.

A few final losses after convergence:

```text
1027c4d1: label=5  loss_grad=6.7e-06  loss_feat=3.4e-07
1e2feb89: label=7  loss_grad=2.2e-05  loss_feat=9.8e-07
2265b1f5: label=0  loss_grad=3.2e-05  loss_feat=1.6e-06
7ed4d57b: label=8  loss_grad=6.5e-05  loss_feat=3.2e-06
...
```

The recomputed gradients match the provided ones to within about `1e-5`. The recovered images are therefore faithful, up to saturated pixels: white or black backgrounds are slightly crushed by the sigmoid, but the shapes remain sharp.

## Putting the ten patches back in order

Each recovered patch is a 32×32 image. We now sort them by their position `0..9`. Arranged in a 5×2 or 2×5 grid, we only get letter fragments with no readable text. Placed side by side horizontally in the order `0 → 9`, they form a 320×32 strip that reveals the phrase:

```text
gr4d13nts_n3v3r_f0rg3t
```

The assembled image is saved as `recovered_phrase.png`, and the individual patches as `patch_*.png`. Tesseract sometimes reads `gr4disnts_ n3v3r_fOrg3t` because of the smoothing, but the enlarged image clearly shows the `1` in `gr4d13nts` and the `0` in `f0rg3t` — leet speak for *gradients never forget*.

![Phrase reconstructed by gradient inversion](img/bsides/patchwork-phrase.png)

*Image reconstructed from the 10 gradient patches: `gr4d13nts_n3v3r_f0rg3t`.*

## The full script

The script below covers the whole pipeline: extracting `patchwork.zip`, reading labels and features, inverting the network with multiple restarts, then assembling the horizontal strip.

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

## The flag

The phrase visible in the reconstructed strip, put back into the usual format, gives the flag:

```text
shellmates{gr4d13nts_n3v3r_f0rg3t}
```
