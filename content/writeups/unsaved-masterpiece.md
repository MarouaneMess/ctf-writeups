# AlphaCTF — Unsaved Masterpiece (Forensics, 500 pts)

**Author:** graychi
**Category:** Forensics
**Points:** 500
**Flag format:** `Alphactf{...}`

> Here is a memory dump, figure out what informations u can grab :)
>
> Download: `https://mega.nz/file/JYlyEIAI#vUaBdGpXUHofr-8Dntzauil2Gx3Hacxiw_yF6CLUk_g`

**Recovered flag:**

```
Alphactf{brr_whoosh_badum}
```

![Recovered Paint canvas](img/recovered_canvas.png)

![Flag close-up](img/flag_crop.png)

---

## TL;DR

- The archive contains a **Windows 10 crash dump** (`memory.dmp`, build 19041).
- `pslist` showed **`mspaint.exe` (PID 5600)** running, which fits the title “Unsaved Masterpiece”.
- I dumped the Paint process memory with Volatility 3.
- The canvas was sitting in three ~5.72 MB private bitmap buffers.
- The pixel stride was **1575 px** at 32 bpp. My first guesses (1024 and 1396) were wrong and looked like noise.
- Rendering the buffer at 1575 px wide and **flipping it vertically** (DIBs are stored bottom-up) revealed the hand-written flag.

---

## 1. First look at the dump

The MEGA file was `memdump.zip` (558,436,825 bytes). `megatools` wasn’t
installed on my machine, so I used Mega’s HTTP API directly with a small Python
script: request the file metadata, decrypt the AES-CBC attributes, then stream
the payload and AES-CTR-decrypt it. `mega-get`/`megadl` would do the same thing.

Checksum of the zip for reproducibility:

```text
sha256(memdump.zip) = 68b8a8203280a9d9f8c7ce61a29ec8d129e99c258a71d6ee38c700c612d3da2d
```

After extraction:

```text
memory.dmp   2,147,491,840 bytes
```

`file` gave:

```text
MS Windows 64bit crash dump, version 15.19041, 4 processors,
DumpType (0x1), 524288 pages
```

So this was a full Windows 10 x64 crash dump, roughly 2 GB uncompressed. I used **Volatility 3 (2.27.0)**. `windows.info` confirmed:

```text
Kernel Base : 0xf80643a0a000
DTB         : 0x1ad000
Is64Bit     : True
NTBuildLab  : 19041.1.amd64fre.vb_release.1912
SystemTime  : 2026-12-10 11:31:42 UTC
```

Note: the dump is big, so make sure you have enough disk space before extracting it. On my box the root filesystem was almost full, so I worked under `/dev/shm` (`tmpfs`) instead.

---

## 2. Finding the interesting process

`windows.pslist` and `windows.cmdline` showed the usual Windows noise, but one process immediately stood out:

```text
PID    ImageFileName   User                    CreateTime
5600   mspaint.exe     DESKTOP-9H6ND5Q\graychi 2026-12-10 11:29:29 UTC
```

The dump was taken at **11:31:42**, only about two minutes after Paint started. The challenge is called “Unsaved Masterpiece”, and Paint was the only user application running. That was the hint I needed.

There was no `notepad.exe` or `wordpad.exe`, so an unsaved text file was unlikely. Also, `windows.filescan` didn’t show any user documents or images on the Desktop/Downloads/Pictures that looked relevant — just Windows internals, caches, and app data. This reinforced the idea that the “masterpiece” existed only in Paint’s memory.

---

## 3. Dead ends (the part where I wasted time)

Before jumping to process memory, I tried the obvious shortcuts.

### 3.1 Raw flag search

I grepped the whole 2 GB dump for the flag in both ASCII and UTF-16LE, with several case variants:

```bash
grep -a -o -E '(Alphactf|AlphaCTF|alphactf)\{[^}]{0,300}\}' memory.dmp
```

and a small Python/`mmap` search for wide strings such as `A\x00l\x00p\x00h\x00a\x00c\x00t\x00f\x00{\x00`.

**Result:** nothing.

That actually makes sense in hindsight. If the flag was drawn or written inside Paint, it only exists as **pixels**, not as text.

### 3.2 Carving BMP/DIB headers

I scanned the Paint process dump for:

- `BM` file headers,
- `BITMAPINFOHEADER` (`biSize` = 40 / 108 / 124),
- plausible width/height/planes/bpp fields.

This found around a hundred candidates, but they were all tiny things like 48×48 icons, 24×24 UI glyphs, 3×3 brushes, and 1×1 bitmaps. **No large canvas.** The reason is that Paint’s canvas is a DIB section / device-dependent bitmap: the pixel buffer can be in a separate allocation, without a neat `BITMAPFILEHEADER` in front of it.

### 3.3 Carving PNG/JPEG/GIF

I also carved file signatures for PNG, JPEG, and GIF from the Paint dump.

Again: only small UI assets and Windows resources. No user image. So the drawing really was unsaved.

### 3.4 Looking at big white regions

I searched the dump for long runs of uniform white:

- `0xFFFFFFFF` (white, alpha = 0xFF)
- `0x00FFFFFF` (white, alpha = 0x00 — common for DIB sections)
- long byte runs of `0xFF`

There were several multi-megabyte white runs. I rendered them at common widths — 640, 768, 800, 1024, 1152, 1280, 1366, 1440, 1536, 1600, 1680, 1920, 2048, 2560 — and the results looked like random noise or DWM surfaces.

That was a dead end too, but it taught me something useful: **a mostly-white bitmap rendered at the wrong width turns sparse strokes into what looks like noise.**

### 3.5 Registry and other ideas

I tried to pull the display resolution from the registry (`ControlSet001\Control\Video`) hoping the canvas width would match the screen width. That key was empty in this dump, so it didn’t help.

I also briefly tried MFT/user-assist style artifacts, but they didn’t lead anywhere useful. The answer was always going to be the Paint canvas.

---

## 4. Dumping Paint’s memory

The important command:

```bash
vol -f memory.dmp windows.memmap --pid 5600 --dump
```

This produced `pid.5600.dmp`, about **349 MB**. The memmap output is a compacted dump of the process’s present pages, written in virtual-address order. Its log has columns:

```text
Virtual      Physical    Size    Offset in File   File output
0x33730000   0x79c3e000  0x1000  0x0              pid.5600.dmp
...
```

This detail matters later: to read a given VAD region, find the page row for its start virtual address, then read from the corresponding `Offset in File`.

Next I listed Paint’s virtual memory areas:

```bash
vol -f memory.dmp windows.vadinfo --pid 5600
```

Three private read/write regions immediately stood out, because they were the same size and had a large commit charge:

| Buffer | Virtual range | Size | File offset in memmap dump |
|---|---|---|---|
| A | `0x1df3b6e0000`–`0x1df3bc53fff` | `0x574000` (5,718,016 bytes) | `0x1170000` |
| B | `0x1df3bc60000`–`0x1df3c1d3fff` | `0x574000` | `0x16e4000` |
| C | `0x1df3c1e0000`–`0x1df3c753fff` | `0x574000` | `0x1c43000` |

Three identical ~5.72 MB allocations is exactly what you’d expect from Paint: the current canvas plus undo/redo/saved-state copies.

Buffer A was fully captured in the dump. Buffer B had missing/trimmed pages. Buffer C also worked and showed the same picture, which makes sense for a Paint undo copy.

The first bytes of each buffer were all `0xFF`, i.e. a white background. So I had the right objects.

---

## 5. The annoying part: finding the width

At first I “cleverly” noticed:

```text
5,718,016 = 1024 × 1396 × 4
```

So I rendered the buffer as 1024×1396 and as 1396×1024, both normal and vertically flipped.

Both looked like noise.

That was the main trap. The buffer size is page-rounded, so the width doesn’t have to divide it cleanly. I was fitting a rectangle to the allocation size instead of finding the actual row stride.

### The breakthrough: autocorrelation

Instead of guessing widths, I treated the buffer as a 1D stream of 32-bit pixels and asked: “At what lag does the data repeat?”

A bitmap has the same structure on row `y` and row `y+1`, so the row stride should show up as a strong autocorrelation peak, along with peaks at 2× and 3× the stride.

```python
import numpy as np
import numpy.fft as fft

blob = open("buffer_A.bin", "rb").read()
arr = np.frombuffer(blob, dtype="<u4")

# non-white mask: white is 0xFFFFFFFF in this buffer
mask = (arr != 0xFFFFFFFF).astype(np.float32)

m = mask[:4_000_000]
m = m - m.mean()

n = 1
while n < 2 * len(m):
    n <<= 1

F = fft.rfft(m, n)
ac = fft.irfft(F * np.conj(F), n)[:6000]
ac /= ac[0]

peaks = []
for lag in range(200, 5000):
    if ac[lag] > ac[lag - 1] and ac[lag] >= ac[lag + 1] and ac[lag] > 0.05:
        peaks.append((float(ac[lag]), lag))

peaks.sort(reverse=True)
print(peaks[:10])
```

Output:

```text
0.8579  1575
0.7532  3150
0.6490  4725
```

Those are the stride and its multiples: **1575, 3150, 4725**.

So the canvas width was **1575 pixels**, not 1024 or 1396. The image was 32 bpp, about 907 rows tall.

### Rendering it

```python
from PIL import Image
import numpy as np

blob = open("buffer_A.bin", "rb").read()
W = 1575
H = len(blob) // (W * 4)

arr = np.frombuffer(blob[:W * H * 4], dtype="<u4").reshape(H, W)

r = ((arr >> 16) & 0xFF).astype(np.uint8)
g = ((arr >> 8) & 0xFF).astype(np.uint8)
b = (arr & 0xFF).astype(np.uint8)

img = Image.fromarray(np.stack([r, g, b], axis=-1), "RGB")

# Windows DIBs with positive height are stored bottom-up
img.transpose(Image.FLIP_TOP_BOTTOM).save("canvas.png")
```

And there it was: a hand-drawn flower, some scribbles (“o wsb”, “watch u walk u”), and the flag written across the top.

The vertical flip was necessary because positive-height DIBs store the bottom row first. Before flipping, the handwriting looked upside-down; after flipping, it was perfectly readable.

---

## 6. Reading the flag

After cropping and enlarging the top line:

```text
Alphactf{brr_whoosh_badum}
```

The three “words” are onomatopoeia — `brr`, `whoosh`, `badum` — which fits the playful hand-drawn “masterpiece” theme. All lowercase, no spaces, underscores between the sound effects.

**Final flag:**

```
Alphactf{brr_whoosh_badum}
```

---

## 7. What actually mattered

A few takeaways from this challenge:

1. **“Unsaved” usually means process memory, not disk.**  
   If there are no user files in `filescan`, check the application that was open.

2. **Paint canvases are not BMP files.**  
   Carving for `BM`/`BITMAPINFOHEADER` can miss the pixel buffer entirely. The header and the bits can live in different allocations.

3. **Don’t trust the allocation size.**  
   `5,718,016 = 1024 × 1396 × 4` looked tempting, but the real stride was 1575. The allocation was page-rounded.

4. **Autocorrelation is a great stride finder.**  
   If an image looks like noise at every guessed width, let the data tell you the row stride. Peaks at `L`, `2L`, `3L` are a strong signal.

5. **Remember bottom-up DIBs.**  
   If the recovered image is upside-down, that’s not a rendering bug — it’s how the bitmap is stored.

6. **Search for UTF-16 on Windows, but don’t expect it to help with pixels.**  
   I did search wide strings, but the flag was drawn, so there was never any text to find.

---

## 8. Reproduction summary

```bash
# 1. Extract the memory dump
7z x memdump.zip

# 2. Identify the OS and processes
vol -f memory.dmp windows.info
vol -f memory.dmp windows.pslist
vol -f memory.dmp windows.cmdline

# 3. Dump Paint's process memory (PID 5600 here)
vol -f memory.dmp windows.memmap --pid 5600 --dump

# 4. Inspect Paint's VADs for large private bitmap buffers
vol -f memory.dmp windows.vadinfo --pid 5600

# 5. Extract a buffer using the memmap log's VA -> file-offset mapping,
#    then use autocorrelation to find the pixel stride.
#    For this dump: stride = 1575, 32 bpp, bottom-up DIB.

# 6. Render at width 1575, flip vertically, read the flag.
```

**Flag:** `Alphactf{brr_whoosh_badum}`
