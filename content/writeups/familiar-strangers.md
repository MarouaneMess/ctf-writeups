# Familiar Strangers — AlphaCTF 2026

**Category:** OSINT  
**Points:** 362  
**Author:** BBT  
**Flag:** `Alphactf{ghost_watchers_phasmophobia_106665_not_lonely_20180109}`

> Two games feel strangely similar. Find out why.

The challenge showed two screenshots from different games with an
unmistakably similar environment. The goal was to identify the shared 3D asset,
its marketplace ID, its publisher, and the date of the original demo video.

---

## 1. Identifying the games

```text
capture_01 : Ghost Watchers
capture_02 : Phasmophobia
```

Both games use the same abandoned-school environment, which is why the
screenshots looked like the same place.

## 2. Finding the shared asset

Searching for the environment led to a marketplace listing:

```text
asset            : HQ Abandoned School (Modular)
marketplace ID   : 106665
publisher handle : not_lonely
```

The publisher's demo video was dated:

```text
2018-01-09
```

## 3. Building the flag

The challenge rules specified the exact format:

- full game titles, in capture order;
- publisher handle in lowercase;
- numeric marketplace ID;
- video date as `YYYYMMDD`.

```text
Alphactf{ghost_watchers_phasmophobia_106665_not_lonely_20180109}
```

## 4. Takeaway

The environments were not copied from each other — both games licensed the same
commercial asset. OSINT challenges often hinge on that distinction: look for the
common source rather than trying to prove one game copied another.
