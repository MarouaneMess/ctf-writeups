# maynsach — AlphaCTF 2026

**Category:** Miscellaneous  
**Points:** 378  
**Author:** N0V4  
**Flag:** `Alphactf{git_m4_y3n5ach_w4l0u}`

> “Maynsach” is Darija for “forget it” — but Git rarely forgets.

A Git forensics challenge. The flag was split across a deleted commit, a stash,
and a dangling blob, all recoverable from the repository's object database.

---

## 1. Looking at the history

```bash
git log --all --oneline --decorate
git reflog --all
```

The reflog and `--all` showed a commit that was no longer on any branch:

```bash
git show 6406d33
```

That commit contained the first fragment:

```text
Alphactf{git_m4
```

## 2. The stash

The second fragment was in a stash entry:

```bash
git stash list
git show 'stash@{0}'
```

```text
_y3n5ach
```

## 3. The dangling blob

Deleted objects are not necessarily removed from the object database. `fsck`
lists unreachable objects, and `cat-file` reads them:

```bash
git fsck --full --no-reflogs --unreachable
git cat-file -p 5fe4a70
```

The dangling blob contained:

```text
_w4l0u}
```

## 4. Assembling

```text
Alphactf{git_m4 + _y3n5ach + _w4l0u}
```

```text
Alphactf{git_m4_y3n5ach_w4l0u}
```

## 5. Takeaway

A `git clone` can contain far more than the current branch tip. Reflogs,
stashes, `--all` refs, and dangling objects are all part of the repository. If a
secret was committed and then “deleted”, assume it is still in `.git` until the
object database is garbage-collected — and sometimes even after that.
