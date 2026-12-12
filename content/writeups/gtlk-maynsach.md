# gtlk maynsach — AlphaCTF 2026

**Category:** Miscellaneous  
**Points:** 415  
**Author:** N0V4  
**Flag:** `Alphactf{7sebt_kh14s?_g1t_m4_yns4ch}`

> The sequel to *maynsach*: this time Git is actively hiding objects from you.

The second Git challenge used `git replace`, a packfile, an encrypted ZIP, and a
filename in an unreferenced tree. Each layer held one fragment.

---

## 1. The notes

The repository notes gave the start of the flag:

```text
Alphactf{7sebt_kh14s?
```

## 2. Replaced objects

`git replace` lets one object stand in for another without rewriting history.
That means the normal `git show` view can be a decoy. Listing the replacements
is the first step:

```bash
git replace -l
```

To read the raw objects without the replacements applied:

```bash
GIT_NO_REPLACE_OBJECTS=1 git fsck --full --no-reflogs --unreachable
GIT_NO_REPLACE_OBJECTS=1 git cat-file -p <object>
```

## 3. The ZIP in the packfile

One unreferenced blob was actually a ZIP archive:

```bash
git cat-file -p e677980985a0a0ea4613b841db76fb84534ba3ba > /tmp/vault.zip
unzip -P 4f99e64bb9d9ec1bd939379950430cd36ead9272 -p /tmp/vault.zip flag.txt
```

The password was a hexadecimal string found in the Git structure:

```text
4f99e64bb9d9ec1bd939379950430cd36ead9272
```

The archive revealed:

```text
_g1t_m4
```

## 4. The dangling tree

A dangling tree contained a filename that was itself the last fragment:

```text
_yns4ch}
```

## 5. Assembling

```text
Alphactf{7sebt_kh14s? + _g1t_m4 + _yns4ch}
```

```text
Alphactf{7sebt_kh14s?_g1t_m4_yns4ch}
```

## 6. Takeaway

Git has several layers of indirection that are easy to forget:

- `git replace` changes what history looks like;
- unreachable objects survive in packs;
- tree entries can encode data in filenames;
- blobs can be arbitrary file formats, not just text.

When a Git challenge feels “empty”, check the raw object database with
replacements disabled.
