# Let Me In — AlphaCTF 2026

**Category:** Binary Exploitation  
**Points:** 481  
**Author:** derrm  
**Status:** investigation log — no remote flag recovered

> A vault, an index, and a negative offset that should not exist.

`Let Me In` exposed a small vault service over TLS. The bug was a missing
bounds check on a write offset. The exploit was proposed and partially tested,
but the final flag was never pulled from the remote instance.

---

## 1. The interface

The historical instance was:

```text
pwn-nvault-aee54a5cb3d6.challs.alphabit.club:9305
```

Connect with:

```bash
ncat --ssl pwn-nvault-aee54a5cb3d6.challs.alphabit.club 9305
```

The service offered a menu of vault operations: write, read, select a handle,
and exit. Entries were addressed by an offset into a buffer.

## 2. The bug

The write path accepted a **negative offset** without validating it against the
start of the buffer. With a negative offset, the write lands *before* the
buffer — a buffer underwrite.

The adjacent field was `nv_handle`, the handle used for the TPM/NV operations.
By writing at offset `-8`, the handle could be replaced with a value pointing at
the `POLICY_NV` region. Subsequent operations would then act on that region
instead of the user-controlled one.

## 3. Proposed payload

The payload for the underwrite was:

```text
20 00 50 01 01 00 00 00 01 02 03 04 05 06 07 08
```

Without spaces:

```text
20005001010000000102030405060708
```

The first four bytes `20 00 50 01` are `0x01500020` in little-endian.

The proposed menu sequence was:

```text
2
-8
16
20005001010000000102030405060708
3
5
6
```

This was the sequence used against the analysed instance. It was not validated
end-to-end on the remote server; the exact structure layout and the subsequent
checks still need to be verified before calling this challenge solved.

## 4. Where it stopped

The vulnerability is clear: an unchecked offset turns a write primitive into a
structure overwrite. What is missing is confirmation that the replaced
`nv_handle` reaches the policy region and that the following menu options
actually read the flag. Treat this page as a method note, not a complete
exploit.

## 5. Fix notes

- Validate offsets against the buffer bounds, including negative values.
- Store the handle in a separate, non-adjacent structure and re-check it before
  every TPM/NV operation.
- Treat every user-supplied index as signed input and reject anything outside
  `[0, len)`.
