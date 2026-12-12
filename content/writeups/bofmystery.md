# bofmystery — AlphaCTF 2026

**Category:** Binary Exploitation  
**Points:** 458  
**Author:** nothoudaifa  
**Status:** investigation log — local shell only, no remote flag

> A 64-byte buffer that reads 80 bytes. The rest is arithmetic.

`bofmystery` was a classic stack overflow with a helpful twist: the program
leaked the address of an RWX region, so the exploit was a ret2shellcode rather
than a ROP chain.

---

## 1. The bug

The program used a 64-byte stack buffer but read 80 bytes into it. The saved
return address was reachable after **72 bytes** (64-byte buffer + 8 bytes of
saved RBP). The extra 8 bytes overwrite RIP.

The binary also printed the address of a memory region mapped `RWX`, and
provided a way to write data there before the vulnerable read.

## 2. The plan

1. Read the leaked RWX page address.
2. Send `execve("/bin/sh", ...)` shellcode to the RWX page.
3. Build the overflow:

```python
from pwn import *

context.arch = "amd64"
shellcode = asm(shellcraft.sh())
rwx_address = ...   # leaked by the binary

overflow = b"A" * 72 + p64(rwx_address)
```

4. Send the overflow to the vulnerable read. On return, RIP jumps to the page
   containing the shellcode.

The exact prompt order has to be recovered from the binary or handout; this
snippet is a method sketch, not a standalone remote solver.

## 3. Where it stopped

The local test produced a shell. The remote instance was not confirmed to return
a flag, so there is no flag panel on this page.

## 4. Fix notes

- Use `fgets`/`read` with the correct size (64, not 80).
- Compile with stack canaries and `-fstack-protector-strong`.
- Do not map attacker-writable pages as executable; enforce W^X.
- Disable `execstack` and use NX.
