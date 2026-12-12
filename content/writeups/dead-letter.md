# Dead Letter — AlphaCTF 2026

**Category:** Reverse Engineering  
**Points:** 500  
**Author:** —  
**Flag:** `Alphactf{p0stm4rk_m1xup}`

> A 24-byte label, a four-byte postmark, and a shuffled print order.

`Dead Letter` took a short flag and transformed it with a fixed XOR key and a
permutation inside each 4-byte group. Both constants were visible in the
binary.

---

## 1. The transformation

The relevant constants were:

```python
postmark = b"POST"
print_order = [2, 0, 3, 1]
```

The input was processed in groups of four bytes. For each group:

- the byte at position `j` of the ciphertext is the plaintext byte at position
  `print_order[j]`, XORed with `postmark[print_order[j]]`.

That is, encryption shuffles the positions according to `print_order` and XORs
each byte with a position-dependent value from `POST`.

## 2. Inverting it

Because the permutation is fixed, the inverse is just another loop:

```python
postmark = b"POST"
print_order = [2, 0, 3, 1]
filed_label = ...   # 24 bytes extracted from the handout

flag = bytearray(24)
for i in range(0, 24, 4):
    for j, idx in enumerate(print_order):
        flag[i + idx] = filed_label[i + j] ^ postmark[idx]

print(flag.decode())
```

The result is exactly 24 bytes:

```text
Alphactf{p0stm4rk_m1xup}
```

## 3. Takeaway

This is a reminder that “encryption” in RE challenges is often just a
reversible byte dance. When you see a short key and a small permutation table,
write the inverse directly instead of trying to reason about the forward
transform. A 24-byte output also tells you the flag length up front.
