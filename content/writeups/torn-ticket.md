# Torn Ticket — AlphaCTF 2026

**Category:** Reverse Engineering  
**Points:** 500  
**Author:** —  
**Flag:** `Alphactf{t0rn_at_seat_17}`

> The program is gone. The core dump still remembers which branch it took.

`Torn Ticket` ran a program that consumed a stream of bits. The stream itself
was lost, but a core dump survived. Every branch left a return address on the
stack, and those addresses encoded the bits.

---

## 1. The two branch targets

The binary had two return points that distinguished the branches:

```text
0x4011e1 -> bit 0
0x4011f5 -> bit 1
```

Any other return address was noise or part of the runtime.

## 2. Recovering the bits

The core dump's stack contained a sequence of return addresses in chronological
order. Mapping each address to `0` or `1` reconstructed the bitstream:

```python
# return_addresses is the sequence recovered from the core dump.
return_addresses = [...]

mapping = {0x4011e1: "0", 0x4011f5: "1"}
bits = "".join(mapping[a] for a in return_addresses)

assert len(bits) == 200
raw = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))
print(raw.decode())
```

200 bits is exactly 25 bytes, which is the right length for a flag of this
shape.

## 3. Flag

```text
Alphactf{t0rn_at_seat_17}
```

## 4. Takeaway

Core dumps are executable history. Even when the input is gone, branch
decisions can survive as return addresses. The trick is identifying the small
set of addresses that correspond to the branch targets and ignoring the rest of
the stack noise.
