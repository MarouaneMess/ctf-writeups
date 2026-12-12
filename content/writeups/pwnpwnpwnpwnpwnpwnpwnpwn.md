# pwnpwnpwnpwnpwnpwnpwnpwn — AlphaCTF 2026

**Category:** Binary Exploitation  
**Points:** 481  
**Author:** nothoudaifa  
**Status:** investigation log — local 100/100 rounds, no remote flag

> One hundred tiny binaries, one automaton, and a network that refused to
> cooperate.

This challenge sent a fresh ELF binary for each of 100 rounds. Every binary had
the same shape: a stack buffer with a one-field overflow, a canary, and a `win`
function. The job was to automate `ret2win` a hundred times.

---

## 1. The protocol

Each round sent a Base64-encoded ELF between markers:

```text
ELFSTART
<base64>
ELFEND
```

The service then asked for input. The binary's buffer was `BUF_SIZE` bytes, but
the read accepted `BUF_SIZE + 24` bytes, which is enough to reach the saved
return address.

## 2. Per-round analysis

For each binary, the solver had to recover:

- `buf_size` — the distance to the canary;
- the canary value (or a way to preserve it);
- the address of `win`.

The payload was:

```python
payload = b"A" * buf_size + p64(canary) + b"B" * 8 + p64(win_addr)
```

That is a standard canary-preserving `ret2win`: fill the buffer, echo the
canary, overwrite the saved RBP with junk, and return to `win`.

## 3. Results

- Local test: **100/100 rounds** completed. The local service returned
  `alphabit{local_test_success}` — not the real flag.
- Remote: `OSError: [Errno 113] No route to host` from
  `socket.create_connection()` before the payload was sent.
- Later, the host resolved to `105.102.84.190` and a TLS connection with
  `ncat -4 --ssl` could see the `ELFSTART`/`ELFEND` markers, but no remote
  victory was recorded.

```bash
ncat -4 --ssl pwn-autopwn-4c90317768b4.challs.alphabit.club 9305
```

## 4. Where it stopped

The automation worked. The remote flag did not. This page documents the
protocol and the per-round exploit so the remaining step is only a stable
connection to the service.

## 5. Fix notes

- Read exactly `BUF_SIZE` bytes.
- Keep the canary, but also enable PIE and full RELRO so a `win` address is not
  enough.
- Rate-limit or bind the service more carefully, but do not rely on network
  flakiness as a security control.
