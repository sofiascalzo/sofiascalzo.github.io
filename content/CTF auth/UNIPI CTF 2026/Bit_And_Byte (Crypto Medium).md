**Category:** Crypto
**Difficulty:** Medium
**Author:** Me
**Flag:** `unipi{b1t_fl1p_in_then_byte_by_byte_out}`

## Tags
#crypto #aes #cbc #bitflipping #oracle

---

## Overview

> *Two locks guard the secret. Flip the right bit to get through the first, then coax it back one byte at a time.*

*Bit & Byte* is a two-stage AES-CBC challenge I wrote for UniPI CTF 2026. The server encrypts the flag with a random key and gives players the ciphertext, then opens two "locks":

1. **Bit**: a CBC **bit-flipping** attack. Players forge an IV so that one block decrypts to a magic string they never had encrypted.
2. **Byte**: a **truncation oracle** built from a careless unpadding function. It leaks a hash of every prefix of the plaintext, so the flag can be rebuilt one byte at a time.

Neither stage breaks AES itself. Both come from using CBC without any integrity protection.

## What the Challenge Ships

| File | Description |
|---|---|
| `Bit_And_Byte.zip` | Contains only `server.py`, the full source of the service |
| `nc ... 13337` | The remote service, which holds the real `flag.txt` |

## The Server

```python
BS = 16
KNOWN = b"flip_this_block!"
UNLOCK = b"gimme_the_bytes!"
KEY = sha256(secrets.token_bytes(16)).digest()

def encrypt(msg):
    iv = secrets.token_bytes(BS)
    body = AES.new(KEY, AES.MODE_CBC, iv).encrypt(pad(msg))
    return b64encode(iv + body)

def decrypt(token):
    blob = b64decode(token)
    iv, body = blob[:BS], blob[BS:]
    plain = AES.new(KEY, AES.MODE_CBC, iv).decrypt(body)
    return plain[:-plain[-1]]          # <- no padding validation at all
```

The key is random for every connection (AES-256). The interesting parts are in `main()`:

```python
slots = len(flag) // BS
cut = secrets.randbelow(slots) * BS
woven = flag[:cut] + KNOWN + flag[cut:]
print(encrypt(woven).decode())
```

The known 16-byte string `KNOWN` is inserted into the flag at a random offset `cut`, which is always a **multiple of 16**. So `KNOWN` always fills exactly one whole, block-aligned block of the plaintext. We just don't know which one.

Then:

- **Lock 1:** the player gets `slots` attempts. Each attempt is decrypted, and if `UNLOCK` appears anywhere in the plaintext, the lock opens.
- **Lock 2:** up to 500 tokens. For each one, the server returns `base64(md5(decrypt(token)))`.

## CBC in One Line

The whole challenge rests on the CBC decryption formula. With $C_{-1} = IV$:

$$
P_i = D_K(C_i) \oplus C_{i-1}
$$

Each plaintext block is the block-cipher output XORed with the **previous ciphertext block**, which the attacker fully controls. Change a bit in $C_{i-1}$ and the same bit flips in $P_i$. Nothing in CBC detects this.

## Lock 1: Bit Flipping

Say `KNOWN` sits at block $b$. We know $P_b = \texttt{KNOWN}$ and we know $C_{b-1}$ (the IV when $b = 0$), so we know the raw block-cipher output:

$$
D_K(C_b) = \texttt{KNOWN} \oplus C_{b-1}
$$

Now we send a new message that **starts at $C_b$**, with a forged IV:

$$
IV' = \texttt{KNOWN} \oplus C_{b-1} \oplus \texttt{UNLOCK}
$$

The server decrypts its first block as:

$$
P'_0 = D_K(C_b) \oplus IV' = (\texttt{KNOWN} \oplus C_{b-1}) \oplus (\texttt{KNOWN} \oplus C_{b-1} \oplus \texttt{UNLOCK}) = \texttt{UNLOCK}
$$

The remaining blocks $C_{b+1}, C_{b+2}, \dots$ keep their original chaining, so they decrypt to the original plaintext. The message still ends with the real padding, and the `UNLOCK` check passes.

**Which block?** The position of `KNOWN` is random, but the budget is exactly right. `cut` is one of `slots` values, and the player gets `slots` attempts, so trying $b = 0, 1, 2, \dots$ in order always hits it in time. The flag is 40 bytes, so `slots = 2`. `KNOWN` is either block 0 or block 1, and there are two attempts.

## Lock 2: The Truncation Oracle

Once unlocked, the server becomes an oracle: send a token, get `md5` of its decryption. The bug is in `decrypt`:

```python
return plain[:-plain[-1]]
```

It reads the last byte as the padding length and cuts that many bytes off, **without checking that the padding is valid**. Whoever controls the last plaintext byte controls how many bytes are removed, and so **which prefix of the plaintext gets hashed**.

### Controlling the last byte

We send the original ciphertext followed by **two extra blocks**:

$$
\underbrace{IV \,\|\, C_0 \cdots C_3}_{\text{original}} \;\|\; X_x \;\|\; Y
\qquad X_x = \texttt{A}^{15} \,\|\, x,\quad Y = \texttt{A}^{16}
$$

The last plaintext block is $D_K(Y) \oplus X_x$, so its last byte is:

$$
\text{last} = D_K(Y)[15] \oplus x
$$

$D_K(Y)[15]$ is unknown but **fixed**, because $Y$ never changes. As $x$ goes through `0..255`, the last byte takes **every** value from `0` to `255`, each exactly once. We don't need to know which $x$ gives which length.

### What leaks

The decrypted message is $6 \times 16 = 96$ bytes: 64 bytes of padded `woven`, then 32 bytes of garbage from $X_x$ and $Y$. Cutting $n$ bytes leaves the prefix of length $96 - n$. Over all 256 queries we get:

- $n = 1 \dots 96$: every prefix of length $95$ down to $0$;
- $n = 0$: `plain[:-0]`, which in Python is `plain[:0]`, the **empty** string;
- $n > 96$: also the empty string.

So the 256 answers together contain $\text{md5}(P[:k])$ for **every** $k$ from $0$ to $95$. We don't know which hash belongs to which length, but we don't need to.

> [!note] The two garbage blocks
> Changing $x$ also changes the decryption of the two extra blocks (bytes 64 to 95), so prefixes longer than 64 bytes are different in every query. The first 64 bytes, the actual secret, are identical in every query. That's why the reconstruction below rebuilds all of `woven` and its padding, then stops almost immediately once it reaches the garbage: the next prefix in the set comes from a different $x$ and no longer extends the current one.

### Rebuilding the plaintext

Every prefix hash is now in a set. Start from the empty string, which is always there, and extend one byte at a time:

$$
p_{k+1} = p_k \,\|\, c \quad \text{where } c \in \{0..255\} \text{ such that } \text{md5}(p_k \,\|\, c) \in \text{seen}
$$

Each step costs at most 256 **local** MD5 computations and no extra queries. The whole attack uses only **256 oracle queries** out of the 500 allowed.

The recovered string is `woven` (flag with `KNOWN` inserted), then the padding bytes, then at most a garbage byte or two. Remove `KNOWN`, cut after the closing `}`, and that's the flag.

> [!tip] It's not about MD5
> MD5 is broken, but that plays no part here. Any deterministic function of the plaintext would leak the same way: SHA-256, the length, anything. The vulnerability is that the server reveals *something* about attacker-chosen prefixes of the secret.

## How to Fix It

- **Authenticate the ciphertext.** Use AES-GCM, or encrypt-then-MAC with HMAC. Then a forged IV in lock 1 and appended blocks in lock 2 are both rejected before decryption.
- **Validate the padding** (`1 <= n <= 16` and all the last `n` bytes equal to `n`). This alone would stop the prefix leak, but on its own it would turn the service into a classic **padding oracle**. Authentication is the real fix.

## Solve

> [!success]- Exploit
> ```python
> #!/usr/bin/env python3
>
> import sys
> from hashlib import md5
> from base64 import b64encode, b64decode
> from pwn import remote, context
>
> context.log_level = "error"
> BS = 16
> KNOWN = b"flip_this_block!"
> UNLOCK = b"gimme_the_bytes!"
>
>
> def xor(a, b):
>     return bytes(i ^ j for i, j in zip(a, b))
>
>
> def stage1(io, iv0, ct):
>     for b in range(len(ct) // BS):
>         prev = iv0 if b == 0 else ct[(b - 1) * BS:b * BS]
>         # forge the IV: KNOWN ^ prev ^ UNLOCK makes that block decrypt to UNLOCK
>         forged = xor(xor(KNOWN, prev), UNLOCK)
>         io.recvuntil(b"Flip me a bit:\n")
>         io.sendline(b64encode(forged + ct[b * BS:]))
>         if b"Unlocked" in io.recvline():
>             return True
>     return False
>
>
> def stage2(io, raw):
>     seen = set()
>     for x in range(256):
>         # two extra blocks: the last decrypted byte decides how many bytes the unpad cuts
>         probe = raw + b"A" * 15 + bytes([x]) + b"A" * BS
>         io.sendline(b64encode(probe))
>         seen.add(b64decode(io.recvline().strip()))
>
>     flag = b""
>     while True:
>         nxt = next((c for c in range(256) if md5(flag + bytes([c])).digest() in seen), None)
>         if nxt is None:
>             break
>         flag += bytes([nxt])
>     flag = flag.replace(KNOWN, b"", 1)
>     return flag[:flag.rindex(b"}") + 1] if b"}" in flag else flag
>
>
> def solve_io(io):
>     io.recvuntil(b"secret:\n")
>     raw = b64decode(io.recvline().strip())
>     if not stage1(io, raw[:BS], raw[BS:]):
>         return None
>     return stage2(io, raw)
>
>
> def main():
>     host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
>     port = int(sys.argv[2]) if len(sys.argv) > 2 else 13337
>     io = remote(host, port)
>     flag = solve_io(io)
>     io.close()
>     print(flag.decode() if flag else "[!] stage 1 failed")
>
>
> if __name__ == "__main__":
>     main()
> ```
