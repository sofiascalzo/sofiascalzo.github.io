**Category:** Reverse Engineering
**Competition:** WPCTF (rev challenge 2 of 3)
**Flag:** `WPCTF{r0ll_b4ck_th3_c0ntr0ll3r_4nd_unsh1ft_th3_c0d3}`

## Tags
#rev #ghidra #stripped #vm #jumptable #invertible

---

## Overview

> *The night shift ended with a controller fault and a missing maintenance code. We recovered the controller software and its final cycle recording, the sequence of events from the shift and the machine state the controller was left in. Can you work backwards through the cycle and recover what the operator entered?*

*unshift-happens* is the second of the three reversing challenges at WPCTF. The controller is a tiny register machine: it loads the operator code into a register file, replays a recorded list of events on it, and checks that the result matches a stored `final_state`. The code itself is never stored, only the state left *after* the events.

The name gives the idea away: if every event can be undone, we can start from `final_state`, **undo the events from last to first**, and end up with the original code, which is the flag.

## What the Challenge Ships

| File | Description |
|---|---|
| `controller` | ELF 64-bit x86-64, dynamically linked, **stripped** |
| `cycle.rec` | The recording: header + `final_state` + events |
| `recording_format.md` | Describes only the file framing, not what the events do |

A remote instance of the controller was also available to check a candidate code.

## Parsing `cycle.rec`

According to `recording_format.md`, the file is a little-endian header `<4sBBH` (magic, version, code length `L`, number of events `N`), then `L` bytes of `final_state`, then `N` records of 3 bytes each (`opcode`, `arg_a`, `arg_b`).

```python
import struct

data = open("cycle.rec", "rb").read()
magic, ver, L, N = struct.unpack_from("<4sBBH", data, 0)
final = data[8:8 + L]
ev = [tuple(data[8 + L + 3*i : 8 + L + 3*i + 3]) for i in range(N)]
```

| Field | Value |
|---|---|
| magic / version | `UNSH` / `1` |
| `L` (code length) | 52 |
| `N` (events) | 300 |
| Size check | `8 + 52 + 300*3 = 960` = file size ✔ |

Only opcodes `1` to `7` appear, all arguments are in range, and nothing gets skipped.

> [!warning] Bugs in my first parser (`parser.py`)
> - `int(code_len)` on a `bytes` object parses it as *text*, not as a number. Use `code_len[0]` or `struct`.
> - `num_events` was never converted and stayed as 2 raw bytes. It needs `struct.unpack("<H", ...)`.
> - `while file.read(3): events.append(file.read(3))` reads one chunk in the condition and throws it away, so **every other event is lost**.
> - A second loop used `CHUNK_SIZE` (undefined; the variable was `chunk_size`) and couldn't read anything anyway, because the file was already at EOF.
> - It's more robust to loop exactly `N` times than to read until EOF.

## Reversing the Binary

### Step 1: Ghidra does not find `main`

The binary is stripped, so there are no symbols at all. Normally Ghidra still finds `main` by following the entry point: `_start` passes `main`'s address as the first argument to `__libc_start_main`, and Ghidra creates a function there. In this binary, that heuristic fails.

This is what the binary looks like right after auto-analysis:

![[unshift-01-before-main.png]]

A few things stand out:

- `0x401100` is the **very first address of `.text`** (`SHT_PROGBITS [0x401100 - 0x401675]`). `main` sits at the start of the section, *before* `_start` (`0x401590`).
- The bytes are already disassembled (`PUSH R15`, `PUSH R14`, ...), but they're only labelled `LAB_00401100`, a plain jump target. They're **not a function**: there's no `FUN_00401100`, and `main` isn't in the Symbol Tree's *Functions* folder.
- The decompiler shows output only as `UndefinedFunction_00401100(int param_1, long param_2)`. Ghidra decompiles the code around the cursor on the fly, but there's no real function behind it, so no signature, no renaming and no proper analysis.
- Because the function was never created, the switch analysis goes wrong too. The *Bookmarks* panel shows `Address table[7] created` at `0x402260`, but the real jump table has **8** entries starting at `0x402258`. Ghidra missed the first one (op 0) (see the dispatcher section below).

The address can be recovered by hand from the entry point (`0x401590`). The only reference to `0x401100` is an **immediate value** loaded into `rdi` (the first argument in the SysV calling convention) right before the indirect call through the GOT:

```asm
401590:  xor    ebp, ebp                 ; _start
...
4015a4:  mov    rdi, 0x401100            ; arg1 of __libc_start_main = main
4015ab:  call   [rip+0x2a27]             ; __libc_start_main@GOT
```

Since `0x401100` is just a constant in a `mov` and never the target of a direct `call`, nothing marks it as a function entry, so it has to be created manually:

1. `G` → `0x401100` to jump to the address.
2. Here the bytes are already disassembled. If they show up as undefined or as data in your setup, press `D` (Disassemble) first.
3. Press `F` (Create Function).
4. Rename it to `main` (`L`) and fix the signature (`Ctrl+L`, Edit Function Signature) to `int main(int argc, char **argv)`.
5. The decompiler now shows the whole program as a real function.

This is the same binary right after pressing `F` on `0x401100`, before renaming:

![[unshift-02-after-main.png]]

- The decompiler title changes from `UndefinedFunction_00401100` to **`FUN_00401100`**: it's now a real function, so it can be renamed, retyped and analysed properly.
- Creating the function also re-runs the switch analysis. The jump table is now recognised **correctly**: `switchD_00401461::switchdataD_00402258` with all **8** entries, `caseD_0` to `caseD_7` (the status bar shows `pointer (8)` at `0x402258`). The `Address table[7]` bookmark at `0x402260` is just a leftover from the first auto-analysis.

The prologue confirms this is a real function start: it saves all callee-saved registers, sets up a large stack frame, and immediately handles `argc`/`argv`:

```asm
401100:  push   r15
401102:  push   r14
401104:  push   r13
401106:  push   r12
401108:  push   rbp
401109:  mov    ebp, 0x402004            ; default path "cycle.rec"
40110e:  push   rbx
40110f:  sub    rsp, 0x338               ; big frame: everything lives in main
401116:  cmp    edi, 1                   ; if argc > 1, use argv[1] as path
```

### Step 2: everything is inlined in `main`

There are **no helper functions to follow**. The recording parser, the input handling and the virtual machine that applies the events have all been inlined by the compiler into one big `main`. The only `call`s go to libc through the PLT (`fopen`, `fread`, `calloc`, `fgets`, `strlen`, `memcmp`, `puts`, ...). `memcpy` is inlined too: it shows up as a single `rep movsb` at `0x401434`.

This is also why the stack frame is so large (`0x338` bytes): the register file, the input buffer and `final_state` are all local arrays of `main`. Mapping the stack offsets makes renaming the locals much easier:

| Offset | Ghidra | Type | Name |
|---|---|---|---|
| `rsp+0x0c` | `Stack[-0x35c]` | `u8` | `version` |
| `rsp+0x0d` | `Stack[-0x35b]` | `u8` | `code_len` |
| `rsp+0x0e` | `Stack[-0x35a]` | `u16` | `num_events` |
| `rsp+0x10` | `Stack[-0x358]` | `u8[256]` | `reg` (register file) |
| `rsp+0x110` | `Stack[-0x258]` | `char[0x102]` | magic buffer, then the `fgets` input |
| `rsp+0x220` | `Stack[-0x148]` | `u8` | `L` |
| `rsp+0x222` | `Stack[-0x146]` | `u16` | `N` |
| `rsp+0x224` | `Stack[-0x144]` | `u8[L]` | `final_state` |
| `rsp+0x328` | `Stack[-0x40]` | `u8 *` | `events` (`calloc(N, 3)`) |

Ghidra's `Stack[-X]` offsets are relative to `rsp` at function entry. With 6 pushes, the return address and `sub rsp, 0x338`, the frame is `0x368` bytes, so `rsp+0x10` is `Stack[-0x358]`, and so on.

Here is `main` after renaming the function and the three most important locals (`reg`, `final_state`, `events`):

![[unshift-03-main-renamed.png]]

The listing now shows `FUNCTION main()` at the top of `.text`, and the stack variables map straight onto the table above: `reg` at `Stack[-0x358]`, `final_state` at `Stack[-0x144]`, `events` at `Stack[-0x40]`. The other `local_XXX` names (`local_35c`, `local_258`, `local_148`, ...) are the remaining entries of the table, renamed the same way. Fixing the signature to `int main(int argc, char **argv)` also turns `param_1`/`param_2` into `argc`/`argv`.

### Step 3: the event dispatcher (jump table at `0x402258`)

The core of the VM is a `switch` on the opcode. Because the cases are dense (`0..7`), the compiler turned it into a **jump table**: an array of 8 code pointers at `0x402258`, indexed by the opcode. Before the indirect jump there are two guards: events with `arg_a` out of range are skipped, and so are opcodes above 7.

```asm
401450:  movzx  edx, byte [rax+1]        ; a = arg_a
401454:  cmp    dl, r8b                  ; a >= L  -> skip event
401457:  jae    0x401490
401459:  cmp    byte [rax], 7            ; op > 7  -> skip event
40145c:  ja     0x401490
40145e:  movzx  ecx, byte [rax]          ; ecx = op
401461:  jmp    [rcx*8 + 0x402258]       ; jump to case handler
```

Dumping the 8 qwords of the table gives the case handlers:

```python
>>> [hex(x) for x in struct.unpack_from("<8Q", elf, 0x2258)]
```

| Op | Target | Case |
|---|---|---|
| 0 | `0x401490` | nop (goes straight to the loop increment) |
| 1 | `0x401533` | XOR with immediate |
| 2 | `0x401540` | ADD immediate |
| 3 | `0x401526` | ROL by immediate |
| 4 | `0x401468` | SWAP two registers |
| 5 | `0x401507` | XOR register with register |
| 6 | `0x4014ef` | ADD register to register |
| 7 | `0x4014c0` | "mix" of two registers |

As the screenshot after creating `main` shows, once the function exists Ghidra labels these 8 entries `caseD_0` to `caseD_7` on its own, and the decompiler shows a proper `switch`.

> [!tip] If the decompiler says `Could not recover jumptable`, or the switch is missing a case
> Before the function is created, auto-analysis builds a 7-entry table at `0x402260`, one slot too late, which drops the op 0 entry at `0x402258`. Creating the function usually fixes it. If it doesn't, clear the table, define `0x402258` as `pointer[8]` and, if needed, run `SwitchOverride.java` on the `jmp` at `0x401461` with the 8 targets above.

The interesting handler is op 7, which updates two registers at once:

```asm
4014c9:  cmp    dl, cl                   ; a == b -> skip
4014cb:  je     0x401490
4014d3:  movzx  r10d, byte [rcx]         ; t = reg[b]
4014d7:  mov    edi, r10d
4014da:  rol    dil, 1                   ; rol(t, 1)
4014dd:  add    dil, byte [rdx]          ; x = reg[a] + rol(t, 1)
4014e0:  mov    byte [rdx], dil          ; reg[a] = x
4014e3:  rol    dil, 3
4014e7:  xor    edi, r10d                ; rol(x, 3) ^ t
4014ea:  mov    byte [rcx], dil          ; reg[b] = rol(x, 3) ^ t
```

For op 3, `rol byte [...], cl` on an 8-bit operand means that only `b & 7` matters, since rotating a byte by 8 is the identity.

### Step 4: the full flow of `main`

Once you put it all together, `main` does this:

1. Opens `argv[1]` (or `cycle.rec` by default) and checks `magic == 0x48534e55` (`"UNSH"`), `version == 1`, `code_len >= 2`.
2. Reads `final_state` (`L` bytes) and the `N` events into a `calloc`'d buffer.
3. Reads the operator code with `fgets(input, 0x102, stdin)` and **strips trailing `\n` and `\r`**.
4. If `strlen(input) != L` → `CYCLE STATE MISMATCH - expected %u bytes, got %zu`. The input must be **exactly 52 characters**.
5. Copies the input into the register file (`rep movsb`, i.e. `memcpy(reg, input, L)`).
6. Applies the 300 events **in order**.
7. `memcmp(reg, final_state, L)`: equal → `MAINTENANCE CYCLE VALIDATED`, otherwise `controller refused the code`.

Clean pseudocode of the event loop (from my cleaned-up decompile, `controller_main.c`):

```c
memcpy(reg, input, L);

for (ev = events; ev != events + N*3; ev += 3) {
    op = ev[0]; a = ev[1]; b = ev[2];
    if (a >= L) continue;                      // arg_a out of range -> ignored
    switch (op) {                              // op > 7 -> ignored, 0 -> nop
    case 1: reg[a] ^= b;                       break;
    case 2: reg[a] += b;                       break;   // mod 256
    case 3: reg[a] = ROL8(reg[a], b & 7);      break;
    case 4: if (b < L) swap(reg[a], reg[b]);   break;
    case 5: if (b < L && a != b) reg[a] ^= reg[b]; break;
    case 6: if (b < L && a != b) reg[a] += reg[b]; break;
    case 7: if (b < L && a != b) {
                t      = reg[b];
                x      = reg[a] + ROL8(t, 1);
                reg[a] = x;
                reg[b] = ROL8(x, 3) ^ t;
            }                                  break;
    }
}

if (memcmp(reg, final_state, L) == 0) puts("MAINTENANCE CYCLE VALIDATED ...");
```

## Inverting the Events

We know `final_state` and the full event list, so the plan is to walk the events **backwards** and apply each one's inverse. Every opcode touches at most two registers, so we just need to show that each one is a bijection on those bytes.

The guards (`a >= L`, `b < L`, `a != b`) depend only on the event's arguments, not on the register contents, so the backward pass can evaluate them exactly as the forward pass did.

| Op | Forward | Inverse |
|---|---|---|
| 1 | `r[a] ^= b` | `r[a] ^= b` (XOR is its own inverse) |
| 2 | `r[a] += b` | `r[a] -= b` |
| 3 | `r[a] = rol(r[a], b)` | `r[a] = ror(r[a], b)` |
| 4 | `swap(r[a], r[b])` | `swap(r[a], r[b])` |
| 5 | `r[a] ^= r[b]` | `r[a] ^= r[b]` |
| 6 | `r[a] += r[b]` | `r[a] -= r[b]` |
| 7 | see below | see below |

- **Ops 5 and 6**: `r[b]` is not modified, so when we undo the event we still know the exact value that was added or XORed.
- **Why `a != b` matters**: without that check, `r ^= r` would always give `0` and `r += r` would give `2r`, which loses the top bit. Neither could be undone. The check is what keeps every op invertible.
- **Op 7** works like a two-round Feistel step. Call `x` and `y` the new values of `r[a]` and `r[b]`:

$$
x = r_a + \text{rol}(t, 1) \qquad y = \text{rol}(x, 3) \oplus t
$$

  The trick is picking which value to recover first. `x` is still sitting in `r[a]`, so we know it directly. That gives `t`, the old `r[b]`, and from `t` we get the old `r[a]`:

$$
t = y \oplus \text{rol}(x, 3) \qquad r_a = x - \text{rol}(t, 1)
$$

> [!note]
> All arithmetic is mod 256. Python integers don't wrap around, so every `+` and `-` must be masked with `& 0xff`.

To check the result, replay the events **forwards** on the recovered code and compare with `final_state`. Then send the code to `./controller` locally and to the remote instance.

## Solve

> [!success]- Exploit
> ```python
> import struct, sys
>
> def rol(v, n): n &= 7; return ((v << n) | (v >> (8 - n))) & 0xff
> def ror(v, n): n &= 7; return ((v >> n) | (v << (8 - n))) & 0xff
>
> data = open(sys.argv[1], "rb").read()
> magic, ver, L, N = struct.unpack_from("<4sBBH", data, 0)
> final = data[8:8 + L]
> ev = [tuple(data[8 + L + 3*i : 8 + L + 3*i + 3]) for i in range(N)]
>
> def fwd(r, op, a, b):
>     if a >= L or op > 7: return
>     if op == 1: r[a] ^= b
>     elif op == 2: r[a] = (r[a] + b) & 0xff
>     elif op == 3: r[a] = rol(r[a], b)
>     elif op == 4 and b < L: r[a], r[b] = r[b], r[a]
>     elif op in (5, 6, 7) and b < L and a != b:
>         if op == 5: r[a] ^= r[b]
>         elif op == 6: r[a] = (r[a] + r[b]) & 0xff
>         else:
>             t = r[b]; x = (r[a] + rol(t, 1)) & 0xff
>             r[a] = x; r[b] = rol(x, 3) ^ t
>
> def bwd(r, op, a, b):
>     if a >= L or op > 7: return
>     if op == 1: r[a] ^= b
>     elif op == 2: r[a] = (r[a] - b) & 0xff
>     elif op == 3: r[a] = ror(r[a], b)
>     elif op == 4 and b < L: r[a], r[b] = r[b], r[a]
>     elif op in (5, 6, 7) and b < L and a != b:
>         if op == 5: r[a] ^= r[b]
>         elif op == 6: r[a] = (r[a] - r[b]) & 0xff
>         else:
>             x = r[a]; t = r[b] ^ rol(x, 3)
>             r[a] = (x - rol(t, 1)) & 0xff; r[b] = t
>
> # undo the events from last to first
> r = list(final)
> for op, a, b in reversed(ev):
>     bwd(r, op, a, b)
> code = bytes(r)
>
> # sanity check: replaying forwards must give final_state
> chk = list(code)
> for e in ev:
>     fwd(chk, *e)
> assert bytes(chk) == final
>
> print(code.decode())
> ```

```console
$ python3 solve.py cycle.rec
WPCTF{r0ll_b4ck_th3_c0ntr0ll3r_4nd_unsh1ft_th3_c0d3}

$ python3 solve.py cycle.rec | ./controller cycle.rec
...
code length: 52 bytes
> MAINTENANCE CYCLE VALIDATED - controller state restored.
```

The same result from my original competition script (`parser_fixed.py`), which parses the recording, prints a summary and then walks the events backwards (full event list trimmed):

```console
$ python3 parser_fixed.py
code_len   : 52
num_events : 300
final_state: 18091abe5116b56835b38fab05fa4cee30bf71c62cdea1d00b808d1c7c8c468512d1e07bc5a87f195ae5c55e2fa8b47b1baa6e38
opcode count: [(1, 52), (2, 43), (3, 45), (4, 35), (5, 45), (6, 38), (7, 42)]
 op=3  a=  6  b=  3
 op=6  a= 39  b= 34
 op=4  a=  0  b= 24
 op=1  a= 44  b= 52
 op=4  a= 17  b= 29
 op=2  a= 30  b= 98
 op=5  a=  1  b= 17
 op=2  a= 26  b=242
 op=4  a= 39  b= 18
 op=3  a= 24  b=  4
reg: [24, 9, 26, 190, 81, 22, 181, 104, 53, 179, 143, 171, 5, 250, 76, 238, ...]
[(3, 6, 3), (6, 39, 34), (4, 0, 24), (1, 44, 52), (4, 17, 29), (2, 30, 98), ...]
b'WPCTF{r0ll_b4ck_th3_c0ntr0ll3r_4nd_unsh1ft_th3_c0d3}'
```

The opcode count confirms that only opcodes `1` to `7` are used. The `reg` line is `final_state` as a list of bytes (the starting point of the backward pass), and the last line is the recovered operator code, i.e. the flag.
