# How it works

## Main idea

A value written in the source code stays encrypted in the binary. It is decrypted only at the moment the program uses it. After use, it is wiped or put back to its encrypted form.

Example:

- Source: `"aaaa"`
- In the binary: encrypted bytes
- During the call: `aaaa` (stack buffer)
- After the call: zeros or encrypted bytes again

A static reader cannot see the clear value.

## Threat: static deobfuscation

A tool like [unxorer](https://github.com/SamuelTulach/unxorer) emulates execution paths with Unicorn and looks for strings on the stack. A simple XOR with a constant key breaks at once: the tool finds the loop, the key, and recomputes the clear value without running the program.

What follows for this header:

- **No XOR alone.** Each byte goes through several non-linear operations.
- **No constant key.** The key changes per build, per macro call site, and per byte position.
- **No simple loop.** The key is never stored in clear in the binary. It is recomputed from the salt at runtime.
- **Chaining between bytes.** Each cipher byte depends on the previous cipher byte, so a single byte cannot be decrypted alone.
- **Wipe memory.** After use, the clear value is overwritten so a stack scan does not find it.

An emulator can still execute the decryption function, because the code is in the binary. The goal is to make analysis expensive, not impossible.

## Steps

### 1. Compilation (compile time)

The `obf( value )` macro creates a `constexpr` object. This object contains:

- the encrypted bytes;
- a salt (unique number per call site).

Encryption runs with `constexpr` functions: all computation happens at compile time. The compiler places the final object in the constant section of the binary. The clear text is never written in the binary.

The key of a byte comes from:

- the build seed (`__DATE__` + `__TIME__`), so keys change on each build;
- the salt of the object (different for each macro call);
- the byte position;
- the previous cipher byte.

None of these values is a fixed key. The key is recomputed at runtime with `obf_impl::mix`.

### 2. Byte encryption

For a byte `b` at position `i`, with `prev` (the previous cipher byte):

1. derive the key (two sets of `add, rot, xor, mul` plus a S-box key) with `key_at( salt, i, prev )`;
2. round 1: `b = b + add0`, `b = rol( b, rot0 )`, `b = b ^ xor0`, `b = b * mul0` (modulo 256, odd factor so invertible);
3. S-box on the nibbles, 4 rounds, Feistel style, keyed by the S-box key;
4. round 2: `b = b + add1`, `b = rol( b, rot1 )`, `b = b ^ xor1`, `b = b * mul1`.

Decryption applies each step in reverse order. All operations are invertible modulo 256:

| Step | Inverse |
|------|---------|
| add `k0` | subtract `k0` |
| rotate left | rotate right |
| XOR `k2` | XOR `k2` |
| multiply by `k3 \| 1` | multiply by `inv( k3 \| 1 )` |
| 4-round nibble Feistel S-box | same network, rounds in reverse order |

The `prev` chaining makes decryption sequential: a byte cannot be processed before the previous one.

### 3. Runtime decryption

There are two paths.

**Scalar value** (`int`, `float`, `enum`, `char`, ...): `decrypt` rebuilds the value in a local variable. It is used and forgotten.

**String** (`char*`, `wchar_t*`, ...): a `text` object is created on the stack, with three internal states.

| State | Content |
|-------|---------|
| `locked` | nothing in clear, encrypted bytes stay in `.rdata` |
| `clear` | the stack buffer holds the clear text (after `c_str( )` or `data( )`) |
| `wiped` | the buffer is zeroed by `wipe( )` or the destructor (using `volatile` writes) |

### 4. Progressive decryption

For strings, access can be done character by character:

- reading `s[ i ]` decrypts only character `i` (and the bytes before it, because of the chaining) and returns a copy: nothing stays in clear;
- reading `s.c_str( )` or `s.data( )` decrypts the whole buffer at once and moves to state `clear`;
- `s.wipe( )` zeroes the buffer and moves to state `wiped`; the destructor also wipes.

The clear text only exists for the time of use.

## Diagram

```
source            compilation            binary                  execution
"aaaa"  ---->  enc_byte ( constexpr )  ---->  encrypted bytes  ---->  clear on stack  ---->  wiped
```

## Supported types

- Strings: `char`, `wchar_t`, `char8_t` (`char16_t`, `char32_t` too), raw strings.
- Scalars: `bool`, `char`, `wchar_t`, signed and unsigned integers from 8 to 64 bits, `float`, `double`, `enum` and `enum class`.
- Binary data: `constexpr` arrays of char-like elements, including `uint8_t[]`.
- Any constant or macro passed to `obf( ... )` takes the right path according to its type.
- Pointers: an address is only known at runtime, so `obf( pointer )` is rejected by the type constraints. Handle pointers separately.

## Header modules

All code is in namespace `obf_impl`, inline, header-only.

| Module | Role |
|--------|------|
| `mix` | 64-bit mixing between values |
| `fnv1a` | hash for the build seed |
| `key_at` | byte key from salt, position, previous byte and chaining |
| `enc_byte` / `dec_byte` | encrypt or decrypt one byte (clean reference path) |
| `store` | constexpr object holding the encrypted bytes and salt |
| `encrypt_text` / `encrypt_value` | constexpr encryption for strings and scalars |
| `site_salt` | unique salt per macro call (`__COUNTER__`) |
| `text` | stack buffer decrypted on demand, then wiped |
| `decrypt` | runtime entry point for each type |

## Known limits

- The clear text exists for a short time on the stack. A debugger or an emulator can see it during the call.
- The decryptor is in the binary. An emulator like Unicorn can execute the decryption function.
- `cpuid` and `rdtsc` checks can corrupt output under some emulators. They do not break normal debugging.
- C++20 is required (advanced `constexpr` functions).
- The buffer of a string lives until the end of the full expression. To keep it longer, assign it to a variable: `auto s = obf( "text" );`.
- x86 and x64 only.

## Anti-emulator checks

Before decrypting, the code checks its environment. If a check fails, a mask is applied to each decrypted byte: the text comes out corrupted.

- `cpuid_ok( )`: checks the basic CPUID leaves (SSE, SSE2), the presence of extended leaves and a non-empty brand string. A simple emulator like Unicorn does not always give these values.
- `timing_ok( )`: reads `rdtsc` before and after a small mix loop. If the delta is zero (stopped counter or simulated zero read) or absurd, the check fails. Under x64dbg the CPU is real, so the delta is normal and debugging still works.
- `environment_mask( )`: returns 0 when all is fine, otherwise a non-zero value (`0xA5` for CPUID, `0x5A` for timing).

The mask is applied in `decrypt_bytes` and `decrypt_byte_at`, so everywhere: strings, scalars, binary data and `operator[]`.

## Decryptor obfuscation

- `dec_byte_obf`: the inverse of the encryption is split into a `switch` state machine with a `volatile` state, several decoy states and transitions that go through `opaque_true( )`. The control flow graph is cut into many blocks that are hard to follow.
- `sbox_inverse_obf`: the 4 inverse S-box rounds are also a state machine with `opaque_true( )` and decoy states.
- `decrypt_bytes` and `decrypt_byte_at`: the decryption loops are split into state machines (`index` and `prev` are `volatile`, decoy states, a corruption branch that is never taken).
- `opaque_true` / `opaque_zero`: `noinline` functions. `opaque_cell` returns one of two `volatile` cells (seed and `opaque_link( seed )`). `opaque_zero` recomputes `opaque_mix( cell 0 )` and XORs it with cell 1 (always 0). `opaque_true` compares the two values with `( ( diff + 1 ) >> 1 ) == 0` (always true).
- `opaque_mix`: `noinline` `switch` state machine (states 0 to 5, decoy states 6 to 10) with two cross accumulators `lo` / `hi` (`volatile`); each transition tests `opaque_flag( )`. `opaque_link` is the constexpr version, used only for the init table.
- `opaque_flag`: its own `noinline` `switch` state machine over another pair of `volatile` cells linked by `opaque_flag_link`; always returns true.
- The compiler cannot fold anything (non-inlined calls, volatile reads). The result feeds the key derivation and the switch start state (`opaque_zero( ) & 7`).
- `key_at_obf`: adds a zero noise (`opaque_zero`) and a decoy branch before key derivation.
- Decryption functions stay `inline`: the obfuscated code is copied into each caller instead of leaving a clean readable function.
