# base67

**Event:** holicCTF-internal-2026-v1  
**Category:** Reverse Engineering / Encoding  
**Difficulty:** ★☆☆☆☆  
**Solves:** 4  
**Flag format:** `holic{...}`  
**Description:** `676767`  
**Provided file:** [`challenge-file-provide/base67`](challenge-file-provide/base67)

## 1. Challenge Description

> 676767

The task provides a single, stripped Linux executable called `base67`. When run, it asks for a key and prints `accepted` or `rejected`. There is no source code. The challenge name points towards a nonstandard positional encoding, but knowing the name alone does not disclose the alphabet, the target, or the comparison process.

## 2. TL;DR

The ELF translates input bytes into a **base-67 number using a custom 67-symbol alphabet**, then compares the encoded result against a 46-character target. That target is not stored as a visible string: its indices are generated from the low bytes of 46 little-endian 32-bit words in `.rodata`, with a position-dependent XOR mask. Reconstruct the alphabet, unmask the target indices, and convert the base-67 integer back into big-endian bytes.

**Recovered flag (accepted by the executable):**

```text
holic{str1ngs_ar3_b4it_l00k_deeper}
```

## 3. Files and Initial Observations

```bash
file challenge-file-provide/base67
strings -a -n 5 challenge-file-provide/base67 | head -30
readelf -S challenge-file-provide/base67
objdump -d -M intel challenge-file-provide/base67 > disassembly.txt
```

The file is a **64-bit little-endian PIE ELF for x86-64**, dynamically linked and stripped. `strings` finds generic library symbols and user interface text like `key>`, `accepted`, and `rejected`, but not the flag. Stripping symbol names does not hide machine code or read-only data: both are available for analysis.

In a Linux shell:

```bash
chmod +x challenge-file-provide/base67
./challenge-file-provide/base67
```

The binary reads a candidate key and checks it. The interaction is local; no remote server is required.

## 4. Reconstructing the Alphabet

The code near virtual address `0x11c0` populates a local stack buffer in four stages:

1. 26 uppercase Latin letters, `A` through `Z`;
2. 26 lowercase Latin letters, `a` through `z`;
3. the ten digits, `0` through `9`;
4. five additional symbols: `+`, `/`, `_`, `-`, `!`.

Concatenating those characters gives the complete ordered alphabet:

```python
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-!"
assert len(ALPHABET) == 67
```

This order matters: the 67 symbols represent numeric digits 0 through 66. The extra characters differ from standard Base64; a conventional Base64 decoder will not solve the challenge. There is also no standard `=` padding.

## 5. Understanding the Encoding Routine

After calling `fgets`, the checker removes carriage returns/newlines using `strcspn` and calls `strlen`. The candidate's bytes are copied into a working buffer.

The repeated division loop (approximately `0x13e2` to `0x145f`) treats the bytes as a **big-endian, base-256 integer**. It repeatedly divides that integer by 67. During each pass, the remainder is one base-67 digit. The division quotient replaces the old working bytes; the routine continues until the quotient becomes zero. Remainders are accumulated in reverse order and reversed at the end.

Conceptually, one pass is:

```python
carry = 0
for position in range(len(data)):
    value = 256 * carry + data[position]
    data[position] = value // 67
    carry = value % 67
# carry is the next least-significant base-67 digit
```

The machine code avoids an expensive integer division instruction, using the constant `0x7A44C6B` (at approximately `0x140a`) to compute a quotient equivalent to division by 67. This is a compiler optimization, **not** an additional cipher, hash, or secret key.

Mathematically, given input bytes $b_0, \ldots, b_{n-1}$, the routine interprets:

```math
N = \sum_{i=0}^{n-1} b_i \cdot 256^{n-1-i}
```

It then writes the same integer as base-67 digits $d_0, \ldots, d_{m-1}$:

```math
N = \sum_{i=0}^{m-1} d_i \cdot 67^{m-1-i}, \qquad 0 \le d_i < 67
```

The decoder can therefore reconstruct the original integer without simulating the exact assembly's division loop.

## 6. Unmasking the Expected Encoded String

The table begins at virtual address **`0x2020`** in the binary's read-only data. It contains 46 little-endian 32-bit entries, accessed with a 4-byte stride (`[rsi + rax*4]`). However, the checker loads only a **single byte** from each entry.

The disassembly near `0x127f` initializes a mask accumulator to `0x37`. For each of 46 positions, the following happens:

```text
index[i] = low_byte(table[i]) XOR ((0x37 + 0x49*i) mod 256)
target[i] = ALPHABET[index[i]]
```

The assembly increments the accumulator by `0x49` each iteration (`add ecx, 0x49`), and the `xor dl, BYTE PTR [...]` instruction operates on the low 8 bits only. It then looks up the corresponding alphabet symbol. A byte from the input encoding is compared with each generated target character later around `0x14c0`.

For example, the first few bytes reconstruct as follows:

| Position `i` | Low table byte | Mask `(0x37 + 0x49i) & 0xff` | Index | Character |
|---:|---:|---:|---:|:---:|
| 0 | `0x02` | `0x37` | 53 | `1` |
| 1 | `0x8b` | `0x80` | 11 | `L` |
| 2 | `0xc2` | `0xc9` | 11 | `L` |
| 3 | `0x0a` | `0x12` | 24 | `Y` |

The complete **46-character comparison target** is:

```text
1LLYxv6L-5TCfVu8HOn/L/OY4ebhpNNVMV2Awsvcv0YXfm
```

This value is the encoded representation of the accepted flag. It is reconstructed from binary data rather than found by a simple `strings` search.

## 7. Reversing Base67 and Recovering the Flag

A base-67 string is a positional numeral representation. With indices from the alphabet above, evaluate:

```python
number = 0
for c in encoded_target:
    number = number * 67 + ALPHABET.index(c)
flag_bytes = number.to_bytes((number.bit_length() + 7) // 8, "big")
```

This converts the target to a single Python integer and serializes the integer back to the original big-endian bytes. For this artifact, the result is a 35-byte printable flag:

```text
holic{str1ngs_ar3_b4it_l00k_deeper}
```

Nothing is brute-forced. The important distinction is that **base conversion is reversible**: it changes the numeral system but does not provide cryptographic confidentiality. The XOR mask obscures the target string in the file, but the program necessarily contains both the mask and all data needed to reconstruct it.

## 8. Reproducible Solver and Verification

The bundled [`solve.py`](solve.py) performs the complete recovery using only the Python standard library. It parses the ELF64 program headers to translate virtual address `0x2020` into a file offset; reads the 46 table entries; applies the XOR mask; reconstructs the target; reverses base-67; and checks the result against the expected flag pattern.

From this folder:

```bash
python3 solve.py
```

Expected output:

```text
Encoded target (46 chars): 1LLYxv6L-5TCfVu8HOn/L/OY4ebhpNNVMV2Awsvcv0YXfm
Decoded bytes (35 bytes): b'holic{str1ngs_ar3_b4it_l00k_deeper}'
FLAG: holic{str1ngs_ar3_b4it_l00k_deeper}
```

To verify with the supplied ELF on Linux x86-64:

```bash
chmod +x challenge-file-provide/base67
python3 solve.py --verify
```

The original program prints `key> accepted` and exits with code 0 for the recovered flag; it prints `rejected` and returns nonzero for a bad key.

## 9. What We Learned

- The program name hints at the encoding base, but the real work is identifying **the alphabet order** and the **obfuscated expected digits**.
- `0x7A44C6B` is an optimized reciprocal multiplier used in division by 67; it should not be mistaken for a cryptographic constant.
- A stripped binary can conceal symbol names but cannot conceal its algorithm or embedded comparison data from offline inspection.
- A custom base encoding and XOR-masked constants are reversible obfuscation, not encryption.

## 10. References

- [ELF format — System V Application Binary Interface](https://refspecs.linuxfoundation.org/elf/elf.pdf)
- [Python arbitrary-precision integers](https://docs.python.org/3/library/stdtypes.html#int)
- [GNU Binutils `objdump` documentation](https://sourceware.org/binutils/docs/binutils/objdump.html)
