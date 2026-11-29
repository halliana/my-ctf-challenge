# ez_chall_for_relax

**Event:** holicCTF-internal-2026-v1  
**Category:** Misc / Encoding / Visual Pattern  
**Difficulty:** ★☆☆☆☆  
**Solves:** 1  
**Flag format:** `holic{...}`  
**Description:** `No brainpower required`  
**Provided file:** [`challenge-file-provide/challenge (5).txt`](challenge-file-provide/challenge%20%285%29.txt)

## 1. Challenge Description

> No brainpower required

The supplied text file contains a dense block of hexadecimal characters with no instructions about how to interpret it. At first glance, the lines look like independent digest strings: each consists of 64 hexadecimal characters. The challenge does not ask us to crack a hash or brute-force a secret. The intended attack is to inspect the data **as a two-dimensional object**, rather than as 64 independent strings.

## 2. TL;DR

Interpret the text as a **64×64 matrix** of individual hexadecimal characters. Starting at the top-right corner, extract one character per row along the anti-diagonal (moving down-left). Pair the resulting 64 hexadecimal digits into 32 bytes, decode as ASCII, and stop at the closing `}` of the flag.

**Recovered flag:**

```text
holic{anti_diagonal_64x64}
```

## 3. Understanding the Input Format

The original artifact is `challenge (5).txt`. Its structure is important:

- Exactly **64 lines** (rows).
- Exactly **64 characters** in each line (columns).
- Every character is in `0-9` or `a-f`.
- Therefore the complete grid contains **4096 hex characters**.

A 64-character line might resemble the hexadecimal rendering of a SHA-256 hash (which is 32 bytes), but **nothing in the file proves it is a digest**. Treating each row as an independent SHA-256 value leads nowhere, because that discards the spatial arrangement. Preserving line breaks is necessary for this challenge.

Check the shape without external dependencies:

```python
from pathlib import Path
rows = Path('challenge-file-provide/challenge (5).txt').read_text().splitlines()
print(len(rows), set(map(len, rows)))
# 64 {64}
```

## 4. Visual Clue: Follow the Anti-Diagonal

The image below is the annotated figure supplied for this write-up. The marked path is **the anti-diagonal**, not the top-left-to-bottom-right main diagonal. It illustrates the exact one-character-per-row route.

![Highlighted top-right to bottom-left anti-diagonal across the 64x64 hex-character matrix](img/anti-diagonal-highlighted.png)

> **Author/organizer note:** This is a solution image and gives away the extraction path. It belongs in `img/` for the write-up, not in `challenge-file-provide/` for participants.

Using zero-based indexing, the first element is in row 0, column 63 (the rightmost character). Each following row moves the column one to the left. The final element is in row 63, column 0.

| Step | Row index | Column index | Rule |
|---:|---:|---:|---|
| 0 | 0 | 63 | `rows[0][63]` |
| 1 | 1 | 62 | `rows[1][62]` |
| 2 | 2 | 61 | `rows[2][61]` |
| ... | ... | ... | ... |
| 63 | 63 | 0 | `rows[63][0]` |

The general index formula is:

```math
\operatorname{diag}[i] = \operatorname{rows}[i][63 - i], \qquad 0 \le i < 64
```

## 5. Why the Diagonal Contains a Message

Collecting one **hexadecimal character** per row produces precisely 64 hex digits. Two hex digits encode one byte; therefore the extracted sequence can encode **32 bytes** of arbitrary data.

The actual extracted characters are:

```text
686f6c69637b616e74695f646961676f6e616c5f36347836347d9863345ccc7c
```

Grouping into hex pairs and decoding the first few bytes:

| Hex pair | Decimal | ASCII |
|:---:|---:|:---:|
| `68` | 104 | `h` |
| `6f` | 111 | `o` |
| `6c` | 108 | `l` |
| `69` | 105 | `i` |
| `63` | 99 | `c` |
| `7b` | 123 | `{` |

This starts with `holic{`, which is recognizable as a flag prefix. Continuing through the sequence gives:

```text
holic{anti_diagonal_64x64}\x98c4\\\xcc|
```

The initial flag is **26 bytes** long. The remaining **6 bytes** after `}` are filler (`98 63 34 5c cc 7c`) and are not part of the flag. This is why blindly calling `.decode('ascii')` on all 32 bytes raises an error: `0x98` and `0xcc` are outside ASCII. The solver detects the complete `holic{...}` pattern in the byte sequence instead.

## 6. Solution Walkthrough and Flag Recovery

A manual extraction would require selecting the rightmost character on row 1, the second-rightmost on row 2, and so on until the leftmost character on row 64. It is easy to make a transposition error by hand, so a short Python script is more reliable.

The core calculation is only two lines:

```python
hex_data = ''.join(rows[i][63-i] for i in range(64))
raw = bytes.fromhex(hex_data)
```

Once `raw` is available, find the flag-shaped printable prefix ending in `}`. Neither a cryptographic inversion nor any guessing is necessary.

## 7. Complete Python Solver

The bundled [`solve.py`](solve.py) uses only the standard library. It validates the grid dimensions and hex alphabet, performs the anti-diagonal extraction, decodes the result, and finds the first `holic{...}` token.

Run from the challenge folder:

```bash
python3 solve.py
```

Output:

```text
FLAG: holic{anti_diagonal_64x64}
```

For additional intermediate data:

```bash
python3 solve.py --explain
```

The script prints the 64 nibbles, the 32 decoded bytes, and the six bytes of non-flag filler so the result can be independently checked.

## 8. Reproducibility and Validation

The solution was checked against the supplied `challenge (5).txt` (not retyped data). The input has 64 equal-length rows, and reading `rows[i][63-i]` yields the 64-digit sequence quoted above. Decoding it yields the 26-byte flag followed by six unrelated bytes.

The image is supporting **visual evidence** of the selected path; the reference solver reads the **original plain text** and does not attempt to reconstruct data by OCRing the screenshot. This avoids font, anti-aliasing, and highlighting artifacts.

## 9. What We Learned

- Always examine both the content and **shape** of a data file. Line breaks can encode structure.
- A 64-digit hexadecimal row is not necessarily a real SHA-256 digest; do not assume a cryptographic task without evidence.
- In a square grid, the anti-diagonal uses `(row, width - 1 - row)`, not `(row, row)`.
- Distinguish **hex characters** (nibbles) from **hex byte pairs**, and account for padding/filler after the flag.
- A simple visual pattern can be hidden in random-looking text without any actual cryptographic protection.

## 10. References

- [Python `bytes.fromhex`](https://docs.python.org/3/library/stdtypes.html#bytes.fromhex)
- [Python string and sequence indexing](https://docs.python.org/3/library/stdtypes.html#typesseq)
