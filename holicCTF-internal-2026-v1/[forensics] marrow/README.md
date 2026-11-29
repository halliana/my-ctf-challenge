# marrow

**Event:** holicCTF-internal-2026-v1  
**Category:** Forensics  
**Difficulty:** ★☆☆☆☆  
**Solves:** 2  
**Flag format:** `holic{...}`  
**Provided file:** [`challenge-file-provide/marrow.hash`](challenge-file-provide/marrow.hash)

## 1. Challenge Description

The provided artifact is `marrow.hash`, a single long text line. It refers to `flag.zip/flag.png`, but the actual ZIP and PNG files are not directly supplied. The intended approach is to look past the "hash" appearance, recognize the encrypted image bytes embedded in the line, and exploit a known plaintext header to reconstruct the image.

**Recovered flag:**

```text
holic{png_known_plaintext_bones}
```

## 2. TL;DR

The `$bonezip$` line contains hexadecimal-encoded ciphertext, not merely a one-way digest. The encrypted content is a PNG protected by **repeating-key XOR**. Every PNG begins with the eight fixed bytes `89 50 4e 47 0d 0a 1a 0a`. XORing those bytes with the first eight encrypted bytes yields the repeated key `B0NEKEY!`. Applying that key across all ciphertext bytes produces a valid 760 × 180 PNG containing the visible flag. The reconstructed PNG's CRC32 matches the checksum included in the challenge line.

![Recovered marrow evidence](img/marrow_recovered.png)

## 3. Files and Initial Observations

Player-facing file:

```text
challenge-file-provide/marrow.hash
```

The record has this overall structure (the full ciphertext is intentionally abbreviated here; the bundled original file is complete):

```text
flag.zip/flag.png:$bonezip$1*8*png*2e73*a7968b05*cb600002464f432b...*$/bonezip$:flag.png:flag.zip::flag.zip
```

The following values can be directly established from that record and the decoded result:

| Field | Value | Interpretation in this challenge |
|---|---|---|
| Name | `flag.zip/flag.png` | Referenced archive member, not a real path to an attached ZIP |
| Marker | `$bonezip$` | Custom record format; do not confuse with an ordinary ZIP file |
| First token | `1` | Record version or format marker |
| Second token | `8` | XOR key length |
| Type | `png` | Expected recovered file type |
| Length | `2e73` | Hexadecimal size `0x2e73 = 11,891` bytes |
| Checksum | `a7968b05` | CRC32 of the recovered PNG |
| Final long token | hexadecimal data | XOR-encrypted PNG bytes |

A crucial observation is that the record contains an entire 11,891-byte ciphertext as 23,782 hexadecimal characters. Therefore, it is not necessary to search for a password or locate the referenced `flag.zip` archive. The data required for recovery is already inside `marrow.hash`.

## 4. Detailed Analysis: Known Plaintext

### 4.1 Recognize the PNG signature

A valid PNG begins with the fixed eight-byte signature:

```text
89 50 4e 47 0d 0a 1a 0a
```

The first eight ciphertext bytes from the long hex field are:

```text
cb 60 00 02 46 4f 43 2b
```

If the image was encrypted by XOR, then `C = P XOR K`, and the operation is reversible: `K = C XOR P`. XORing those two eight-byte sequences reveals:

```text
ciphertext   cb 60 00 02 46 4f 43 2b
PNG header   89 50 4e 47 0d 0a 1a 0a
             ----------------------- XOR
key          42 30 4e 45 4b 45 59 21
ASCII         B  0  N  E  K  E  Y  !
```

So the eight-byte key is:

```text
B0NEKEY!
```

This is not dictionary cracking or a guessed phrase. The bytes are calculated directly from the supplied ciphertext and the mandatory PNG header. The `8` record field is consistent with the length of the recovered key.

### 4.2 Decrypt the complete image

If the key repeats, each byte is decrypted with:

```math
P_i = C_i \oplus K_{i \bmod 8}
```

The minimal Python implementation is:

```python
from pathlib import Path

record = Path('challenge-file-provide/marrow.hash').read_text().strip()
hex_ciphertext = record.split('*')[5]
ciphertext = bytes.fromhex(hex_ciphertext)
known_png_header = bytes.fromhex('89504e470d0a1a0a')
key = bytes(a ^ b for a, b in zip(ciphertext[:8], known_png_header))
print(key)  # b'B0NEKEY!'
png = bytes(b ^ key[i % len(key)] for i, b in enumerate(ciphertext))
Path('marrow_recovered.png').write_bytes(png)
```

The extracted bytes start with a valid PNG signature and a standard `IHDR` chunk. Decryption also recovers the expected ending (`IEND`) and chunk-level CRCs.

### 4.3 Verify the recovered bytes

Verification should not stop at finding a recognizable file signature; other checks help distinguish a correct keystream from a coincidental header.

* The recovered file has **11,891 bytes**, matching the `2e73` length field.
* Its overall CRC32 is **`a7968b05`**, matching the checksum field.
* The PNG parser reads the `IHDR` dimensions as **760 × 180**, RGB.
* Every PNG chunk CRC verifies, and an `IEND` chunk terminates the file.
* The recovered data matches the bundled evidence image byte-for-byte (SHA-256: `5fb2f0691ff4f0d7b9749b5fa2e079823243cf6880cfecb0ddb9095d07ecc319`).

These checks confirm that the candidate key decrypts the complete document coherently, not just its first eight bytes.

## 5. Solution Walkthrough and Flag Recovery

From the folder containing `solve.py`:

```bash
python3 solve.py
```

Expected key observations:

```text
Recovered XOR key: b'B0NEKEY!'
Recovered PNG bytes: 11891
Image dimensions: 760x180
PNG CRC32: a7968b05 (matches record)
Packaged evidence: byte-for-byte match
```

The script writes `marrow_reconstructed.png`. Open it to read the flag shown in the image:

```text
holic{png_known_plaintext_bones}
```

The entire extraction/validation process uses only the Python standard library. On systems with Tesseract installed, `--ocr` can additionally attempt automatic reading of the flag from the recovered PNG:

```bash
python3 solve.py --ocr
```

Tesseract is optional; OCR is not part of the cryptographic weakness, and the visual evidence is authoritative when OCR is imperfect.

## 6. Final Solver Logic

1. Read the original `marrow.hash` record and parse the fields delimited by `*`.
2. Convert the long hexadecimal ciphertext field into bytes.
3. Confirm the declared file length matches the ciphertext length.
4. Recover the eight-byte XOR key using the known PNG signature.
5. XOR the whole ciphertext against the repeating key.
6. Validate the CRC32 from the record and all internal PNG chunk checksums.
7. Save the PNG, visually read the flag, and optionally use OCR.

The complete, reusable implementation is [`solve.py`](solve.py). The recovered reference image is available in [`img/marrow_recovered.png`](img/marrow_recovered.png), outside the player-facing directory.

## 7. Why the attack works

An XOR cipher with a short, reused key is vulnerable when even a short piece of plaintext is known. File formats often begin with predictable signatures, so wrapping an image in XOR does not conceal the key when the key period is no longer than the fixed header. Here, exactly eight predictable bytes reveal the full eight-byte repeated keystream.

## 8. What We Learned

The `.hash` extension and ZIP-like metadata suggest a password hash or archive, but the record contains the encrypted image itself. Check the file signature, calculate a candidate key, then validate the complete result.

## 9. References

- [PNG Specification (W3C): File Signature](https://www.w3.org/TR/png-3/#5PNG-file-signature)
- [Python `zlib.crc32` documentation](https://docs.python.org/3/library/zlib.html#zlib.crc32)
- [Python bitwise operators](https://docs.python.org/3/reference/expressions.html#binary-bitwise-operations)