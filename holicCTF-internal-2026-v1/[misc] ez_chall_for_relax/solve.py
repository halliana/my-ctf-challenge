#!/usr/bin/env python3
"""Recover the anti-diagonal ASCII flag from the 64x64 hex matrix."""
from pathlib import Path
import argparse
import re
import string

N = 64


def recover(filename: Path) -> tuple[str, bytes, bytes]:
    rows = filename.read_text(encoding="ascii").splitlines()
    if len(rows) != N or any(len(row) != N for row in rows):
        raise ValueError(f"Expected exactly {N} rows, each {N} characters long")
    if any(c not in string.hexdigits for row in rows for c in row):
        raise ValueError("Matrix contains non-hex characters")

    # Coordinates start at (0, 63) in the top-right and end at (63, 0).
    diagonal_hex = "".join(rows[i][N - 1 - i] for i in range(N))
    raw = bytes.fromhex(diagonal_hex)  # 64 hex nibbles -> 32 bytes
    match = re.search(rb"holic\{[ -~]*?\}", raw)
    if match is None:
        raise ValueError(f"No holic{{...}} flag in anti-diagonal bytes: {raw!r}")
    return diagonal_hex, raw, match.group()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("file", nargs="?", type=Path,
                    default=Path(__file__).resolve().parent / "challenge-file-provide" / "challenge (5).txt")
    ap.add_argument("--explain", action="store_true", help="Show raw diagonal data and trailing filler")
    args = ap.parse_args()
    diagonal, raw, flag = recover(args.file)
    if args.explain:
        print("Dimensions: 64 rows x 64 columns")
        print("Anti-diagonal (64 nibbles):", diagonal)
        print("Decoded bytes (32):", repr(raw))
        print("Trailing filler (hex):", raw[len(flag):].hex())
    print("FLAG:", flag.decode("ascii"))


if __name__ == "__main__":
    main()
