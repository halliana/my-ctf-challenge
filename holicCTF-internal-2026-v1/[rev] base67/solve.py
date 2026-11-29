#!/usr/bin/env python3
"""Recover the flag from the supplied base67 stripped ELF, offline.

Works with the original 64-bit little-endian ELF and does not require
pwntools, pyelftools, Ghidra, or any other non-standard dependency.
"""
from pathlib import Path
import argparse
import re
import struct
import subprocess

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-!"
TABLE_VADDR = 0x2020
N_DIGITS = 46
MASK_START = 0x37
MASK_STEP = 0x49


def vaddr_to_offset(elf: bytes, vaddr: int) -> int:
    """Translate a virtual address using ELF64 little-endian PT_LOAD headers."""
    if elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] != 1:
        raise ValueError("Expected a little-endian ELF64 file")
    phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    phentsize = struct.unpack_from("<H", elf, 0x36)[0]
    phnum = struct.unpack_from("<H", elf, 0x38)[0]
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
            struct.unpack_from("<IIQQQQQQ", elf, off)
        )
        if p_type == 1 and p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + vaddr - p_vaddr
    raise ValueError(f"Virtual address 0x{vaddr:x} is not in a file-backed PT_LOAD segment")


def recover(elf: bytes) -> tuple[str, bytes]:
    assert len(ALPHABET) == 67
    table_offset = vaddr_to_offset(elf, TABLE_VADDR)
    digits = []
    for i in range(N_DIGITS):
        dword = struct.unpack_from("<I", elf, table_offset + 4 * i)[0]
        # The checker loads only the low byte of each uint32, then XORs it.
        index = (dword & 0xff) ^ ((MASK_START + MASK_STEP * i) & 0xff)
        if not 0 <= index < 67:
            raise ValueError(f"Invalid alphabet index {index} at table entry {i}")
        digits.append(index)

    encoded_target = "".join(ALPHABET[d] for d in digits)
    number = 0
    for digit in digits:
        number = number * 67 + digit
    decoded = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return encoded_target, decoded


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary", nargs="?", type=Path,
                    default=Path(__file__).resolve().parent / "challenge-file-provide" / "base67")
    ap.add_argument("--verify", action="store_true",
                    help="Execute the ELF with the recovered flag (Linux x86-64 only)")
    args = ap.parse_args()
    encoded, plaintext = recover(args.binary.read_bytes())
    match = re.fullmatch(rb"holic\{[^\r\n{}]+\}", plaintext)
    if not match:
        raise SystemExit(f"Decoded bytes do not match the expected flag format: {plaintext!r}")
    flag = match.group().decode("ascii")
    print(f"Encoded target ({len(encoded)} chars): {encoded}")
    print(f"Decoded bytes ({len(plaintext)} bytes): {plaintext!r}")
    print("FLAG:", flag)
    if args.verify:
        p = subprocess.run([str(args.binary.resolve())], input=plaintext + b"\n",
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, check=False)
        print("ELF output:", p.stdout.decode("utf-8", "replace").strip())
        if p.returncode != 0 or b"accepted" not in p.stdout:
            raise SystemExit(f"Binary verification failed (exit code {p.returncode})")
        print("Verification: PASSED")


if __name__ == "__main__":
    main()
