#!/usr/bin/env python3
"""Recover marrow's PNG from the supplied $bonezip$ hash text.

No Python dependencies are needed. For an optional OCR attempt that prints the
flag automatically, install the external Tesseract executable and pass --ocr.
"""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import struct
import subprocess
import zlib

PNG_SIGNATURE = b'\x89PNG\r\n\x1a\n'
FLAG_PATTERN = re.compile(r'holic\{[^\s{}]+\}')


def parse_hash(path: Path):
    line = path.read_text(encoding='ascii').strip()
    m = re.fullmatch(
        r'([^:\r\n]+):\$bonezip\$(\d+)\*(\d+)\*([A-Za-z0-9]+)\*'
        r'([0-9a-fA-F]+)\*([0-9a-fA-F]{8})\*([0-9a-fA-F]+)\*'
        r'\$/bonezip\$:(.*)', line,
    )
    if not m:
        raise ValueError('Expected a single-line $bonezip$ record')
    label, version, key_length, typ, size_hex, crc_hex, ciphertext_hex, suffix = m.groups()
    if typ.lower() != 'png':
        raise ValueError(f'Unexpected file type {typ!r}')
    ciphertext = bytes.fromhex(ciphertext_hex)
    claimed_size = int(size_hex,16)
    claimed_crc = int(crc_hex,16)
    if len(ciphertext) != claimed_size:
        raise ValueError(f'Length mismatch: {len(ciphertext)} != {claimed_size}')
    return label, int(version), int(key_length), ciphertext, claimed_crc


def chunks_are_valid(png):
    if not png.startswith(PNG_SIGNATURE):
        raise ValueError('Incorrect PNG signature')
    at = len(PNG_SIGNATURE)
    ihdr = None
    ending = False
    while at < len(png):
        if len(png) - at < 12:
            raise ValueError('Truncated PNG chunk')
        n = struct.unpack_from('>I',png,at)[0]
        kind = png[at+4:at+8]
        next_pos = at + 12 + n
        if next_pos > len(png):
            raise ValueError(f'Truncated {kind!r} chunk')
        content = png[at+8:at+8+n]
        stored_crc = struct.unpack_from('>I',png,at+8+n)[0]
        actual_crc = zlib.crc32(kind + content)
        if actual_crc != stored_crc:
            raise ValueError(f'PNG chunk {kind!r} CRC mismatch')
        if kind == b'IHDR':
            ihdr = struct.unpack_from('>II',content)
        at = next_pos
        if kind == b'IEND':
            ending = True
            break
    if not ending or at != len(png) or ihdr is None:
        raise ValueError('Incomplete PNG structure')
    return ihdr


def recover(path: Path):
    label, version, key_len, enc, expected_crc = parse_hash(path)
    if not 0 < key_len <= len(PNG_SIGNATURE):
        raise ValueError('Key length exceeds the available known plaintext')
    # Repeating-key XOR: cipher[i] = png[i] XOR key[i % len(key)]
    # PNG's first eight bytes are fixed by specification.
    key = bytes(enc[i] ^ PNG_SIGNATURE[i] for i in range(key_len))
    png = bytes(byte ^ key[i % len(key)] for i,byte in enumerate(enc))
    crc = zlib.crc32(png)
    if crc != expected_crc:
        raise ValueError(f'Recovered file CRC32 {crc:08x} != {expected_crc:08x}')
    width,height = chunks_are_valid(png)
    return label, version, key, png, width,height, crc


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('hash_file',nargs='?',type=Path,default=Path(__file__).resolve().parent/'challenge-file-provide'/'marrow.hash')
    ap.add_argument('-o','--output',type=Path,default=Path(__file__).resolve().parent/'marrow_reconstructed.png')
    ap.add_argument('--ocr',action='store_true',help='Use tesseract, if installed, to read the flag from the reconstructed image')
    args=ap.parse_args()
    label,version,key,png,w,h,crc=recover(args.hash_file)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_bytes(png)
    print('Source entry:',label)
    print('Record version:',version)
    print('Recovered XOR key:',repr(key))
    print('Recovered PNG bytes:',len(png))
    print('Image dimensions:',f'{w}x{h}')
    print('PNG CRC32:',f'{crc:08x}','(matches record)')
    print('SHA256:',hashlib.sha256(png).hexdigest())
    print('Saved image:',args.output.resolve())
    evidence=Path(__file__).resolve().parent/'img'/'marrow_recovered.png'
    if evidence.is_file():
        if evidence.read_bytes()!=png:
            raise ValueError('Extracted PNG does not match packaged evidence image')
        print('Packaged evidence: byte-for-byte match')
    if args.ocr:
        exe=shutil.which('tesseract')
        if not exe:
            print('Tesseract not installed; open the recovered PNG to read the flag.')
            return
        p=subprocess.run([exe,str(args.output),'stdout','--psm','6'],capture_output=True,text=True,check=True)
        print('OCR output:',repr(p.stdout.strip()))
        match=FLAG_PATTERN.search(p.stdout)
        if match:
            print('FLAG:',match.group())
        else:
            print('OCR did not recognize the flag; read the image directly.')
    else:
        print('Open the recovered PNG to read the flag (or pass --ocr with Tesseract).')


if __name__=='__main__':
    main()
