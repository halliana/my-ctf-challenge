#!/usr/bin/env python3
from datetime import datetime, timezone
import json
import os
import random
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding


def main():
    flag = os.environ["FLAG"].encode("ascii")
    assert flag.startswith(b"flag{") and flag.endswith(b"}")

    timestamp = int(time.time())
    rng = random.Random(timestamp)
    key = rng.getrandbits(128).to_bytes(16, "big")
    iv = os.urandom(16)

    padder = padding.PKCS7(128).padder()
    padded = padder.update(flag) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    with open("output.json", "w", encoding="utf-8") as f:
        json.dump({
            "date_utc": datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d"),
            "iv_hex": iv.hex(),
            "ciphertext_hex": ciphertext.hex(),
        }, f, indent=2)
        f.write("\n")
    print("Wrote output.json")


if __name__ == "__main__":
    main()
