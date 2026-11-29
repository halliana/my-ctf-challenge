import json
import random
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

DATA = Path(__file__).with_name("output.json")


def main():
    data = json.loads(DATA.read_text())
    start = int(datetime.strptime(data["date_utc"], "%Y-%m-%d").replace(
        tzinfo=timezone.utc).timestamp())
    iv, ciphertext = (bytes.fromhex(data[k]) for k in ("iv_hex", "ciphertext_hex"))

    for timestamp in range(start, start + 86400):
        key = random.Random(timestamp).getrandbits(128).to_bytes(16, "big")
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        if not cipher.decryptor().update(ciphertext[:16]).startswith(b"flag{"):
            continue
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        try:
            flag = unpadder.update(padded) + unpadder.finalize()
        except ValueError:
            continue
        if flag.startswith(b"flag{") and flag.endswith(b"}"):
            print(flag.decode())
            return
    raise SystemExit("No matching timestamp")


if __name__ == "__main__":
    main()
