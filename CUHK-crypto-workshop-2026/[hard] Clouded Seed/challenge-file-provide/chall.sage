from hashlib import sha256
from secrets import randbelow
import json
import os

P = 2**127 - 1
SHIFT = 96
FLAG = os.environ["FLAG"].encode() 

a = randbelow(P - 3) + 2
b = randbelow(P)
seed = randbelow(P - 1) + 1
state = seed

observations = []
for _ in range(12):
    observations.append(state >> SHIFT)
    state = (a * state + b) % P

key = sha256(b"LLL-CTF|" + seed.to_bytes(16, "big")).digest()
stream = b"".join(sha256(key + i.to_bytes(4, "big")).digest()
                  for i in range((len(FLAG) + 31) // 32))
ciphertext = bytes(x ^ y for x, y in zip(FLAG, stream))

with open("output.json", "w") as f:
    json.dump({
        "p": str(P),
        "a": str(a),
        "b": str(b),
        "shift": SHIFT,
        "observations": observations,
        "ciphertext_hex": ciphertext.hex()
    }, f, indent=2)
    f.write("\n")

print("Wrote output.json")
