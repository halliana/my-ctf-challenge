import hashlib
import json
from pathlib import Path

from mpmath import mp
from sympy import Matrix
from sympy.polys.matrices import DomainMatrix

DATA = Path(__file__).with_name("output.json")


def babai(basis, target):
    mp.dps = 160
    orthogonal, norms = [], []
    for row in basis:
        vector = [mp.mpf(x) for x in row]
        for old, norm in zip(orthogonal, norms):
            scale = sum(x * y for x, y in zip(vector, old)) / norm
            vector = [x - scale * y for x, y in zip(vector, old)]
        orthogonal.append(vector)
        norms.append(sum(x * x for x in vector))
    residual, coeffs = [mp.mpf(x) for x in target], [0] * len(basis)
    for i in reversed(range(len(basis))):
        coeffs[i] = int(mp.nint(sum(x * y for x, y in zip(residual, orthogonal[i])) / norms[i]))
        residual = [x - coeffs[i] * y for x, y in zip(residual, basis[i])]
    return [sum(coeffs[i] * basis[i][j] for i in range(len(basis)))
            for j in range(len(target))]


def main():
    data = json.loads(DATA.read_text())
    p, a, b = (int(data[k]) for k in ("p", "a", "b"))
    shift, highs = int(data["shift"]), data["observations"]
    T, n, power, offset = 1 << shift, len(highs), 1, 0
    A, c = [], []
    for high in highs:
        A.append(power)
        c.append((power * highs[0] * T + offset - high * T) % p)
        power, offset = a * power % p, (a * offset + b) % p

    basis = [A] + [[p if i == j else 0 for j in range(n)] for i in range(1, n)]
    reduced = DomainMatrix.from_Matrix(Matrix(basis)).lll().to_Matrix().tolist()
    reduced = [[int(x) for x in row] for row in reduced]
    target = [-x for x in c]
    closest = babai(reduced, target)
    lows = [closest[i] - target[i] for i in range(n)]
    if any(not 0 <= low < T for low in lows):
        raise SystemExit("No bounded low-bit solution")

    seed, state = highs[0] * T + lows[0], highs[0] * T + lows[0]
    for high in highs:
        assert state >> shift == high
        state = (a * state + b) % p

    key = hashlib.sha256(b"LLL-CTF|" + seed.to_bytes(16, "big")).digest()
    ciphertext = bytes.fromhex(data["ciphertext_hex"])
    stream = b"".join(hashlib.sha256(key + i.to_bytes(4, "big")).digest()
                      for i in range((len(ciphertext) + 31) // 32))
    print(bytes(x ^ y for x, y in zip(ciphertext, stream)).decode())


if __name__ == "__main__":
    main()
