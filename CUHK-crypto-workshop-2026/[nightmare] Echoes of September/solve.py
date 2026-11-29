import ast
from itertools import combinations, product
from math import gcd, prod
from pathlib import Path

from sympy import sqrt_mod

DATA = Path(__file__).with_name("output.txt")
P = int("636606729769440499166579950236036751749912014371509557713570027508971809534551913252252094954941974952859310861988904737359709200557919")
Q = int("647218161102195448058768698177623951380616936266986989243011933572862870905830904361851542450154852431416136790787107595965374752513489")


def assignments():
    tree = ast.parse(DATA.read_text())
    return {n.targets[0].id: ast.literal_eval(n.value) for n in tree.body
            if isinstance(n, ast.Assign) and len(n.targets) == 1
            and isinstance(n.targets[0], ast.Name)}


def crt(residues, moduli):
    modulus = prod(moduli)
    return sum(r * (modulus // m) * pow(modulus // m, -1, m)
               for r, m in zip(residues, moduli)) % modulus


def roots(r, A, B, Y, N):
    s, t = sqrt_mod(Y, r), sqrt_mod((Y - 4 * A * B * N) % r, r)
    if s is None or t is None:
        return set()
    inverse = pow(2 * A, -1, r)
    return {((x + y) * inverse) % r for x in {s, -s % r} for y in {t, -t % r}}


def main():
    data = assignments()
    e, old_n, new_n = data["e"], data["archive_n"], data["vault_n"]
    assert P * Q == old_n
    private = pow(e, -1, (P - 1) * (Q - 1))
    witnesses = []
    for index, ciphertext in enumerate(data["archive"]):
        record = pow(ciphertext, private, old_n).to_bytes(85, "big")
        assert record[:4] == b"ECHO" and record[4] == index
        r, A, B, Y = (int.from_bytes(record[5 + 20*j:25 + 20*j], "big")
                      for j in range(4))
        witnesses.append((index, r, A, B, Y, roots(r, A, B, Y, new_n)))

    for group in combinations(witnesses, 3):
        moduli = [w[1] for w in group]
        for residues in product(*(w[5] for w in group)):
            factor = gcd(crt(residues, moduli), new_n)
            if factor in (1, new_n):
                continue
            other = new_n // factor
            valid = sum((w[2] * factor + w[3] * other) ** 2 % w[1] == w[4]
                        for w in witnesses)
            if valid < 3:
                continue
            d = pow(e, -1, (factor - 1) * (other - 1))
            message = pow(data["vault_c"], d, new_n)
            flag = message.to_bytes((message.bit_length() + 7) // 8, "big")
            if flag.startswith(b"flag{") and flag.endswith(b"}"):
                print(flag.decode())
                return
    raise SystemExit("No consistent witness set")


if __name__ == "__main__":
    main()
