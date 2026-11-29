# Clouded Seed

## 1. Challenge Description

> Our PRNG leaks only its most significant bits. The developer claims that's safe.
>
> Given the source code and partial outputs, can you recover the encrypted flag?

## 2. TL;DR

The program uses a linear congruential generator (LCG) and publishes the high bits of twelve consecutive states. The missing low bits are linked by the same recurrence, so they are not twelve independent 96-bit guesses. I modeled those linked values as a lattice problem, used LLL and Babai's nearest-plane method to recover the seed, verified it against every leak, and regenerated the SHA-256-based XOR stream.

```text
flag{lattices_see_what_logs_hide}
```

## 3. Files and Initial Observations

The challenge has two small files. The source shows how the generator, observations, and encrypted flag are made. The JSON is the captured instance that the solve process must recover.

### `chall.sage`

```python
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
```

### `output.json`

```json
{
  "p": "170141183460469231731687303715884105727",
  "a": "169769747747051234207926826084634022403",
  "b": "62071768782948964658970627039121843479",
  "shift": 96,
  "observations": [
    672622890,
    737765354,
    41169954,
    1354858332,
    801694605,
    996200393,
    1370738271,
    421296376,
    973591340,
    760387399,
    829502855,
    1947882849
  ],
  "ciphertext_hex": "b60d3cec912841e3479467f1e8356415ffa995732ce55601106604c04d12b82b79"
}
```

## 4. Detailed Problem Analysis

The state transition is:

$$
x_{i+1} \equiv a x_i+b\pmod P.
$$

If the full states were unrelated, recovering twelve omitted 96-bit values would be hopeless. The recurrence ties them together. Define `T = 2^96`, let `h_i` be the published value, and call the missing low part `u_i`:

$$
x_i = h_i T + u_i,\qquad 0\le u_i<T.
$$

The recurrence also lets us express each state from the initial state:

$$
x_i\equiv A_i x_0+B_i\pmod P.
$$

The public multiplier and increment give the coefficients iteratively:

$$
A_0=1,\quad B_0=0,\quad
A_{i+1}\equiv aA_i\pmod P,\quad
B_{i+1}\equiv aB_i+b\pmod P.
$$

The first state is `x_0 = h_0T + u_0`. Substituting this and the high/low split into the recurrence yields:

$$
u_i\equiv A_i u_0+c_i\pmod P,
\qquad c_i=(A_i h_0T+B_i-h_iT)\bmod P.
$$

So every unknown low part is a residue of the same unknown `u_0`, plus a known offset. This is the structure the lattice captures.

The solver uses a row basis whose first row is `(A_0, ..., A_11)` and whose remaining rows are multiples of `P` in columns 1 through 11. A lattice point therefore has coordinates `A_i*u_0 + P*k_i`, with no extra multiple of `P` needed in coordinate zero. The desired low vector is close to the target `(-c_0, ..., -c_11)`: adding the target back to a lattice point gives the bounded values `u_i`.

The basis has this shape:

```text
(A0  A1  A2  ... A11)
(0   P   0   ... 0  )
(0   0   P   ... 0  )
          ...
(0   0   0   ... P  )
```

The first coordinate is `u_0`, which is already bounded by `T`; the other coordinates can absorb multiples of `P`. If `v` is a lattice point close to `-c`, then `v - (-c) = v + c` gives the small low-part vector. This is the closest-vector step implemented by `babai()` after LLL reduces the basis.

LLL produces a shorter basis for the same lattice. Babai's nearest-plane method then approximates the lattice point closest to the target. Babai is not guaranteed to find the exact closest point in every lattice, so the script checks the important constraints afterward: every recovered low value must lie between zero and `2^96 - 1`, and the resulting seed must reproduce all twelve published high parts.

The recovered first state components are:

```text
first high value h0 = 672622890
first low value  u0 = 11965645578310270737763436283
seed               = 53290675651699790554415447954780227323
```

The relation is `seed = h0 * 2^96 + u0`. Replaying the LCG from that seed matches every observation in `output.json`.

The recovered seed is serialized as 16 big-endian bytes and prefixed with `LLL-CTF|` before hashing. The resulting SHA-256 key is:

```text
f8b93a29b17bf288e6d7079b8e3174c98cb33dbeb48a3800bf36486241f1af98
```

## 6. Exploitation Walkthrough / Flag Recovery

I wrote a solver because the attack needs repeated exact arithmetic across twelve linked states, followed by a lattice reduction and a nearest-plane calculation. Doing those steps by hand would make coefficient and sign mistakes hard to spot. The program reads `p`, `a`, `b`, `shift`, and `observations` from the adjacent `output.json`, computes each `A_i`, `B_i`, and offset `c_i`, then builds and reduces the lattice with SymPy.

Next, Babai's method finds a nearby lattice vector. The difference from the target gives the candidate low parts. After range-checking those values, the solver constructs the seed from the first high/low pair and runs the LCG again. This replay is a strong check that the lattice output corresponds to the actual generator state rather than an unrelated nearby point.

The source derives the stream key and keystream as follows:

```python
key = sha256(b"LLL-CTF|" + seed.to_bytes(16, "big")).digest()
stream = b"".join(sha256(key + i.to_bytes(4, "big")).digest()
                  for i in range((len(FLAG) + 31) // 32))
ciphertext = bytes(x ^ y for x, y in zip(FLAG, stream))
```

The ciphertext is 33 bytes, so the stream needs two 32-byte SHA-256 blocks. XOR is reversible: applying the same stream to the ciphertext yields the flag. The solver derives the stream from the recovered seed and the `ciphertext_hex` value in `output.json`. This recovers the weak PRNG seed used as input to SHA-256; it does not attack SHA-256.

Run the solver from this directory:

```bash
python -m pip install sympy mpmath
python solve.py
```

The recovered flag is:

```text
flag{lattices_see_what_logs_hide}
```

## 7. Final Solver Logic

The code follows the same chain as the analysis:

1. Read public generator parameters and observations from the adjacent `output.json`.
2. Compute the recurrence coefficients and offsets for all twelve states.
3. Build a basis from the coefficient vector and the relevant multiples of `p`; reduce it with LLL.
4. Use high-precision Gram–Schmidt projections in Babai's method to find a nearby lattice vector. Starting with the target as a residual, the code works backward through the reduced basis, rounds each projection to an integer coefficient, and subtracts that multiple of the basis row.
5. Add `c` to the nearby vector to obtain the low bits; reject out-of-range values and replay the generator to verify the seed.
6. Derive the SHA-256 key stream, XOR it with the ciphertext, and print the plaintext flag.

The backward rounding in step 4 is Babai's nearest-plane approximation. Gram–Schmidt gives perpendicular directions for measuring each projection, while the subtraction uses the original lattice rows. High precision matters because the basis entries and their dot products are large integers; ordinary floating-point rounding could select the wrong coefficients.


## 9. What We Learned

Publishing high bits does not protect a PRNG when its outputs follow a known linear recurrence. Each leak is incomplete, but the recurrence links all the missing pieces. Lattice reduction turns those linked bounds into a practical seed recovery, and replaying the original generator checks the result before decryption.

## 10. References and further reading

- [SymPy DomainMatrix documentation](https://docs.sympy.org/latest/modules/polys/domainmatrix.html)
