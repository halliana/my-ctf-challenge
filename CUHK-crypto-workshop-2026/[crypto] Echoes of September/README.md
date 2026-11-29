# Echoes of September

## 1. Challenge Description

> On September 19, the archive stopped being a secret. The replacement was supposed to be different.
>
> Five witnesses saw the two roots of the replacement through different lenses. Their readings were squared shadows in separate fields. Two witnesses lied, but their stories sound just as convincing as the others.
>
> You have the sealed measurements and the new lock. Open it.

## 2. TL;DR

The archive is encrypted under RSA-896, whose factors were publicly announced on September 19, 2026. Decrypting it reveals five witness records about a second RSA modulus. Each truthful record constrains one factor modulo a 160-bit prime. Trying triples of records and their square-root choices, then combining residues with CRT, recovers a factor of the vault modulus. Three records are truthful; two are decoys.

```text
flag{five_witnesses_two_lies_one_hidden_prime}
```

## 3. Files and Initial Observations

The challenge's data file is a small set of Python-style integer and list assignments. It has no executable code; the solver reads the assignments as literals. The full file is reproduced here so the moduli and ciphertexts can be inspected alongside the analysis.

### `output.txt`

```python
# Echoes of September public parameters
# All integers are decimal.
e = 65537
archive_n = 412023436986659543855531365332575948179811699844327982845455626433876445565248426198098870423161841879261420247188869492560931776375033421130982397485150944909106910269861031862704114880866970564902903653658867433731720813104105190864254793282601391257624033946373269391
vault_n = 335892488488628667590594296599368161806123955271798937882152182582983671317325394417570445158544436289305355898120967525091251217420459242933436628025829656921355468794371548587388935230461042236259816935197202458150814813921455673256324160844478834714100455343647761603
archive = [
    177026281610365534093845125630720426220402571699313095374664047756541478641465730380801691440347917455983053480056162390148049375438730301273257093891749728838678612788988412947254810202965480852563428469421209530478794428952255843312686013562501930014063853376030822697,
    45462108506011364395164699980614095177475252883506554465366009085151246116993538469860128023797693782304353504275030001055094633342904993324500473424297840693253557289345092362070348396963484536093184767635768110607107342366872749964866066658291279588432907905358543392,
    388568955432465784255509697167823755301984869863845342444844186057677168959572866983838896971279071738531881164350064110312634285578483313346799547456841755103906645370280644253727104701500646149144997209600129000699032995660678435969892525384750149689552718824193947875,
    358362575958390429379471211638265372694686543848448639473125273803274471130026592620583155161707762435854758166264690853476164772271533824936432039259931770910563196918619120869058788600013979105696647832718522622831329920681799830626068139804115611341014552406332736257,
    364806453790454409332214916812825342896486412164219454257952514699390355367184310245181663575617369548550603921163895947907416544246491781866147091123662846347159173691681486897733620515357342129787396264269351890259163928250262606570857206551972568077039537600794749815,
]
vault_c = 109958815027232575512831639003296531509113160430103431234136233869093293208446729654867821509187490176065950491686489956059861083729985234671048842368986099507958901046600665475063318863373168485204728699263624465485080331085780743921919450586372379830062206407470253995
```

## 4. Detailed Problem Analysis

### Opening the archive

For RSA with modulus `n = p*q` and public exponent `e`, the private exponent `d` satisfies `e*d = 1 mod ((p-1)(q-1))`. Once the RSA-896 factors are known, the solver checks their product against `archive_n` and computes:

$$
\varphi(n)=(p-1)(q-1),\qquad d\equiv e^{-1}\pmod{\varphi(n)}.
$$

It decrypts each archive value with `pow(ciphertext, d, archive_n)`. The resulting integers are converted to 85-byte records. The first four bytes must be the literal marker `ECHO`, and the next byte must match the record's index. This format check prevents interpreting a bad decryption as valid witness data.

Each record has this layout:

| Byte offset | Size | Meaning |
|---|---:|---|
| `0..3` | 4 | ASCII marker `ECHO` |
| `4` | 1 | Witness index, from 0 through 4 |
| `5..24` | 20 | Prime field `r` |
| `25..44` | 20 | Coefficient `A` |
| `45..64` | 20 | Coefficient `B` |
| `65..84` | 20 | Squared measurement `Y` |

For example, witness 0 yields:

```text
r = 1293281484357847807783492981854042774951997482151
A = 349406023754479006937825176861658957772534124178
B = 535416701140732459736166969911019206479083938606
Y = 266520798973613214546186182283509962178397996804
```

Each `r` is a prime of about 160 bits. The record itself does not reveal whether that witness is telling the truth.

### Turning a witness into residues

Write the replacement modulus as `N = vault_n = p*q`. A truthful witness states that:

$$
Y\equiv (Ap+Bq)^2\pmod r.
$$

Let `s` be a square root of `Y` modulo `r`. A square has two roots, so the original value can be either `s` or `-s`. For either signed choice, write `Ap+Bq ≡ s (mod r)`. Multiply this congruence by `p` and use `p*q=N`; this avoids dividing modulo `r`:

$$
Ap^2-sp+BN\equiv 0\pmod r.
$$

This quadratic has discriminant:

$$
\Delta=s^2-4ABN\equiv Y-4ABN\pmod r.
$$

If `t` is a square root of `Delta`, the quadratic formula gives:

$$
p\equiv (s\pm t)(2A)^{-1}\pmod r.
$$

There are two signs for `s` and two for `t`, so one witness yields up to four candidates for `p mod r`. `sympy.sqrt_mod` calculates the square roots; `pow(2*A, -1, r)` calculates the modular inverse. If either value has no square root, that record contributes no candidate residues. A record that produces roots can still be one of the lies.

### Why three witnesses are enough

The target factor is 448 bits. Each witness field is a prime close to 160 bits. The product of three such moduli is larger than a 448-bit factor, so three correct residues identify the factor as an integer once CRT combines them. The solver does not know which two records lie, and each true record has multiple root choices. It therefore tries all `C(5,3) = 10` triples and up to `4^3 = 64` root combinations for each triple.

For a selected set of residues, CRT returns the least nonnegative integer with the requested remainder modulo each witness field. If the chosen witnesses and roots are consistent, the representative equals the secret factor: the product of the three fields is larger than the 448-bit factor. Taking `gcd(candidate, vault_n)` tests that result. A GCD of `1` means the candidate is not a factor; a proper divisor reveals one of the two RSA factors. The solver then checks candidate factors against the original squared equations to make sure at least three witnesses support them.

The truthful witness indexes are `0, 2, 3`; indexes `1, 4` are misleading. One factor recovered for the vault modulus is:

```text
473006457903393097862664567008953168516854310401887329398027270755697671236316870012075436762341885081305269440878262697316194511894837
```

The other is `vault_n // factor`.

## 6. Exploitation Walkthrough / Flag Recovery

I used a program for this stage because there are up to 10 witness triples and 64 root combinations per triple. The script reads `output.txt` with Python's `ast` module and `ast.literal_eval`, which extracts literal values without executing the data file as code. It then:

1. Checks that the published RSA-896 factors multiply to `archive_n`.
2. Computes the archive private exponent and decrypts all five 85-byte records.
3. Checks each record's `ECHO` marker and index, then parses `r`, `A`, `B`, and `Y` as big-endian integers.
4. Finds the modular square-root candidates for each record.
5. Tries each triple and root combination, combines the residues with CRT, and takes a GCD with `vault_n`.
6. Verifies a factor against the original witness equations and decrypts `vault_c`.

Run the solver from this folder:

```bash
python -m pip install sympy
python solve.py
```

The flag is:

```text
flag{five_witnesses_two_lies_one_hidden_prime}
```


## 7. Final Solver Logic

The main helper functions mirror the mathematical steps:

- `assignments()` parses the integer/list literals in `output.txt` safely.
- `roots()` computes up to four residues for one witness, using the square roots of `Y` and its quadratic discriminant.
- `crt()` combines one residue from each selected field.
- `main()` tests every 3-witness combination, filters candidates with `gcd`, checks the original equations, and performs the final RSA decryption.

The archive plaintext uses an `ECHO` marker and fixed-width big-endian fields, so parsing checks both the marker and expected index before trusting the contents. The final flag-format check (`flag{...}`) prevents printing a malformed plaintext.

## 9. What We Learned

The old RSA key was already compromised, and its decrypted records exposed algebraic information about the replacement key. Replacing a key does not help if information protected by the old key can reveal the new one. The two false witnesses add uncertainty, but the three valid equations still provide enough bits to recover a factor.

## 10. References and further reading

- [Stephen A. Weis, RSA-896 announcement](https://saweis.net/posts/rsa-896.html)
- [SymPy number theory documentation](https://docs.sympy.org/latest/modules/ntheory.html)
