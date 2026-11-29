# holicCTF-internal-2026-v1

Write-ups, reference solvers, and original challenge files for three challenges.

## Challenge index

| # | Title | Category | Stars | Solves | Short description |
|---:|---|---|:---:|---:|---|
| 1 | [base67](./%5Brev%5D%20base67/README.md) | reverse | ★☆☆☆☆ | 4 | Reverse a custom base-67 encoding and recover its masked target from a stripped ELF. |
| 2 | [ez_chall_for_relax](./%5Bmisc%5D%20ez_chall_for_relax/README.md) | misc | ★☆☆☆☆ | 1 | Extract and decode the anti-diagonal of a 64×64 hexadecimal grid. |
| 3 | [marrow](./%5Bforensics%5D%20marrow/README.md) | forensics | ★☆☆☆☆ | 2 | Recover an XOR-encrypted PNG from its known file signature and verify its checksums. |

## Folder layout

```text
holicCTF-internal-2026-v1/
├── README.md
├── [rev] base67/
│   ├── README.md
│   ├── solve.py
│   └── challenge-file-provide/
│       └── base67
├── [misc] ez_chall_for_relax/
│   ├── README.md
│   ├── solve.py
│   ├── challenge-file-provide/
│   │   └── challenge (5).txt
│   └── img/
│       └── anti-diagonal-highlighted.png
└── [forensics] marrow/
    ├── README.md
    ├── solve.py
    ├── challenge-file-provide/
    │   └── marrow.hash
    └── img/
        └── marrow_recovered.png
```

## Running the solvers

Python 3.9 or later is required. The solvers use the standard library.

Run these commands from the repository root:

```bash
python3 'holicCTF-internal-2026-v1/[rev] base67/solve.py'
python3 'holicCTF-internal-2026-v1/[misc] ez_chall_for_relax/solve.py'
python3 'holicCTF-internal-2026-v1/[misc] ez_chall_for_relax/solve.py' --explain
python3 'holicCTF-internal-2026-v1/[forensics] marrow/solve.py'
```

The base67 solver's optional `--verify` mode runs the supplied ELF and requires Linux x86-64. The marrow solver's optional `--ocr` mode requires Tesseract.

## Challenge files

Each `challenge-file-provide/` folder contains the original file given to players. The `img/` folders hold solution evidence for the write-ups. Keep those images out of the player release because they reveal the extraction path or flag.