# lib_des — DES from scratch, modes of operation, and brute-force cryptanalysis

Pure-Python implementation of **DES (Data Encryption Standard)**, written from
the **FIPS PUB 46-3** specification, extended with **ECB/CBC modes of
operation** and a **parallel known-plaintext brute-force attack**.

No cryptographic library is used. Permutations, S-boxes, the key schedule, the
Feistel function, and the 16 rounds are all implemented by hand.

Cryptography — ECMC, Yachay Tech University.
Lab 1 (block cipher) and Lab 2 (modes + cryptanalysis).

> ⚠️ Educational project. DES is obsolete and must not be used to protect real
> data. See [Limitations](#limitations).

---

## Requirements

| | |
|---|---|
| Language | Python 3.11+ (developed and measured on 3.13.9) |
| Runtime dependencies | none |
| Test dependencies | `pytest` |
| Benchmark dependencies | `psutil` (core count), `matplotlib` (plots) |

## Installation

The package is not pip-installable yet. Clone the repository and work from its
root directory:

```bash
git clone https://github.com/BR2903/lib_des.git
cd lib_des
pip install pytest psutil matplotlib
```

Staying in the repository root matters: Python locates the `des` package
because the current directory is on `sys.path`. From anywhere else,
`import des` fails.

On Google Colab:

```python
!git clone https://github.com/BR2903/lib_des.git
%cd lib_des
```

## Running the tests

```bash
python -m pytest -q
```

Covers the five areas required by the lab: padding round trips and invalid
padding rejection, ECB round trips, CBC round trips, distinct IVs producing
distinct ciphertexts, and brute-force key recovery over a small controlled
search space. Also includes the five official DES test vectors.

---

## Usage

### Block cipher (Lab 1)

```python
from modes import des_encrypt_block, des_decrypt_block

key   = bytes.fromhex("133457799BBCDFF1")
block = bytes.fromhex("0123456789ABCDEF")

c = des_encrypt_block(key, block)
print(c.hex().upper())                      # 85E813540F0AB405
print(des_decrypt_block(key, c) == block)   # True
```

### ECB mode

```python
from modes import des_ecb_encrypt, des_ecb_decrypt

c = des_ecb_encrypt(b"12345678", b"HolacomoHolacomo")
print(c.hex().upper())
# 2431F8B1B2528C43 2431F8B1B2528C43 FEB959B7D4642FCB
#                  ^^^^^^^^^^^^^^^^ identical to the first block

print(des_ecb_decrypt(b"12345678", c))      # b'HolacomoHolacomo'
```

The repeated ciphertext block is the ECB weakness: identical plaintext blocks
always produce identical ciphertext blocks.

### CBC mode

```python
from modes import des_cbc_encrypt, des_cbc_decrypt

c = des_cbc_encrypt(b"12345678", b"HolacomoHolacomo", b"00000000")
print(c.hex().upper())
# 24FE975C1C3860F4D2A7B41E0EEE68F6897F281D83237520

print(des_cbc_decrypt(b"12345678", c, b"00000000"))   # b'HolacomoHolacomo'
```

The IV must be exactly 8 bytes. Chaining removes the repeated-block pattern.

All mode functions take and return `bytes`, so any binary payload works — text,
images, arbitrary data. Ciphertext is arbitrary bytes: use `.hex()` or base64
to display or store it, never `.decode()`.

### Brute-force attack

```bash
python ataque.py
```

Runs the full Part II pipeline: builds a reduced key space, recovers the key,
measures sequential and parallel performance, and extrapolates to DES-56.

Configuration lives at the top of `ataque.py`:

```python
N_BITS = 18                  # unknown key bits (search space = 2^N_BITS)
KEY_VERDADERA = b"12345678"  # source of the fixed key bits
BLOQUE = b"Hola sap"         # known plaintext (8 bytes)
REPETICIONES = 3             # repetitions per configuration
WORKERS = [1, 2, 4, 8, 16]   # worker counts to measure
```

Outputs `resultados_ataque.json`, `grafica_throughput.png`, and
`grafica_speedup.png` in the working directory.

**This must be run as a script, not from a notebook.** On Windows,
`multiprocessing` uses the `spawn` start method, which cannot pickle worker
functions defined in notebook cells.

---

## Reproducing the performance experiment

### 1. Measure single-worker throughput

```bash
python benchmark_throughput.py
```

Warms up, auto-calibrates the workload to roughly 8 seconds per repetition,
runs three repetitions, and reports throughput plus a table of estimated
runtimes for each search-space size.

Watch the reported dispersion. Above 15% the measurement is contaminated by
thermal throttling or background load — plug the machine in, close other
applications, and re-run.

### 2. Pick the search space

Choose `N_BITS` so a single sequential run takes roughly 3 to 10 minutes. Too
short and process-creation overhead dominates the parallel measurements; too
long and the full worker sweep becomes impractical.

At the measured 2,453 keys/s, `N_BITS = 18` gives about 107 seconds per
sequential run and roughly 12 minutes for the whole sweep.

### 3. Run the attack

```bash
python ataque.py
```

### Measurement conditions

Results in the report must come from the student's own machine. For the
measurements to mean anything:

- **Plug the laptop in.** On battery, Windows aggressively limits CPU frequency.
- **Set the power plan to high performance.**
- **Close everything else** — browser, chat apps, anything competing for cores.
- **Let the machine cool between runs.** Running worker counts in increasing
  order accumulates heat and systematically penalises the higher counts.

### Methodological note: key placement

The true key is placed at the **last position** of the search space
(`POSICION_CLAVE = 2**N_BITS - 1`). This is deliberate and necessary.

If the key sat at an arbitrary position, time-to-find would depend on luck. In
the parallel case it is worse: the worker holding the key starts at the
beginning of *its own* interval and may hit the key almost immediately,
producing apparent speedups far above the worker count. A key at 50% of the
space with 4 workers yields an apparent speedup above 500,000 — meaningless.

With the key at the end, both sequential and parallel runs traverse the entire
space, so the measured speedup reflects parallelism alone.

---

## Repository layout

```
lib_des/
├── des/                        Lab 1 — DES block cipher (unmodified)
│   ├── __init__.py             message layer (padding + ECB)
│   ├── core.py                 permutations, key schedule, f, 16 rounds
│   ├── tables.py               IP, IP⁻¹, E, P, PC-1, PC-2, rotations, S-boxes
│   └── padding.py              PKCS#5 and bytes ↔ bits conversions
├── modes.py                    Lab 2 — PKCS#7, ECB, CBC
├── ataque.py                   Lab 2 — brute-force attack (sequential + parallel)
├── benchmark_throughput.py     single-worker throughput measurement
├── ej6_propagacion.py          error-propagation experiment
├── tests/                      automatic test suite
├── colab_des.ipynb             generated notebook (do not edit by hand)
├── build_colab.py              regenerates colab_des.ipynb from des/
├── resultados_ataque.json      measured results
├── grafica_throughput.png      Workers vs Keys/s
├── grafica_speedup.png         Workers vs Speedup
└── reporte-lab2.pdf            lab report
```

Cryptographic code (`des/`, `modes.py`), experimental code (`ataque.py`,
`benchmark_throughput.py`), tests, and results are kept separate.

`colab_des.ipynb` is **generated**, not hand-written. Edit `des/` and run
`python build_colab.py` to regenerate it.

---

## Internal representation

The Lab 1 core represents state as strings of `'0'` and `'1'` characters
rather than integers. Conversions to and from `bytes` live in
`des/padding.py` (`a_binario`, `de_binario`).

This is a readability trade-off: permutations and the key schedule read
directly as positional rearrangements. The cost is performance — every bit
operation walks the string character by character, which is why measured
throughput sits around 2,500 keys/s per worker.

`modes.py` isolates this behind `des_encrypt_block` / `des_decrypt_block`, so
ECB, CBC, and the attack all operate purely on `bytes`.

## Conventions

- **Tables are 1-indexed**, transcribed exactly as printed in FIPS PUB 46-3.
  Position 1 is the most significant bit; `permutar` subtracts 1 internally.
- **One function permutes everything.** Output length matches the table, not
  the input, so the same routine handles permutation (IP, P), compression
  (PC-1, PC-2), and expansion (E, whose table repeats positions).
- **Parity bits are ignored by the cipher but generated correctly by the
  attack.** PC-1 discards key bits 8, 16, …, 64. The library does not validate
  parity; `ataque.py` constructs every candidate key with valid odd parity, as
  the standard requires.

## Results summary

Measured on an Acer Swift X (AMD Ryzen 7 5800U, 8 physical / 16 logical cores),
Windows, Python 3.13.9, search space 2¹⁸, three repetitions per configuration.

| Workers | Time [s] | Keys/s | Speedup | Efficiency |
|---:|---:|---:|---:|---:|
| 1 | 106.9 | 2,453 | 1.00× | 100% |
| 2 | 77.7 | 3,374 | 1.38× | 69% |
| 4 | 42.7 | 6,143 | 2.50× | 63% |
| 8 | 27.1 | 9,665 | 3.94× | 49% |
| 16 | 18.8 | 13,910 | 5.67× | 35% |

Extrapolating the best measured throughput to the full key space:
**164,262 years** for 2⁵⁶, **82,131 years** for the expected 2⁵⁵.

Scaling is sublinear. The dominant cause is the distinction between physical
and logical cores: the 8 → 16 transition yields only 1.44×, because the extra
threads are SMT siblings sharing execution units on a purely arithmetic
workload. Thermal limits on an ultrabook, `spawn` process-creation overhead,
and the `Manager` process all contribute as well.

## Limitations

**DES is not secure today.** The effective key is 56 bits, giving a space of
2⁵⁶ ≈ 7.2 × 10¹⁶ keys. The weakness lies in key length, not in the Feistel
structure or the S-boxes. The 164,262-year figure above reflects a laptop
running pure Python — in 1998 the EFF's purpose-built *Deep Crack* recovered a
DES key in 56 hours.

**ECB leaks plaintext structure.** Identical plaintext blocks produce identical
ciphertext blocks. Use CBC.

**No weak-key detection.** Four keys produce 16 identical subkeys, and six
semi-weak pairs exist. The library does not reject them.

**Unpadding is not authentication.** Valid padding does not prove the key is
correct or that the data was not tampered with. Only CBC and ECB are
implemented; no authenticated mode is provided.

**No pip packaging.** The package must be used from the repository root.

## Reference

FIPS PUB 46-3, *Data Encryption Standard (DES)*, NIST, 1999.
