# ML-KEM (Kyber) from scratch — FIPS 203

Pure Python implementation of ML-KEM-512 / 768 / 1024, with **no cryptographic library**.
Even SHA-3 and SHAKE (Keccak-f[1600]) are implemented by hand.
Only `os.urandom` is used, to get randomness from the operating system.

## Files

| File | Content |
|---|---|
| `keccak.py` | Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256 (FIPS 202) |
| `mlkem.py` | ML-KEM: NTT, sampling, compression, K-PKE, KeyGen / Encaps / Decaps (FIPS 203) |
| `test_mlkem.py` | Correctness tests (hashlib and pyca/cryptography are used ONLY for checking) |
| `benchmark.py` | Execution times and sizes → `results.csv` |

## Run

```bash
python3 mlkem.py          # quick demo
python3 test_mlkem.py     # tests
python3 benchmark.py 100  # performance
```

## Usage

```python
from mlkem import ML_KEM_768 as kem
ek, dk = kem.keygen()       # encapsulation key (public), decapsulation key (secret)
K, c = kem.encaps(ek)       # shared secret (32 bytes) + ciphertext
assert kem.decaps(dk, c) == K
```

## Mapping to FIPS 203

- Algorithms 3–6: `bits_to_bytes`, `bytes_to_bits`, `byte_encode`, `byte_decode`
- Algorithms 7–8: `sample_ntt`, `sample_poly_cbd`
- Algorithms 9–12: `ntt`, `ntt_inv`, `multiply_ntts`
- Algorithms 13–15: `_kpke_keygen`, `_kpke_encrypt`, `_kpke_decrypt`
- Algorithms 16–18: `keygen_internal`, `encaps_internal`, `decaps_internal` (implicit rejection)
- Algorithms 19–21: `keygen`, `encaps`, `decaps` + input checks (7.2, 7.3)

## Validation

- Keccak/SHA-3/SHAKE: identical to Python's `hashlib`.
- ML-KEM-768 and ML-KEM-1024: from the same seed (d, z), the public key is identical to
  the one produced by pyca/cryptography; encapsulation and decapsulation interoperate
  in both directions.
- Implicit rejection: a modified ciphertext gives a different pseudo-random key.

## Comparison with the classical algorithms (article 2)

| File | Content |
|---|---|
| `x25519.py` | X25519 from scratch (RFC 7748, Montgomery ladder), used as a KEM |
| `rsa_kem.py` | RSA-KEM from scratch (Miller-Rabin, CRT), RSA-2048 and RSA-3072 |
| `compare.py` | Benchmark of the 3 algorithms at 2 levels + CSV + charts |

```bash
python3 compare.py           # full run (~2 min)
python3 compare.py --quick   # quick test
```

Two levels:
1. **From scratch, pure Python**: the 3 algorithms coded by hand under the same conditions.
2. **Optimized library** (pyca/cryptography, C/Rust): real-world orders of magnitude.
   RSA here uses OAEP to transport a 32-byte key.

Note: in pure Python, RSA and X25519 benefit from Python's big-integer arithmetic
(`pow`, written in C), while ML-KEM runs thousands of small operations in Python
loops. Level 1 therefore disadvantages ML-KEM; level 2 shows its real performance.

## Limitations (to mention in the article)

Educational implementation: Python is not constant-time (side-channel attacks are possible),
and it is much slower than optimized C/AVX2 implementations. Not for production use.

## Visual demo

```bash
pip install cryptography   # optional: reference tests and optimized-library level
python demo_gui.py
```

A window (Tkinter, included with Python) shows Bob and Alice exchanging a key step by step:

- **KeyGen → Encaps → Decaps**: the same 32-byte key on both sides, for ML-KEM-512, 768 or 1024.
- **Attack: tamper c**: one bit of the ciphertext is flipped, so Bob gets a random key (implicit rejection).
- **Run tests**: the full test suite, 50 cycles per level.
- **Compare all**: ML-KEM-512/768/1024, X25519, RSA-2048 and RSA-3072, from scratch and in an optimized library.
- **Compare**: one ML-KEM level against X25519, RSA-3072 or both: speed ratios, sizes and security.
- **Reset**: clears the keys, the log and the chart.

Each time is the mean of 50 runs from scratch and 200 runs for the library (5 runs for RSA KeyGen,
which is very slow). `compare.py` uses more runs and is the reference for the published figures.
pyca/cryptography does not offer ML-KEM-512, so that level is measured from scratch only.
