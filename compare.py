"""
compare.py - Compares ML-KEM with the classical algorithms X25519 and RSA-2048/3072.

Two levels of comparison:
  1) FROM SCRATCH: the 3 algorithms coded by hand in pure Python
     (mlkem.py, x25519.py, rsa_kem.py) -> same language, same conditions,
     we compare the ALGORITHMS.
  2) OPTIMIZED LIBRARY: the same algorithms in pyca/cryptography (C/Rust)
     -> real-world orders of magnitude.

All are measured as a KEM: KeyGen / Encaps / Decaps.
Results: comparison_scratch.csv, comparison_library.csv, sizes.csv,
         chart_times_scratch.png, chart_times_library.png, chart_sizes.png

    python3 compare.py            (normal mode)
    python3 compare.py --quick    (fewer iterations, for a quick test)
"""

import os
import sys
import csv
import time
import statistics

from mlkem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from x25519 import X25519_KEM
from rsa_kem import RSA_2048, RSA_3072, RSAKEM

QUICK = "--quick" in sys.argv

# Security levels (classical bits / quantum resistance)
SECURITY = {
    "ML-KEM-512":  ("~128 bits (NIST cat. 1)", "Yes"),
    "ML-KEM-768":  ("~192 bits (NIST cat. 3)", "Yes"),
    "ML-KEM-1024": ("~256 bits (NIST cat. 5)", "Yes"),
    "X25519":      ("~128 bits", "No (Shor)"),
    "RSA-2048":    ("~112 bits", "No (Shor)"),
    "RSA-3072":    ("~128 bits", "No (Shor)"),
}
PROBLEM = {
    "ML-KEM": "Module-LWE (lattices)",
    "X25519": "Discrete log on elliptic curve",
    "RSA": "Integer factorization",
}


def timeit(fn, n):
    t = []
    out = None
    for _ in range(n):
        t0 = time.perf_counter()
        out = fn()
        t.append((time.perf_counter() - t0) * 1000)
    return statistics.mean(t), (statistics.stdev(t) if n > 1 else 0.0), out


# ------------------------------------------------------------- 1) from scratch
def bench_scratch():
    n = 10 if QUICK else 100
    n_rsa_kg = 3 if QUICK else 20
    rows, sizes = [], []
    for kem in [ML_KEM_512, ML_KEM_768, ML_KEM_1024, X25519_KEM, RSA_2048, RSA_3072]:
        kg_n = n_rsa_kg if isinstance(kem, RSAKEM) else n
        kg, kg_sd, (pk, sk) = timeit(kem.keygen, kg_n)
        en, en_sd, (K, c) = timeit(lambda: kem.encaps(pk), n)
        de, de_sd, K2 = timeit(lambda: kem.decaps(sk, c), n)
        assert K == K2, kem.name
        sk_len = RSAKEM.sk_size(sk) if isinstance(kem, RSAKEM) else len(sk)
        rows.append([kem.name, kg, kg_sd, en, en_sd, de, de_sd])
        sizes.append([kem.name, len(pk), sk_len, len(c), len(K)])
        print(f"  {kem.name:<12} KeyGen {kg:9.2f} ms | Encaps {en:7.2f} ms | Decaps {de:7.2f} ms")
    return rows, sizes


# ------------------------------------------------------- 2) optimized library
def bench_library():
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519, rsa, padding
    from cryptography.hazmat.primitives import hashes

    n = 100 if QUICK else 2000
    n_rsa_kg = 3 if QUICK else 30
    rows = []

    for name, Priv in [("ML-KEM-768", mlkem.MLKEM768PrivateKey),
                       ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey)]:
        kg, kg_sd, sk = timeit(Priv.generate, n)
        pk = sk.public_key()
        en, en_sd, (K, c) = timeit(pk.encapsulate, n)
        de, de_sd, _ = timeit(lambda: sk.decapsulate(c), n)
        rows.append([name, kg, kg_sd, en, en_sd, de, de_sd])

    # X25519 as a KEM: encaps = ephemeral key + exchange, decaps = exchange
    kg, kg_sd, sk = timeit(x25519.X25519PrivateKey.generate, n)
    pk = sk.public_key()

    def x_encaps():
        e = x25519.X25519PrivateKey.generate()
        return e.exchange(pk), e.public_key()
    en, en_sd, (K, E) = timeit(x_encaps, n)
    de, de_sd, _ = timeit(lambda: sk.exchange(E), n)
    rows.append(["X25519", kg, kg_sd, en, en_sd, de, de_sd])

    # RSA: encrypt a 32-byte key with OAEP (classical "key transport")
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    for bits in (2048, 3072):
        kg, kg_sd, sk = timeit(lambda: rsa.generate_private_key(65537, bits), n_rsa_kg)
        pk = sk.public_key()

        def r_encaps():
            K = os.urandom(32)
            return K, pk.encrypt(K, oaep)
        en, en_sd, (K, c) = timeit(r_encaps, n)
        de, de_sd, _ = timeit(lambda: sk.decrypt(c, oaep), n)
        rows.append([f"RSA-{bits}", kg, kg_sd, en, en_sd, de, de_sd])

    for r in rows:
        print(f"  {r[0]:<12} KeyGen {r[1]:9.3f} ms | Encaps {r[3]:7.3f} ms | Decaps {r[5]:7.3f} ms")
    return rows


# ----------------------------------------------------------------- outputs
def write_csv(path, header, rows):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        for r in rows:
            w.writerow([round(x, 4) if isinstance(x, float) else x for x in r])


def chart_times(rows, title, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    colors = ["#257de0", "#f47230", "#00b894"]       # validated categorical palette, slots 1-3
    ops = ["KeyGen", "Encaps", "Decaps"]
    names = [r[0] for r in rows]
    vals = [[r[1], r[3], r[5]] for r in rows]
    fig, ax = plt.subplots(figsize=(10, 5.2), dpi=150)
    w = 0.26
    for j, op in enumerate(ops):
        xs = [i + (j - 1) * (w + 0.02) for i in range(len(names))]
        ax.bar(xs, [v[j] for v in vals], width=w, color=colors[j], label=op, zorder=3)
    ax.set_yscale("log")
    ax.set_xticks(range(len(names)))
    ax.set_xticklabels(names, fontsize=10, color="#333")
    ax.set_ylabel("Average time (ms, log scale)", color="#555")
    ax.set_title(title, loc="left", fontsize=12, color="#222")
    ax.grid(axis="y", color="#e6e6e6", linewidth=0.8, zorder=0)
    for s in ["top", "right", "left"]:
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color("#bbb")
    ax.tick_params(colors="#555", length=0)
    ax.legend(frameon=False, ncol=3, loc="upper left")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def chart_sizes(sizes, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    colors = ["#257de0", "#f47230"]
    names = [s[0] for s in sizes]
    pk = [s[1] for s in sizes]
    ct = [s[3] for s in sizes]
    fig, ax = plt.subplots(figsize=(10, 5.2), dpi=150)
    w = 0.38
    b1 = ax.bar([i - w / 2 - 0.01 for i in range(len(names))], pk, width=w, color=colors[0],
                label="Public key", zorder=3)
    b2 = ax.bar([i + w / 2 + 0.01 for i in range(len(names))], ct, width=w, color=colors[1],
                label="Ciphertext (sent)", zorder=3)
    for bars in (b1, b2):
        for b in bars:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 20, f"{int(b.get_height())}",
                    ha="center", fontsize=8, color="#444")
    ax.set_xticks(range(len(names)))
    ax.set_xticklabels(names, fontsize=10, color="#333")
    ax.set_ylabel("Size (bytes)", color="#555")
    ax.set_title("Sizes transmitted over the network", loc="left", fontsize=12, color="#222")
    ax.grid(axis="y", color="#e6e6e6", linewidth=0.8, zorder=0)
    for s in ["top", "right", "left"]:
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color("#bbb")
    ax.tick_params(colors="#555", length=0)
    ax.legend(frameon=False, loc="upper left")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def main():
    header = ["algorithm", "keygen_ms", "keygen_sd", "encaps_ms", "encaps_sd", "decaps_ms", "decaps_sd"]

    print("\n1) FROM SCRATCH (pure Python, same conditions)")
    scratch, sizes = bench_scratch()
    write_csv("comparison_scratch.csv", header, scratch)
    write_csv("sizes.csv", ["algorithm", "public_key_B", "secret_key_B", "ciphertext_B", "shared_secret_B"],
              sizes)

    print("\n2) OPTIMIZED LIBRARY (pyca/cryptography, C/Rust)")
    lib = bench_library()
    write_csv("comparison_library.csv", header, lib)

    print("\nSIZES (bytes) and SECURITY")
    print(f"  {'Algorithm':<12} {'pk':>5} {'sk':>5} {'c':>5}  {'Classical security':<24} Post-quantum")
    for s in sizes:
        sec, pq = SECURITY[s[0]]
        print(f"  {s[0]:<12} {s[1]:>5} {s[2]:>5} {s[3]:>5}  {sec:<24} {pq}")

    try:
        chart_times(scratch, "From-scratch implementations (pure Python)", "chart_times_scratch.png")
        chart_times(lib, "Optimized implementations (pyca/cryptography)", "chart_times_library.png")
        chart_sizes(sizes, "chart_sizes.png")
        print("\nCharts: chart_times_scratch.png, chart_times_library.png, chart_sizes.png")
    except ImportError:
        print("\n(matplotlib not installed: charts skipped)")
    print("CSV: comparison_scratch.csv, comparison_library.csv, sizes.csv")


if __name__ == "__main__":
    main()
