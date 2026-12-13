"""
benchmark.py - Measures ML-KEM-512/768/1024 (from-scratch implementation):
average KeyGen / Encaps / Decaps times and key/ciphertext sizes.
Results are printed and saved in results.csv (for the comparison article).

    python3 benchmark.py [number_of_iterations]   (default: 100)
"""

import sys
import time
import csv
import statistics
from mlkem import ALL


def measure(fn, n):
    times = []
    out = None
    for _ in range(n):
        t0 = time.perf_counter()
        out = fn()
        times.append((time.perf_counter() - t0) * 1000)
    return statistics.mean(times), statistics.stdev(times), out


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    rows = []
    print(f"{n} iterations per operation\n")
    print(f"{'Parameters':<12} {'KeyGen (ms)':>14} {'Encaps (ms)':>14} {'Decaps (ms)':>14}"
          f" {'ek (B)':>7} {'dk (B)':>7} {'c (B)':>7}")
    for kem in ALL:
        kg, kg_sd, (ek, dk) = measure(kem.keygen, n)
        en, en_sd, (K, c) = measure(lambda: kem.encaps(ek), n)
        de, de_sd, _ = measure(lambda: kem.decaps(dk, c), n)
        print(f"{kem.name:<12} {kg:8.2f}±{kg_sd:<5.2f} {en:8.2f}±{en_sd:<5.2f} {de:8.2f}±{de_sd:<5.2f}"
              f" {len(ek):>7} {len(dk):>7} {len(c):>7}")
        rows.append([kem.name, round(kg, 3), round(kg_sd, 3), round(en, 3), round(en_sd, 3),
                     round(de, 3), round(de_sd, 3), len(ek), len(dk), len(c)])
    with open("results.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["parameters", "keygen_ms", "keygen_sd", "encaps_ms", "encaps_sd",
                    "decaps_ms", "decaps_sd", "ek_bytes", "dk_bytes", "ct_bytes"])
        w.writerows(rows)
    print("\nResults saved in results.csv")


if __name__ == "__main__":
    main()
