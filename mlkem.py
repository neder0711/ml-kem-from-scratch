"""
mlkem.py - Implementation from scratch of ML-KEM (CRYSTALS-Kyber), FIPS 203.

No external library: the hash functions come from keccak.py (also written
from scratch), and randomness comes from os.urandom (operating system).

Parameter sets: ML-KEM-512, ML-KEM-768, ML-KEM-1024.

Usage:
    from mlkem import ML_KEM_768 as kem
    ek, dk = kem.keygen()            # public (encapsulation) key, secret key
    K, c   = kem.encaps(ek)          # shared secret + ciphertext
    K2     = kem.decaps(dk, c)       # K2 == K
"""

import os
from keccak import sha3_256, sha3_512, shake256, Shake128

# ------------------------------------------------------------------ constants
N = 256          # polynomial degree
Q = 3329         # modulus
ZETA = 17        # primitive 256-th root of unity mod Q
N_INV = 3303     # 128^-1 mod Q (used at the end of the inverse NTT)


def bitrev7(i):
    """Reverses the 7 bits of i (0 <= i < 128)."""
    r = 0
    for _ in range(7):
        r = (r << 1) | (i & 1)
        i >>= 1
    return r


# Precomputed tables (FIPS 203, appendix A)
ZETAS = [pow(ZETA, bitrev7(i), Q) for i in range(128)]           # for NTT
GAMMAS = [pow(ZETA, 2 * bitrev7(i) + 1, Q) for i in range(128)]  # for base-case mult.


# ------------------------------------------------------- hash functions (4.1)
def H(s):
    return sha3_256(s)


def J(s):
    return shake256(s, 32)


def G(c):
    h = sha3_512(c)
    return h[:32], h[32:]


def PRF(eta, s, b):
    return shake256(s + bytes([b]), 64 * eta)


# ------------------------------------------ bits / bytes conversions (4.2.1)
def bits_to_bytes(b):
    B = bytearray(len(b) // 8)
    for i, bit in enumerate(b):
        B[i // 8] |= bit << (i % 8)
    return bytes(B)


def bytes_to_bits(B):
    return [(byte >> j) & 1 for byte in B for j in range(8)]


def byte_encode(F, d):
    """Algorithm 5 - encodes 256 integers of d bits each into 32*d bytes."""
    b = []
    for a in F:
        for _ in range(d):
            b.append(a & 1)
            a >>= 1
    return bits_to_bytes(b)


def byte_decode(B, d):
    """Algorithm 6 - inverse of byte_encode."""
    m = (1 << d) if d < 12 else Q
    b = bytes_to_bits(B)
    F = []
    for i in range(N):
        v = 0
        for j in range(d):
            v |= b[i * d + j] << j
        F.append(v % m)
    return F


# ----------------------------------------------------- compression (4.2.1)
def compress(x, d):
    """Compress_d(x) = round(2^d / q * x) mod 2^d."""
    return (((x << d) + Q // 2) // Q) % (1 << d)


def decompress(y, d):
    """Decompress_d(y) = round(q / 2^d * y)."""
    return (y * Q + (1 << (d - 1))) >> d


# ---------------------------------------------------------- sampling (4.2.2)
def sample_ntt(B):
    """Algorithm 7 - uniform polynomial in NTT domain from a 34-byte seed."""
    xof = Shake128(B)
    a = []
    while len(a) < N:
        C = xof.squeeze(3)
        d1 = C[0] + 256 * (C[1] % 16)
        d2 = (C[1] // 16) + 16 * C[2]
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < N:
            a.append(d2)
    return a


def sample_poly_cbd(B, eta):
    """Algorithm 8 - centered binomial distribution with parameter eta."""
    b = bytes_to_bits(B)
    f = []
    for i in range(N):
        x = sum(b[2 * i * eta + j] for j in range(eta))
        y = sum(b[2 * i * eta + eta + j] for j in range(eta))
        f.append((x - y) % Q)
    return f


# ------------------------------------------------------------------ NTT (4.3)
def ntt(f):
    """Algorithm 9 - Number-Theoretic Transform."""
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            z = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (z * f[j + length]) % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inv(f):
    """Algorithm 10 - inverse NTT."""
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            z = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = (z * (f[j + length] - t)) % Q
        length *= 2
    return [(x * N_INV) % Q for x in f]


def multiply_ntts(f, g):
    """Algorithms 11 and 12 - product of two polynomials in NTT domain."""
    h = [0] * N
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def poly_add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def poly_sub(f, g):
    return [(a - b) % Q for a, b in zip(f, g)]


# ============================================================== ML-KEM class
class MLKEM:
    def __init__(self, name, k, eta1, eta2, du, dv):
        self.name = name
        self.k, self.eta1, self.eta2, self.du, self.dv = k, eta1, eta2, du, dv
        # sizes in bytes
        self.ek_len = 384 * k + 32
        self.dk_len = 768 * k + 96
        self.ct_len = 32 * (du * k + dv)

    # ------------------------------------------------ helper: matrix A_hat
    def _gen_matrix(self, rho):
        k = self.k
        return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]

    # ============================================ K-PKE (section 5, internal)
    def _kpke_keygen(self, d):
        """Algorithm 13."""
        k = self.k
        rho, sigma = G(d + bytes([k]))
        n = 0
        A = self._gen_matrix(rho)
        s, e = [], []
        for _ in range(k):
            s.append(sample_poly_cbd(PRF(self.eta1, sigma, n), self.eta1)); n += 1
        for _ in range(k):
            e.append(sample_poly_cbd(PRF(self.eta1, sigma, n), self.eta1)); n += 1
        s_hat = [ntt(p) for p in s]
        e_hat = [ntt(p) for p in e]
        t_hat = []
        for i in range(k):
            acc = [0] * N
            for j in range(k):
                acc = poly_add(acc, multiply_ntts(A[i][j], s_hat[j]))
            t_hat.append(poly_add(acc, e_hat[i]))
        ek = b"".join(byte_encode(p, 12) for p in t_hat) + rho
        dk = b"".join(byte_encode(p, 12) for p in s_hat)
        return ek, dk

    def _kpke_encrypt(self, ek, m, r):
        """Algorithm 14."""
        k, du, dv = self.k, self.du, self.dv
        n = 0
        t_hat = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(k)]
        rho = ek[384 * k:384 * k + 32]
        A = self._gen_matrix(rho)
        y, e1 = [], []
        for _ in range(k):
            y.append(sample_poly_cbd(PRF(self.eta1, r, n), self.eta1)); n += 1
        for _ in range(k):
            e1.append(sample_poly_cbd(PRF(self.eta2, r, n), self.eta2)); n += 1
        e2 = sample_poly_cbd(PRF(self.eta2, r, n), self.eta2)
        y_hat = [ntt(p) for p in y]
        # u = NTT^-1(A^T o y_hat) + e1
        u = []
        for i in range(k):
            acc = [0] * N
            for j in range(k):
                acc = poly_add(acc, multiply_ntts(A[j][i], y_hat[j]))
            u.append(poly_add(ntt_inv(acc), e1[i]))
        mu = [decompress(bit, 1) for bit in byte_decode(m, 1)]
        # v = NTT^-1(t_hat^T o y_hat) + e2 + mu
        acc = [0] * N
        for i in range(k):
            acc = poly_add(acc, multiply_ntts(t_hat[i], y_hat[i]))
        v = poly_add(poly_add(ntt_inv(acc), e2), mu)
        c1 = b"".join(byte_encode([compress(x, du) for x in p], du) for p in u)
        c2 = byte_encode([compress(x, dv) for x in v], dv)
        return c1 + c2

    def _kpke_decrypt(self, dk, c):
        """Algorithm 15."""
        k, du, dv = self.k, self.du, self.dv
        c1, c2 = c[:32 * du * k], c[32 * du * k:]
        u = [[decompress(x, du) for x in byte_decode(c1[32 * du * i:32 * du * (i + 1)], du)]
             for i in range(k)]
        v = [decompress(x, dv) for x in byte_decode(c2, dv)]
        s_hat = [byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(k)]
        acc = [0] * N
        for i in range(k):
            acc = poly_add(acc, multiply_ntts(s_hat[i], ntt(u[i])))
        w = poly_sub(v, ntt_inv(acc))
        return byte_encode([compress(x, 1) for x in w], 1)

    # =========================================== ML-KEM internal (section 6)
    def keygen_internal(self, d, z):
        """Algorithm 16."""
        ek_pke, dk_pke = self._kpke_keygen(d)
        ek = ek_pke
        dk = dk_pke + ek + H(ek) + z
        return ek, dk

    def encaps_internal(self, ek, m):
        """Algorithm 17."""
        K, r = G(m + H(ek))
        c = self._kpke_encrypt(ek, m, r)
        return K, c

    def decaps_internal(self, dk, c):
        """Algorithm 18 (with implicit rejection)."""
        k = self.k
        dk_pke = dk[:384 * k]
        ek_pke = dk[384 * k:768 * k + 32]
        h = dk[768 * k + 32:768 * k + 64]
        z = dk[768 * k + 64:768 * k + 96]
        m2 = self._kpke_decrypt(dk_pke, c)
        K2, r2 = G(m2 + h)
        K_bar = J(z + c)
        c2 = self._kpke_encrypt(ek_pke, m2, r2)
        # comparison without early exit
        diff = 0
        for a, b in zip(c, c2):
            diff |= a ^ b
        return K2 if diff == 0 else K_bar

    # ============================================ public API (section 7)
    def keygen(self):
        """Algorithm 19 - ML-KEM.KeyGen."""
        d = os.urandom(32)
        z = os.urandom(32)
        return self.keygen_internal(d, z)

    def check_ek(self, ek):
        """Input checks on the encapsulation key (7.2)."""
        if len(ek) != self.ek_len:
            return False
        for i in range(self.k):
            chunk = ek[384 * i:384 * (i + 1)]
            if byte_encode(byte_decode(chunk, 12), 12) != chunk:
                return False   # coefficient >= q
        return True

    def check_dk(self, dk):
        """Input checks on the decapsulation key (7.3)."""
        k = self.k
        if len(dk) != self.dk_len:
            return False
        return H(dk[384 * k:768 * k + 32]) == dk[768 * k + 32:768 * k + 64]

    def encaps(self, ek):
        """Algorithm 20 - ML-KEM.Encaps. Returns (K, c)."""
        if not self.check_ek(ek):
            raise ValueError("invalid encapsulation key")
        m = os.urandom(32)
        return self.encaps_internal(ek, m)

    def decaps(self, dk, c):
        """Algorithm 21 - ML-KEM.Decaps. Returns K."""
        if len(c) != self.ct_len:
            raise ValueError("invalid ciphertext length")
        if not self.check_dk(dk):
            raise ValueError("invalid decapsulation key")
        return self.decaps_internal(dk, c)


# ----------------------------------------------- parameter sets (table 2)
ML_KEM_512 = MLKEM("ML-KEM-512", k=2, eta1=3, eta2=2, du=10, dv=4)
ML_KEM_768 = MLKEM("ML-KEM-768", k=3, eta1=2, eta2=2, du=10, dv=4)
ML_KEM_1024 = MLKEM("ML-KEM-1024", k=4, eta1=2, eta2=2, du=11, dv=5)

ALL = [ML_KEM_512, ML_KEM_768, ML_KEM_1024]


if __name__ == "__main__":
    for kem in ALL:
        ek, dk = kem.keygen()
        K, c = kem.encaps(ek)
        K2 = kem.decaps(dk, c)
        print(f"{kem.name}: ek={len(ek)} B, dk={len(dk)} B, c={len(c)} B, "
              f"shared secret OK = {K == K2}")
        print(f"   K = {K.hex()}")
