"""
rsa_kem.py - Implementation from scratch of RSA-KEM (ISO/IEC 18033-2 style)
so it can be compared with ML-KEM.

    KeyGen : two primes p, q (Miller-Rabin), n = p*q, e = 65537, d = e^-1 mod lcm(p-1, q-1)
    Encaps : r random in [2, n-2], c = r^e mod n, K = SHA3-256(r)
    Decaps : r = c^d mod n (with the CRT, as real libraries do), K = SHA3-256(r)
"""

import os
from math import gcd
from keccak import sha3_256

E = 65537
SMALL_PRIMES = [p for p in range(3, 2000) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def _rand_int(bits):
    return int.from_bytes(os.urandom((bits + 7) // 8), "big") >> (8 * ((bits + 7) // 8) - bits)


def is_probable_prime(n, rounds=40):
    """Miller-Rabin test."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = 2 + _rand_int(n.bit_length()) % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits):
    while True:
        c = _rand_int(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1   # 2 top bits set, odd
        if gcd(E, c - 1) == 1 and is_probable_prime(c):
            return c


class RSAKEM:
    def __init__(self, bits):
        self.bits = bits
        self.name = f"RSA-{bits}"
        self.nlen = bits // 8

    def keygen(self):
        while True:
            p = gen_prime(self.bits // 2)
            q = gen_prime(self.bits // 2)
            n = p * q
            if p != q and n.bit_length() == self.bits:
                break
        lam = (p - 1) * (q - 1) // gcd(p - 1, q - 1)
        d = pow(E, -1, lam)
        pk = n.to_bytes(self.nlen, "big") + E.to_bytes(3, "big")     # n || e
        sk = (n, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))
        return pk, sk

    def encaps(self, pk):
        n = int.from_bytes(pk[:self.nlen], "big")
        e = int.from_bytes(pk[self.nlen:], "big")
        r = 2 + _rand_int(self.bits) % (n - 3)
        c = pow(r, e, n).to_bytes(self.nlen, "big")
        K = sha3_256(r.to_bytes(self.nlen, "big"))
        return K, c

    def decaps(self, sk, c):
        n, d, p, q, dp, dq, qinv = sk
        c = int.from_bytes(c, "big")
        m1, m2 = pow(c, dp, p), pow(c, dq, q)        # CRT
        h = (qinv * (m1 - m2)) % p
        r = m2 + h * q
        return sha3_256(r.to_bytes(self.nlen, "big"))

    @staticmethod
    def sk_size(sk):
        """Size of the secret key in PKCS#1 form (n, e, d, p, q, dp, dq, qinv)."""
        n, d, p, q, dp, dq, qinv = sk
        return sum((x.bit_length() + 7) // 8 for x in (n, d, p, q, dp, dq, qinv)) + 3


RSA_2048 = RSAKEM(2048)
RSA_3072 = RSAKEM(3072)
