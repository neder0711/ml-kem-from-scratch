"""
x25519.py - Implementation from scratch of X25519 (RFC 7748), used as a KEM
so it can be compared with ML-KEM.

    X25519 KEM (Diffie-Hellman with an ephemeral key):
      KeyGen : sk random, pk = X25519(sk, 9)
      Encaps : ephemeral key (e, E = X25519(e, 9)); K = SHA3-256(X25519(e, pk)); c = E
      Decaps : K = SHA3-256(X25519(sk, c))
"""

import os
from keccak import sha3_256

P = 2 ** 255 - 19
A24 = 121665


def _decode_scalar(k):
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _decode_u(u):
    b = bytearray(u)
    b[31] &= 127
    return int.from_bytes(b, "little") % P


def _encode_u(u):
    return (u % P).to_bytes(32, "little")


def x25519(k, u):
    """Montgomery ladder (RFC 7748, section 5)."""
    k = _decode_scalar(k)
    x1 = _decode_u(u)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        A = (x2 + z2) % P
        AA = A * A % P
        B = (x2 - z2) % P
        BB = B * B % P
        E = (AA - BB) % P
        C = (x3 + z3) % P
        D = (x3 - z3) % P
        DA = D * A % P
        CB = C * B % P
        x3 = (DA + CB) ** 2 % P
        z3 = x1 * (DA - CB) ** 2 % P
        x2 = AA * BB % P
        z2 = E * (AA + A24 * E) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return _encode_u(x2 * pow(z2, P - 2, P))


BASE = _encode_u(9)


class X25519KEM:
    name = "X25519"

    def keygen(self):
        sk = os.urandom(32)
        return x25519(sk, BASE), sk          # (public key, secret key)

    def encaps(self, pk):
        e = os.urandom(32)
        E = x25519(e, BASE)
        K = sha3_256(x25519(e, pk))
        return K, E

    def decaps(self, sk, c):
        return sha3_256(x25519(sk, c))


X25519_KEM = X25519KEM()
