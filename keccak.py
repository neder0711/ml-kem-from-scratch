"""
keccak.py - Implementation from scratch of Keccak-f[1600] and of the
SHA-3 / SHAKE functions needed by ML-KEM (FIPS 202).

No external library is used: only Python integers and bytes.

Functions provided (as used in FIPS 203):
    sha3_256(data)        -> 32 bytes   (function H)
    sha3_512(data)        -> 64 bytes   (function G)
    shake256(data, n)     -> n bytes    (functions J and PRF)
    Shake128              -> incremental XOF (absorb / squeeze), used by SampleNTT
"""

MASK64 = (1 << 64) - 1

# Round constants RC[0..23] of the iota step
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

# Rotation offsets of the rho step, ROT[x][y]
ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rotl(v, n):
    """64-bit left rotation."""
    n %= 64
    return ((v << n) | (v >> (64 - n))) & MASK64


def keccak_f1600(A):
    """Keccak-f[1600] permutation. A is a 5x5 list of 64-bit lanes, A[x][y]."""
    for rnd in range(24):
        # theta
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ _rotl(C[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                A[x][y] ^= D[x]
        # rho + pi
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2 * x + 3 * y) % 5] = _rotl(A[x][y], ROT[x][y])
        # chi
        for x in range(5):
            for y in range(5):
                A[x][y] = B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y])
        # iota
        A[0][0] ^= RC[rnd]
    return A


class _Sponge:
    """Generic Keccak sponge (rate in bytes, domain-separation suffix)."""

    def __init__(self, rate, suffix):
        self.rate = rate
        self.suffix = suffix
        self.state = [[0] * 5 for _ in range(5)]
        self.buf = b""
        self.squeezing = False
        self.out = b""

    def _xor_block(self, block):
        for i in range(self.rate // 8):
            lane = int.from_bytes(block[8 * i:8 * i + 8], "little")
            x, y = i % 5, i // 5
            self.state[x][y] ^= lane

    def _state_bytes(self):
        res = bytearray()
        for i in range(self.rate // 8):
            x, y = i % 5, i // 5
            res += self.state[x][y].to_bytes(8, "little")
        return bytes(res)

    def absorb(self, data):
        if self.squeezing:
            raise ValueError("cannot absorb after squeezing")
        self.buf += data
        while len(self.buf) >= self.rate:
            self._xor_block(self.buf[:self.rate])
            keccak_f1600(self.state)
            self.buf = self.buf[self.rate:]
        return self

    def _finalize(self):
        # pad10*1 with domain-separation bits
        p = bytearray(self.buf) + bytearray(self.rate - len(self.buf))
        p[len(self.buf)] ^= self.suffix
        p[self.rate - 1] ^= 0x80
        self._xor_block(bytes(p))
        keccak_f1600(self.state)
        self.out = self._state_bytes()
        self.squeezing = True

    def squeeze(self, n):
        if not self.squeezing:
            self._finalize()
        res = b""
        while len(res) < n:
            if not self.out:
                keccak_f1600(self.state)
                self.out = self._state_bytes()
            take = min(n - len(res), len(self.out))
            res += self.out[:take]
            self.out = self.out[take:]
        return res


# ---------------------------------------------------------------- public API

def sha3_256(data):
    return _Sponge(136, 0x06).absorb(data).squeeze(32)


def sha3_512(data):
    return _Sponge(72, 0x06).absorb(data).squeeze(64)


def shake256(data, n):
    return _Sponge(136, 0x1F).absorb(data).squeeze(n)


def shake128(data, n):
    return _Sponge(168, 0x1F).absorb(data).squeeze(n)


class Shake128:
    """Incremental SHAKE128 (XOF) used by SampleNTT."""

    def __init__(self, data=b""):
        self._s = _Sponge(168, 0x1F)
        if data:
            self._s.absorb(data)

    def absorb(self, data):
        self._s.absorb(data)
        return self

    def squeeze(self, n):
        return self._s.squeeze(n)
