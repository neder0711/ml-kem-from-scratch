"""
test_mlkem.py - Correctness tests for the from-scratch implementation.

The reference libraries (hashlib, cryptography) are used ONLY here, to
check the results. mlkem.py and keccak.py do not depend on them.
"""

import os
import hashlib
from keccak import sha3_256, sha3_512, shake128, shake256
from mlkem import ML_KEM_512, ML_KEM_768, ML_KEM_1024, ALL, ntt, ntt_inv, Q


def test_keccak():
    for n in [0, 1, 71, 72, 135, 136, 137, 168, 500, 2000]:
        d = os.urandom(n)
        assert sha3_256(d) == hashlib.sha3_256(d).digest()
        assert sha3_512(d) == hashlib.sha3_512(d).digest()
        assert shake128(d, 600) == hashlib.shake_128(d).digest(600)
        assert shake256(d, 600) == hashlib.shake_256(d).digest(600)
    print("[OK] SHA3-256, SHA3-512, SHAKE128, SHAKE256 = hashlib")


def test_ntt():
    for _ in range(20):
        f = [int.from_bytes(os.urandom(2), "little") % Q for _ in range(256)]
        assert ntt_inv(ntt(f)) == f
    print("[OK] NTT^-1(NTT(f)) = f")


def test_roundtrip(n=50):
    for kem in ALL:
        for _ in range(n):
            ek, dk = kem.keygen()
            K, c = kem.encaps(ek)
            assert kem.decaps(dk, c) == K
        print(f"[OK] {kem.name}: {n} keygen/encaps/decaps cycles, same shared secret")


def test_implicit_rejection():
    for kem in ALL:
        ek, dk = kem.keygen()
        K, c = kem.encaps(ek)
        bad = bytearray(c)
        bad[0] ^= 1
        K_bad = kem.decaps(dk, bytes(bad))
        assert K_bad != K
        # deterministic: the same bad ciphertext always gives the same K_bar
        assert kem.decaps(dk, bytes(bad)) == K_bad
    print("[OK] modified ciphertext -> different (pseudo-random) key (implicit rejection)")


def test_input_checks():
    kem = ML_KEM_768
    ek, dk = kem.keygen()
    bad_ek = bytearray(ek)
    bad_ek[0], bad_ek[1] = 0xFF, 0xFF      # coefficient >= q
    for fn, arg in [(kem.encaps, bytes(bad_ek)), (kem.encaps, ek[:-1])]:
        try:
            fn(arg)
            raise AssertionError("invalid key accepted")
        except ValueError:
            pass
    bad_dk = bytearray(dk)
    bad_dk[384 * 3 + 5] ^= 1             # corrupt the ek inside dk -> hash check fails
    K, c = kem.encaps(ek)
    try:
        kem.decaps(bytes(bad_dk), c)
        raise AssertionError("invalid dk accepted")
    except ValueError:
        pass
    print("[OK] invalid keys rejected (modulus, length, hash checks)")


def test_against_reference():
    """Interoperability with an independent implementation (pyca/cryptography)."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem as ref
    except ImportError:
        print("[--] cryptography not available, reference test skipped")
        return
    pairs = [(ML_KEM_768, ref.MLKEM768PrivateKey, ref.MLKEM768PublicKey),
             (ML_KEM_1024, ref.MLKEM1024PrivateKey, ref.MLKEM1024PublicKey)]
    for kem, RefPriv, RefPub in pairs:
        for _ in range(20):
            d, z = os.urandom(32), os.urandom(32)
            ek, dk = kem.keygen_internal(d, z)
            ref_sk = RefPriv.from_seed_bytes(d + z)
            # 1) same public key from the same seed
            assert ref_sk.public_key().public_bytes_raw() == ek
            # 2) the reference encapsulates, we decapsulate
            K_ref, c_ref = RefPub.from_public_bytes(ek).encapsulate()
            assert kem.decaps(dk, c_ref) == K_ref
            # 3) we encapsulate, the reference decapsulates
            K, c = kem.encaps(ek)
            assert ref_sk.decapsulate(c) == K
        print(f"[OK] {kem.name}: identical keys and interoperable with the reference (20 seeds)")


if __name__ == "__main__":
    test_keccak()
    test_ntt()
    test_roundtrip()
    test_implicit_rejection()
    test_input_checks()
    test_against_reference()
    print("\nAll tests passed.")
