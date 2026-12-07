"""Unit test untuk rsapss.py. Jalankan: python -m unittest -v test_rsapss"""
import os
import shutil
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

import rsapss as R

CV = os.path.join(os.path.dirname(__file__), "CV_SYAKIRA_NAILA.pdf")
DATA = open(CV, "rb").read() if os.path.exists(CV) else os.urandom(50_000)

_CRYPTO_HASH = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512,
                "sha3_256": hashes.SHA3_256, "sha3_512": hashes.SHA3_512}


def lib_pub(pub):
    return serialization.load_pem_public_key(R.public_to_pem(pub).encode())


def lib_priv(priv):
    return serialization.load_pem_private_key(R.private_to_pem(priv).encode(), None)


class TestRSAPSS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = R.generate_keypair(2048)
        cls.pub = cls.key.public

    def test_primality(self):
        self.assertTrue(R.is_probable_prime(2 ** 127 - 1))
        self.assertFalse(R.is_probable_prime(561))          # bilangan Carmichael
        self.assertFalse(R.is_probable_prime(2 ** 127 - 3))

    def test_key_structure(self):
        k = self.key
        self.assertEqual(k.n.bit_length(), 2048)
        self.assertEqual(k.p * k.q, k.n)
        self.assertEqual((k.e * k.d) % __import__("math").lcm(k.p - 1, k.q - 1), 1)

    def test_pem_roundtrip(self):
        k2 = R.private_from_pem(R.private_to_pem(self.key))
        self.assertEqual(k2, self.key)
        self.assertEqual(R.public_from_pem(R.public_to_pem(self.pub)), self.pub)

    def test_sign_verify_all_hashes(self):
        for h in R.HASHES:
            sig = R.sign(self.key, DATA, h)
            self.assertTrue(R.verify(self.pub, DATA, sig, h), h)

    def test_tamper_document(self):
        sig = R.sign(self.key, DATA)
        bad = bytearray(DATA)
        bad[len(bad) // 2] ^= 0x01
        self.assertFalse(R.verify(self.pub, bytes(bad), sig))
        self.assertFalse(R.verify(self.pub, DATA + b" ", sig))
        self.assertFalse(R.verify(self.pub, DATA[:-1], sig))

    def test_tamper_signature(self):
        sig = bytearray(R.sign(self.key, DATA))
        sig[10] ^= 0x01
        self.assertFalse(R.verify(self.pub, DATA, bytes(sig)))
        self.assertFalse(R.verify(self.pub, DATA, bytes(sig[:-1])))

    def test_wrong_key(self):
        other = R.generate_keypair(1024)
        sig = R.sign(self.key, DATA)
        self.assertFalse(R.verify(other.public, DATA, sig))

    def test_probabilistic(self):
        self.assertNotEqual(R.sign(self.key, DATA), R.sign(self.key, DATA))
        a = R.sign(self.key, DATA, salt_len=0)
        b = R.sign(self.key, DATA, salt_len=0)
        self.assertEqual(a, b)

    def test_salt_limits(self):
        max_salt = 256 - 32 - 2
        sig = R.sign(self.key, DATA, "sha256", max_salt)
        self.assertTrue(R.verify(self.pub, DATA, sig, "sha256", max_salt))
        with self.assertRaises(ValueError):
            R.sign(self.key, DATA, "sha256", max_salt + 1)

    def test_interop_mine_signs_library_verifies(self):
        for h in R.HASHES:
            hl = R.hash_len(h)
            sig = R.sign(self.key, DATA, h)
            lib_pub(self.pub).verify(
                sig, DATA,
                padding.PSS(mgf=padding.MGF1(_CRYPTO_HASH[h]()), salt_length=hl),
                _CRYPTO_HASH[h]())  # error jika gagal

    def test_interop_library_signs_mine_verifies(self):
        for h in R.HASHES:
            hl = R.hash_len(h)
            sig = lib_priv(self.key).sign(
                DATA,
                padding.PSS(mgf=padding.MGF1(_CRYPTO_HASH[h]()), salt_length=hl),
                _CRYPTO_HASH[h]())
            self.assertTrue(R.verify(self.pub, DATA, sig, h), h)

    @unittest.skipUnless(shutil.which("openssl"), "openssl tidak tersedia")
    def test_interop_openssl(self):
        """Tanda tangan buatan kita diverifikasi oleh OpenSSL (alat standar industri)."""
        with tempfile.TemporaryDirectory() as d:
            p = lambda name: os.path.join(d, name)
            with open(p("pub.pem"), "w") as f:
                f.write(R.public_to_pem(self.pub))
            with open(p("doc"), "wb") as f:
                f.write(DATA)
            with open(p("sig"), "wb") as f:
                f.write(R.sign(self.key, DATA))
            r = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", p("pub.pem"),
                 "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32",
                 "-signature", p("sig"), p("doc")], capture_output=True, text=True)
            self.assertIn("Verified OK", r.stdout, r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
