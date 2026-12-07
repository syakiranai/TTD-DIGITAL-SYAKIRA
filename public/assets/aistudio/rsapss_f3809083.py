#!/usr/bin/env python3
"""
rsapss.py - Tanda tangan digital RSA-PSS yang diimplementasikan dari nol.

Mengikuti RFC 8017 (PKCS #1 v2.2):
  - Pembangkitan kunci : Miller-Rabin + RSA (e = 65537)
  - Penandatanganan    : RSASSA-PSS-SIGN   (EMSA-PSS-ENCODE + MGF1 + RSASP1)
  - Verifikasi         : RSASSA-PSS-VERIFY (RSAVP1 + EMSA-PSS-VERIFY)
  - Hash               : SHA-2 dan SHA-3 (dari hashlib)

Hanya pustaka standar Python yang dipakai (hashlib, secrets, math, hmac).
Pustaka `cryptography` TIDAK dipakai di sini; ia hanya dipakai di eksperimen
untuk membuktikan bahwa hasil kita kompatibel dengan implementasi standar.

Pemakaian CLI:
    python rsapss.py keygen --bits 2048 --out kunci
    python rsapss.py sign   --key kunci_private.pem --in CV.pdf
    python rsapss.py verify --pub kunci_public.pem  --in CV.pdf --sig CV.pdf.sig
"""
import argparse
import base64
import hashlib
import hmac
import math
import os
import secrets
import sys
from dataclasses import dataclass

# --------------------------------------------------------------------------
# 1. Fungsi hash yang didukung
# --------------------------------------------------------------------------
HASHES = {
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
    "sha3_256": hashlib.sha3_256,
    "sha3_512": hashlib.sha3_512,
}


def hash_len(hash_name: str) -> int:
    return HASHES[hash_name]().digest_size


# --------------------------------------------------------------------------
# 2. Pembangkitan kunci RSA
# --------------------------------------------------------------------------
_SMALL_PRIMES = [p for p in range(2, 2000)
                 if all(p % q for q in range(2, int(p ** 0.5) + 1))]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Uji keprimaan Miller-Rabin (probabilistik, galat <= 4^-rounds)."""
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """Bilangan prima acak `bits` bit. Dua bit teratas = 1 agar p*q pasti 2*bits bit."""
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_probable_prime(c):
            return c


@dataclass
class PublicKey:
    n: int
    e: int


@dataclass
class PrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int

    @property
    def public(self) -> PublicKey:
        return PublicKey(self.n, self.e)


def generate_keypair(bits: int = 2048, e: int = 65537) -> PrivateKey:
    """Bangkitkan pasangan kunci RSA dengan modulus tepat `bits` bit."""
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        if p == q or abs(p - q) < (1 << (bits // 2 - 100)):
            continue  # p dan q tidak boleh terlalu dekat (serangan Fermat)
        n = p * q
        if n.bit_length() != bits:
            continue
        lam = math.lcm(p - 1, q - 1)
        if math.gcd(e, lam) != 1:
            continue
        d = pow(e, -1, lam)
        return PrivateKey(n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))


# --------------------------------------------------------------------------
# 3. Primitif RSA (RSASP1 / RSAVP1)
# --------------------------------------------------------------------------
def rsasp1(priv: PrivateKey, m: int) -> int:
    """s = m^d mod n, dipercepat dengan CRT lalu diperiksa (anti fault attack)."""
    m1 = pow(m, priv.dp, priv.p)
    m2 = pow(m, priv.dq, priv.q)
    h = (priv.qinv * (m1 - m2)) % priv.p
    s = m2 + h * priv.q
    if pow(s, priv.e, priv.n) != m:
        raise RuntimeError("Hasil CRT salah (kemungkinan fault); tanda tangan dibatalkan")
    return s


def rsavp1(pub: PublicKey, s: int) -> int:
    """m = s^e mod n."""
    return pow(s, pub.e, pub.n)


# --------------------------------------------------------------------------
# 4. EMSA-PSS (RFC 8017 bagian 9.1)
# --------------------------------------------------------------------------
def mgf1(seed: bytes, length: int, hash_name: str) -> bytes:
    """Mask Generation Function 1."""
    H = HASHES[hash_name]
    out = b""
    counter = 0
    while len(out) < length:
        out += H(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def emsa_pss_encode(msg: bytes, em_bits: int, hash_name: str, salt_len: int,
                    salt: bytes = None) -> bytes:
    H = HASHES[hash_name]
    h_len = hash_len(hash_name)
    em_len = (em_bits + 7) // 8
    if em_len < h_len + salt_len + 2:
        raise ValueError("Kunci terlalu pendek untuk hash/salt yang dipilih")
    m_hash = H(msg).digest()
    if salt is None:
        salt = os.urandom(salt_len)
    m_prime = b"\x00" * 8 + m_hash + salt          # M' = 0x00*8 || mHash || salt
    h = H(m_prime).digest()                         # H  = Hash(M')
    ps = b"\x00" * (em_len - salt_len - h_len - 2)
    db = ps + b"\x01" + salt                        # DB = PS || 0x01 || salt
    db_mask = mgf1(h, em_len - h_len - 1, hash_name)
    masked_db = bytearray(a ^ b for a, b in zip(db, db_mask))
    top_bits = 8 * em_len - em_bits
    masked_db[0] &= 0xFF >> top_bits                # nolkan bit paling kiri
    return bytes(masked_db) + h + b"\xbc"           # EM = maskedDB || H || 0xbc


def emsa_pss_verify(msg: bytes, em: bytes, em_bits: int, hash_name: str,
                    salt_len: int) -> bool:
    H = HASHES[hash_name]
    h_len = hash_len(hash_name)
    em_len = (em_bits + 7) // 8
    if len(em) != em_len or em_len < h_len + salt_len + 2:
        return False
    if em[-1] != 0xBC:
        return False
    masked_db = em[: em_len - h_len - 1]
    h = em[em_len - h_len - 1: -1]
    top_bits = 8 * em_len - em_bits
    if masked_db[0] >> (8 - top_bits) != 0:
        return False
    db_mask = mgf1(h, em_len - h_len - 1, hash_name)
    db = bytearray(a ^ b for a, b in zip(masked_db, db_mask))
    db[0] &= 0xFF >> top_bits
    ps_len = em_len - h_len - salt_len - 2
    if any(db[:ps_len]) or db[ps_len] != 0x01:
        return False
    salt = bytes(db[len(db) - salt_len:]) if salt_len else b""
    m_prime = b"\x00" * 8 + H(msg).digest() + salt
    return hmac.compare_digest(H(m_prime).digest(), h)


# --------------------------------------------------------------------------
# 5. Sign dan Verify tingkat tinggi (RSASSA-PSS)
# --------------------------------------------------------------------------
def sign(priv: PrivateKey, msg: bytes, hash_name: str = "sha256",
         salt_len: int = None, salt: bytes = None) -> bytes:
    if salt_len is None:
        salt_len = hash_len(hash_name)
    mod_bits = priv.n.bit_length()
    k = (mod_bits + 7) // 8
    em = emsa_pss_encode(msg, mod_bits - 1, hash_name, salt_len, salt)
    s = rsasp1(priv, int.from_bytes(em, "big"))
    return s.to_bytes(k, "big")


def verify(pub: PublicKey, msg: bytes, signature: bytes, hash_name: str = "sha256",
           salt_len: int = None) -> bool:
    if salt_len is None:
        salt_len = hash_len(hash_name)
    mod_bits = pub.n.bit_length()
    k = (mod_bits + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= pub.n:
        return False
    m = rsavp1(pub, s)
    em_len = (mod_bits - 1 + 7) // 8
    try:
        em = m.to_bytes(em_len, "big")
    except OverflowError:
        return False
    return emsa_pss_verify(msg, em, mod_bits - 1, hash_name, salt_len)


# --------------------------------------------------------------------------
# 6. Serialisasi kunci: PEM/DER PKCS#1 (bisa dibaca OpenSSL & pustaka lain)
# --------------------------------------------------------------------------
def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_int(x: int) -> bytes:
    b = x.to_bytes(max(1, (x.bit_length() + 8) // 8), "big")
    return b"\x02" + _der_len(len(b)) + b


def _der_seq(*items: bytes) -> bytes:
    body = b"".join(items)
    return b"\x30" + _der_len(len(body)) + body


def _der_read(buf: bytes, pos: int):
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        nb = length & 0x7F
        length = int.from_bytes(buf[pos:pos + nb], "big")
        pos += nb
    return tag, buf[pos:pos + length], pos + length


def _der_ints(der: bytes):
    tag, body, _ = _der_read(der, 0)
    assert tag == 0x30, "bukan DER SEQUENCE"
    ints, pos = [], 0
    while pos < len(body):
        t, v, pos = _der_read(body, pos)
        assert t == 0x02, "bukan INTEGER"
        ints.append(int.from_bytes(v, "big"))
    return ints


def _pem(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _unpem(text: str) -> bytes:
    body = "".join(l for l in text.strip().splitlines() if not l.startswith("-----"))
    return base64.b64decode(body)


def public_to_der(pub: PublicKey) -> bytes:
    return _der_seq(_der_int(pub.n), _der_int(pub.e))


def public_to_pem(pub: PublicKey) -> str:
    return _pem("RSA PUBLIC KEY", public_to_der(pub))


def private_to_pem(k: PrivateKey) -> str:
    der = _der_seq(_der_int(0), _der_int(k.n), _der_int(k.e), _der_int(k.d),
                   _der_int(k.p), _der_int(k.q), _der_int(k.dp), _der_int(k.dq),
                   _der_int(k.qinv))
    return _pem("RSA PRIVATE KEY", der)


def public_from_pem(text: str) -> PublicKey:
    n, e = _der_ints(_unpem(text))
    return PublicKey(n, e)


def private_from_pem(text: str) -> PrivateKey:
    _, n, e, d, p, q, dp, dq, qinv = _der_ints(_unpem(text))
    return PrivateKey(n, e, d, p, q, dp, dq, qinv)


def fingerprint(pub: PublicKey) -> str:
    """Sidik jari kunci publik (SHA-256 dari DER), format AA:BB:CC..."""
    h = hashlib.sha256(public_to_der(pub)).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


# --------------------------------------------------------------------------
# 7. Antarmuka baris perintah
# --------------------------------------------------------------------------
def _cmd_keygen(a):
    print(f"Membangkitkan kunci RSA {a.bits} bit ... (mohon tunggu)")
    priv = generate_keypair(a.bits)
    priv_path, pub_path = f"{a.out}_private.pem", f"{a.out}_public.pem"
    with open(priv_path, "w") as f:
        f.write(private_to_pem(priv))
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass
    with open(pub_path, "w") as f:
        f.write(public_to_pem(priv.public))
    print(f"Kunci privat : {priv_path}   (RAHASIA, jangan dibagikan!)")
    print(f"Kunci publik : {pub_path}   (boleh dibagikan)")
    print(f"Sidik jari kunci publik (SHA-256):\n  {fingerprint(priv.public)}")


def _cmd_sign(a):
    priv = private_from_pem(open(a.key).read())
    data = open(a.infile, "rb").read()
    sig = sign(priv, data, a.hash, a.salt_len)
    out = a.out or a.infile + ".sig"
    with open(out, "wb") as f:
        f.write(sig)
    print(f"Dokumen        : {a.infile} ({len(data)} byte)")
    print(f"Hash {a.hash:<9}: {HASHES[a.hash](data).hexdigest()}")
    print(f"Tanda tangan   : {out} ({len(sig)} byte)")
    print(f"Base64 (awal)  : {base64.b64encode(sig).decode()[:60]}...")


def _cmd_verify(a):
    pub = public_from_pem(open(a.pub).read())
    data = open(a.infile, "rb").read()
    sig = open(a.sig, "rb").read()
    ok = verify(pub, data, sig, a.hash, a.salt_len)
    print(f"Dokumen        : {a.infile}")
    print(f"Sidik jari kunci publik: {fingerprint(pub)}")
    print("HASIL: VALID - dokumen asli dan tanda tangan cocok." if ok else
          "HASIL: TIDAK VALID - dokumen berubah, tanda tangan rusak, atau kunci salah.")
    sys.exit(0 if ok else 1)


def main():
    ap = argparse.ArgumentParser(description="Tanda tangan digital RSA-PSS (dari nol)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="buat pasangan kunci")
    k.add_argument("--bits", type=int, default=2048)
    k.add_argument("--out", default="kunci")
    k.set_defaults(fn=_cmd_keygen)

    s = sub.add_parser("sign", help="tandatangani dokumen")
    s.add_argument("--key", required=True)
    s.add_argument("--in", dest="infile", required=True)
    s.add_argument("--out")
    s.add_argument("--hash", default="sha256", choices=HASHES)
    s.add_argument("--salt-len", type=int, default=None)
    s.set_defaults(fn=_cmd_sign)

    v = sub.add_parser("verify", help="verifikasi tanda tangan")
    v.add_argument("--pub", required=True)
    v.add_argument("--in", dest="infile", required=True)
    v.add_argument("--sig", required=True)
    v.add_argument("--hash", default="sha256", choices=HASHES)
    v.add_argument("--salt-len", type=int, default=None)
    v.set_defaults(fn=_cmd_verify)

    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
