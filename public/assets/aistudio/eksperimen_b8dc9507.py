#!/usr/bin/env python3
"""
eksperimen.py - Eksperimen & analisis untuk tanda tangan digital RSA-PSS (rsapss.py).

Menjalankan 10 eksperimen dan menyimpan hasilnya di folder hasil/:
  hasil.json, grafik_*.png, dan log di layar.

Pemakaian:  python eksperimen.py [CV.pdf]
"""
import json
import os
import platform
import random
import shutil
import statistics as st
import subprocess
import sys
import tempfile
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

import rsapss as R

CV_PATH = sys.argv[1] if len(sys.argv) > 1 else "CV_SYAKIRA_NAILA.pdf"
OUT = "hasil"
os.makedirs(OUT, exist_ok=True)
RNG = random.Random(2026)            # seed tetap -> eksperimen bisa diulang
CV = open(CV_PATH, "rb").read()
RES = {}                             # semua hasil dikumpulkan di sini

CH = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512,
      "sha3_256": hashes.SHA3_256, "sha3_512": hashes.SHA3_512}


def ms(sec):
    return round(sec * 1000, 3)


def timeit(fn, n):
    """Jalankan fn sebanyak n kali, kembalikan (rata-rata, simpangan baku) dalam detik."""
    ts = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        ts.append(time.perf_counter() - t)
    return st.mean(ts), (st.stdev(ts) if n > 1 else 0.0)


def lib_priv(k):
    return serialization.load_pem_private_key(R.private_to_pem(k).encode(), None)


def lib_pub(p):
    return serialization.load_pem_public_key(R.public_to_pem(p).encode())


def header(t):
    print("\n" + "=" * 72 + f"\n{t}\n" + "=" * 72, flush=True)


# --------------------------------------------------------------------------
# Kunci utama: pakai kunci hasil `keygen` jika ada, kalau tidak buat baru
# --------------------------------------------------------------------------
if os.path.exists("kunci_private.pem"):
    KEY = R.private_from_pem(open("kunci_private.pem").read())
else:
    KEY = R.generate_keypair(2048)
PUB = KEY.public

RES["lingkungan"] = {
    "python": platform.python_version(), "os": platform.platform(),
    "cpu": platform.processor() or platform.machine(),
    "ukuran_cv_byte": len(CV), "sha256_cv": R.HASHES["sha256"](CV).hexdigest(),
    "bit_kunci_utama": KEY.n.bit_length(),
}

# --------------------------------------------------------------------------
header("E1. Uji fungsional: tandatangani lalu verifikasi CV asli")
sig = R.sign(KEY, CV)
ok = R.verify(PUB, CV, sig)
em_bits = KEY.n.bit_length() - 1
em = R.emsa_pss_encode(CV, em_bits, "sha256", 32)
h_len, em_len = 32, len(em)
RES["E1"] = {
    "valid": ok, "ukuran_tanda_tangan_byte": len(sig), "em_len": em_len,
    "bagian_EM": {"maskedDB_byte": em_len - h_len - 1, "H_byte": h_len, "trailer_hex": em[-1:].hex(),
                  "maskedDB_awal_hex": em[:8].hex(), "H_hex": em[em_len - h_len - 1:-1].hex()},
    "tanda_tangan_base64_awal": __import__("base64").b64encode(sig).decode()[:48],
}
print(f"Verifikasi CV asli : {'VALID' if ok else 'GAGAL'}")
print(f"Ukuran tanda tangan: {len(sig)} byte; panjang EM: {em_len} byte (trailer {em[-1:].hex()})")

# --------------------------------------------------------------------------
header("E2. Integritas dokumen: CV diubah sedikit -> harus ditolak")
N = 200
flip_pos = [RNG.randrange(len(CV)) for _ in range(N)]
rejected = 0
for pos in flip_pos:
    bad = bytearray(CV)
    bad[pos] ^= 1 << RNG.randrange(8)            # ubah SATU bit saja
    rejected += (not R.verify(PUB, bytes(bad), sig))
extra = {
    "tambah 1 byte spasi di akhir": CV + b" ",
    "hapus 1 byte terakhir": CV[:-1],
    "ubah 1 byte di awal (header %PDF)": b"X" + CV[1:],
    "dokumen kosong": b"",
}
extra_res = {k: (not R.verify(PUB, v, sig)) for k, v in extra.items()}
RES["E2"] = {"percobaan_flip_1bit": N, "ditolak": rejected, "kasus_lain_ditolak": extra_res}
print(f"Ubah 1 bit acak  : {rejected}/{N} ditolak")
for k, v in extra_res.items():
    print(f"{k:<36}: {'ditolak' if v else 'DITERIMA (masalah!)'}")

# --------------------------------------------------------------------------
header("E3. Integritas tanda tangan: tanda tangan dirusak -> harus ditolak")
rejected = 0
for _ in range(N):
    bad = bytearray(sig)
    bad[RNG.randrange(len(sig))] ^= 1 << RNG.randrange(8)
    rejected += (not R.verify(PUB, CV, bytes(bad)))
len_cases = {"dipotong 1 byte": sig[:-1], "ditambah 1 byte": sig + b"\x00",
             "semua nol": bytes(len(sig)), "semua 0xFF (>= n)": b"\xff" * len(sig)}
len_res = {k: (not R.verify(PUB, CV, v)) for k, v in len_cases.items()}
RES["E3"] = {"percobaan": N, "ditolak": rejected, "kasus_lain_ditolak": len_res}
print(f"Ubah 1 bit tanda tangan: {rejected}/{N} ditolak")
for k, v in len_res.items():
    print(f"{k:<36}: {'ditolak' if v else 'DITERIMA (masalah!)'}")

# --------------------------------------------------------------------------
header("E4. Keaslian penanda tangan: kunci publik / parameter salah")
other = R.generate_keypair(2048)
cases = {
    "kunci publik orang lain": R.verify(other.public, CV, sig),
    "hash salah (SHA-512, bukan SHA-256)": R.verify(PUB, CV, sig, "sha512"),
    "hash salah (SHA3-256, bukan SHA-256)": R.verify(PUB, CV, sig, "sha3_256"),
    "panjang salt salah (20, bukan 32)": R.verify(PUB, CV, sig, "sha256", 20),
    "parameter benar (kontrol)": R.verify(PUB, CV, sig),
}
RES["E4"] = cases
for k, v in cases.items():
    print(f"{k:<40}: {'VALID' if v else 'ditolak'}")

# --------------------------------------------------------------------------
header("E5. Sifat probabilistik PSS (salt acak) vs deterministik")
sigs = [R.sign(KEY, CV) for _ in range(20)]
distinct = len(set(sigs))
all_valid = all(R.verify(PUB, CV, s) for s in sigs)
sigs0 = [R.sign(KEY, CV, salt_len=0) for _ in range(20)]
distinct0 = len(set(sigs0))
# pembanding: PKCS#1 v1.5 (deterministik) dari pustaka
pk = lib_priv(KEY)
v15 = {pk.sign(CV, padding.PKCS1v15(), hashes.SHA256()) for _ in range(20)}
RES["E5"] = {"pss_salt32_unik_dari_20": distinct, "pss_salt32_semua_valid": all_valid,
             "pss_salt0_unik_dari_20": distinct0, "pkcs1v15_unik_dari_20": len(v15)}
print(f"PSS salt 32 byte : {distinct}/20 tanda tangan berbeda, semua valid = {all_valid}")
print(f"PSS salt 0 byte  : {distinct0}/20 tanda tangan berbeda (deterministik)")
print(f"PKCS#1 v1.5      : {len(v15)}/20 tanda tangan berbeda (deterministik)")

# --------------------------------------------------------------------------
header("E6. Interoperabilitas dengan pustaka standar (cryptography) dan OpenSSL")
inter = {}
for h in R.HASHES:
    hl = R.hash_len(h)
    pss = padding.PSS(mgf=padding.MGF1(CH[h]()), salt_length=hl)
    try:                                                    # punya kita -> pustaka
        lib_pub(PUB).verify(R.sign(KEY, CV, h), CV, pss, CH[h]())
        a = True
    except Exception:
        a = False
    s_lib = pk.sign(CV, pss, CH[h]())                       # pustaka -> punya kita
    b = R.verify(PUB, CV, s_lib, h)
    inter[h] = {"kita_tanda_tangan__pustaka_verifikasi": a, "pustaka_tanda_tangan__kita_verifikasi": b}
    print(f"{h:<9}: kita->pustaka {'OK' if a else 'GAGAL'} | pustaka->kita {'OK' if b else 'GAGAL'}")
openssl_ok = None
if shutil.which("openssl"):
    with tempfile.TemporaryDirectory() as d:
        pth = lambda n: os.path.join(d, n)
        open(pth("pub.pem"), "w").write(R.public_to_pem(PUB))
        open(pth("doc"), "wb").write(CV)
        open(pth("sig"), "wb").write(R.sign(KEY, CV))
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pth("pub.pem"),
                            "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32",
                            "-signature", pth("sig"), pth("doc")], capture_output=True, text=True)
        openssl_ok = "Verified OK" in r.stdout
        RES["openssl_versi"] = subprocess.run(["openssl", "version"], capture_output=True,
                                              text=True).stdout.strip()
    print(f"OpenSSL memverifikasi tanda tangan kita: {'Verified OK' if openssl_ok else 'GAGAL'}")
RES["E6"] = {"pustaka": inter, "openssl": openssl_ok}

# --------------------------------------------------------------------------
header("E7. Pengaruh ukuran kunci (1024 / 2048 / 3072 / 4096 bit)")
KEYSIZES = [1024, 2048, 3072, 4096]
KG_RUNS = {1024: 10, 2048: 6, 3072: 4, 4096: 3}
e7 = []
for bits in KEYSIZES:
    kg_times, k = [], None
    for _ in range(KG_RUNS[bits]):
        t = time.perf_counter()
        k = R.generate_keypair(bits)
        kg_times.append(time.perf_counter() - t)
    s_mean, s_sd = timeit(lambda: R.sign(k, CV), 30)
    sg = R.sign(k, CV)
    v_mean, v_sd = timeit(lambda: R.verify(k.public, CV, sg), 300)
    lk = lib_priv(k)
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    ls_mean, _ = timeit(lambda: lk.sign(CV, pss, hashes.SHA256()), 100)
    lsg = lk.sign(CV, pss, hashes.SHA256())
    lp = lk.public_key()
    lv_mean, _ = timeit(lambda: lp.verify(lsg, CV, pss, hashes.SHA256()), 300)
    row = {"bit": bits, "keygen_ms_rata2": ms(st.mean(kg_times)), "keygen_ms_min": ms(min(kg_times)),
           "keygen_ms_maks": ms(max(kg_times)), "keygen_runs": KG_RUNS[bits],
           "sign_ms": ms(s_mean), "sign_sd_ms": ms(s_sd), "verify_ms": ms(v_mean),
           "verify_sd_ms": ms(v_sd), "rasio_sign_per_verify": round(s_mean / v_mean, 1),
           "ukuran_tanda_tangan_byte": len(sg), "pustaka_sign_ms": ms(ls_mean),
           "pustaka_verify_ms": ms(lv_mean)}
    e7.append(row)
    print(row, flush=True)
RES["E7"] = e7

# --------------------------------------------------------------------------
header("E8. Pengaruh fungsi hash (kunci 2048 bit, SHA-2 vs SHA-3)")
BIG = os.urandom(10 * 1024 * 1024)
e8 = []
for h in R.HASHES:
    s_mean, _ = timeit(lambda: R.sign(KEY, CV, h), 30)
    sg = R.sign(KEY, CV, h)
    v_mean, _ = timeit(lambda: R.verify(PUB, CV, sg, h), 300)
    h_mean, _ = timeit(lambda: R.HASHES[h](BIG).digest(), 5)
    row = {"hash": h, "digest_byte": R.hash_len(h), "sign_ms": ms(s_mean), "verify_ms": ms(v_mean),
           "hash_10MB_ms": ms(h_mean), "throughput_MBps": round(10 / h_mean, 1)}
    e8.append(row)
    print(row, flush=True)
RES["E8"] = e8

# --------------------------------------------------------------------------
header("E9. Pengaruh panjang salt (SHA-256, kunci 2048 bit)")
MAXSALT = 256 - 32 - 2
e9 = []
for sl in [0, 16, 32, 64, 128, MAXSALT]:
    s_mean, _ = timeit(lambda: R.sign(KEY, CV, "sha256", sl), 30)
    a, b = R.sign(KEY, CV, "sha256", sl), R.sign(KEY, CV, "sha256", sl)
    row = {"salt_byte": sl, "valid": R.verify(PUB, CV, a, "sha256", sl),
           "dua_tanda_tangan_sama": a == b, "sign_ms": ms(s_mean)}
    e9.append(row)
    print(row)
try:
    R.sign(KEY, CV, "sha256", MAXSALT + 1)
    over = "tidak error (masalah!)"
except ValueError as ex:
    over = f"ditolak: {ex}"
RES["E9"] = {"baris": e9, "salt_maks": MAXSALT, "salt_maks_plus1": over}
print(f"salt {MAXSALT + 1} byte -> {over}")

# --------------------------------------------------------------------------
header("E10. Pengaruh ukuran dokumen (kunci 2048 bit, SHA-256)")
e10 = []
for label, size in [("CV (0,19 MB)", len(CV)), ("1 MB", 1 << 20), ("10 MB", 10 << 20),
                    ("50 MB", 50 << 20), ("100 MB", 100 << 20)]:
    data = CV if size == len(CV) else os.urandom(size)
    t_all, _ = timeit(lambda: R.sign(KEY, data), 5 if size < (50 << 20) else 2)
    t_h, _ = timeit(lambda: R.HASHES["sha256"](data).digest(), 5 if size < (50 << 20) else 2)
    row = {"dokumen": label, "ukuran_MB": round(len(data) / 2 ** 20, 2),
           "total_sign_ms": ms(t_all), "hash_ms": ms(t_h), "rsa_ms": ms(t_all - t_h)}
    e10.append(row)
    print(row, flush=True)
    del data
RES["E10"] = e10

# --------------------------------------------------------------------------
header("Membuat grafik")
plt.rcParams.update({"font.size": 11, "axes.spines.top": False, "axes.spines.right": False})
bits = [r["bit"] for r in e7]
x = range(len(bits))

fig, ax = plt.subplots(figsize=(7.5, 4.4))
ax.bar([i - 0.2 for i in x], [r["sign_ms"] for r in e7], 0.4, label="Tanda tangan (kunci privat)", color="#2f6fdb")
ax.bar([i + 0.2 for i in x], [r["verify_ms"] for r in e7], 0.4, label="Verifikasi (kunci publik)", color="#f08a24")
ax.set_xticks(list(x)); ax.set_xticklabels([f"{b} bit" for b in bits])
ax.set_yscale("log"); ax.set_ylabel("Waktu (ms, skala log)")
ax.set_title("Waktu tanda tangan vs verifikasi menurut ukuran kunci"); ax.legend()
for i, r in enumerate(e7):
    ax.text(i - 0.2, r["sign_ms"], f"{r['sign_ms']:.1f}", ha="center", va="bottom", fontsize=9)
    ax.text(i + 0.2, r["verify_ms"], f"{r['verify_ms']:.2f}", ha="center", va="bottom", fontsize=9)
fig.tight_layout(); fig.savefig(f"{OUT}/grafik_1_sign_verify_vs_kunci.png", dpi=170); plt.close(fig)

fig, ax = plt.subplots(figsize=(7.5, 4.4))
ax.plot(bits, [r["keygen_ms_rata2"] / 1000 for r in e7], "o-", color="#c0392b")
ax.fill_between(bits, [r["keygen_ms_min"] / 1000 for r in e7], [r["keygen_ms_maks"] / 1000 for r in e7],
                alpha=0.2, color="#c0392b", label="rentang min-maks")
ax.set_xticks(bits); ax.set_xlabel("Ukuran kunci (bit)"); ax.set_ylabel("Waktu pembangkitan kunci (detik)")
ax.set_title("Waktu pembangkitan kunci (acak, sangat bervariasi)"); ax.legend()
fig.tight_layout(); fig.savefig(f"{OUT}/grafik_2_keygen.png", dpi=170); plt.close(fig)

fig, ax = plt.subplots(figsize=(7.5, 4.4))
names = [r["hash"].replace("_", "-").upper() for r in e8]
ax.bar(names, [r["throughput_MBps"] for r in e8], color=["#2f6fdb"] * 3 + ["#27ae60"] * 2)
ax.set_ylabel("Kecepatan hashing (MB/detik)")
ax.set_title("Kecepatan hash: SHA-2 (biru) vs SHA-3 (hijau)")
for i, r in enumerate(e8):
    ax.text(i, r["throughput_MBps"], f"{r['throughput_MBps']:.0f}", ha="center", va="bottom")
fig.tight_layout(); fig.savefig(f"{OUT}/grafik_3_hash.png", dpi=170); plt.close(fig)

fig, ax = plt.subplots(figsize=(7.5, 4.4))
labels = [r["dokumen"] for r in e10]
ax.bar(labels, [r["hash_ms"] for r in e10], label="Hashing dokumen", color="#27ae60")
ax.bar(labels, [r["rsa_ms"] for r in e10], bottom=[r["hash_ms"] for r in e10],
       label="Operasi RSA (konstan)", color="#2f6fdb")
ax.set_ylabel("Waktu (ms)"); ax.set_title("Waktu penandatanganan menurut ukuran dokumen"); ax.legend()
plt.setp(ax.get_xticklabels(), rotation=15)
fig.tight_layout(); fig.savefig(f"{OUT}/grafik_4_ukuran_dokumen.png", dpi=170); plt.close(fig)

with open(f"{OUT}/hasil.json", "w") as f:
    json.dump(RES, f, indent=2, ensure_ascii=False)
print(f"\nSelesai. Hasil disimpan di folder '{OUT}/'.")
