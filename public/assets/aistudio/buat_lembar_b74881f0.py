#!/usr/bin/env python3
"""buat_lembar.py - Membuat 'Lembar Pengesahan Tanda Tangan Digital' (1 halaman PDF)
yang memuat bukti-bukti penandatanganan CV. Dokumen CV aslinya TIDAK diubah.

Pemakaian: python buat_lembar.py CV_SYAKIRA_NAILA.pdf CV_SYAKIRA_NAILA.pdf.sig kunci_public.pem
"""
import base64
import hashlib
import sys
import textwrap
from datetime import date

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas

import rsapss as R

cv_path, sig_path, pub_path = sys.argv[1:4]
cv, sig = open(cv_path, "rb").read(), open(sig_path, "rb").read()
pub = R.public_from_pem(open(pub_path).read())
assert R.verify(pub, cv, sig), "Tanda tangan tidak valid, lembar tidak dibuat"

W, H = A4
c = canvas.Canvas("Lembar_Pengesahan_TTD_Digital.pdf", pagesize=A4)
c.setTitle("Lembar Pengesahan Tanda Tangan Digital")
L, y = 20 * mm, H - 25 * mm


def line(txt, font="Helvetica", size=10, dy=5.2, color=(0, 0, 0)):
    global y
    c.setFont(font, size)
    c.setFillColorRGB(*color)
    c.drawString(L, y, txt)
    y -= dy * mm


def block(label, value, font="Courier", size=8, width=92):
    line(label, "Helvetica-Bold", 10)
    for part in textwrap.wrap(value, width, break_long_words=True):
        line(part, font, size, 4)
    global y
    y -= 2 * mm


c.setFont("Helvetica-Bold", 16)
c.drawString(L, y, "LEMBAR PENGESAHAN TANDA TANGAN DIGITAL")
y -= 8 * mm
c.setStrokeColorRGB(0.2, 0.3, 0.6)
c.line(L, y, W - L, y)
y -= 8 * mm

line("Dokumen        : " + cv_path, "Courier", 9)
line("Penanda tangan : Syakira Naila Ramadhani", "Courier", 9)
line("Tanggal        : " + date.today().strftime("%d-%m-%Y"), "Courier", 9)
line("Algoritma      : RSASSA-PSS (RFC 8017), RSA 2048 bit, hash SHA-256, MGF1-SHA-256, salt 32 byte",
     "Courier", 8, 8)

block("SHA-256 dokumen (sidik jari CV):", hashlib.sha256(cv).hexdigest())
block("Sidik jari kunci publik (SHA-256 dari DER):", R.fingerprint(pub), width=95)
block("Tanda tangan digital (Base64, %d byte):" % len(sig), base64.b64encode(sig).decode(), width=88)
block("Kunci publik (PEM):", "", size=7)
for ln in R.public_to_pem(pub).splitlines():
    line(ln, "Courier", 7, 3.4)
y -= 4 * mm

line("Cara memverifikasi", "Helvetica-Bold", 11, 6)
for step in [
    "1. Siapkan 3 file: CV_SYAKIRA_NAILA.pdf, CV_SYAKIRA_NAILA.pdf.sig, kunci_public.pem.",
    "2. Jalankan: python rsapss.py verify --pub kunci_public.pem --in CV_SYAKIRA_NAILA.pdf",
    "                                      --sig CV_SYAKIRA_NAILA.pdf.sig",
    "3. Hasil 'VALID' berarti CV asli (tidak diubah 1 bit pun) dan ditandatangani pemilik",
    "    kunci privat yang pasangannya adalah kunci publik di atas.",
    "Catatan: jika CV diubah (walau satu huruf), tanda tangan harus dibuat ulang.",
]:
    line(step, "Helvetica", 9, 4.6)

c.showPage()
c.save()
print("Dibuat: Lembar_Pengesahan_TTD_Digital.pdf")
