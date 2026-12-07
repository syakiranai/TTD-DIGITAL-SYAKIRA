import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';

export interface CertificatePdfInput {
  documentName: string;
  signerName: string;
  dateFormatted: string;
  modulusBits: number;
  hashLabel: string;
  saltLen: number;
  documentSha256: string;
  publicKeyFingerprint: string;
  signatureBase64: string;
  signatureBytesLength: number;
  publicKeyPem: string;
}

function wrapText(text: string, maxChars: number): string[] {
  const lines: string[] = [];
  for (let i = 0; i < text.length; i += maxChars) {
    lines.push(text.slice(i, i + maxChars));
  }
  return lines;
}

export async function generateApprovalCertificatePdf(
  input: CertificatePdfInput
): Promise<Uint8Array> {
  const pdfDoc = await PDFDocument.create();
  pdfDoc.setTitle('Lembar Pengesahan Tanda Tangan Digital');
  pdfDoc.setCreator('VeriSignCV RSA-PSS Engine');

  // A4: 595.28 x 841.89 pt
  const page = pdfDoc.addPage([595.28, 841.89]);
  const fontBold = await pdfDoc.embedFont(StandardFonts.HelveticaBold);
  const fontRegular = await pdfDoc.embedFont(StandardFonts.Helvetica);
  const fontMono = await pdfDoc.embedFont(StandardFonts.Courier);

  const left = 56;
  const right = 595.28 - 56;
  let y = 780;

  const drawLine = (
    text: string,
    font = fontRegular,
    size = 10,
    dy = 14,
    color = rgb(0.08, 0.1, 0.14)
  ) => {
    page.drawText(text, { x: left, y, size, font, color });
    y -= dy;
  };

  drawLine('LEMBAR PENGESAHAN TANDA TANGAN DIGITAL', fontBold, 15, 20, rgb(0.06, 0.12, 0.25));

  page.drawLine({
    start: { x: left, y: y + 8 },
    end: { x: right, y: y + 8 },
    thickness: 1.2,
    color: rgb(0.18, 0.3, 0.62),
  });
  y -= 10;

  drawLine(`Dokumen        : ${input.documentName}`, fontMono, 9.5, 14);
  drawLine(`Penanda tangan : ${input.signerName}`, fontMono, 9.5, 14);
  drawLine(`Tanggal        : ${input.dateFormatted}`, fontMono, 9.5, 14);
  drawLine(
    `Algoritma      : RSASSA-PSS (RFC 8017), RSA ${input.modulusBits} bit, ${input.hashLabel}, MGF1, salt ${input.saltLen} byte`,
    fontMono,
    8.5,
    22
  );

  const drawBlock = (label: string, value: string, maxChars = 88) => {
    drawLine(label, fontBold, 10, 14);
    for (const part of wrapText(value, maxChars)) {
      drawLine(part, fontMono, 8.2, 11.5, rgb(0.15, 0.18, 0.24));
    }
    y -= 8;
  };

  drawBlock('SHA-256 dokumen (sidik jari berkas):', input.documentSha256, 78);
  drawBlock('Sidik jari kunci publik (SHA-256 dari DER):', input.publicKeyFingerprint, 96);
  drawBlock(
    `Tanda tangan digital (Base64, ${input.signatureBytesLength} byte):`,
    input.signatureBase64,
    82
  );

  drawLine('Kunci publik (PEM):', fontBold, 10, 14);
  for (const pemLine of input.publicKeyPem.trim().split('\n')) {
    drawLine(pemLine, fontMono, 7.5, 10, rgb(0.15, 0.18, 0.24));
  }
  y -= 12;

  drawLine('Cara memverifikasi', fontBold, 11, 16);
  const steps = [
    `1. Siapkan 3 berkas: ${input.documentName}, berkas .sig, dan kunci_public.pem.`,
    '2. Unggah ketiganya pada halaman Verifikasi di VeriSignCV atau jalankan CLI:',
    `   python rsapss.py verify --pub kunci_public.pem --in ${input.documentName} --sig ${input.documentName}.sig`,
    '3. Hasil VALID membuktikan dokumen utuh 100% (tidak diubah 1 bit pun) dan',
    '   ditandatangani oleh pemilik kunci privat pasangan kunci publik di atas.',
    'Catatan: jika isi dokumen diubah walau satu huruf, tanda tangan wajib dibuat ulang.',
  ];
  for (const step of steps) {
    drawLine(step, fontRegular, 9, 13.5, rgb(0.2, 0.24, 0.3));
  }

  return pdfDoc.save();
}
