import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';
import {
  HASH_CONFIGS,
  HashAlgorithm,
  RsaPrivateKey,
  RsaPublicKey,
  VerificationResult,
  base64ToBytes,
  bytesToHex,
  computeHash,
  getPublicKeyFingerprint,
  publicFromPem,
  publicToPem,
  signDocument,
  verifyDocument,
} from './rsapss';
import { WebCryptoCrossCheckResult, crossVerifyWithWebCrypto } from './webcryptoInterop';
import { REFERENCE_OWNER } from '../data/referenceData';

const ENVELOPE_MARKER = '\n%VERISIGNCV-RSAPSS-V1\n%';

export interface EmbeddedPdfSignatureEnvelope {
  v: 1;
  algo: HashAlgorithm;
  saltLen: number;
  signerName: string;
  signedAt: string;
  publicKeyFingerprint: string;
  publicKeyPem: string;
  signatureBase64: string;
  signedByteLength: number;
  visualPdfSha256: string;
}

export interface SignedPdfOutput {
  signedPdfBytes: Uint8Array;
  visualPdfBytes: Uint8Array;
  envelope: EmbeddedPdfSignatureEnvelope;
  durationMs: number;
  faultCheckPassed: boolean;
  publicKey: RsaPublicKey;
  signatureBytes: Uint8Array;
}

export type PdfVerificationStatus =
  | 'VALID_EMBEDDED'
  | 'VALID_REFERENCE_ARCHIVE'
  | 'TAMPERED'
  | 'UNSIGNED';

export interface UnifiedPdfVerificationReport {
  status: PdfVerificationStatus;
  valid: boolean;
  fileSha256: string;
  fileSizeBytes: number;
  isPdfFormat: boolean;
  headline: string;
  plainExplanation: string;
  signerName: string;
  signedAt: string;
  algoLabel: string;
  saltLen: number;
  publicKeyPem: string;
  publicKeyFingerprint: string;
  signatureBase64: string;
  verificationResult: VerificationResult | null;
  webCryptoResult: WebCryptoCrossCheckResult | null;
  signedContentSlice: Uint8Array | null;
  signatureBytes: Uint8Array | null;
  envelopeError?: string;
}

export async function signPdfWithVisibleStampAndEmbeddedRsaPss(params: {
  originalPdfBytes: Uint8Array;
  privateKey: RsaPrivateKey;
  signerName: string;
  algo?: HashAlgorithm;
  saltLen?: number;
  stampPlacement?: 'last_page_footer' | 'new_certificate_page';
}): Promise<SignedPdfOutput> {
  const algo = params.algo ?? 'sha256';
  const saltLen = params.saltLen ?? HASH_CONFIGS[algo].digestLen;
  const publicKey: RsaPublicKey = { n: params.privateKey.n, e: params.privateKey.e };
  const publicKeyPem = publicToPem(publicKey);
  const publicKeyFingerprint = getPublicKeyFingerprint(publicKey);
  const modBits = publicKey.n.toString(2).length;

  const pdfDoc = await PDFDocument.load(params.originalPdfBytes);
  const fontBold = await pdfDoc.embedFont(StandardFonts.HelveticaBold);
  const fontRegular = await pdfDoc.embedFont(StandardFonts.Helvetica);
  const fontMono = await pdfDoc.embedFont(StandardFonts.Courier);

  const now = new Date();
  const dateDisplay = `${String(now.getDate()).padStart(2, '0')}-${String(
    now.getMonth() + 1
  ).padStart(2, '0')}-${now.getFullYear()} ${String(now.getHours()).padStart(2, '0')}:${String(
    now.getMinutes()
  ).padStart(2, '0')}`;

  if (params.stampPlacement === 'new_certificate_page') {
    const page = pdfDoc.addPage([595.28, 841.89]);
    let y = 770;
    page.drawText('LEMBAR PENGESAHAN TANDA TANGAN DIGITAL (RSA-PSS)', {
      x: 56,
      y,
      size: 14,
      font: fontBold,
      color: rgb(0.06, 0.14, 0.34),
    });
    y -= 14;
    page.drawLine({
      start: { x: 56, y },
      end: { x: 539, y },
      thickness: 1.2,
      color: rgb(0.16, 0.35, 0.72),
    });
    y -= 26;
    const rows = [
      `Penanda Tangan   : ${params.signerName}`,
      `Tanggal & Waktu  : ${dateDisplay}`,
      `Algoritma        : RSASSA-PSS (RFC 8017) · RSA ${modBits} bit · ${HASH_CONFIGS[algo].label} · Salt ${saltLen} byte`,
      `Sidik Jari Kunci : ${publicKeyFingerprint}`,
    ];
    for (const r of rows) {
      page.drawText(r, { x: 56, y, size: 9, font: fontMono, color: rgb(0.1, 0.14, 0.2) });
      y -= 18;
    }
    y -= 10;
    page.drawText('Kunci Publik Penanda Tangan (PEM):', {
      x: 56,
      y,
      size: 10,
      font: fontBold,
      color: rgb(0.1, 0.14, 0.2),
    });
    y -= 16;
    for (const line of publicKeyPem.trim().split('\n')) {
      page.drawText(line, { x: 56, y, size: 7.5, font: fontMono, color: rgb(0.22, 0.27, 0.34) });
      y -= 10.5;
    }
    y -= 16;
    page.drawText(
      'Catatan: Tanda tangan kriptografi RSA-PSS tertanam di dalam berkas PDF ini. Setiap perubahan',
      { x: 56, y, size: 9, font: fontRegular, color: rgb(0.25, 0.3, 0.38) }
    );
    y -= 13;
    page.drawText('sekecil apa pun (1 bit) pada isi CV akan membuat verifikasi menjadi TIDAK VALID.', {
      x: 56,
      y,
      size: 9,
      font: fontRegular,
      color: rgb(0.25, 0.3, 0.38),
    });
  } else {
    const pages = pdfDoc.getPages();
    const targetPage = pages[pages.length - 1];
    const { width } = targetPage.getSize();
    const boxWidth = Math.min(340, width - 64);
    const boxHeight = 76;
    const boxX = width - boxWidth - 32;
    const boxY = 24;

    targetPage.drawRectangle({
      x: boxX,
      y: boxY,
      width: boxWidth,
      height: boxHeight,
      color: rgb(0.965, 0.98, 1),
      borderColor: rgb(0.12, 0.32, 0.68),
      borderWidth: 1,
    });

    targetPage.drawText('TERTANDATANGANI SECARA DIGITAL · RSA-PSS', {
      x: boxX + 12,
      y: boxY + boxHeight - 16,
      size: 8,
      font: fontBold,
      color: rgb(0.1, 0.28, 0.64),
    });

    targetPage.drawText(`Penanda tangan : ${params.signerName.slice(0, 38)}`, {
      x: boxX + 12,
      y: boxY + boxHeight - 30,
      size: 7.5,
      font: fontMono,
      color: rgb(0.08, 0.12, 0.18),
    });

    targetPage.drawText(
      `Waktu & Skema  : ${dateDisplay} | RSA-${modBits} ${HASH_CONFIGS[algo].label}`,
      {
        x: boxX + 12,
        y: boxY + boxHeight - 42,
        size: 7,
        font: fontMono,
        color: rgb(0.22, 0.28, 0.36),
      }
    );

    targetPage.drawText(`Sidik Jari Key : ${publicKeyFingerprint.slice(0, 35)}...`, {
      x: boxX + 12,
      y: boxY + boxHeight - 54,
      size: 6.8,
      font: fontMono,
      color: rgb(0.22, 0.28, 0.36),
    });

    targetPage.drawText('Integritas dilindungi hash kriptografi (perubahan 1 bit = tidak valid)', {
      x: boxX + 12,
      y: boxY + boxHeight - 66,
      size: 6.5,
      font: fontRegular,
      color: rgb(0.16, 0.45, 0.28),
    });
  }

  const visualPdfBytes = await pdfDoc.save();
  const signRes = signDocument(params.privateKey, visualPdfBytes, algo, saltLen);

  const envelope: EmbeddedPdfSignatureEnvelope = {
    v: 1,
    algo,
    saltLen: signRes.saltLenUsed,
    signerName: params.signerName,
    signedAt: now.toISOString(),
    publicKeyFingerprint,
    publicKeyPem,
    signatureBase64: signRes.signatureBase64,
    signedByteLength: visualPdfBytes.length,
    visualPdfSha256: signRes.documentHashHex,
  };

  const markerBytes = new TextEncoder().encode(
    `${ENVELOPE_MARKER}${JSON.stringify(envelope)}\n%%EOF\n`
  );
  const signedPdfBytes = new Uint8Array(visualPdfBytes.length + markerBytes.length);
  signedPdfBytes.set(visualPdfBytes, 0);
  signedPdfBytes.set(markerBytes, visualPdfBytes.length);

  return {
    signedPdfBytes,
    visualPdfBytes,
    envelope,
    durationMs: signRes.durationMs,
    faultCheckPassed: signRes.faultCheckPassed,
    publicKey,
    signatureBytes: signRes.signature,
  };
}

function findLastSubarrayIndex(haystack: Uint8Array, needle: Uint8Array): number {
  if (needle.length === 0 || haystack.length < needle.length) return -1;
  outer: for (let i = haystack.length - needle.length; i >= 0; i--) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

export function extractSignedContentSlice(fileBytes: Uint8Array): Uint8Array {
  const markerBytes = new TextEncoder().encode(ENVELOPE_MARKER);
  const markerIdx = findLastSubarrayIndex(fileBytes, markerBytes);
  return markerIdx !== -1 ? fileBytes.subarray(0, markerIdx) : fileBytes;
}

export async function inspectAndVerifyPdf(
  fileBytes: Uint8Array
): Promise<UnifiedPdfVerificationReport> {
  const fileSha256 = bytesToHex(computeHash('sha256', fileBytes));
  const isPdfFormat =
    fileBytes.length >= 4 &&
    fileBytes[0] === 0x25 &&
    fileBytes[1] === 0x50 &&
    fileBytes[2] === 0x44 &&
    fileBytes[3] === 0x46;

  const markerBytes = new TextEncoder().encode(ENVELOPE_MARKER);
  const markerIdx = findLastSubarrayIndex(fileBytes, markerBytes);

  // Case 1: Embedded RSA-PSS signature exists inside the PDF
  if (markerIdx !== -1) {
    const jsonStart = markerIdx + markerBytes.length;
    const tailText = new TextDecoder('utf-8', { fatal: false }).decode(
      fileBytes.subarray(jsonStart)
    );
    const eofSuffix = '\n%%EOF\n';
    const hasExactTrailingEof = tailText.endsWith(eofSuffix);
    const jsonLine = hasExactTrailingEof
      ? tailText.slice(0, tailText.length - eofSuffix.length)
      : tailText.split('\n')[0];

    try {
      const envelope = JSON.parse(jsonLine) as EmbeddedPdfSignatureEnvelope;
      if (
        !hasExactTrailingEof ||
        envelope.signedByteLength !== markerIdx ||
        !HASH_CONFIGS[envelope.algo]
      ) {
        return {
          status: 'TAMPERED',
          valid: false,
          fileSha256,
          fileSizeBytes: fileBytes.length,
          isPdfFormat,
          headline: 'TIDAK VALID — Struktur tanda tangan PDF telah dimodifikasi',
          plainExplanation:
            'Berkas PDF ini memiliki tanda tangan digital tertanam, namun ditemukan perubahan pada ukuran atau struktur akhir berkas setelah ditandatangani.',
          signerName: envelope.signerName || 'Tidak diketahui',
          signedAt: envelope.signedAt || '-',
          algoLabel: HASH_CONFIGS[envelope.algo]?.label || 'SHA-256',
          saltLen: envelope.saltLen ?? 32,
          publicKeyPem: envelope.publicKeyPem || '',
          publicKeyFingerprint: envelope.publicKeyFingerprint || '',
          signatureBase64: envelope.signatureBase64 || '',
          verificationResult: null,
          webCryptoResult: null,
          signedContentSlice: null,
          signatureBytes: null,
          envelopeError:
            'Panjang byte tertandatangani tidak cocok dengan posisi penanda atau ditemukan byte tambahan di akhir PDF.',
        };
      }

      const signedSlice = fileBytes.subarray(0, envelope.signedByteLength);
      const pubKey = publicFromPem(envelope.publicKeyPem);
      const sigBytes = base64ToBytes(envelope.signatureBase64);
      const computedFp = getPublicKeyFingerprint(pubKey);
      const verRes = verifyDocument(pubKey, signedSlice, sigBytes, envelope.algo, envelope.saltLen);
      const wcRes = await crossVerifyWithWebCrypto(
        pubKey,
        signedSlice,
        sigBytes,
        envelope.algo,
        envelope.saltLen
      );

      return {
        status: verRes.valid ? 'VALID_EMBEDDED' : 'TAMPERED',
        valid: verRes.valid,
        fileSha256,
        fileSizeBytes: fileBytes.length,
        isPdfFormat,
        headline: verRes.valid
          ? 'ASLI & TERVERIFIKASI — Tanda Tangan Digital RSA-PSS Sah'
          : 'TIDAK VALID — Isi CV Telah Berubah Setelah Ditandatangani',
        plainExplanation: verRes.valid
          ? `Dokumen PDF ini 100% utuh (tidak diubah 1 bit pun sejak ditandatangani oleh ${envelope.signerName}) dan lolos verifikasi kriptografi RSA-PSS.`
          : `Hash kriptografi isi dokumen saat ini tidak cocok dengan tanda tangan RSA-PSS yang tertanam. Dokumen telah dimodifikasi atau tanda tangannya rusak.`,
        signerName: envelope.signerName,
        signedAt: envelope.signedAt,
        algoLabel: HASH_CONFIGS[envelope.algo].label,
        saltLen: envelope.saltLen,
        publicKeyPem: envelope.publicKeyPem,
        publicKeyFingerprint: computedFp,
        signatureBase64: envelope.signatureBase64,
        verificationResult: verRes,
        webCryptoResult: wcRes,
        signedContentSlice: signedSlice,
        signatureBytes: sigBytes,
      };
    } catch (err) {
      return {
        status: 'TAMPERED',
        valid: false,
        fileSha256,
        fileSizeBytes: fileBytes.length,
        isPdfFormat,
        headline: 'TIDAK VALID — Data Tanda Tangan di Dalam PDF Rusak',
        plainExplanation:
          'Penanda tanda tangan digital ditemukan, tetapi metadata atau kunci publik di dalamnya telah rusak/diubah.',
        signerName: 'Tidak diketahui',
        signedAt: '-',
        algoLabel: 'SHA-256',
        saltLen: 32,
        publicKeyPem: '',
        publicKeyFingerprint: '',
        signatureBase64: '',
        verificationResult: null,
        webCryptoResult: null,
        signedContentSlice: null,
        signatureBytes: null,
        envelopeError: err instanceof Error ? err.message : 'Gagal membaca amplop tanda tangan.',
      };
    }
  }

  // Case 2: No embedded envelope — check if it matches the official archived CV (detached signature in Lembar Pengesahan)
  const refPub = publicFromPem(REFERENCE_OWNER.publicKeyPem);
  const refSig = base64ToBytes(REFERENCE_OWNER.signatureBase64);
  const verAgainstRef = verifyDocument(refPub, fileBytes, refSig, 'sha256', 32);
  const wcRef = await crossVerifyWithWebCrypto(refPub, fileBytes, refSig, 'sha256', 32);

  if (verAgainstRef.valid) {
    return {
      status: 'VALID_REFERENCE_ARCHIVE',
      valid: true,
      fileSha256,
      fileSizeBytes: fileBytes.length,
      isPdfFormat,
      headline: 'ASLI & TERVERIFIKASI — CV Resmi Syakira Naila Ramadhani',
      plainExplanation:
        'Berkas ini 100% identik dengan CV asli milik Syakira Naila Ramadhani dan lolos verifikasi RSA-PSS menggunakan tanda tangan & kunci publik resmi pada Lembar Pengesahan.',
      signerName: REFERENCE_OWNER.fullName,
      signedAt: REFERENCE_OWNER.signedDate,
      algoLabel: 'SHA-256',
      saltLen: 32,
      publicKeyPem: REFERENCE_OWNER.publicKeyPem,
      publicKeyFingerprint: REFERENCE_OWNER.publicKeyFingerprint,
      signatureBase64: REFERENCE_OWNER.signatureBase64,
      verificationResult: verAgainstRef,
      webCryptoResult: wcRef,
      signedContentSlice: fileBytes,
      signatureBytes: refSig,
    };
  }

  // Case 3: Unsigned or altered PDF
  return {
    status: 'UNSIGNED',
    valid: false,
    fileSha256,
    fileSizeBytes: fileBytes.length,
    isPdfFormat,
    headline: 'TIDAK TERVERIFIKASI — Belum Bertanda Tangan Digital atau Sudah Diubah',
    plainExplanation:
      'Berkas ini tidak mengandung tanda tangan digital RSA-PSS tertanam dan sidik jari hash-nya tidak cocok dengan arsip CV asli Syakira Naila. Jika ini CV baru Anda, silakan tandatangani terlebih dahulu pada menu Tandatangani CV.',
    signerName: 'Belum ada penanda tangan',
    signedAt: '-',
    algoLabel: 'SHA-256',
    saltLen: 32,
    publicKeyPem: REFERENCE_OWNER.publicKeyPem,
    publicKeyFingerprint: REFERENCE_OWNER.publicKeyFingerprint,
    signatureBase64: '',
    verificationResult: verAgainstRef,
    webCryptoResult: wcRef,
    signedContentSlice: fileBytes,
    signatureBytes: null,
  };
}
