import React, { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  FileSignature,
  FileUp,
  KeyRound,
  ShieldCheck,
} from 'lucide-react';
import {
  HASH_CONFIGS,
  HashAlgorithm,
  RsaPrivateKey,
  RsaPublicKey,
  base64ToBytes,
  bytesToHex,
  computeHash,
  generateKeypair,
  getPublicKeyFingerprint,
  privateFromPem,
  privateToPem,
  publicToPem,
} from '../crypto/rsapss';
import {
  SignedPdfOutput,
  signPdfWithVisibleStampAndEmbeddedRsaPss,
} from '../crypto/pdfEmbeddedSign';
import { downloadOriginalCv } from '../crypto/downloadOriginalCv';
import { generateApprovalCertificatePdf } from '../crypto/pdfGenerator';

interface SignViewProps {
  onSendSignedPdfToVerify: (payload: {
    documentName: string;
    documentBytes: Uint8Array;
    signatureBytes: Uint8Array;
    signatureBase64: string;
    publicKeyPem: string;
    algo: HashAlgorithm;
    saltLen: number;
    signerClaimName: string;
  }) => void;
  onRegisterSessionIdentity: (identity: {
    name: string;
    subtitle: string;
    fingerprint: string;
    publicKeyPem: string;
  }) => void;
}

export const SignView: React.FC<SignViewProps> = ({
  onSendSignedPdfToVerify,
  onRegisterSessionIdentity,
}) => {
  const [signerName, setSignerName] = useState('Syakira Naila Ramadhani');
  const [docName, setDocName] = useState('');
  const [docBytes, setDocBytes] = useState<Uint8Array | null>(null);
  const [stampPlacement, setStampPlacement] = useState<
    'last_page_footer' | 'new_certificate_page'
  >('last_page_footer');

  // Optional advanced crypto settings (collapsed for laypeople)
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [keyBits, setKeyBits] = useState<1024 | 2048 | 3072 | 4096>(2048);
  const [algo, setAlgo] = useState<HashAlgorithm>('sha256');
  const [privateKey, setPrivateKey] = useState<RsaPrivateKey | null>(null);
  const [publicKey, setPublicKey] = useState<RsaPublicKey | null>(null);
  const [importPemText, setImportPemText] = useState('');

  const [isSigning, setIsSigning] = useState(false);
  const [signedOutput, setSignedOutput] = useState<SignedPdfOutput | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);

  const docSha256 = useMemo(() => {
    if (!docBytes) return '';
    return bytesToHex(computeHash('sha256', docBytes));
  }, [docBytes]);

  const signedPdfUrl = useMemo(() => {
    if (!signedOutput) return null;
    const copy = new Uint8Array(signedOutput.signedPdfBytes.length);
    copy.set(signedOutput.signedPdfBytes);
    const blob = new Blob([copy], { type: 'application/pdf' });
    return URL.createObjectURL(blob);
  }, [signedOutput]);

  useEffect(() => {
    return () => {
      if (signedPdfUrl) URL.revokeObjectURL(signedPdfUrl);
    };
  }, [signedPdfUrl]);

  const handleFileUpload = async (file: File | undefined) => {
    if (!file) return;
    setErrorMsg(null);
    setSignedOutput(null);
    const buf = new Uint8Array(await file.arrayBuffer());
    setDocName(file.name);
    setDocBytes(buf);
  };

  const handleLoadReferenceCv = async () => {
    setErrorMsg(null);
    setSignedOutput(null);
    const embedded = (window as unknown as { __VERISIGN_EMBEDDED__?: { cvBase64?: string } })
      .__VERISIGN_EMBEDDED__;
    if (embedded?.cvBase64) {
      setDocName('CV_SYAKIRA_NAILA.pdf');
      setDocBytes(base64ToBytes(embedded.cvBase64));
      return;
    }
    const res = await fetch('/assets/aistudio/CV_SYAKIRA_NAILA_f498a4ae.pdf');
    const buf = new Uint8Array(await res.arrayBuffer());
    setDocName('CV_SYAKIRA_NAILA.pdf');
    setDocBytes(buf);
  };

  const handleImportPrivateKey = (pem: string) => {
    setImportPemText(pem);
    setErrorMsg(null);
    if (!pem.trim()) {
      setPrivateKey(null);
      setPublicKey(null);
      return;
    }
    try {
      const priv = privateFromPem(pem);
      setPrivateKey(priv);
      setPublicKey({ n: priv.n, e: priv.e });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Format kunci privat PEM tidak valid.');
    }
  };

  const handleSignOneClick = async () => {
    if (!docBytes) return;
    setErrorMsg(null);
    setIsSigning(true);
    try {
      let activePriv = privateKey;
      let activePub = publicKey;

      // Auto-generate RSA keypair seamlessly if the layperson hasn't generated/imported one
      if (!activePriv || !activePub) {
        const kp = await generateKeypair(keyBits);
        activePriv = kp.privateKey;
        activePub = kp.publicKey;
        setPrivateKey(activePriv);
        setPublicKey(activePub);
      }

      const output = await signPdfWithVisibleStampAndEmbeddedRsaPss({
        originalPdfBytes: docBytes,
        privateKey: activePriv,
        signerName: signerName.trim() || 'Pemilik Dokumen',
        algo,
        saltLen: HASH_CONFIGS[algo].digestLen,
        stampPlacement,
      });

      setSignedOutput(output);

      // Automatically register the signer's public key in this session's trusted list
      onRegisterSessionIdentity({
        name: signerName.trim() || 'Pemilik CV Sesi Ini',
        subtitle: `Kunci RSA-${activePub.n.toString(2).length} · Didaftarkan otomatis saat penandatanganan`,
        fingerprint: output.envelope.publicKeyFingerprint,
        publicKeyPem: output.envelope.publicKeyPem,
      });
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Pastikan berkas yang diunggah berformat PDF yang valid.'
      );
    } finally {
      setIsSigning(false);
    }
  };

  const downloadBlob = (content: BlobPart, filename: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadSignedPdf = () => {
    if (!signedOutput) return;
    const copy = new Uint8Array(signedOutput.signedPdfBytes.length);
    copy.set(signedOutput.signedPdfBytes);
    const baseName = docName.replace(/\.pdf$/i, '') || 'CV';
    downloadBlob(copy, `${baseName}_Tertandatangani.pdf`, 'application/pdf');
  };

  const handleDownloadCertificatePdf = async () => {
    if (!signedOutput) return;
    const now = new Date();
    const dateFormatted = `${String(now.getDate()).padStart(2, '0')}-${String(
      now.getMonth() + 1
    ).padStart(2, '0')}-${now.getFullYear()}`;
    const pdfBytes = await generateApprovalCertificatePdf({
      documentName: docName || 'CV.pdf',
      signerName: signedOutput.envelope.signerName,
      dateFormatted,
      modulusBits: signedOutput.publicKey.n.toString(2).length,
      hashLabel: HASH_CONFIGS[signedOutput.envelope.algo].label,
      saltLen: signedOutput.envelope.saltLen,
      documentSha256: signedOutput.envelope.visualPdfSha256,
      publicKeyFingerprint: signedOutput.envelope.publicKeyFingerprint,
      signatureBase64: signedOutput.envelope.signatureBase64,
      signatureBytesLength: signedOutput.signatureBytes.length,
      publicKeyPem: signedOutput.envelope.publicKeyPem,
    });
    const copy = new Uint8Array(pdfBytes.length);
    copy.set(pdfBytes);
    downloadBlob(copy, `Lembar_Pengesahan_${docName || 'CV'}.pdf`, 'application/pdf');
  };

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-2">
        <h2 className="text-xl font-bold text-slate-900 tracking-tight">
          Tandatangani CV Secara Digital (Satu Berkas PDF)
        </h2>
        <p className="text-sm text-slate-600 max-w-3xl leading-relaxed">
          Unggah CV asli Anda dalam format PDF, masukkan nama Anda, lalu klik{' '}
          <strong className="font-semibold text-slate-800">Tandatangani CV Sekarang</strong>. Sistem otomatis membangkitkan kunci kriptografi RSA-PSS, menempelkan stempel pengesahan visual langsung di halaman CV, dan menanamkan tanda tangan digital ke dalam PDF tersebut.
        </p>
      </section>

      {/* Main Layperson Signing Form */}
      <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <h3 className="text-base font-bold text-slate-900">
            Unggah CV Original &amp; Identitas Penanda Tangan
          </h3>
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => {
                downloadOriginalCv().catch(() => undefined);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-700 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-slate-500" />
              Unduh CV Asli (.pdf)
            </button>
            <button
              type="button"
              onClick={handleLoadReferenceCv}
              className="text-xs font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap shrink-0 cursor-pointer"
            >
              Pakai contoh CV_SYAKIRA_NAILA.pdf
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <label className="border-2 border-dashed border-slate-300 hover:border-blue-600 rounded-xl p-6 flex flex-col items-center justify-center text-center cursor-pointer bg-slate-50/70 transition-colors">
            <input
              type="file"
              accept=".pdf,application/pdf"
              className="sr-only"
              onChange={(e) => handleFileUpload(e.target.files?.[0])}
            />
            <FileUp className="w-7 h-7 text-blue-700 mb-2" />
            <span className="text-sm font-semibold text-slate-900">
              {docName || 'Pilih berkas CV Original (.pdf)'}
            </span>
            <span className="text-xs text-slate-500 mt-1 tabular-nums">
              {docBytes
                ? `${docBytes.length.toLocaleString('id-ID')} byte · SHA-256: ${docSha256.slice(0, 18)}...`
                : 'Diproses 100% lokal di perangkat Anda'}
            </span>
          </label>

          <div className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">
                Nama Lengkap Penanda Tangan (Muncul pada Stempel CV)
              </label>
              <input
                type="text"
                value={signerName}
                onChange={(e) => setSignerName(e.target.value)}
                placeholder="Contoh: Syakira Naila Ramadhani"
                className="w-full rounded-lg border border-slate-200 px-3 py-2 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1.5">
                Tampilan Stempel Tanda Tangan di PDF
              </label>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setStampPlacement('last_page_footer')}
                  className={`px-3 py-2 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${
                    stampPlacement === 'last_page_footer'
                      ? 'border-blue-700 bg-blue-50 text-blue-800'
                      : 'border-slate-200 hover:bg-slate-50 text-slate-700'
                  }`}
                >
                  Stempel di Halaman Terakhir
                </button>
                <button
                  type="button"
                  onClick={() => setStampPlacement('new_certificate_page')}
                  className={`px-3 py-2 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${
                    stampPlacement === 'new_certificate_page'
                      ? 'border-blue-700 bg-blue-50 text-blue-800'
                      : 'border-slate-200 hover:bg-slate-50 text-slate-700'
                  }`}
                >
                  Halaman Pengesahan Baru
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* Collapsible Technical Parameters for Lecturer */}
        <div className="border-t border-slate-100 pt-3">
          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
          >
            {showAdvanced ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
            <span>
              Opsi Kriptografi Lanjutan (Bawaan: RSA-{keyBits} · {HASH_CONFIGS[algo].label} · Kunci otomatis)
            </span>
          </button>

          {showAdvanced && (
            <div className="mt-4 grid grid-cols-1 md:grid-cols-3 gap-4 p-4 rounded-lg bg-slate-50 border border-slate-200">
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">
                  Ukuran Kunci RSA
                </label>
                <select
                  value={keyBits}
                  onChange={(e) => {
                    setKeyBits(Number(e.target.value) as 1024 | 2048 | 3072 | 4096);
                    setPrivateKey(null);
                    setPublicKey(null);
                  }}
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-xs text-slate-800"
                >
                  <option value={1024}>1024 bit (Uji Cepat)</option>
                  <option value={2048}>2048 bit (Standar NIST)</option>
                  <option value={3072}>3072 bit (Keamanan Tinggi)</option>
                  <option value={4096}>4096 bit (Maksimum)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">
                  Fungsi Hash Kriptografi
                </label>
                <select
                  value={algo}
                  onChange={(e) => setAlgo(e.target.value as HashAlgorithm)}
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-xs text-slate-800"
                >
                  {Object.values(HASH_CONFIGS).map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.label} ({c.family})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">
                  Pakai Kunci Privat Sendiri (Opsional PEM)
                </label>
                <textarea
                  rows={2}
                  value={importPemText}
                  onChange={(e) => handleImportPrivateKey(e.target.value)}
                  placeholder="Kosongkan untuk otomatis buat baru..."
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-[10px] text-slate-800 resize-none"
                />
              </div>
            </div>
          )}
        </div>

        {errorMsg && <p className="text-xs text-red-600">{errorMsg}</p>}

        <div className="flex items-center justify-end">
          <button
            type="button"
            disabled={!docBytes || isSigning}
            onClick={handleSignOneClick}
            className="inline-flex items-center gap-2 px-6 py-2.5 rounded-lg bg-blue-700 hover:bg-blue-800 disabled:bg-slate-300 text-white text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed"
          >
            <FileSignature className="w-4 h-4" />
            {isSigning ? 'Membuat Kunci & Menandatangani...' : 'Tandatangani CV Sekarang'}
          </button>
        </div>
      </section>

      {/* Signed Output + Visible Stamp PDF Preview + Public Key Display */}
      {signedOutput && (
        <div className="space-y-5">
          <section className="bg-white border border-emerald-300 rounded-xl p-6 space-y-5">
            <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
              <div className="flex items-start gap-3">
                <ShieldCheck className="w-6 h-6 text-emerald-600 shrink-0 mt-0.5" />
                <div>
                  <h3 className="text-base font-bold text-slate-900">
                    CV Berhasil Ditandatangani Secara Digital
                  </h3>
                  <p className="text-xs text-slate-600 mt-0.5 tabular-nums">
                    Stempel pengesahan &amp; tanda tangan RSA-PSS telah tertanam di dalam PDF · Waktu signing: {signedOutput.durationMs.toFixed(2)} ms · Anti-Fault CRT: {signedOutput.faultCheckPassed ? 'Lolos' : 'Gagal'}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                <button
                  type="button"
                  onClick={handleDownloadSignedPdf}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium whitespace-nowrap cursor-pointer"
                >
                  <Download className="w-4 h-4" />
                  Unduh CV Bertanda Tangan (.pdf)
                </button>
                <button
                  type="button"
                  onClick={() =>
                    onSendSignedPdfToVerify({
                      documentName: `${docName.replace(/\.pdf$/i, '') || 'CV'}_Tertandatangani.pdf`,
                      documentBytes: signedOutput.signedPdfBytes,
                      signatureBytes: signedOutput.signatureBytes,
                      signatureBase64: signedOutput.envelope.signatureBase64,
                      publicKeyPem: signedOutput.envelope.publicKeyPem,
                      algo: signedOutput.envelope.algo,
                      saltLen: signedOutput.envelope.saltLen,
                      signerClaimName: signedOutput.envelope.signerName,
                    })
                  }
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium whitespace-nowrap cursor-pointer"
                >
                  <CheckCircle2 className="w-4 h-4" />
                  Verifikasi CV Hasil Ini
                </button>
              </div>
            </div>

            {/* Public Key Auto-Display */}
            <div className="p-4 rounded-lg bg-slate-50 border border-slate-200 space-y-2.5">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-800">
                  <KeyRound className="w-4 h-4 text-blue-700" />
                  <span>Kunci Publik Penanda Tangan (Ditampilkan Otomatis)</span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(signedOutput.envelope.publicKeyPem);
                      setCopiedKey(true);
                      setTimeout(() => setCopiedKey(false), 1800);
                    }}
                    className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-800 cursor-pointer"
                  >
                    <Copy className="w-3.5 h-3.5" />
                    {copiedKey ? 'Tersalin' : 'Salin Kunci Publik'}
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadCertificatePdf}
                    className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Lembar Pengesahan Terpisah
                  </button>
                  {privateKey && (
                    <button
                      type="button"
                      onClick={() =>
                        downloadBlob(privateToPem(privateKey), 'kunci_private.pem', 'text/plain')
                      }
                      className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900 cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Simpan Kunci Privat (.pem)
                    </button>
                  )}
                </div>
              </div>

              <div className="font-mono text-xs text-slate-800 break-all">
                <span className="font-sans font-medium text-slate-500">Sidik Jari Kunci: </span>
                {getPublicKeyFingerprint(signedOutput.publicKey)}
              </div>
              <pre className="p-3 rounded bg-white border border-slate-200 font-mono text-[10px] text-slate-700 overflow-x-auto leading-relaxed">
                {publicToPem(signedOutput.publicKey)}
              </pre>
            </div>
          </section>

          {/* Live PDF Visual Preview proving visible digital signature stamp */}
          {signedPdfUrl && (
            <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900">
                  Pratinjau CV Hasil Tanda Tangan (Lihat Halaman Terakhir untuk Stempel Digital)
                </h3>
                <span className="text-xs text-slate-500 tabular-nums">
                  {signedOutput.signedPdfBytes.length.toLocaleString('id-ID')} byte
                </span>
              </div>
              <iframe
                title="Pratinjau CV Bertanda Tangan"
                src={signedPdfUrl}
                className="w-full h-[540px] rounded-lg border border-slate-200 bg-slate-100"
              />
            </section>
          )}
        </div>
      )}
    </div>
  );
};
