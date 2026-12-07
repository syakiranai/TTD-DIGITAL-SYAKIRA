import React, { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Eye,
  FileCheck2,
  FileUp,
  Fingerprint,
  KeyRound,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { HashAlgorithm, VerificationResult } from '../crypto/rsapss';
import { downloadOriginalCv } from '../crypto/downloadOriginalCv';
import {
  UnifiedPdfVerificationReport,
  inspectAndVerifyPdf,
} from '../crypto/pdfEmbeddedSign';

export interface ActiveWorkspaceBundle {
  documentName: string;
  documentBytes: Uint8Array | null;
  signatureBytes: Uint8Array | null;
  signatureBase64: string;
  publicKeyPem: string;
  algo: HashAlgorithm;
  saltLen: number | 'auto';
  signerClaimName: string;
}

export interface RegisteredIdentity {
  name: string;
  subtitle: string;
  fingerprint: string;
  publicKeyPem: string;
}

interface VerifyViewProps {
  bundle: ActiveWorkspaceBundle;
  onUpdateBundle: (patch: Partial<ActiveWorkspaceBundle>) => void;
  registeredIdentities: RegisteredIdentity[];
  onLoadReferenceSample: () => Promise<void>;
  isLoadingSample: boolean;
  onGoToSign: () => void;
  onGoToTamperLab: () => void;
  onGoToForensics: () => void;
}

export const VerifyView: React.FC<VerifyViewProps> = ({
  bundle,
  onUpdateBundle,
  registeredIdentities,
  onLoadReferenceSample,
  isLoadingSample,
  onGoToSign,
  onGoToTamperLab,
  onGoToForensics,
}) => {
  const [report, setReport] = useState<UnifiedPdfVerificationReport | null>(null);
  const [isVerifying, setIsVerifying] = useState(false);
  const [showTechnicalAudit, setShowTechnicalAudit] = useState(false);
  const [showPublicKeyPem, setShowPublicKeyPem] = useState(false);
  const [showPdfPreview, setShowPdfPreview] = useState(true);
  const [copiedKey, setCopiedKey] = useState(false);

  // Automatically run single-file PDF verification whenever bundle.documentBytes changes
  useEffect(() => {
    let cancelled = false;
    if (!bundle.documentBytes) {
      setReport(null);
      return;
    }

    setIsVerifying(true);
    inspectAndVerifyPdf(bundle.documentBytes).then((res) => {
      if (cancelled) return;
      setReport(res);
      setIsVerifying(false);

      // Keep shared workspace bundle synced for Tamper Lab & Forensic Inspector
      if (
        res.signatureBase64 &&
        res.signatureBytes &&
        res.publicKeyPem &&
        (bundle.signatureBase64 !== res.signatureBase64 ||
          bundle.publicKeyPem !== res.publicKeyPem)
      ) {
        onUpdateBundle({
          signatureBase64: res.signatureBase64,
          signatureBytes: res.signatureBytes,
          publicKeyPem: res.publicKeyPem,
          signerClaimName: res.signerName,
          saltLen: res.saltLen,
        });
      }
    });

    return () => {
      cancelled = true;
    };
  }, [bundle.documentBytes]);

  const pdfObjectUrl = useMemo(() => {
    if (!showPdfPreview || !report?.isPdfFormat || !bundle.documentBytes) return null;
    const copy = new Uint8Array(bundle.documentBytes.length);
    copy.set(bundle.documentBytes);
    const blob = new Blob([copy], { type: 'application/pdf' });
    return URL.createObjectURL(blob);
  }, [showPdfPreview, report?.isPdfFormat, bundle.documentBytes]);

  useEffect(() => {
    return () => {
      if (pdfObjectUrl) URL.revokeObjectURL(pdfObjectUrl);
    };
  }, [pdfObjectUrl]);

  const ownerIdentityMatch = useMemo(() => {
    if (!report || !report.publicKeyFingerprint) return null;
    if (report.status === 'UNSIGNED') return null;
    const found = registeredIdentities.find(
      (id) => id.fingerprint === report.publicKeyFingerprint
    );
    if (found) {
      return {
        matched: true,
        name: found.name,
        subtitle: found.subtitle,
      };
    }
    return {
      matched: false,
      name: `${report.signerName} (Kunci Mandiri / Eksternal)`,
      subtitle:
        'Tanda tangan dibuat menggunakan kunci privat yang tidak terdaftar di daftar pemilik sesi ini. Pastikan sidik jari kunci di bawah sesuai dengan milik penanda tangan.',
    };
  }, [report, registeredIdentities]);

  const handleDocumentUpload = async (file: File | undefined) => {
    if (!file) return;
    const buffer = await file.arrayBuffer();
    onUpdateBundle({
      documentName: file.name,
      documentBytes: new Uint8Array(buffer),
      signatureBytes: null,
      signatureBase64: '',
      publicKeyPem: '',
    });
  };

  const handleReset = () => {
    setReport(null);
    onUpdateBundle({
      documentName: '',
      documentBytes: null,
      signatureBytes: null,
      signatureBase64: '',
      publicKeyPem: '',
      algo: 'sha256',
      saltLen: 'auto',
      signerClaimName: '',
    });
  };

  const verificationResult: VerificationResult | null = report?.verificationResult ?? null;

  return (
    <div className="space-y-6">
      {/* Plain-Language Hero Card */}
      <section className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-5">
        <div className="space-y-1.5 max-w-2xl">
          <h2 className="text-xl font-bold text-slate-900 tracking-tight">
            Cek Keaslian Dokumen CV
          </h2>
          <p className="text-sm text-slate-600 leading-relaxed">
            Cukup unggah <strong className="font-semibold text-slate-800">1 berkas CV (.pdf)</strong> saja. Sistem otomatis memeriksa tanda tangan digital RSA-PSS yang tertanam maupun arsip resmi, lalu menampilkan kunci publik penanda tangan secara langsung tanpa perlu unggah berkas tambahan.
          </p>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 pt-1">
            <span>Metode: RSASSA-PSS (RFC 8017)</span>
            <span aria-hidden="true">·</span>
            <span>Hash Kriptografi SHA-256</span>
            <span aria-hidden="true">·</span>
            <span>Berjalan 100% di peramban</span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={onLoadReferenceSample}
            disabled={isLoadingSample}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60"
          >
            <FileCheck2 className="w-4 h-4" />
            {isLoadingSample ? 'Memuat CV...' : 'Uji Cepat CV Asli Syakira'}
          </button>
          <button
            type="button"
            onClick={() => {
              downloadOriginalCv().catch(() => undefined);
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-800 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-4 h-4 text-slate-600" />
            Unduh CV Asli (.pdf)
          </button>
          {bundle.documentBytes && (
            <button
              type="button"
              onClick={handleReset}
              className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="w-4 h-4" />
              Ganti CV
            </button>
          )}
        </div>
      </section>

      {/* Single Upload Box for Laypeople */}
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <label className="block border-2 border-dashed border-slate-300 hover:border-blue-600 rounded-xl p-8 text-center cursor-pointer transition-colors bg-slate-50/70">
          <input
            type="file"
            accept=".pdf,application/pdf,*/*"
            className="sr-only"
            onChange={(e) => handleDocumentUpload(e.target.files?.[0])}
          />
          <FileUp className="w-8 h-8 mx-auto text-blue-700 mb-3" />
          <p className="text-base font-semibold text-slate-900">
            {bundle.documentName
              ? `Berkas dimuat: ${bundle.documentName}`
              : 'Klik atau seret berkas CV (.pdf) ke sini untuk memeriksa keasliannya'}
          </p>
          <p className="text-xs text-slate-500 mt-1.5">
            {bundle.documentBytes
              ? `${bundle.documentBytes.length.toLocaleString('id-ID')} byte · Klik area ini jika ingin mengganti dengan berkas lain`
              : 'Mendukung CV yang sudah ditandatangani di web ini maupun CV_SYAKIRA_NAILA.pdf asli'}
          </p>
        </label>
      </section>

      {/* Loading / Empty / Verdict */}
      {isVerifying && (
        <section className="bg-white border border-slate-200 rounded-xl p-8 text-center text-sm text-slate-600">
          Memeriksa hash kriptografi dan tanda tangan digital RSA-PSS...
        </section>
      )}

      {!isVerifying && !report && (
        <section className="bg-white border border-slate-200 rounded-xl p-8 text-center space-y-2">
          <Fingerprint className="w-7 h-7 text-slate-400 mx-auto" />
          <h3 className="text-sm font-semibold text-slate-900">
            Siap Memverifikasi Keaslian Dokumen
          </h3>
          <p className="text-xs text-slate-500 max-w-md mx-auto">
            Unggah berkas CV PDF di atas atau klik{' '}
            <strong className="font-medium text-slate-700">Uji Cepat CV Asli Syakira</strong> untuk langsung melihat hasil verifikasi dan kunci publik penanda tangan.
          </p>
        </section>
      )}

      {!isVerifying && report && (
        <div className="space-y-5">
          {/* Primary Verdict Card */}
          <section
            className={`rounded-xl border p-6 space-y-5 ${
              report.valid
                ? ownerIdentityMatch?.matched === false
                  ? 'bg-amber-50/70 border-amber-300'
                  : 'bg-emerald-50/70 border-emerald-300'
                : 'bg-red-50/80 border-red-300'
            }`}
          >
            <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-4">
              <div className="flex items-start gap-3.5">
                {report.valid ? (
                  ownerIdentityMatch?.matched === false ? (
                    <ShieldAlert className="w-7 h-7 text-amber-600 shrink-0 mt-0.5" />
                  ) : (
                    <ShieldCheck className="w-7 h-7 text-emerald-600 shrink-0 mt-0.5" />
                  )
                ) : (
                  <XCircle className="w-7 h-7 text-red-600 shrink-0 mt-0.5" />
                )}

                <div className="space-y-1.5">
                  <div className="text-xs font-semibold tracking-wide text-slate-700">
                    {report.status === 'VALID_EMBEDDED'
                      ? 'DOKUMEN BERTANDA TANGAN DIGITAL TERTANAM'
                      : report.status === 'VALID_REFERENCE_ARCHIVE'
                        ? 'DOKUMEN ASLI TERVERIFIKASI SESUAI ARSIP PENGESAHAN'
                        : report.status === 'TAMPERED'
                          ? 'PERINGATAN INTEGRITAS · DOKUMEN TELAH DIUBAH'
                          : 'BELUM BERTANDA TANGAN DIGITAL / TIDAK COCOK'}
                  </div>
                  <h3 className="text-lg font-bold text-slate-900">{report.headline}</h3>
                  <p className="text-sm text-slate-700 leading-relaxed">{report.plainExplanation}</p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                {report.status === 'UNSIGNED' && (
                  <button
                    type="button"
                    onClick={onGoToSign}
                    className="px-4 py-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Tandatangani CV Ini
                  </button>
                )}
                {report.signatureBytes && (
                  <>
                    <button
                      type="button"
                      onClick={onGoToTamperLab}
                      className="px-3.5 py-2 rounded-lg bg-white border border-slate-300 hover:bg-slate-50 text-xs font-medium text-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Uji Ubah 1 Bit (Lab)
                    </button>
                    <button
                      type="button"
                      onClick={onGoToForensics}
                      className="px-3.5 py-2 rounded-lg bg-white border border-slate-300 hover:bg-slate-50 text-xs font-medium text-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Bedah Blok PSS
                    </button>
                  </>
                )}
              </div>
            </div>

            {/* Plain-Language Summary Strip */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-4 border-t border-slate-200/80">
              <div className="bg-white/95 border border-slate-200 rounded-lg p-4 space-y-1">
                <div className="text-xs font-medium text-slate-500">Penanda Tangan / Pemilik</div>
                <div className="text-sm font-semibold text-slate-900">
                  {ownerIdentityMatch ? ownerIdentityMatch.name : report.signerName}
                </div>
                <div className="text-xs text-slate-600">
                  {ownerIdentityMatch
                    ? ownerIdentityMatch.subtitle
                    : 'Dokumen belum memiliki tanda tangan digital.'}
                </div>
              </div>

              <div className="bg-white/95 border border-slate-200 rounded-lg p-4 space-y-1">
                <div className="text-xs font-medium text-slate-500">
                  Sidik Jari Dokumen (SHA-256)
                </div>
                <div className="font-mono text-[11px] text-slate-800 break-all leading-relaxed tabular-nums">
                  {report.fileSha256}
                </div>
                <div className="text-[11px] text-slate-500 tabular-nums">
                  Ukuran berkas: {report.fileSizeBytes.toLocaleString('id-ID')} byte
                </div>
              </div>

              <div className="bg-white/95 border border-slate-200 rounded-lg p-4 space-y-1">
                <div className="text-xs font-medium text-slate-500">
                  Uji Silang Web Crypto API
                </div>
                <div className="text-sm font-semibold text-slate-900">
                  {report.webCryptoResult?.supported
                    ? report.webCryptoResult.valid
                      ? 'Lolos (Verified OK)'
                      : 'Ditolak'
                    : 'Mesin RFC 8017 Aktif'}
                </div>
                <div className="text-xs text-slate-600">
                  {report.webCryptoResult?.reason ||
                    'Diverifikasi dengan mesin kriptografi RSASSA-PSS.'}
                </div>
              </div>
            </div>
          </section>

          {/* Automatically Displayed Public Key Card (Never Asked From User!) */}
          <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <KeyRound className="w-5 h-5 text-blue-700 shrink-0" />
                <div>
                  <h3 className="text-sm font-bold text-slate-900">
                    Kunci Publik Penanda Tangan (Ditampilkan Otomatis)
                  </h3>
                  <p className="text-xs text-slate-500">
                    Anda tidak perlu mengunggah atau mencari kunci publik—kunci publik ditampilkan langsung agar siapa saja dapat memeriksa keasliannya.
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(report.publicKeyPem);
                    setCopiedKey(true);
                    setTimeout(() => setCopiedKey(false), 1800);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-700 cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                  {copiedKey ? 'Tersalin' : 'Salin PEM'}
                </button>
                <button
                  type="button"
                  onClick={() => setShowPublicKeyPem((v) => !v)}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-700 cursor-pointer"
                >
                  {showPublicKeyPem ? 'Sembunyikan PEM' : 'Lihat Kunci PEM'}
                </button>
              </div>
            </div>

            <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 space-y-1">
              <div className="text-xs font-medium text-slate-500">
                Sidik Jari Kunci Publik (SHA-256 dari DER) · {report.algoLabel} · Salt {report.saltLen} byte
              </div>
              <div className="font-mono text-xs text-slate-900 break-all tabular-nums">
                {report.publicKeyFingerprint}
              </div>
            </div>

            {showPublicKeyPem && (
              <pre className="p-3.5 rounded-lg bg-slate-900 text-slate-100 font-mono text-[11px] overflow-x-auto leading-relaxed">
                {report.publicKeyPem}
              </pre>
            )}
          </section>

          {/* Inline PDF Preview (shows visual signature stamp directly!) */}
          {report.isPdfFormat && (
            <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Eye className="w-4 h-4 text-slate-500" />
                  <h3 className="text-sm font-semibold text-slate-900">
                    Pratinjau Dokumen PDF: {bundle.documentName}
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setShowPdfPreview((v) => !v)}
                  className="text-xs font-medium text-blue-700 hover:text-blue-800 cursor-pointer"
                >
                  {showPdfPreview ? 'Sembunyikan Pratinjau' : 'Tampilkan Pratinjau'}
                </button>
              </div>
              {showPdfPreview && pdfObjectUrl && (
                <iframe
                  title="Pratinjau CV"
                  src={pdfObjectUrl}
                  className="w-full h-[520px] rounded-lg border border-slate-200 bg-slate-100"
                />
              )}
            </section>
          )}

          {/* Collapsible Technical RFC 8017 Audit Steps for Critical Reviewers */}
          {verificationResult && (
            <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
              <button
                type="button"
                onClick={() => setShowTechnicalAudit((v) => !v)}
                className="w-full px-5 py-3.5 flex items-center justify-between text-left hover:bg-slate-50/70 transition-colors cursor-pointer"
              >
                <div>
                  <h3 className="text-sm font-semibold text-slate-900">
                    Detail Audit Kriptografi RFC 8017 (Untuk Pengujian Teknis / Dosen)
                  </h3>
                  <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
                    8 Tahap RSASSA-PSS-VERIFY · Waktu eksekusi: {verificationResult.durationMs.toFixed(2)} ms · Modulus {verificationResult.modulusBits} bit
                  </p>
                </div>
                {showTechnicalAudit ? (
                  <ChevronUp className="w-4 h-4 text-slate-500" />
                ) : (
                  <ChevronDown className="w-4 h-4 text-slate-500" />
                )}
              </button>

              {showTechnicalAudit && (
                <div className="border-t border-slate-100 divide-y divide-slate-100">
                  {verificationResult.steps.map((step) => (
                    <div
                      key={step.id}
                      className="px-5 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs"
                    >
                      <div className="flex items-center gap-2">
                        {step.passed ? (
                          <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                        ) : (
                          <XCircle className="w-4 h-4 text-red-600 shrink-0" />
                        )}
                        <span className="font-medium text-slate-900">{step.label}</span>
                      </div>
                      <span
                        className={`font-mono sm:text-right ${
                          step.passed ? 'text-slate-600' : 'text-red-700 font-semibold'
                        }`}
                      >
                        {step.detail}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}
        </div>
      )}
    </div>
  );
};
