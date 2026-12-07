import React, { useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Download,
  ExternalLink,
  FileCode2,
  FileText,
  Layers,
  Play,
} from 'lucide-react';
import {
  HASH_CONFIGS,
  HashAlgorithm,
  computeHash,
  publicFromPem,
  verifyDocument,
} from '../crypto/rsapss';
import { downloadOriginalCv } from '../crypto/downloadOriginalCv';
import { extractSignedContentSlice } from '../crypto/pdfEmbeddedSign';
import { EXPERIMENT_DATA, REFERENCE_OWNER } from '../data/referenceData';
import { ActiveWorkspaceBundle } from './VerifyView';

interface ForensicReportViewProps {
  bundle: ActiveWorkspaceBundle;
  onLoadReferenceSample: () => Promise<void>;
}

interface LiveBenchRow {
  algo: string;
  digestBytes: number;
  elapsedMs: number;
  throughputMBps: number;
}

export const ForensicReportView: React.FC<ForensicReportViewProps> = ({
  bundle,
  onLoadReferenceSample,
}) => {
  const [subTab, setSubTab] = useState<'anatomy' | 'experiments' | 'artifacts'>('anatomy');
  const [benchRunning, setBenchRunning] = useState(false);
  const [liveBenchRows, setLiveBenchRows] = useState<LiveBenchRow[] | null>(null);

  const verificationAnatomy = useMemo(() => {
    if (!bundle.documentBytes || !bundle.signatureBytes || !bundle.publicKeyPem.trim()) {
      return null;
    }
    try {
      const pub = publicFromPem(bundle.publicKeyPem);
      const saltLen =
        bundle.saltLen === 'auto' ? HASH_CONFIGS[bundle.algo].digestLen : bundle.saltLen;
      const contentSlice = extractSignedContentSlice(bundle.documentBytes);
      return verifyDocument(pub, contentSlice, bundle.signatureBytes, bundle.algo, saltLen);
    } catch {
      return null;
    }
  }, [bundle]);

  const runLiveBrowserHashBenchmark = async () => {
    setBenchRunning(true);
    await new Promise((r) => setTimeout(r, 20));
    const sampleSize = 2 * 1024 * 1024; // 2 MB
    const testBuf = new Uint8Array(sampleSize);
    for (let i = 0; i < testBuf.length; i += 65536) {
      crypto.getRandomValues(testBuf.subarray(i, Math.min(i + 65536, testBuf.length)));
    }

    const results: LiveBenchRow[] = [];
    for (const cfg of Object.values(HASH_CONFIGS)) {
      const t0 = performance.now();
      computeHash(cfg.id as HashAlgorithm, testBuf);
      const dt = Math.max(0.05, performance.now() - t0);
      results.push({
        algo: cfg.label,
        digestBytes: cfg.digestLen,
        elapsedMs: dt,
        throughputMBps: (2 / (dt / 1000)),
      });
      await new Promise((r) => setTimeout(r, 0));
    }
    setLiveBenchRows(results);
    setBenchRunning(false);
  };

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="space-y-1.5 max-w-2xl">
          <h2 className="text-xl font-bold text-slate-900 tracking-tight">
            Inspektor Struktur RFC 8017 &amp; Laporan Eksperimen
          </h2>
          <p className="text-sm text-slate-600 leading-relaxed">
            Bedah anatomi blok <code className="font-mono text-xs text-slate-800">EM = maskedDB || H || 0xBC</code> dari tanda tangan aktif, uji kecepatan hash langsung di CPU peramban, dan tinjau seluruh data eksperimen E1–E10.
          </p>
        </div>

        <div className="inline-flex items-center p-1 bg-slate-100 rounded-lg shrink-0">
          {[
            { id: 'anatomy' as const, label: 'Anatomi EMSA-PSS' },
            { id: 'experiments' as const, label: 'Data Eksperimen E1–E10' },
            { id: 'artifacts' as const, label: 'Berkas & Laporan Asli' },
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setSubTab(t.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                subTab === t.id
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </section>

      {subTab === 'anatomy' && (
        <div className="space-y-5">
          {!verificationAnatomy?.anatomy ? (
            <section className="bg-white border border-slate-200 rounded-xl p-10 text-center space-y-3">
              <Layers className="w-8 h-8 text-slate-400 mx-auto" />
              <h3 className="text-base font-semibold text-slate-900">
                Belum Ada Blok EMSA-PSS yang Terdekripsi
              </h3>
              <p className="text-sm text-slate-500 max-w-md mx-auto">
                Muat dokumen dan tanda tangan terlebih dahulu untuk membedah struktur <code className="font-mono text-xs">maskedDB</code>, <code className="font-mono text-xs">H</code>, <code className="font-mono text-xs">salt</code>, dan <code className="font-mono text-xs">0xBC</code>.
              </p>
              <button
                type="button"
                onClick={onLoadReferenceSample}
                className="px-4 py-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium cursor-pointer"
              >
                Muat CV Asli Syakira
              </button>
            </section>
          ) : (
            <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <div>
                  <h3 className="text-base font-bold text-slate-900">
                    Anatomi Blok EM ({verificationAnatomy.anatomy.emLen} byte · emBits ={' '}
                    {verificationAnatomy.modulusBits - 1})
                  </h3>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Hasil pemulihan primitif publik RSAVP1 (m = s^e mod n) sebelum dibandingkan dengan hash CV.
                  </p>
                </div>
                <span
                  className={`text-xs font-semibold ${
                    verificationAnatomy.valid ? 'text-emerald-700' : 'text-red-700'
                  }`}
                >
                  {verificationAnatomy.valid ? 'H === H\' (Cocok)' : 'H != H\' (Tidak Cocok)'}
                </span>
              </div>

              {/* Proportional Visual Block Map */}
              <div className="space-y-2">
                <div className="flex h-9 rounded-lg overflow-hidden border border-slate-300 font-mono text-[11px] font-semibold">
                  <div
                    style={{ width: '85%' }}
                    className="bg-slate-800 text-white flex items-center justify-center px-2 truncate"
                    title="maskedDB"
                  >
                    maskedDB ({verificationAnatomy.anatomy.emLen - verificationAnatomy.anatomy.hLen - 1} byte)
                  </div>
                  <div
                    style={{ width: '12%' }}
                    className="bg-blue-700 text-white flex items-center justify-center px-1 truncate"
                    title="H"
                  >
                    H ({verificationAnatomy.anatomy.hLen}B)
                  </div>
                  <div
                    style={{ width: '3%', minWidth: '42px' }}
                    className="bg-emerald-700 text-white flex items-center justify-center"
                    title="Trailer 0xBC"
                  >
                    0xBC
                  </div>
                </div>
                <p className="text-xs text-slate-500">
                  Karena emBits = {verificationAnatomy.modulusBits - 1}, bit paling kiri byte pertama <code className="font-mono">maskedDB</code> wajib 0 (nilai byte pertama &lt; 0x80). Nilai aktual: <code className="font-mono font-semibold text-slate-800">0x{verificationAnatomy.anatomy.maskedDBHex.slice(0, 2)}</code>.
                </p>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 font-mono text-[11px]">
                <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 space-y-1.5 break-all">
                  <div className="font-sans text-xs font-semibold text-slate-700">
                    Salt Acak yang Dipulihkan ({verificationAnatomy.anatomy.saltLen} byte)
                  </div>
                  <div className="text-slate-700">
                    {verificationAnatomy.anatomy.recoveredSaltHex || '(salt 0 byte - deterministik)'}
                  </div>
                </div>
                <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 space-y-1.5 break-all">
                  <div className="font-sans text-xs font-semibold text-slate-700">
                    16 Byte Pertama maskedDB
                  </div>
                  <div className="text-slate-700">
                    {verificationAnatomy.anatomy.maskedDBHex.slice(0, 32)}...
                  </div>
                </div>
                <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 space-y-1.5 break-all">
                  <div className="font-sans text-xs font-semibold text-slate-700">
                    H di dalam Tanda Tangan (EM)
                  </div>
                  <div className="text-slate-800">{verificationAnatomy.anatomy.recoveredH}</div>
                </div>
                <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 space-y-1.5 break-all">
                  <div className="font-sans text-xs font-semibold text-slate-700">
                    H&#39; Hasil Hitung Ulang Hash(0x00*8 || mHash || salt)
                  </div>
                  <div
                    className={
                      verificationAnatomy.valid ? 'text-emerald-800 font-semibold' : 'text-red-700 font-semibold'
                    }
                  >
                    {verificationAnatomy.anatomy.recomputedH}
                  </div>
                </div>
              </div>
            </section>
          )}
        </div>
      )}

      {subTab === 'experiments' && (
        <div className="space-y-6">
          {/* Live Browser Hash Benchmark */}
          <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="text-base font-bold text-slate-900">
                  Benchmark Kecepatan Hash Langsung di Perangkat Anda
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Mengukur kecepatan nyata SHA-2 dan SHA-3 pada buffer acak 2 MB menggunakan mesin kriptografi peramban saat ini.
                </p>
              </div>
              <button
                type="button"
                disabled={benchRunning}
                onClick={runLiveBrowserHashBenchmark}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60"
              >
                <Play className="w-3.5 h-3.5" />
                {benchRunning ? 'Mengukur...' : 'Jalankan Benchmark Live'}
              </button>
            </div>

            {liveBenchRows && (
              <div className="overflow-x-auto border border-slate-200 rounded-lg">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50 text-slate-600 border-b border-slate-200">
                    <tr>
                      <th className="px-4 py-2.5 font-semibold">Algoritma</th>
                      <th className="px-4 py-2.5 font-semibold text-right">Digest</th>
                      <th className="px-4 py-2.5 font-semibold text-right">Waktu 2 MB (ms)</th>
                      <th className="px-4 py-2.5 font-semibold text-right">Kecepatan (MB/detik)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 tabular-nums font-mono">
                    {liveBenchRows.map((row) => (
                      <tr key={row.algo} className="hover:bg-slate-50/70">
                        <td className="px-4 py-2.5 font-sans font-medium text-slate-900">{row.algo}</td>
                        <td className="px-4 py-2.5 text-right text-slate-600">{row.digestBytes} byte</td>
                        <td className="px-4 py-2.5 text-right text-slate-700">{row.elapsedMs.toFixed(2)} ms</td>
                        <td className="px-4 py-2.5 text-right font-semibold text-blue-700">
                          {row.throughputMBps.toFixed(1)} MB/s
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* E7 Key Size Table */}
          <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
            <div>
              <h3 className="text-base font-bold text-slate-900">
                Eksperimen E7 — Pengaruh Ukuran Kunci (1024 – 4096 bit)
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Verifikasi jauh lebih cepat daripada penandatanganan (rasio 22,9x pada RSA-2048) karena eksponen publik e = 65537 hanya 17 bit.
              </p>
            </div>
            <div className="overflow-x-auto border border-slate-200 rounded-lg">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-slate-600 border-b border-slate-200">
                  <tr>
                    <th className="px-4 py-2.5 font-semibold">Ukuran Kunci</th>
                    <th className="px-4 py-2.5 font-semibold text-right">Keygen Rata-rata</th>
                    <th className="px-4 py-2.5 font-semibold text-right">Sign (ms)</th>
                    <th className="px-4 py-2.5 font-semibold text-right">Verify (ms)</th>
                    <th className="px-4 py-2.5 font-semibold text-right">Rasio Sign:Verify</th>
                    <th className="px-4 py-2.5 font-semibold text-right">Ukuran .sig</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 tabular-nums font-mono">
                  {EXPERIMENT_DATA.e7KeySize.map((r) => (
                    <tr key={r.bit} className="hover:bg-slate-50/70">
                      <td className="px-4 py-2.5 font-sans font-semibold text-slate-900">
                        {r.bit} bit {r.bit === 2048 ? '(Utama)' : ''}
                      </td>
                      <td className="px-4 py-2.5 text-right text-slate-600">
                        {(r.keygenMsAvg / 1000).toFixed(3)} dtk
                      </td>
                      <td className="px-4 py-2.5 text-right text-slate-800">{r.signMs.toFixed(2)}</td>
                      <td className="px-4 py-2.5 text-right text-emerald-700 font-semibold">
                        {r.verifyMs.toFixed(2)}
                      </td>
                      <td className="px-4 py-2.5 text-right text-slate-700">{r.signVerifyRatio}x</td>
                      <td className="px-4 py-2.5 text-right text-slate-600">{r.sigBytes} byte</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* E8 & E10 Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-3">
              <h3 className="text-sm font-bold text-slate-900">
                Eksperimen E8 — SHA-2 vs SHA-3 (RSA 2048 bit)
              </h3>
              <div className="overflow-x-auto border border-slate-200 rounded-lg">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50 text-slate-600 border-b border-slate-200">
                    <tr>
                      <th className="px-3 py-2 font-semibold">Hash</th>
                      <th className="px-3 py-2 font-semibold text-right">Sign (ms)</th>
                      <th className="px-3 py-2 font-semibold text-right">Verify (ms)</th>
                      <th className="px-3 py-2 font-semibold text-right">Throughput</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 tabular-nums font-mono">
                    {EXPERIMENT_DATA.e8HashSpeed.map((r) => (
                      <tr key={r.hash}>
                        <td className="px-3 py-2 font-sans font-medium text-slate-900">{r.hash}</td>
                        <td className="px-3 py-2 text-right">{r.signMs.toFixed(2)}</td>
                        <td className="px-3 py-2 text-right">{r.verifyMs.toFixed(2)}</td>
                        <td className="px-3 py-2 text-right text-blue-700 font-semibold">
                          {r.throughputMBps.toFixed(0)} MB/s
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-3">
              <h3 className="text-sm font-bold text-slate-900">
                Eksperimen E10 — Skema Hash-Then-Sign (Ukuran Dokumen)
              </h3>
              <div className="overflow-x-auto border border-slate-200 rounded-lg">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50 text-slate-600 border-b border-slate-200">
                    <tr>
                      <th className="px-3 py-2 font-semibold">Dokumen</th>
                      <th className="px-3 py-2 font-semibold text-right">Hash (ms)</th>
                      <th className="px-3 py-2 font-semibold text-right">RSA (ms)</th>
                      <th className="px-3 py-2 font-semibold text-right">Total (ms)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 tabular-nums font-mono">
                    {EXPERIMENT_DATA.e10DocSize.map((r) => (
                      <tr key={r.label}>
                        <td className="px-3 py-2 font-sans font-medium text-slate-900">{r.label}</td>
                        <td className="px-3 py-2 text-right">{r.hashMs.toFixed(2)}</td>
                        <td className="px-3 py-2 text-right text-emerald-700 font-semibold">
                          {r.rsaMs.toFixed(2)}
                        </td>
                        <td className="px-3 py-2 text-right">{r.totalSignMs.toFixed(2)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </div>

          {/* Original Benchmark Plots */}
          <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
            <h3 className="text-base font-bold text-slate-900">
              Grafik Hasil Pengujian Empiris (eksperimen.py)
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              {EXPERIMENT_DATA.charts.map((chart, idx) => {
                const embeddedCharts = (
                  window as unknown as { __VERISIGN_EMBEDDED__?: { charts?: string[] } }
                ).__VERISIGN_EMBEDDED__?.charts;
                const imgSrc = embeddedCharts?.[idx] || chart.src;
                return (
                  <figure key={chart.src} className="border border-slate-200 rounded-lg p-3 bg-white space-y-2">
                    <img
                      src={imgSrc}
                      alt={chart.title}
                      referrerPolicy="no-referrer"
                      className="w-full h-auto rounded object-contain bg-white"
                    />
                    <figcaption className="text-xs font-medium text-slate-600 text-center">
                      {chart.title}
                    </figcaption>
                  </figure>
                );
              })}
            </div>
          </section>
        </div>
      )}

      {subTab === 'artifacts' && (
        <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-blue-700" />
            <h3 className="text-base font-bold text-slate-900">
              Dokumen &amp; Kode Sumber Rujukan Asli
            </h3>
          </div>
          <p className="text-sm text-slate-600">
            Seluruh berkas penelitian berikut menjadi dasar matematis implementasi aplikasi web ini dan dapat dibuka langsung untuk keperluan audit akademik.
          </p>

          <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg">
            {[
              {
                name: 'CV_SYAKIRA_NAILA.pdf (193.678 byte)',
                desc: 'Dokumen CV asli sebelum dan sesudah penandatanganan (SHA-256: f498a4ae...)',
                href: REFERENCE_OWNER.documentPath,
                icon: FileText,
              },
              {
                name: 'Lembar_Pengesahan_TTD_Digital.pdf',
                desc: 'Lembar bukti penandatanganan resmi berisi sidik jari kunci, tanda tangan Base64, dan PEM.',
                href: REFERENCE_OWNER.certificatePath,
                icon: CheckCircle2,
              },
              {
                name: 'Laporan Tugas Keamanan Informasi (PDF 15 Halaman)',
                desc: 'Laporan lengkap landasan teori RFC 8017, keputusan desain anti-fault, dan analisis E1–E10.',
                href: REFERENCE_OWNER.reportPath,
                icon: FileText,
              },
              {
                name: 'rsapss.py (Implementasi Python RFC 8017 dari Nol)',
                desc: 'Kode sumber Python CLI referensi (keygen, sign, verify).',
                href: '/assets/aistudio/rsapss_f3809083.py',
                icon: FileCode2,
              },
              {
                name: 'test_rsapss.py (12 Unit Test & Interop OpenSSL)',
                desc: 'Pengujian otomatis silang dengan cryptography & OpenSSL 3.0.13.',
                href: '/assets/aistudio/test_rsapss_7baed36c.py',
                icon: FileCode2,
              },
            ].map((item) => {
              const Icon = item.icon;
              const resolvedHref =
                typeof window !== 'undefined' && window.location.protocol === 'file:'
                  ? `./public${item.href}`
                  : item.href;
              return (
                <div
                  key={item.name}
                  className="px-4 py-3.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
                >
                  <div className="flex items-start gap-3">
                    <Icon className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
                    <div>
                      <div className="text-sm font-medium text-slate-900">{item.name}</div>
                      <div className="text-xs text-slate-500">{item.desc}</div>
                    </div>
                  </div>
                  {item.href === REFERENCE_OWNER.documentPath ? (
                    <button
                      type="button"
                      onClick={() => {
                        downloadOriginalCv().catch(() => undefined);
                      }}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-xs font-medium text-white whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Unduh CV Asli (.pdf)
                    </button>
                  ) : (
                    <a
                      href={resolvedHref}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-700 whitespace-nowrap shrink-0"
                    >
                      Buka Berkas
                      <ExternalLink className="w-3.5 h-3.5" />
                    </a>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
};
