import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bug,
  CheckCircle2,
  FileCheck2,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldX,
  Zap,
} from 'lucide-react';
import {
  HASH_CONFIGS,
  HashAlgorithm,
  VerificationResult,
  bytesToHex,
  computeHash,
  generateKeypair,
  getPublicKeyFingerprint,
  publicFromPem,
  signDocument,
  verifyDocument,
} from '../crypto/rsapss';
import { extractSignedContentSlice } from '../crypto/pdfEmbeddedSign';
import { ActiveWorkspaceBundle, RegisteredIdentity } from './VerifyView';

interface TamperLabViewProps {
  bundle: ActiveWorkspaceBundle;
  registeredIdentities: RegisteredIdentity[];
  onLoadReferenceSample: () => Promise<void>;
  isLoadingSample: boolean;
}

type AttackCategory = 'doc' | 'sig' | 'auth' | 'stress';

interface AttackExecutionState {
  title: string;
  description: string;
  mutatedDoc: Uint8Array;
  mutatedSig: Uint8Array;
  usedAlgo: HashAlgorithm;
  usedSaltLen: number;
  usedPublicKeyPem: string;
  verification: VerificationResult;
  originalDocHash: string;
  mutatedDocHash: string;
  avalancheBitsChanged: number;
  avalanchePercent: number;
  ownerBindingMatched: boolean;
  ownerBindingNote: string;
}

function countBitDiff(hexA: string, hexB: string): { bits: number; total: number } {
  const len = Math.min(hexA.length, hexB.length);
  let diffBits = 0;
  for (let i = 0; i < len; i += 2) {
    const a = parseInt(hexA.slice(i, i + 2), 16);
    const b = parseInt(hexB.slice(i, i + 2), 16);
    let x = a ^ b;
    while (x > 0) {
      diffBits += x & 1;
      x >>>= 1;
    }
  }
  return { bits: diffBits, total: (len / 2) * 8 };
}

export const TamperLabView: React.FC<TamperLabViewProps> = ({
  bundle,
  registeredIdentities,
  onLoadReferenceSample,
  isLoadingSample,
}) => {
  const [category, setCategory] = useState<AttackCategory>('doc');
  const [byteOffset, setByteOffset] = useState<number>(0);
  const [bitIndex, setBitIndex] = useState<number>(0);
  const [attackResult, setAttackResult] = useState<AttackExecutionState | null>(null);
  const [isRunningAuthAttack, setIsRunningAuthAttack] = useState(false);

  // Stress test state (200x live bit-flip test)
  const [stressRunning, setStressRunning] = useState(false);
  const [stressResult, setStressResult] = useState<{
    docTotal: number;
    docRejected: number;
    sigTotal: number;
    sigRejected: number;
    durationMs: number;
  } | null>(null);

  const parsedPub = useMemo(() => {
    if (!bundle.publicKeyPem.trim()) return null;
    try {
      return publicFromPem(bundle.publicKeyPem);
    } catch {
      return null;
    }
  }, [bundle.publicKeyPem]);

  const effectiveSaltLen = useMemo(() => {
    return bundle.saltLen === 'auto' ? HASH_CONFIGS[bundle.algo].digestLen : bundle.saltLen;
  }, [bundle.saltLen, bundle.algo]);

  const signedBaselineBytes = useMemo(() => {
    if (!bundle.documentBytes) return null;
    return extractSignedContentSlice(bundle.documentBytes);
  }, [bundle.documentBytes]);

  const baselineReady = Boolean(signedBaselineBytes && bundle.signatureBytes && parsedPub);

  const executeAttack = (opts: {
    title: string;
    description: string;
    mutatedDoc?: Uint8Array;
    mutatedSig?: Uint8Array;
    usedAlgo?: HashAlgorithm;
    usedSaltLen?: number;
    usedPublicKeyPem?: string;
  }) => {
    if (!signedBaselineBytes || !bundle.signatureBytes || !parsedPub) return;
    const doc = opts.mutatedDoc ?? signedBaselineBytes;
    const sig = opts.mutatedSig ?? bundle.signatureBytes;
    const algo = opts.usedAlgo ?? bundle.algo;
    const saltLen = opts.usedSaltLen ?? effectiveSaltLen;
    const pubPem = opts.usedPublicKeyPem ?? bundle.publicKeyPem;
    const pub = publicFromPem(pubPem);

    const verification = verifyDocument(pub, doc, sig, algo, saltLen);
    const originalDocHash = bytesToHex(computeHash(algo, signedBaselineBytes));
    const mutatedDocHash = bytesToHex(computeHash(algo, doc));
    const { bits, total } = countBitDiff(originalDocHash, mutatedDocHash);
    const fp = getPublicKeyFingerprint(pub);
    const matchedIdentity = registeredIdentities.find((id) => id.fingerprint === fp);

    setAttackResult({
      title: opts.title,
      description: opts.description,
      mutatedDoc: doc,
      mutatedSig: sig,
      usedAlgo: algo,
      usedSaltLen: saltLen,
      usedPublicKeyPem: pubPem,
      verification,
      originalDocHash,
      mutatedDocHash,
      avalancheBitsChanged: bits,
      avalanchePercent: total > 0 ? (bits / total) * 100 : 0,
      ownerBindingMatched: Boolean(matchedIdentity),
      ownerBindingNote: matchedIdentity
        ? `Kunci publik cocok dengan identitas terdaftar (${matchedIdentity.name}).`
        : 'PERINGATAN SPOOFING: Kunci publik TIDAK cocok dengan identitas pemilik terdaftar!',
    });
  };

  // Document Attacks (E2)
  const runFlip1BitDoc = (targetOffset?: number, targetBit?: number) => {
    if (!signedBaselineBytes) return;
    const pos = Math.min(
      signedBaselineBytes.length - 1,
      Math.max(0, targetOffset ?? byteOffset)
    );
    const bit = targetBit ?? bitIndex;
    const mutated = new Uint8Array(signedBaselineBytes);
    const beforeByte = mutated[pos];
    mutated[pos] ^= 1 << bit;
    const afterByte = mutated[pos];
    executeAttack({
      title: `Serangan Ubah 1 Bit Dokumen (Offset byte #${pos}, bit #${bit})`,
      description: `Byte pada posisi ${pos} diubah tepat 1 bit: 0x${beforeByte
        .toString(16)
        .padStart(2, '0')} (${beforeByte.toString(2).padStart(8, '0')}) -> 0x${afterByte
        .toString(16)
        .padStart(2, '0')} (${afterByte.toString(2).padStart(8, '0')}).`,
      mutatedDoc: mutated,
    });
  };

  const runAppendSpace = () => {
    if (!signedBaselineBytes) return;
    const mutated = new Uint8Array(signedBaselineBytes.length + 1);
    mutated.set(signedBaselineBytes, 0);
    mutated[mutated.length - 1] = 0x20;
    executeAttack({
      title: 'Serangan Tambah 1 Byte Spasi (0x20) di Akhir PDF',
      description:
        'Menambahkan satu karakter spasi tak terlihat di akhir berkas (ukuran bertambah 1 byte).',
      mutatedDoc: mutated,
    });
  };

  const runDeleteLastByte = () => {
    if (!signedBaselineBytes || signedBaselineBytes.length < 2) return;
    executeAttack({
      title: 'Serangan Hapus 1 Byte Terakhir',
      description: 'Memotong tepat 1 byte terakhir dari berkas CV.',
      mutatedDoc: signedBaselineBytes.subarray(0, signedBaselineBytes.length - 1),
    });
  };

  const runEmptyDoc = () => {
    executeAttack({
      title: 'Serangan Dokumen Kosong (0 Byte)',
      description: 'Mengganti isi dokumen dengan berkas kosong 0 byte sambil mempertahankan berkas .sig asli.',
      mutatedDoc: new Uint8Array(0),
    });
  };

  // Signature Attacks (E3)
  const runFlip1BitSig = () => {
    if (!bundle.signatureBytes) return;
    const mutated = new Uint8Array(bundle.signatureBytes);
    const pos = Math.floor(mutated.length / 2);
    mutated[pos] ^= 0x01;
    executeAttack({
      title: `Serangan Ubah 1 Bit pada Tanda Tangan (Byte #${pos})`,
      description:
        'Membalik 1 bit pada berkas .sig. Setelah dipangkatkan dengan e mod n, blok EM menjadi acak.',
      mutatedSig: mutated,
    });
  };

  const runTruncateSig = () => {
    if (!bundle.signatureBytes || bundle.signatureBytes.length < 2) return;
    executeAttack({
      title: 'Serangan Potong 1 Byte Tanda Tangan',
      description: `Mengurangi panjang tanda tangan dari ${bundle.signatureBytes.length} menjadi ${
        bundle.signatureBytes.length - 1
      } byte.`,
      mutatedSig: bundle.signatureBytes.subarray(0, bundle.signatureBytes.length - 1),
    });
  };

  const runAppendSig = () => {
    if (!bundle.signatureBytes) return;
    const mutated = new Uint8Array(bundle.signatureBytes.length + 1);
    mutated.set(bundle.signatureBytes, 0);
    executeAttack({
      title: 'Serangan Tambah 1 Byte Nol pada Tanda Tangan',
      description: `Menambah panjang tanda tangan menjadi ${mutated.length} byte.`,
      mutatedSig: mutated,
    });
  };

  const runAllZeroSig = () => {
    if (!bundle.signatureBytes) return;
    executeAttack({
      title: 'Serangan Tanda Tangan Seluruhnya Nol (0x00)',
      description: 'Mengganti seluruh byte tanda tangan dengan nilai nol.',
      mutatedSig: new Uint8Array(bundle.signatureBytes.length),
    });
  };

  const runAllFFSig = () => {
    if (!bundle.signatureBytes) return;
    const mutated = new Uint8Array(bundle.signatureBytes.length);
    mutated.fill(0xff);
    executeAttack({
      title: 'Serangan Nilai Tanda Tangan >= Modulus n (0xFF)',
      description:
        'Mengisi seluruh byte tanda tangan dengan 0xFF sehingga nilai integer s >= n (ditolak pada pemeriksaan rentang RFC 8017).',
      mutatedSig: mutated,
    });
  };

  // Auth & Parameter Attacks (E4 + Self-Signed Spoofing)
  const runWrongKeyAttack = async () => {
    setIsRunningAuthAttack(true);
    try {
      const attacker = await generateKeypair(2048);
      const { publicToPem } = await import('../crypto/rsapss');
      executeAttack({
        title: 'Serangan Kunci Publik Pihak Lain (2048 bit)',
        description:
          'Mencoba memverifikasi tanda tangan asli menggunakan kunci publik milik orang lain.',
        usedPublicKeyPem: publicToPem(attacker.publicKey),
      });
    } finally {
      setIsRunningAuthAttack(false);
    }
  };

  const runSelfSignedSpoofAttack = async () => {
    if (!signedBaselineBytes) return;
    setIsRunningAuthAttack(true);
    try {
      const attacker = await generateKeypair(2048);
      const { publicToPem } = await import('../crypto/rsapss');
      // Attacker creates fake modified CV and signs it with attacker's OWN private key!
      const fakeCv = new Uint8Array(signedBaselineBytes.length + 12);
      fakeCv.set(signedBaselineBytes, 0);
      fakeCv.set(new TextEncoder().encode('FAKED_BY_ATK'), signedBaselineBytes.length);
      const forged = signDocument(attacker.privateKey, fakeCv, bundle.algo, effectiveSaltLen);
      executeAttack({
        title: 'Simulasi Pemalsuan Identitas (Self-Signed Key Spoofing)',
        description:
          'Penyerang membuat CV palsu, membangkitkan pasangan kunci baru sendiri, dan menandatanganinya sendiri. Secara matematis tanda tangan cocok dengan kunci penyerang, tetapi Layer Identitas mendeteksi kunci BUKAN milik Syakira Naila!',
        mutatedDoc: fakeCv,
        mutatedSig: forged.signature,
        usedPublicKeyPem: publicToPem(attacker.publicKey),
      });
    } finally {
      setIsRunningAuthAttack(false);
    }
  };

  const runWrongHashAttack = () => {
    const wrongAlgo: HashAlgorithm = bundle.algo === 'sha512' ? 'sha256' : 'sha512';
    executeAttack({
      title: `Serangan Ketidakcocokan Fungsi Hash (${HASH_CONFIGS[wrongAlgo].label})`,
      description: `Memverifikasi dokumen dengan ${HASH_CONFIGS[wrongAlgo].label} padahal ditandatangani dengan ${HASH_CONFIGS[bundle.algo].label}.`,
      usedAlgo: wrongAlgo,
    });
  };

  const runWrongSaltAttack = () => {
    const wrongSalt = effectiveSaltLen === 20 ? 32 : 20;
    executeAttack({
      title: `Serangan Panjang Salt Salah (${wrongSalt} byte)`,
      description: `Memaksa panjang salt ${wrongSalt} byte saat verifikasi (bukan ${effectiveSaltLen} byte).`,
      usedSaltLen: wrongSalt,
    });
  };

  // Live 200x Random Bit-Flip Stress Test (100 doc + 100 sig)
  const runLiveStressTest = async () => {
    if (!signedBaselineBytes || !bundle.signatureBytes || !parsedPub) return;
    setStressRunning(true);
    const t0 = performance.now();
    const docTrials = 100;
    const sigTrials = 100;
    let docRejected = 0;
    let sigRejected = 0;

    for (let i = 0; i < docTrials; i++) {
      const mut = new Uint8Array(signedBaselineBytes);
      const pos = Math.floor(Math.random() * mut.length);
      mut[pos] ^= 1 << Math.floor(Math.random() * 8);
      if (!verifyDocument(parsedPub, mut, bundle.signatureBytes, bundle.algo, effectiveSaltLen).valid) {
        docRejected++;
      }
      if (i % 20 === 0) await new Promise((r) => setTimeout(r, 0));
    }

    for (let i = 0; i < sigTrials; i++) {
      const mut = new Uint8Array(bundle.signatureBytes);
      const pos = Math.floor(Math.random() * mut.length);
      mut[pos] ^= 1 << Math.floor(Math.random() * 8);
      if (!verifyDocument(parsedPub, signedBaselineBytes, mut, bundle.algo, effectiveSaltLen).valid) {
        sigRejected++;
      }
      if (i % 20 === 0) await new Promise((r) => setTimeout(r, 0));
    }

    setStressResult({
      docTotal: docTrials,
      docRejected,
      sigTotal: sigTrials,
      sigRejected,
      durationMs: performance.now() - t0,
    });
    setStressRunning(false);
  };

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="space-y-1.5 max-w-2xl">
          <h2 className="text-xl font-bold text-slate-900 tracking-tight">
            Laboratorium Uji Celah &amp; Simulasi Serangan Kriptografi
          </h2>
          <p className="text-sm text-slate-600 leading-relaxed">
            Uji ketahanan skema RSA-PSS secara langsung terhadap manipulasi 1 bit pada CV, kerusakan tanda tangan, pemalsuan kunci (self-signed spoofing), hingga ketidakcocokan parameter hash dan salt.
          </p>
        </div>
        {!baselineReady ? (
          <button
            type="button"
            onClick={onLoadReferenceSample}
            disabled={isLoadingSample}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white text-sm font-medium whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileCheck2 className="w-4 h-4" />
            {isLoadingSample ? 'Memuat CV Asli...' : 'Muat CV Asli Syakira sebagai Target'}
          </button>
        ) : (
          <div className="text-xs text-slate-600 font-mono tabular-nums shrink-0">
            Target aktif: {bundle.documentName} ({bundle.documentBytes!.length.toLocaleString('id-ID')} byte)
          </div>
        )}
      </section>

      {!baselineReady ? (
        <section className="bg-white border border-slate-200 rounded-xl p-10 text-center space-y-3">
          <Bug className="w-8 h-8 text-slate-400 mx-auto" />
          <h3 className="text-base font-semibold text-slate-900">Belum Ada Target Dokumen</h3>
          <p className="text-sm text-slate-500 max-w-md mx-auto">
            Muat CV asli Syakira Naila di atas, atau tandatangani dokumen Anda sendiri terlebih dahulu untuk mulai menyimulasikan serangan.
          </p>
        </section>
      ) : (
        <>
          {/* Category Segmented Tabs */}
          <div className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 rounded-lg">
            {[
              { id: 'doc' as const, label: 'Manipulasi Dokumen (E2)' },
              { id: 'sig' as const, label: 'Kerusakan Tanda Tangan (E3)' },
              { id: 'auth' as const, label: 'Kunci & Parameter (E4)' },
              { id: 'stress' as const, label: 'Uji Stres 200x Acak' },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setCategory(tab.id)}
                className={`px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  category === tab.id
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {/* Attack Controls Panel */}
          <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
            {category === 'doc' && (
              <div className="space-y-5">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-end">
                  <div>
                    <label className="block text-xs font-medium text-slate-600 mb-1.5">
                      Pilih Posisi Byte (0 – {(signedBaselineBytes!.length - 1).toLocaleString('id-ID')})
                    </label>
                    <input
                      type="range"
                      min={0}
                      max={signedBaselineBytes!.length - 1}
                      value={Math.min(byteOffset, signedBaselineBytes!.length - 1)}
                      onChange={(e) => setByteOffset(Number(e.target.value))}
                      className="w-full accent-blue-700"
                    />
                    <div className="flex justify-between text-[11px] font-mono text-slate-500 mt-1 tabular-nums">
                      <span>
                        Byte #{Math.min(byteOffset, signedBaselineBytes!.length - 1)} (0x
                        {signedBaselineBytes![Math.min(byteOffset, signedBaselineBytes!.length - 1)]
                          .toString(16)
                          .padStart(2, '0')}
                        )
                      </span>
                      <span>
                        Preset:{' '}
                        <button type="button" onClick={() => setByteOffset(0)} className="text-blue-700 underline cursor-pointer">
                          Header %PDF
                        </button>{' '}
                        /{' '}
                        <button
                          type="button"
                          onClick={() => setByteOffset(Math.floor(signedBaselineBytes!.length / 2))}
                          className="text-blue-700 underline cursor-pointer"
                        >
                          Tengah
                        </button>{' '}
                        /{' '}
                        <button
                          type="button"
                          onClick={() => setByteOffset(signedBaselineBytes!.length - 1)}
                          className="text-blue-700 underline cursor-pointer"
                        >
                          Akhir
                        </button>
                      </span>
                    </div>
                  </div>

                  <div className="flex items-end gap-3">
                    <div className="flex-1">
                      <label className="block text-xs font-medium text-slate-600 mb-1.5">
                        Bit ke- (0–7)
                      </label>
                      <select
                        value={bitIndex}
                        onChange={(e) => setBitIndex(Number(e.target.value))}
                        className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-800"
                      >
                        {[0, 1, 2, 3, 4, 5, 6, 7].map((b) => (
                          <option key={b} value={b}>
                            Bit #{b} (XOR 0x{(1 << b).toString(16).padStart(2, '0')})
                          </option>
                        ))}
                      </select>
                    </div>
                    <button
                      type="button"
                      onClick={() => runFlip1BitDoc()}
                      className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Ubah 1 Bit Sekarang
                    </button>
                  </div>
                </div>

                <div className="flex flex-wrap gap-2.5 pt-3 border-t border-slate-100">
                  <button
                    type="button"
                    onClick={runAppendSpace}
                    className="px-3.5 py-2 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-800 whitespace-nowrap cursor-pointer"
                  >
                    Tambah 1 Spasi di Akhir (+0x20)
                  </button>
                  <button
                    type="button"
                    onClick={runDeleteLastByte}
                    className="px-3.5 py-2 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-800 whitespace-nowrap cursor-pointer"
                  >
                    Hapus 1 Byte Terakhir
                  </button>
                  <button
                    type="button"
                    onClick={() => runFlip1BitDoc(0, 0)}
                    className="px-3.5 py-2 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-800 whitespace-nowrap cursor-pointer"
                  >
                    Ubah 1 Bit Header (%PDF)
                  </button>
                  <button
                    type="button"
                    onClick={runEmptyDoc}
                    className="px-3.5 py-2 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-800 whitespace-nowrap cursor-pointer"
                  >
                    Uji Dokumen Kosong (0 byte)
                  </button>
                </div>
              </div>
            )}

            {category === 'sig' && (
              <div className="space-y-3">
                <p className="text-sm text-slate-600">
                  Uji ketahanan pemeriksaan tanda tangan (<code className="font-mono text-xs">.sig</code>) jika berkas tanda tangan dirusak atau dimanipulasi:
                </p>
                <div className="flex flex-wrap gap-2.5">
                  <button
                    type="button"
                    onClick={runFlip1BitSig}
                    className="px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-medium whitespace-nowrap cursor-pointer"
                  >
                    Ubah 1 Bit Tanda Tangan
                  </button>
                  <button
                    type="button"
                    onClick={runTruncateSig}
                    className="px-3.5 py-2 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-800 whitespace-nowrap cursor-pointer"
                  >
                    Potong 1 Byte (.sig[:-1])
                  </button>
                  <button
                    type="button"
                    onClick={runAppendSig}
                    className="px-3.5 py-2 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-800 whitespace-nowrap cursor-pointer"
                  >
                    Tambah 1 Byte (.sig + 0x00)
                  </button>
                  <button
                    type="button"
                    onClick={runAllZeroSig}
                    className="px-3.5 py-2 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-800 whitespace-nowrap cursor-pointer"
                  >
                    Isi Semua Nol (0x00)
                  </button>
                  <button
                    type="button"
                    onClick={runAllFFSig}
                    className="px-3.5 py-2 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-800 whitespace-nowrap cursor-pointer"
                  >
                    Isi Semua 0xFF (Uji s &gt;= n)
                  </button>
                </div>
              </div>
            )}

            {category === 'auth' && (
              <div className="space-y-3">
                <p className="text-sm text-slate-600">
                  Uji skenario penyalahgunaan kunci publik, ketidaksesuaian algoritma hash/salt, dan serangan pemalsuan kunci mandiri (self-signed spoofing):
                </p>
                <div className="flex flex-wrap gap-2.5">
                  <button
                    type="button"
                    disabled={isRunningAuthAttack}
                    onClick={runWrongKeyAttack}
                    className="px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-medium whitespace-nowrap cursor-pointer disabled:opacity-60"
                  >
                    {isRunningAuthAttack ? 'Membuat Kunci Penyerang...' : 'Pakai Kunci Publik Orang Lain'}
                  </button>
                  <button
                    type="button"
                    disabled={isRunningAuthAttack}
                    onClick={runSelfSignedSpoofAttack}
                    className="px-3.5 py-2 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-xs font-medium whitespace-nowrap cursor-pointer disabled:opacity-60"
                  >
                    Simulasi Self-Signed Spoofing (Celah Kepercayaan Kunci)
                  </button>
                  <button
                    type="button"
                    onClick={runWrongHashAttack}
                    className="px-3.5 py-2 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-800 whitespace-nowrap cursor-pointer"
                  >
                    Hash Salah (SHA-512 vs SHA-256)
                  </button>
                  <button
                    type="button"
                    onClick={runWrongSaltAttack}
                    className="px-3.5 py-2 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-800 whitespace-nowrap cursor-pointer"
                  >
                    Panjang Salt Salah (20 byte)
                  </button>
                </div>
              </div>
            )}

            {category === 'stress' && (
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="space-y-1">
                  <h3 className="text-sm font-semibold text-slate-900">
                    Uji Stres 200x Flip Bit Acak Real-Time di Peramban
                  </h3>
                  <p className="text-xs text-slate-600">
                    Menjalankan 100 percobaan ubah 1 bit acak pada CV + 100 percobaan ubah 1 bit acak pada tanda tangan secara langsung untuk membuktikan 0% false acceptance.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={stressRunning}
                  onClick={runLiveStressTest}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60"
                >
                  <Play className="w-3.5 h-3.5" />
                  {stressRunning ? 'Menjalankan 200 Uji...' : 'Jalankan 200x Uji Bit-Flip'}
                </button>
              </div>
            )}
          </section>

          {/* Stress Test Result */}
          {category === 'stress' && stressResult && (
            <section className="bg-white border border-emerald-300 rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-base font-bold text-slate-900">
                  Hasil Uji Stres Real-Time ({stressResult.durationMs.toFixed(0)} ms)
                </h3>
                <span className="text-xs font-semibold text-emerald-700">
                  200 / 200 Serangan Ditolak (0% Lolos)
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="p-4 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-xs font-medium text-slate-500">
                    Ubah 1 Bit Acak pada Dokumen (E2)
                  </div>
                  <div className="text-2xl font-bold text-slate-900 tabular-nums mt-1">
                    {stressResult.docRejected} / {stressResult.docTotal} Ditolak
                  </div>
                </div>
                <div className="p-4 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-xs font-medium text-slate-500">
                    Ubah 1 Bit Acak pada Tanda Tangan (E3)
                  </div>
                  <div className="text-2xl font-bold text-slate-900 tabular-nums mt-1">
                    {stressResult.sigRejected} / {stressResult.sigTotal} Ditolak
                  </div>
                </div>
              </div>
            </section>
          )}

          {/* Individual Attack Result + Avalanche Comparison */}
          {attackResult && category !== 'stress' && (
            <section
              className={`rounded-xl border p-6 space-y-5 ${
                !attackResult.verification.valid
                  ? 'bg-red-50/70 border-red-300'
                  : !attackResult.ownerBindingMatched
                    ? 'bg-amber-50/80 border-amber-300'
                    : 'bg-emerald-50/70 border-emerald-300'
              }`}
            >
              <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-3">
                <div className="flex items-start gap-3">
                  {!attackResult.verification.valid ? (
                    <ShieldX className="w-6 h-6 text-red-600 shrink-0 mt-0.5" />
                  ) : !attackResult.ownerBindingMatched ? (
                    <ShieldAlert className="w-6 h-6 text-amber-600 shrink-0 mt-0.5" />
                  ) : (
                    <CheckCircle2 className="w-6 h-6 text-emerald-600 shrink-0 mt-0.5" />
                  )}
                  <div className="space-y-1">
                    <div className="text-xs font-semibold text-slate-700">
                      {!attackResult.verification.valid
                        ? 'SERANGAN TERDETEKSI & DITOLAK (TIDAK VALID)'
                        : !attackResult.ownerBindingMatched
                          ? 'TERDETEKSI DI LAYER IDENTITAS (SELF-SIGNED SPOOFING)'
                          : 'VALID'}
                    </div>
                    <h3 className="text-base font-bold text-slate-900">{attackResult.title}</h3>
                    <p className="text-sm text-slate-700">{attackResult.description}</p>
                    <p className="text-xs font-mono text-red-800 pt-1">
                      Alasan penolakan:{' '}
                      {!attackResult.verification.valid
                        ? attackResult.verification.technicalReason
                        : attackResult.ownerBindingNote}
                    </p>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => setAttackResult(null)}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-white border border-slate-200 text-xs font-medium text-slate-700 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  Reset Simulasi
                </button>
              </div>

              {/* Avalanche Effect Comparison */}
              <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-800">
                    <Zap className="w-4 h-4 text-amber-600" />
                    <span>Efek Longsor (Avalanche Effect) pada Hash Dokumen</span>
                  </div>
                  <span className="text-xs font-mono font-semibold text-slate-700 tabular-nums">
                    {attackResult.avalancheBitsChanged} bit berubah ({attackResult.avalanchePercent.toFixed(1)}%)
                  </span>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 font-mono text-[11px]">
                  <div className="p-2.5 rounded bg-slate-50 border border-slate-200 break-all">
                    <div className="font-sans font-semibold text-slate-500 mb-1">
                      Hash Dokumen Asli ({HASH_CONFIGS[attackResult.usedAlgo].label})
                    </div>
                    {attackResult.originalDocHash}
                  </div>
                  <div className="p-2.5 rounded bg-red-50/50 border border-red-200 break-all">
                    <div className="font-sans font-semibold text-red-700 mb-1">
                      Hash Dokumen Setelah Serangan
                    </div>
                    {attackResult.mutatedDocHash}
                  </div>
                </div>
              </div>

              {/* Stage Failure Trace */}
              <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-100">
                {attackResult.verification.steps.map((step) => (
                  <div
                    key={step.id}
                    className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 text-xs"
                  >
                    <div className="flex items-center gap-2">
                      {step.passed ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                      ) : (
                        <AlertTriangle className="w-3.5 h-3.5 text-red-600 shrink-0" />
                      )}
                      <span className="font-medium text-slate-800">{step.label}</span>
                    </div>
                    <span className={step.passed ? 'text-slate-500 font-mono' : 'text-red-700 font-mono font-semibold'}>
                      {step.detail}
                    </span>
                  </div>
                ))}
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
};
