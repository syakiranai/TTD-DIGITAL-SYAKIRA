import { useState } from 'react';
import {
  BarChart3,
  Bug,
  Download,
  FileCheck2,
  FileSignature,
  Menu,
  ShieldCheck,
  X,
} from 'lucide-react';
import { base64ToBytes } from './crypto/rsapss';
import { downloadOriginalCv } from './crypto/downloadOriginalCv';
import { REFERENCE_OWNER } from './data/referenceData';
import {
  ActiveWorkspaceBundle,
  RegisteredIdentity,
  VerifyView,
} from './components/VerifyView';
import { SignView } from './components/SignView';
import { TamperLabView } from './components/TamperLabView';
import { ForensicReportView } from './components/ForensicReportView';

type ActiveTab = 'verify' | 'sign' | 'tamper' | 'forensics';

const NAV_ITEMS: { id: ActiveTab; label: string; icon: typeof ShieldCheck }[] = [
  { id: 'verify', label: 'Verifikasi CV', icon: ShieldCheck },
  { id: 'sign', label: 'Tandatangani CV', icon: FileSignature },
  { id: 'tamper', label: 'Lab Uji Celah', icon: Bug },
  { id: 'forensics', label: 'Inspektor & Data', icon: BarChart3 },
];

const TAB_TITLES: Record<ActiveTab, string> = {
  verify: 'Verifikasi Keaslian Dokumen',
  sign: 'Penanda Tangan Digital CV',
  tamper: 'Laboratorium Uji Celah & Serangan',
  forensics: 'Inspektor EMSA-PSS & Eksperimen',
};

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('verify');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [isLoadingSample, setIsLoadingSample] = useState(false);
  const [sampleError, setSampleError] = useState<string | null>(null);

  const [registeredIdentities, setRegisteredIdentities] = useState<RegisteredIdentity[]>([
    {
      name: REFERENCE_OWNER.fullName,
      subtitle: `${REFERENCE_OWNER.program} · NIM ${REFERENCE_OWNER.nim} · Kunci Resmi Lembar Pengesahan`,
      fingerprint: REFERENCE_OWNER.publicKeyFingerprint,
      publicKeyPem: REFERENCE_OWNER.publicKeyPem,
    },
  ]);

  const [bundle, setBundle] = useState<ActiveWorkspaceBundle>({
    documentName: '',
    documentBytes: null,
    signatureBytes: null,
    signatureBase64: '',
    publicKeyPem: '',
    algo: 'sha256',
    saltLen: 'auto',
    signerClaimName: '',
  });

  const handleUpdateBundle = (patch: Partial<ActiveWorkspaceBundle>) => {
    setBundle((prev) => ({ ...prev, ...patch }));
  };

  const handleLoadReferenceSample = async () => {
    setIsLoadingSample(true);
    setSampleError(null);
    try {
      const embedded = (window as unknown as { __VERISIGN_EMBEDDED__?: { cvBase64?: string } })
        .__VERISIGN_EMBEDDED__;
      let docBytes: Uint8Array;
      if (embedded?.cvBase64) {
        docBytes = base64ToBytes(embedded.cvBase64);
      } else {
        const response = await fetch(REFERENCE_OWNER.documentPath);
        if (!response.ok) {
          throw new Error('Gagal mengunduh berkas CV referensi.');
        }
        const buffer = await response.arrayBuffer();
        docBytes = new Uint8Array(buffer);
      }
      const sigBytes = base64ToBytes(REFERENCE_OWNER.signatureBase64);
      setBundle({
        documentName: REFERENCE_OWNER.documentName,
        documentBytes: docBytes,
        signatureBytes: sigBytes,
        signatureBase64: REFERENCE_OWNER.signatureBase64,
        publicKeyPem: REFERENCE_OWNER.publicKeyPem,
        algo: 'sha256',
        saltLen: 32,
        signerClaimName: REFERENCE_OWNER.fullName,
      });
    } catch (err) {
      setSampleError(
        err instanceof Error ? err.message : 'Gagal memuat CV referensi.'
      );
    } finally {
      setIsLoadingSample(false);
    }
  };

  const handleRegisterSessionIdentity = (identity: RegisteredIdentity) => {
    setRegisteredIdentities((prev) => {
      if (prev.some((item) => item.fingerprint === identity.fingerprint)) {
        return prev;
      }
      return [identity, ...prev];
    });
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex">
      {/* Desktop Sidebar (256px) */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 bg-white border-r border-slate-200 z-20">
        <div className="h-16 px-6 flex items-center border-b border-slate-200">
          <span className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0">
            VeriSignCV
          </span>
        </div>

        <nav className="flex-1 px-3 py-5 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-blue-50 text-blue-800'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                }`}
              >
                <Icon
                  className={`w-4 h-4 shrink-0 ${
                    active ? 'text-blue-700' : 'text-slate-400'
                  }`}
                />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Registered Public Key Identity List & Offline Download */}
        <div className="p-4 border-t border-slate-200 space-y-3">
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-500">
              Pemilik Kunci Terdaftar ({registeredIdentities.length})
            </div>
            <div className="space-y-2 max-h-36 overflow-y-auto">
              {registeredIdentities.map((id) => (
                <div key={id.fingerprint} className="text-xs space-y-0.5">
                  <div className="font-semibold text-slate-800 truncate">{id.name}</div>
                  <div className="font-mono text-[10px] text-slate-500 truncate tabular-nums">
                    FP: {id.fingerprint.slice(0, 23)}...
                  </div>
                </div>
              ))}
            </div>
          </div>

          <button
            type="button"
            onClick={() => {
              downloadOriginalCv().catch((err) =>
                setSampleError(err instanceof Error ? err.message : 'Gagal mengunduh CV asli.')
              );
            }}
            className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-xs font-medium text-white transition-colors whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 shrink-0" />
            <span>Unduh CV Asli (.pdf)</span>
          </button>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative w-64 max-w-xs bg-white h-full border-r border-slate-200 flex flex-col z-50">
            <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200">
              <span className="text-lg font-bold tracking-tight text-slate-900">
                VeriSignCV
              </span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-2 text-slate-500 hover:text-slate-900 cursor-pointer"
                aria-label="Tutup menu"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveTab(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium whitespace-nowrap cursor-pointer ${
                      active
                        ? 'bg-blue-50 text-blue-800'
                        : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
            <div className="mt-auto p-4 border-t border-slate-200">
              <button
                type="button"
                onClick={() => {
                  downloadOriginalCv().catch((err) =>
                    setSampleError(err instanceof Error ? err.message : 'Gagal mengunduh CV asli.')
                  );
                  setMobileMenuOpen(false);
                }}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-xs font-medium text-white transition-colors whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 shrink-0" />
                <span>Unduh CV Asli (.pdf)</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb Left + 1 Primary Action Right */}
        <header className="h-16 bg-white border-b border-slate-200 px-4 sm:px-6 flex items-center justify-between gap-4 sticky top-0 z-10">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-slate-900 cursor-pointer"
              aria-label="Buka navigasi"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm truncate">
              <span className="hidden sm:inline text-slate-400">RSA-PSS (RFC 8017)</span>
              <span className="hidden sm:inline text-slate-300">/</span>
              <h1 className="font-semibold text-slate-900 truncate">
                {TAB_TITLES[activeTab]}
              </h1>
            </div>
          </div>

          <button
            type="button"
            onClick={() => {
              handleLoadReferenceSample();
              if (activeTab === 'sign') setActiveTab('verify');
            }}
            disabled={isLoadingSample}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60"
          >
            <FileCheck2 className="w-3.5 h-3.5" />
            <span>{isLoadingSample ? 'Memuat...' : 'Muat CV Asli Syakira'}</span>
          </button>
        </header>

        <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-6 sm:py-8">
          {sampleError && (
            <div className="mb-6 bg-red-50 border border-red-200 rounded-xl px-4 py-3 text-sm text-red-700">
              {sampleError}
            </div>
          )}

          {activeTab === 'verify' && (
            <VerifyView
              bundle={bundle}
              onUpdateBundle={handleUpdateBundle}
              registeredIdentities={registeredIdentities}
              onLoadReferenceSample={handleLoadReferenceSample}
              isLoadingSample={isLoadingSample}
              onGoToSign={() => setActiveTab('sign')}
              onGoToTamperLab={() => setActiveTab('tamper')}
              onGoToForensics={() => setActiveTab('forensics')}
            />
          )}

          {activeTab === 'sign' && (
            <SignView
              onRegisterSessionIdentity={handleRegisterSessionIdentity}
              onSendSignedPdfToVerify={(payload) => {
                setBundle({
                  documentName: payload.documentName,
                  documentBytes: payload.documentBytes,
                  signatureBytes: payload.signatureBytes,
                  signatureBase64: payload.signatureBase64,
                  publicKeyPem: payload.publicKeyPem,
                  algo: payload.algo,
                  saltLen: payload.saltLen,
                  signerClaimName: payload.signerClaimName,
                });
                setActiveTab('verify');
              }}
            />
          )}

          {activeTab === 'tamper' && (
            <TamperLabView
              bundle={bundle}
              registeredIdentities={registeredIdentities}
              onLoadReferenceSample={handleLoadReferenceSample}
              isLoadingSample={isLoadingSample}
            />
          )}

          {activeTab === 'forensics' && (
            <ForensicReportView
              bundle={bundle}
              onLoadReferenceSample={handleLoadReferenceSample}
            />
          )}
        </main>
      </div>
    </div>
  );
}
