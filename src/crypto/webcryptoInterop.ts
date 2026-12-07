import {
  HASH_CONFIGS,
  HashAlgorithm,
  RsaPublicKey,
  publicToSpkiDer,
} from './rsapss';

export interface WebCryptoCrossCheckResult {
  supported: boolean;
  valid: boolean | null;
  reason: string;
  durationMs?: number;
}

export async function crossVerifyWithWebCrypto(
  pub: RsaPublicKey,
  data: Uint8Array,
  signature: Uint8Array,
  algo: HashAlgorithm,
  saltLength: number
): Promise<WebCryptoCrossCheckResult> {
  const cfg = HASH_CONFIGS[algo];
  if (!cfg.webCryptoName) {
    return {
      supported: false,
      valid: null,
      reason: `Web Crypto API standar peramban hanya mendukung keluarga SHA-2; ${cfg.label} diverifikasi oleh mesin RFC 8017 + @noble/hashes.`,
    };
  }

  if (typeof window === 'undefined' || !window.crypto?.subtle) {
    return {
      supported: false,
      valid: null,
      reason: 'SubtleCrypto tidak tersedia di lingkungan ini.',
    };
  }

  const t0 = performance.now();
  try {
    const spki = publicToSpkiDer(pub);
    const cryptoKey = await window.crypto.subtle.importKey(
      'spki',
      spki as BufferSource,
      {
        name: 'RSA-PSS',
        hash: { name: cfg.webCryptoName },
      },
      false,
      ['verify']
    );

    const ok = await window.crypto.subtle.verify(
      {
        name: 'RSA-PSS',
        saltLength,
      },
      cryptoKey,
      signature as BufferSource,
      data as BufferSource
    );

    return {
      supported: true,
      valid: ok,
      durationMs: performance.now() - t0,
      reason: ok
        ? `Cocok 100% dengan Web Crypto API native peramban (${cfg.webCryptoName}, salt ${saltLength} byte).`
        : `Web Crypto API native menolak tanda tangan ini.`,
    };
  } catch (err) {
    return {
      supported: true,
      valid: false,
      durationMs: performance.now() - t0,
      reason:
        err instanceof Error
          ? `Web Crypto menolak: ${err.message}`
          : 'Web Crypto gagal memverifikasi struktur kunci atau tanda tangan.',
    };
  }
}
