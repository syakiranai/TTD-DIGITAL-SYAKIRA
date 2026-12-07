import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { sha3_256, sha3_512 } from '@noble/hashes/sha3.js';

export type HashAlgorithm = 'sha256' | 'sha384' | 'sha512' | 'sha3_256' | 'sha3_512';

export interface HashConfig {
  id: HashAlgorithm;
  label: string;
  family: 'SHA-2 (FIPS 180-4)' | 'SHA-3 (FIPS 202)';
  digestLen: number;
  webCryptoName?: 'SHA-256' | 'SHA-384' | 'SHA-512';
}

export const HASH_CONFIGS: Record<HashAlgorithm, HashConfig> = {
  sha256: {
    id: 'sha256',
    label: 'SHA-256',
    family: 'SHA-2 (FIPS 180-4)',
    digestLen: 32,
    webCryptoName: 'SHA-256',
  },
  sha384: {
    id: 'sha384',
    label: 'SHA-384',
    family: 'SHA-2 (FIPS 180-4)',
    digestLen: 48,
    webCryptoName: 'SHA-384',
  },
  sha512: {
    id: 'sha512',
    label: 'SHA-512',
    family: 'SHA-2 (FIPS 180-4)',
    digestLen: 64,
    webCryptoName: 'SHA-512',
  },
  sha3_256: {
    id: 'sha3_256',
    label: 'SHA3-256',
    family: 'SHA-3 (FIPS 202)',
    digestLen: 32,
  },
  sha3_512: {
    id: 'sha3_512',
    label: 'SHA3-512',
    family: 'SHA-3 (FIPS 202)',
    digestLen: 64,
  },
};

export function computeHash(algo: HashAlgorithm, data: Uint8Array): Uint8Array {
  switch (algo) {
    case 'sha256':
      return sha256(data);
    case 'sha384':
      return sha384(data);
    case 'sha512':
      return sha512(data);
    case 'sha3_256':
      return sha3_256(data);
    case 'sha3_512':
      return sha3_512(data);
  }
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  if (clean.length % 2 !== 0) {
    throw new Error('Panjang string heksadesimal tidak genap.');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const cleaned = b64.replace(/\s+/g, '');
  if (!cleaned) throw new Error('Input Base64 kosong.');
  const binary = atob(cleaned);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bitLength(n: bigint): number {
  if (n === 0n) return 0;
  return n.toString(2).length;
}

export function bytesToBigInt(bytes: Uint8Array): bigint {
  if (bytes.length === 0) return 0n;
  return BigInt('0x' + bytesToHex(bytes));
}

export function bigIntToBytes(n: bigint, length?: number): Uint8Array {
  if (n < 0n) throw new Error('Bilangan bulat negatif tidak didukung');
  let hex = n.toString(16);
  if (hex.length % 2 !== 0) hex = '0' + hex;
  const raw = hex === '00' && length === 0 ? new Uint8Array(0) : hexToBytes(hex);
  if (length === undefined) return raw;
  if (raw.length > length) {
    throw new Error(`Integer terlalu besar untuk ${length} byte`);
  }
  if (raw.length === length) return raw;
  const padded = new Uint8Array(length);
  padded.set(raw, length - raw.length);
  return padded;
}

export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  if (mod === 1n) return 0n;
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % mod;
    }
    e >>= 1n;
    if (e > 0n) {
      b = (b * b) % mod;
    }
  }
  return result;
}

export function gcd(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = y;
    y = x % y;
    x = t;
  }
  return x;
}

export function lcm(a: bigint, b: bigint): bigint {
  if (a === 0n || b === 0n) return 0n;
  return (a / gcd(a, b)) * b;
}

export function modInverse(a: bigint, m: bigint): bigint {
  let m0 = m;
  let y = 0n;
  let x = 1n;
  if (m === 1n) return 0n;
  let aa = ((a % m) + m) % m;
  while (aa > 1n) {
    const q = aa / m0;
    let t = m0;
    m0 = aa % m0;
    aa = t;
    t = y;
    y = x - q * y;
    x = t;
  }
  if (x < 0n) x += m;
  return x;
}

function randomBytes(len: number): Uint8Array {
  const out = new Uint8Array(len);
  crypto.getRandomValues(out);
  return out;
}

function randomBelow(maxExclusive: bigint): bigint {
  const bits = bitLength(maxExclusive);
  const byteLen = Math.ceil(bits / 8);
  const topMask = (1 << (bits % 8 || 8)) - 1;
  while (true) {
    const buf = randomBytes(byteLen);
    buf[0] &= topMask;
    const candidate = bytesToBigInt(buf);
    if (candidate < maxExclusive) return candidate;
  }
}

const SMALL_PRIMES: bigint[] = (() => {
  const primes: bigint[] = [];
  for (let p = 2; p < 2000; p++) {
    let isP = true;
    for (let q = 2; q * q <= p; q++) {
      if (p % q === 0) {
        isP = false;
        break;
      }
    }
    if (isP) primes.push(BigInt(p));
  }
  return primes;
})();

export function isProbablePrime(n: bigint, rounds = 40): boolean {
  if (n < 2n) return false;
  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  let d = n - 1n;
  let r = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    r++;
  }
  for (let i = 0; i < rounds; i++) {
    const a = randomBelow(n - 3n) + 2n;
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let passed = false;
    for (let j = 0; j < r - 1; j++) {
      x = modPow(x, 2n, n);
      if (x === n - 1n) {
        passed = true;
        break;
      }
    }
    if (!passed) return false;
  }
  return true;
}

const yieldFrame = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

async function generatePrime(bits: number): Promise<bigint> {
  const byteLen = Math.ceil(bits / 8);
  let attempts = 0;
  while (true) {
    const buf = randomBytes(byteLen);
    // Force top two bits to 1 so p*q has exact 2*bits length, and LSB to 1 (odd)
    buf[0] |= 0b11000000;
    buf[byteLen - 1] |= 0b00000001;
    const candidate = bytesToBigInt(buf);
    if (isProbablePrime(candidate, 40)) {
      return candidate;
    }
    attempts++;
    if (attempts % 12 === 0) {
      await yieldFrame();
    }
  }
}

export interface RsaPublicKey {
  n: bigint;
  e: bigint;
}

export interface RsaPrivateKey {
  n: bigint;
  e: bigint;
  d: bigint;
  p: bigint;
  q: bigint;
  dp: bigint;
  dq: bigint;
  qinv: bigint;
}

export interface KeyGenerationReport {
  privateKey: RsaPrivateKey;
  publicKey: RsaPublicKey;
  bits: number;
  durationMs: number;
  fingerprint: string;
  fermatGapValid: boolean;
  millerRabinRounds: number;
}

export async function generateKeypair(bits: 1024 | 2048 | 3072 | 4096 = 2048): Promise<KeyGenerationReport> {
  const t0 = performance.now();
  const e = 65537n;
  const halfBits = bits / 2;
  const minDiff = 1n << BigInt(halfBits - 100);

  while (true) {
    const p = await generatePrime(halfBits);
    const q = await generatePrime(halfBits);
    const diff = p > q ? p - q : q - p;
    if (p === q || diff < minDiff) continue;
    const n = p * q;
    if (bitLength(n) !== bits) continue;
    const lam = lcm(p - 1n, q - 1n);
    if (gcd(e, lam) !== 1n) continue;
    const d = modInverse(e, lam);
    const dp = d % (p - 1n);
    const dq = d % (q - 1n);
    const qinv = modInverse(q, p);

    const privateKey: RsaPrivateKey = { n, e, d, p, q, dp, dq, qinv };
    const publicKey: RsaPublicKey = { n, e };
    const durationMs = performance.now() - t0;

    return {
      privateKey,
      publicKey,
      bits,
      durationMs,
      fingerprint: getPublicKeyFingerprint(publicKey),
      fermatGapValid: diff >= minDiff,
      millerRabinRounds: 40,
    };
  }
}

export function rsasp1(priv: RsaPrivateKey, m: bigint): { s: bigint; faultCheckPassed: boolean } {
  const m1 = modPow(m, priv.dp, priv.p);
  const m2 = modPow(m, priv.dq, priv.q);
  const h = (((priv.qinv * (m1 - m2)) % priv.p) + priv.p) % priv.p;
  const s = m2 + h * priv.q;
  // Anti-fault attack check: s^e mod n must equal m
  const check = modPow(s, priv.e, priv.n);
  if (check !== m) {
    throw new Error('Pemeriksaan anti-fault CRT gagal; tanda tangan dibatalkan untuk melindungi kunci privat.');
  }
  return { s, faultCheckPassed: true };
}

export function rsavp1(pub: RsaPublicKey, s: bigint): bigint {
  return modPow(s, pub.e, pub.n);
}

export function mgf1(seed: Uint8Array, length: number, algo: HashAlgorithm): Uint8Array {
  const out = new Uint8Array(length);
  let offset = 0;
  let counter = 0;
  const counterBytes = new Uint8Array(4);
  const combined = new Uint8Array(seed.length + 4);
  combined.set(seed, 0);

  while (offset < length) {
    counterBytes[0] = (counter >>> 24) & 0xff;
    counterBytes[1] = (counter >>> 16) & 0xff;
    counterBytes[2] = (counter >>> 8) & 0xff;
    counterBytes[3] = counter & 0xff;
    combined.set(counterBytes, seed.length);
    const digest = computeHash(algo, combined);
    const toCopy = Math.min(digest.length, length - offset);
    out.set(digest.subarray(0, toCopy), offset);
    offset += toCopy;
    counter++;
  }
  return out;
}

export interface EmsaPssEncodeAnatomy {
  em: Uint8Array;
  emLen: number;
  emBits: number;
  mHash: Uint8Array;
  salt: Uint8Array;
  mPrime: Uint8Array;
  H: Uint8Array;
  psLen: number;
  db: Uint8Array;
  dbMask: Uint8Array;
  maskedDB: Uint8Array;
  trailerHex: string;
}

export function emsaPssEncode(
  msg: Uint8Array,
  emBits: number,
  algo: HashAlgorithm,
  saltLen: number,
  customSalt?: Uint8Array
): EmsaPssEncodeAnatomy {
  const hLen = HASH_CONFIGS[algo].digestLen;
  const emLen = Math.ceil(emBits / 8);
  if (emLen < hLen + saltLen + 2) {
    throw new Error(
      `Kunci terlalu pendek (${emLen} byte) untuk hash ${HASH_CONFIGS[algo].label} (${hLen} byte) dan salt ${saltLen} byte. Maksimum salt: ${emLen - hLen - 2} byte.`
    );
  }
  const mHash = computeHash(algo, msg);
  const salt = customSalt ?? randomBytes(saltLen);
  if (salt.length !== saltLen) {
    throw new Error('Panjang salt kustom tidak sesuai.');
  }
  const mPrime = new Uint8Array(8 + hLen + saltLen);
  mPrime.set(mHash, 8);
  mPrime.set(salt, 8 + hLen);

  const H = computeHash(algo, mPrime);
  const psLen = emLen - saltLen - hLen - 2;
  const db = new Uint8Array(psLen + 1 + saltLen);
  db[psLen] = 0x01;
  db.set(salt, psLen + 1);

  const dbMask = mgf1(H, emLen - hLen - 1, algo);
  const maskedDB = new Uint8Array(db.length);
  for (let i = 0; i < db.length; i++) {
    maskedDB[i] = db[i] ^ dbMask[i];
  }
  const topBits = 8 * emLen - emBits;
  maskedDB[0] &= 0xff >>> topBits;

  const em = new Uint8Array(emLen);
  em.set(maskedDB, 0);
  em.set(H, maskedDB.length);
  em[emLen - 1] = 0xbc;

  return {
    em,
    emLen,
    emBits,
    mHash,
    salt,
    mPrime,
    H,
    psLen,
    db,
    dbMask,
    maskedDB,
    trailerHex: 'bc',
  };
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export interface VerificationStepTrace {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
}

export interface VerificationResult {
  valid: boolean;
  durationMs: number;
  failedStepId?: string;
  summaryMessage: string;
  technicalReason: string;
  steps: VerificationStepTrace[];
  documentHashHex: string;
  publicKeyFingerprint: string;
  modulusBits: number;
  anatomy?: {
    emHex: string;
    maskedDBHex: string;
    recoveredH: string;
    recomputedH: string;
    recoveredSaltHex: string;
    trailerHex: string;
    emLen: number;
    hLen: number;
    saltLen: number;
  };
}

export function signDocument(
  priv: RsaPrivateKey,
  msg: Uint8Array,
  algo: HashAlgorithm = 'sha256',
  saltLen?: number,
  customSalt?: Uint8Array
): {
  signature: Uint8Array;
  signatureBase64: string;
  documentHashHex: string;
  anatomy: EmsaPssEncodeAnatomy;
  durationMs: number;
  faultCheckPassed: boolean;
  saltLenUsed: number;
} {
  const t0 = performance.now();
  const effectiveSaltLen = saltLen ?? HASH_CONFIGS[algo].digestLen;
  const modBits = bitLength(priv.n);
  const k = Math.ceil(modBits / 8);

  const anatomy = emsaPssEncode(msg, modBits - 1, algo, effectiveSaltLen, customSalt);
  const mInt = bytesToBigInt(anatomy.em);
  const { s, faultCheckPassed } = rsasp1(priv, mInt);
  const signature = bigIntToBytes(s, k);

  return {
    signature,
    signatureBase64: bytesToBase64(signature),
    documentHashHex: bytesToHex(anatomy.mHash),
    anatomy,
    durationMs: performance.now() - t0,
    faultCheckPassed,
    saltLenUsed: effectiveSaltLen,
  };
}

export function verifyDocument(
  pub: RsaPublicKey,
  msg: Uint8Array,
  signature: Uint8Array,
  algo: HashAlgorithm = 'sha256',
  saltLen?: number
): VerificationResult {
  const t0 = performance.now();
  const effectiveSaltLen = saltLen ?? HASH_CONFIGS[algo].digestLen;
  const hLen = HASH_CONFIGS[algo].digestLen;
  const modBits = bitLength(pub.n);
  const k = Math.ceil(modBits / 8);
  const emBits = modBits - 1;
  const emLen = Math.ceil(emBits / 8);
  const mHash = computeHash(algo, msg);
  const documentHashHex = bytesToHex(mHash);
  const fp = getPublicKeyFingerprint(pub);
  const steps: VerificationStepTrace[] = [];

  const fail = (
    failedStepId: string,
    summaryMessage: string,
    technicalReason: string,
    extraAnatomy?: VerificationResult['anatomy']
  ): VerificationResult => ({
    valid: false,
    durationMs: performance.now() - t0,
    failedStepId,
    summaryMessage,
    technicalReason,
    steps,
    documentHashHex,
    publicKeyFingerprint: fp,
    modulusBits: modBits,
    anatomy: extraAnatomy,
  });

  // Step 1: Signature byte length check
  const lenOk = signature.length === k;
  steps.push({
    id: 'sig_length',
    label: '1. Pemeriksaan Panjang Tanda Tangan',
    passed: lenOk,
    detail: lenOk
      ? `Sesuai panjang modulus RSA (${signature.length} byte = ${k} byte).`
      : `Panjang tidak cocok: diterima ${signature.length} byte, seharusnya ${k} byte.`,
  });
  if (!lenOk) {
    return fail(
      'sig_length',
      'Tanda tangan rusak atau terpotong.',
      `Ukuran berkas tanda tangan (${signature.length} byte) tidak sama dengan ukuran modulus kunci (${k} byte).`
    );
  }

  // Step 2: Integer range check s < n
  const sInt = bytesToBigInt(signature);
  const rangeOk = sInt < pub.n;
  steps.push({
    id: 'range_check',
    label: '2. Validasi Rentang Numerik (0 <= s < n)',
    passed: rangeOk,
    detail: rangeOk
      ? 'Nilai integer tanda tangan valid (s < n).'
      : 'Nilai integer tanda tangan s >= modulus n (ditolak RFC 8017).',
  });
  if (!rangeOk) {
    return fail(
      'range_check',
      'Format tanda tangan tidak sah.',
      'Nilai tanda tangan melewati batas modulus kunci publik (s >= n).'
    );
  }

  // Step 3: RSAVP1 modular exponentiation m = s^e mod n
  const mInt = rsavp1(pub, sInt);
  let em: Uint8Array;
  try {
    em = bigIntToBytes(mInt, emLen);
  } catch {
    steps.push({
      id: 'rsavp1',
      label: '3. Dekripsi Primitif Publik (RSAVP1: m = s^e mod n)',
      passed: false,
      detail: 'Overflow saat mengonversi hasil s^e mod n ke blok EM.',
    });
    return fail(
      'rsavp1',
      'Tanda tangan tidak cocok dengan kunci publik ini.',
      'Hasil eksponensiasi s^e mod n melebihi panjang emLen.'
    );
  }
  steps.push({
    id: 'rsavp1',
    label: '3. Dekripsi Primitif Publik (RSAVP1: m = s^e mod n)',
    passed: true,
    detail: `Blok EM sepanjang ${emLen} byte berhasil dipulihkan menggunakan eksponen e = ${pub.e.toString()}.`,
  });

  // Step 4: EM length and parameter capacity check
  const capOk = em.length === emLen && emLen >= hLen + effectiveSaltLen + 2;
  steps.push({
    id: 'em_capacity',
    label: '4. Kapasitas Struktur EMSA-PSS',
    passed: capOk,
    detail: capOk
      ? `emLen (${emLen}) >= hLen (${hLen}) + sLen (${effectiveSaltLen}) + 2.`
      : `Kapasitas blok EM tidak memenuhi syarat parameter hash/salt.`,
  });
  if (!capOk) {
    return fail(
      'em_capacity',
      'Parameter hash atau panjang salt tidak kompatibel dengan ukuran kunci.',
      'Syarat emLen >= hLen + sLen + 2 gagal dipenuhi.'
    );
  }

  // Step 5: Trailer byte 0xBC check
  const trailerByte = em[em.length - 1];
  const trailerOk = trailerByte === 0xbc;
  steps.push({
    id: 'trailer_bc',
    label: '5. Pemeriksaan Byte Penutup (Trailer 0xBC)',
    passed: trailerOk,
    detail: trailerOk
      ? 'Byte terakhir blok EM bernilai 0xBC sesuai standar RFC 8017.'
      : `Byte terakhir bernilai 0x${trailerByte.toString(16).padStart(2, '0')} (seharusnya 0xBC).`,
  });
  if (!trailerOk) {
    return fail(
      'trailer_bc',
      'Tanda tangan rusak, dipalsukan, atau kunci publik salah.',
      `Byte penutup EM adalah 0x${trailerByte.toString(16).padStart(2, '0')}, bukan 0xBC.`
    );
  }

  // Step 6: Leftmost topBits zero check
  const maskedDB = em.subarray(0, emLen - hLen - 1);
  const H = em.subarray(emLen - hLen - 1, emLen - 1);
  const topBits = 8 * emLen - emBits;
  const topBitsOk = maskedDB[0] >>> (8 - topBits) === 0;
  steps.push({
    id: 'top_bits',
    label: '6. Pemeriksaan Bit Paling Kiri (Top Zero Bits)',
    passed: topBitsOk,
    detail: topBitsOk
      ? `${topBits} bit teratas pada byte pertama maskedDB (0x${maskedDB[0].toString(16).padStart(2, '0')}) bernilai nol.`
      : `Bit paling kiri tidak bernilai nol (byte pertama 0x${maskedDB[0].toString(16).padStart(2, '0')}).`,
  });
  if (!topBitsOk) {
    return fail(
      'top_bits',
      'Struktur tanda tangan tidak valid.',
      'Bit teratas blok maskedDB tidak dinolkan sesuai emBits.'
    );
  }

  // Step 7: Unmask DB via MGF1 and check PS == 0x00... and separator == 0x01
  const dbMask = mgf1(H, emLen - hLen - 1, algo);
  const db = new Uint8Array(maskedDB.length);
  for (let i = 0; i < maskedDB.length; i++) {
    db[i] = maskedDB[i] ^ dbMask[i];
  }
  db[0] &= 0xff >>> topBits;

  const psLen = emLen - hLen - effectiveSaltLen - 2;
  let psAllZero = true;
  for (let i = 0; i < psLen; i++) {
    if (db[i] !== 0x00) {
      psAllZero = false;
      break;
    }
  }
  const sepOk = db[psLen] === 0x01;
  const dbStructOk = psAllZero && sepOk;

  steps.push({
    id: 'db_padding',
    label: '7. Pemulihan Masker MGF1 & Validasi Padding (PS || 0x01)',
    passed: dbStructOk,
    detail: dbStructOk
      ? `${psLen} byte padding PS seluruhnya 0x00 dan byte pemisah bernilai 0x01.`
      : !psAllZero
        ? `Ditemukan byte non-nol pada area Padding String (PS) sepanjang ${psLen} byte.`
        : `Byte pemisah pada indeks ${psLen} bernilai 0x${db[psLen].toString(16).padStart(2, '0')}, seharusnya 0x01.`,
  });
  if (!dbStructOk) {
    return fail(
      'db_padding',
      'Tanda tangan atau parameter salt/kunci tidak cocok.',
      'Struktur DB hasil pemulihan MGF1 tidak valid (PS bukan 0x00 atau pembatas bukan 0x01).'
    );
  }

  // Step 8: Extract salt, compute H' = Hash(0x00*8 || mHash || salt) and constant-time compare
  const salt = effectiveSaltLen > 0 ? db.subarray(db.length - effectiveSaltLen) : new Uint8Array(0);
  const mPrime = new Uint8Array(8 + hLen + effectiveSaltLen);
  mPrime.set(mHash, 8);
  mPrime.set(salt, 8 + hLen);
  const recomputedH = computeHash(algo, mPrime);
  const hashMatch = constantTimeEqual(recomputedH, H);

  const anatomy = {
    emHex: bytesToHex(em),
    maskedDBHex: bytesToHex(maskedDB),
    recoveredH: bytesToHex(H),
    recomputedH: bytesToHex(recomputedH),
    recoveredSaltHex: bytesToHex(salt),
    trailerHex: 'bc',
    emLen,
    hLen,
    saltLen: effectiveSaltLen,
  };

  steps.push({
    id: 'hash_compare',
    label: '8. Perbandingan Hash Kriptografi (Constant-Time H == H\')',
    passed: hashMatch,
    detail: hashMatch
      ? `Hash M' hasil perhitungan ulang cocok 100% dengan H di dalam tanda tangan.`
      : `Ketidakcocokan hash! Dokumen telah berubah (walau 1 bit) atau tanda tangan dibuat untuk dokumen lain.`,
  });

  if (!hashMatch) {
    return fail(
      'hash_compare',
      'DOKUMEN TIDAK VALID — Isi dokumen telah berubah atau tidak cocok dengan tanda tangan ini.',
      `H yang dipulihkan (${bytesToHex(H).slice(0, 16)}...) != H' dari dokumen saat ini (${bytesToHex(recomputedH).slice(0, 16)}...).`,
      anatomy
    );
  }

  return {
    valid: true,
    durationMs: performance.now() - t0,
    summaryMessage: 'VALID — Dokumen asli (utuh 100%) dan tanda tangan cocok secara matematis.',
    technicalReason: `Semua 8 tahap verifikasi RSASSA-PSS (RFC 8017) terpenuhi dengan ${HASH_CONFIGS[algo].label} dan salt ${effectiveSaltLen} byte.`,
    steps,
    documentHashHex,
    publicKeyFingerprint: fp,
    modulusBits: modBits,
    anatomy,
  };
}

// ---------------------------------------------------------------------------
// ASN.1 DER / PEM PKCS#1 + SPKI + PKCS#8 Parser & Serializer
// ---------------------------------------------------------------------------
function derLen(n: number): Uint8Array {
  if (n < 0x80) return new Uint8Array([n]);
  const bytes: number[] = [];
  let tmp = n;
  while (tmp > 0) {
    bytes.unshift(tmp & 0xff);
    tmp >>>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function derInt(x: bigint): Uint8Array {
  let raw = bigIntToBytes(x);
  if (raw.length === 0) raw = new Uint8Array([0]);
  // Add leading zero byte if MSB is 1 (signed positive ASN.1 INTEGER)
  if ((raw[0] & 0x80) !== 0) {
    const prefixed = new Uint8Array(raw.length + 1);
    prefixed.set(raw, 1);
    raw = prefixed;
  }
  const len = derLen(raw.length);
  const out = new Uint8Array(1 + len.length + raw.length);
  out[0] = 0x02;
  out.set(len, 1);
  out.set(raw, 1 + len.length);
  return out;
}

function derSeq(items: Uint8Array[]): Uint8Array {
  const totalLen = items.reduce((acc, b) => acc + b.length, 0);
  const len = derLen(totalLen);
  const out = new Uint8Array(1 + len.length + totalLen);
  out[0] = 0x30;
  out.set(len, 1);
  let offset = 1 + len.length;
  for (const item of items) {
    out.set(item, offset);
    offset += item.length;
  }
  return out;
}

function derRead(buf: Uint8Array, pos: number): { tag: number; val: Uint8Array; next: number } {
  if (pos + 2 > buf.length) throw new Error('Struktur DER terpotong.');
  const tag = buf[pos];
  let len = buf[pos + 1];
  let p = pos + 2;
  if ((len & 0x80) !== 0) {
    const nb = len & 0x7f;
    if (nb === 0 || nb > 4 || p + nb > buf.length) throw new Error('Panjang DER tidak valid.');
    len = 0;
    for (let i = 0; i < nb; i++) {
      len = (len << 8) | buf[p + i];
    }
    p += nb;
  }
  if (p + len > buf.length) throw new Error('Panjang nilai DER melampaui buffer.');
  return { tag, val: buf.subarray(p, p + len), next: p + len };
}

function parseDerInts(der: Uint8Array): bigint[] {
  const root = derRead(der, 0);
  if (root.tag !== 0x30) throw new Error('Bukan DER SEQUENCE yang valid.');
  const ints: bigint[] = [];
  let pos = 0;
  while (pos < root.val.length) {
    const item = derRead(root.val, pos);
    if (item.tag !== 0x02) throw new Error('Elemen DER bukan INTEGER.');
    ints.push(bytesToBigInt(item.val));
    pos = item.next;
  }
  return ints;
}

function formatPem(label: string, der: Uint8Array): string {
  const b64 = bytesToBase64(der);
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

export function publicToDer(pub: RsaPublicKey): Uint8Array {
  return derSeq([derInt(pub.n), derInt(pub.e)]);
}

export function publicToPem(pub: RsaPublicKey): string {
  return formatPem('RSA PUBLIC KEY', publicToDer(pub));
}

export function privateToPem(priv: RsaPrivateKey): string {
  const der = derSeq([
    derInt(0n),
    derInt(priv.n),
    derInt(priv.e),
    derInt(priv.d),
    derInt(priv.p),
    derInt(priv.q),
    derInt(priv.dp),
    derInt(priv.dq),
    derInt(priv.qinv),
  ]);
  return formatPem('RSA PRIVATE KEY', der);
}

export function publicToSpkiDer(pub: RsaPublicKey): Uint8Array {
  const pkcs1 = publicToDer(pub);
  // AlgorithmIdentifier for rsaEncryption OID 1.2.840.113549.1.1.1 + NULL
  const rsaOid = new Uint8Array([
    0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00,
  ]);
  // BIT STRING wrapping pkcs1 (leading 0x00 unused-bits byte)
  const bitBody = new Uint8Array(1 + pkcs1.length);
  bitBody[0] = 0x00;
  bitBody.set(pkcs1, 1);
  const bitLen = derLen(bitBody.length);
  const bitString = new Uint8Array(1 + bitLen.length + bitBody.length);
  bitString[0] = 0x03;
  bitString.set(bitLen, 1);
  bitString.set(bitBody, 1 + bitLen.length);

  return derSeq([rsaOid, bitString]);
}

function extractPemBody(pem: string): { header: string; der: Uint8Array } {
  const match = pem.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END \1-----/);
  if (!match) {
    throw new Error('Format PEM tidak dikenali. Pastikan mengandung header -----BEGIN ...-----.');
  }
  const header = match[1].trim();
  const der = base64ToBytes(match[2]);
  return { header, der };
}

export function publicFromPem(pem: string): RsaPublicKey {
  const { header, der } = extractPemBody(pem);
  if (header === 'RSA PUBLIC KEY') {
    const ints = parseDerInts(der);
    if (ints.length < 2) throw new Error('Kunci PKCS#1 publik tidak lengkap.');
    return { n: ints[0], e: ints[1] };
  }
  if (header === 'PUBLIC KEY') {
    // SPKI format: SEQUENCE { AlgorithmIdentifier, BIT STRING { RSAPublicKey } }
    const outer = derRead(der, 0);
    if (outer.tag !== 0x30) throw new Error('Struktur SPKI tidak valid.');
    const alg = derRead(outer.val, 0);
    const bitStr = derRead(outer.val, alg.next);
    if (bitStr.tag !== 0x03 || bitStr.val.length < 2) {
      throw new Error('BIT STRING pada SPKI tidak valid.');
    }
    const innerDer = bitStr.val.subarray(1); // skip unused-bits byte
    const ints = parseDerInts(innerDer);
    if (ints.length < 2) throw new Error('Isi RSAPublicKey di dalam SPKI tidak valid.');
    return { n: ints[0], e: ints[1] };
  }
  throw new Error(`Tipe PEM "${header}" bukan kunci publik RSA (gunakan RSA PUBLIC KEY atau PUBLIC KEY).`);
}

export function privateFromPem(pem: string): RsaPrivateKey {
  const { header, der } = extractPemBody(pem);
  let pkcs1Der = der;
  if (header === 'PRIVATE KEY') {
    // PKCS#8: SEQUENCE { version, AlgorithmIdentifier, OCTET STRING { RSAPrivateKey } }
    const outer = derRead(der, 0);
    if (outer.tag !== 0x30) throw new Error('Struktur PKCS#8 tidak valid.');
    const ver = derRead(outer.val, 0);
    const alg = derRead(outer.val, ver.next);
    const oct = derRead(outer.val, alg.next);
    if (oct.tag !== 0x04) throw new Error('OCTET STRING PKCS#8 tidak ditemukan.');
    pkcs1Der = oct.val;
  } else if (header !== 'RSA PRIVATE KEY') {
    throw new Error(`Tipe PEM "${header}" bukan kunci privat RSA.`);
  }

  const ints = parseDerInts(pkcs1Der);
  if (ints.length < 9) {
    throw new Error('Struktur kunci privat PKCS#1 tidak lengkap (memerlukan 9 integer).');
  }
  const [, n, e, d, p, q, dp, dq, qinv] = ints;
  return { n, e, d, p, q, dp, dq, qinv };
}

export function getPublicKeyFingerprint(pub: RsaPublicKey): string {
  const der = publicToDer(pub);
  const hex = bytesToHex(sha256(der)).toUpperCase();
  const pairs: string[] = [];
  for (let i = 0; i < hex.length; i += 2) {
    pairs.push(hex.slice(i, i + 2));
  }
  return pairs.join(':');
}

// ---------------------------------------------------------------------------
// Encrypted Keystore (PBKDF2-SHA256 + AES-256-GCM) for Private Key Protection
// ---------------------------------------------------------------------------
export interface EncryptedKeystore {
  format: 'verisigncv-encrypted-pkcs1';
  cipher: 'AES-256-GCM';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  saltBase64: string;
  ivBase64: string;
  ciphertextBase64: string;
  publicFingerprint: string;
  publicPem: string;
}

export async function encryptPrivateKey(
  priv: RsaPrivateKey,
  password: string
): Promise<EncryptedKeystore> {
  if (!globalThis.crypto?.subtle) {
    throw new Error('Enkripsi AES-GCM membutuhkan konteks HTTPS/localhost; gunakan ekspor kunci_private.pem standar pada mode offline file://.');
  }
  if (password.length < 6) {
    throw new Error('Kata sandi enkripsi kunci minimal 6 karakter.');
  }
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const iterations = 150_000;
  const enc = new TextEncoder();

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt as BufferSource, iterations, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );

  const pemBytes = enc.encode(privateToPem(priv));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    aesKey,
    pemBytes as BufferSource
  );

  const pub: RsaPublicKey = { n: priv.n, e: priv.e };
  return {
    format: 'verisigncv-encrypted-pkcs1',
    cipher: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256',
    iterations,
    saltBase64: bytesToBase64(salt),
    ivBase64: bytesToBase64(iv),
    ciphertextBase64: bytesToBase64(new Uint8Array(encrypted)),
    publicFingerprint: getPublicKeyFingerprint(pub),
    publicPem: publicToPem(pub),
  };
}

export async function decryptPrivateKey(
  keystore: EncryptedKeystore,
  password: string
): Promise<RsaPrivateKey> {
  if (!globalThis.crypto?.subtle) {
    throw new Error('Dekripsi AES-GCM membutuhkan konteks HTTPS/localhost.');
  }
  const salt = base64ToBytes(keystore.saltBase64);
  const iv = base64ToBytes(keystore.ivBase64);
  const ciphertext = base64ToBytes(keystore.ciphertextBase64);
  const enc = new TextEncoder();

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations: keystore.iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );

  try {
    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      aesKey,
      ciphertext as BufferSource
    );
    const pem = new TextDecoder().decode(decrypted);
    return privateFromPem(pem);
  } catch {
    throw new Error('Kata sandi salah atau berkas keystore terenkripsi telah rusak.');
  }
}
