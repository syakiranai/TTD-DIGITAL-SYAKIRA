export const REFERENCE_OWNER = {
  fullName: 'Syakira Naila Ramadhani',
  nim: '2404111010056',
  program: 'S1 Teknik Komputer · Universitas Syiah Kuala',
  documentName: 'CV_SYAKIRA_NAILA.pdf',
  documentPath: '/assets/aistudio/CV_SYAKIRA_NAILA_f498a4ae.pdf',
  certificatePath: '/assets/aistudio/Lembar_Pengesahan_TTD_Digital_1c40dfb7.pdf',
  reportPath: '/assets/aistudio/13_Syakira_Naila_Keamanan_Informasi_24056_7bad091e.pdf',
  documentBytes: 193678,
  signedDate: '29-11-2026',
  algorithmSummary: 'RSASSA-PSS (RFC 8017) · RSA 2048 bit · SHA-256 · MGF1-SHA-256 · Salt 32 byte',
  expectedSha256: 'f498a4aecfa89c7390431e1577ddd78768cdcf5da2710bde5783c5915ec69fd8',
  publicKeyFingerprint:
    '98:12:A2:DF:B9:AC:48:AF:96:98:E5:3C:5C:35:B8:E6:4B:A7:C9:DD:20:26:DE:50:63:03:26:C2:F2:02:19:C7',
  publicKeyPem: `-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAyzQhYYyRbsce2uBVKz6MwMTd6T77rSnbSPvbECqNuWEX09giKX3k
j1culZcamnZ7wUCBmv0/qWTpB/6VAC30RKxWpIo0CppRyx01kU/+8kay29ox36sW
pfGVdNJrgXbjXH6n9OJUKvejhCjysGlX5sbXxrhwBqhA0xR8XR9u45lhs4yKp9i3
9UocOuiPXrKNPfCsauEuGEUmTlFdF05VRLql5EZNVGQDMloeTyMOanXKVrk9CRWa
PN2Gf4fv2+0oh6bqCTlAae9aplGPQww1J6+JozsX3N2wrZn2kojs6zRxrFJaESih
UA8pWodva1RlvIefNTETZj4zZbsLdExpGwIDAQAB
-----END RSA PUBLIC KEY-----`,
  signatureBase64:
    'tM/XKpSWhb5HTzgB5xsDJ0j62cMkNPkVDPQq6OJQRuyrTiZvHTKRn11g2ry/3VVlX7PaePa+4x7btEgt7rzttRSB' +
    'hUfr21Ixvpz5gIHo56Zkut4pTH/MPf4vmt5HRXcUBgz/qfbcAcIZzyEUIBjDg0fVt1tyb3w0Qqj0BgFYTu+l5MXf' +
    'hFki8/Lpmr1d4o2caX9LJJ0hAgiyu4YdM6Er5Hg7VjuLPzfTzWatIFnKKW2rHDllLzRZUMrPxzUw84T2CBujLkeA' +
    '+0wAph+0I8nWrj7gn5xQChq6mfFA+WwUacfkjMMyIW61C2nlnnZElcygcHU81EejmfVSQTX2M8nyjw==',
};

export interface KeySizeExperimentRow {
  bit: number;
  keygenMsAvg: number;
  keygenMsMin: number;
  keygenMsMax: number;
  signMs: number;
  verifyMs: number;
  signVerifyRatio: number;
  sigBytes: number;
  libSignMs: number;
  libVerifyMs: number;
}

export interface HashExperimentRow {
  hash: string;
  digestBytes: number;
  signMs: number;
  verifyMs: number;
  hash10MbMs: number;
  throughputMBps: number;
}

export interface SaltExperimentRow {
  saltBytes: number;
  valid: boolean;
  identical: boolean;
  signMs: number;
}

export interface DocSizeExperimentRow {
  label: string;
  sizeMb: number;
  totalSignMs: number;
  hashMs: number;
  rsaMs: number;
}

export const EXPERIMENT_DATA = {
  environment: {
    python: '3.15.2',
    os: 'Windows 11 (10.0.26200)',
    cpu: 'AMD64 Family 25 Model 68 Stepping 1 (AuthenticAMD)',
    cvBytes: 193678,
    keyBits: 2048,
  },
  e2DocumentTamper: {
    bitFlipTrials: 200,
    bitFlipRejected: 200,
    edgeCases: [
      { label: 'Tambah 1 byte spasi (0x20) di akhir', rejected: true },
      { label: 'Hapus 1 byte terakhir', rejected: true },
      { label: 'Ubah 1 byte pertama (header %PDF)', rejected: true },
      { label: 'Dokumen kosong (0 byte)', rejected: true },
    ],
  },
  e3SignatureTamper: {
    bitFlipTrials: 200,
    bitFlipRejected: 200,
    edgeCases: [
      { label: 'Dipotong 1 byte (255 byte)', rejected: true },
      { label: 'Ditambah 1 byte (257 byte)', rejected: true },
      { label: 'Seluruhnya nol (0x00 * 256)', rejected: true },
      { label: 'Seluruhnya 0xFF (nilai >= n)', rejected: true },
    ],
  },
  e4AuthAndParams: [
    { label: 'Kunci publik orang lain (2048 bit)', valid: false },
    { label: 'Hash salah (SHA-512, bukan SHA-256)', valid: false },
    { label: 'Hash salah (SHA3-256, bukan SHA-256)', valid: false },
    { label: 'Panjang salt salah (20 byte, bukan 32)', valid: false },
    { label: 'Kontrol: semua parameter cocok', valid: true },
  ],
  e5Probabilistic: [
    { scheme: 'RSA-PSS (salt 32 byte acak)', uniqueOutOf20: 20, allValid: true },
    { scheme: 'RSA-PSS (salt 0 byte)', uniqueOutOf20: 1, allValid: true },
    { scheme: 'PKCS#1 v1.5 (pembanding)', uniqueOutOf20: 1, allValid: true },
  ],
  e6Interop: [
    { hash: 'SHA-256', ourSignLibVerify: true, libSignOurVerify: true },
    { hash: 'SHA-384', ourSignLibVerify: true, libSignOurVerify: true },
    { hash: 'SHA-512', ourSignLibVerify: true, libSignOurVerify: true },
    { hash: 'SHA3-256', ourSignLibVerify: true, libSignOurVerify: true },
    { hash: 'SHA3-512', ourSignLibVerify: true, libSignOurVerify: true },
  ],
  e7KeySize: [
    {
      bit: 1024,
      keygenMsAvg: 81.933,
      keygenMsMin: 48.745,
      keygenMsMax: 101.2,
      signMs: 1.259,
      verifyMs: 0.169,
      signVerifyRatio: 7.5,
      sigBytes: 128,
      libSignMs: 0.205,
      libVerifyMs: 0.117,
    },
    {
      bit: 2048,
      keygenMsAvg: 649.961,
      keygenMsMin: 461.958,
      keygenMsMax: 859.352,
      signMs: 6.145,
      verifyMs: 0.268,
      signVerifyRatio: 22.9,
      sigBytes: 256,
      libSignMs: 0.683,
      libVerifyMs: 0.128,
    },
    {
      bit: 3072,
      keygenMsAvg: 1814.038,
      keygenMsMin: 1444.341,
      keygenMsMax: 2225.722,
      signMs: 18.654,
      verifyMs: 0.457,
      signVerifyRatio: 40.8,
      sigBytes: 384,
      libSignMs: 1.85,
      libVerifyMs: 0.149,
    },
    {
      bit: 4096,
      keygenMsAvg: 4601.5,
      keygenMsMin: 3612.418,
      keygenMsMax: 5909.908,
      signMs: 42.08,
      verifyMs: 0.677,
      signVerifyRatio: 62.1,
      sigBytes: 512,
      libSignMs: 3.982,
      libVerifyMs: 0.17,
    },
  ] as KeySizeExperimentRow[],
  e8HashSpeed: [
    { hash: 'SHA-256', digestBytes: 32, signMs: 6.524, verifyMs: 0.267, hash10MbMs: 5.673, throughputMBps: 1762.7 },
    { hash: 'SHA-384', digestBytes: 48, signMs: 6.47, verifyMs: 0.373, hash10MbMs: 11.572, throughputMBps: 864.2 },
    { hash: 'SHA-512', digestBytes: 64, signMs: 6.439, verifyMs: 0.378, hash10MbMs: 12.113, throughputMBps: 825.5 },
    { hash: 'SHA3-256', digestBytes: 32, signMs: 6.747, verifyMs: 0.562, hash10MbMs: 20.241, throughputMBps: 494.0 },
    { hash: 'SHA3-512', digestBytes: 64, signMs: 7.027, verifyMs: 0.868, hash10MbMs: 39.279, throughputMBps: 254.6 },
  ] as HashExperimentRow[],
  e9SaltLength: [
    { saltBytes: 0, valid: true, identical: true, signMs: 6.474 },
    { saltBytes: 16, valid: true, identical: false, signMs: 6.169 },
    { saltBytes: 32, valid: true, identical: false, signMs: 6.314 },
    { saltBytes: 64, valid: true, identical: false, signMs: 7.325 },
    { saltBytes: 128, valid: true, identical: false, signMs: 6.657 },
    { saltBytes: 222, valid: true, identical: false, signMs: 6.495 },
  ] as SaltExperimentRow[],
  e10DocSize: [
    { label: 'CV (0,18 MB)', sizeMb: 0.18, totalSignMs: 7.497, hashMs: 0.109, rsaMs: 7.389 },
    { label: '1 MB', sizeMb: 1.0, totalSignMs: 7.048, hashMs: 0.565, rsaMs: 6.483 },
    { label: '10 MB', sizeMb: 10.0, totalSignMs: 11.742, hashMs: 5.413, rsaMs: 6.33 },
    { label: '50 MB', sizeMb: 50.0, totalSignMs: 33.442, hashMs: 27.027, rsaMs: 6.415 },
    { label: '100 MB', sizeMb: 100.0, totalSignMs: 60.438, hashMs: 53.917, rsaMs: 6.521 },
  ] as DocSizeExperimentRow[],
  charts: [
    {
      title: 'Grafik 1 — Waktu Tanda Tangan vs Verifikasi menurut Ukuran Kunci',
      src: '/assets/aistudio/grafik_1_sign_verify_vs_kunci_7873c1e0.png',
    },
    {
      title: 'Grafik 2 — Waktu Pembangkitan Kunci (Rentang Min–Maks)',
      src: '/assets/aistudio/grafik_2_keygen_0bc52bf9.png',
    },
    {
      title: 'Grafik 3 — Kecepatan Hashing SHA-2 vs SHA-3',
      src: '/assets/aistudio/grafik_3_hash_30e7ee2f.png',
    },
    {
      title: 'Grafik 4 — Waktu Penandatanganan menurut Ukuran Dokumen',
      src: '/assets/aistudio/grafik_4_ukuran_dokumen_6813eec9.png',
    },
  ],
};
