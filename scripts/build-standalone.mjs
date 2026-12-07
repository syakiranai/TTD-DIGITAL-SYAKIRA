import fs from 'fs';
import path from 'path';
import { execSync } from 'child_process';
import * as esbuild from 'esbuild';

const rootDir = process.cwd();

console.log('1/4 Building Vite CSS bundle...');
execSync('npx vite build', { stdio: 'inherit', cwd: rootDir });

const assetsDir = path.join(rootDir, 'dist', 'assets');
const cssFiles = fs.readdirSync(assetsDir).filter((f) => f.endsWith('.css'));
if (cssFiles.length === 0) {
  throw new Error('Compiled Tailwind CSS not found in dist/assets');
}
const compiledCss = cssFiles
  .map((f) => fs.readFileSync(path.join(assetsDir, f), 'utf8'))
  .join('\n');

console.log('2/4 Embedding CV PDF & experiment charts as Base64...');
const cvPath = path.join(rootDir, 'public/assets/aistudio/CV_SYAKIRA_NAILA_f498a4ae.pdf');
const cvBase64 = fs.readFileSync(cvPath).toString('base64');

const chartPaths = [
  'public/assets/aistudio/grafik_1_sign_verify_vs_kunci_7873c1e0.png',
  'public/assets/aistudio/grafik_2_keygen_0bc52bf9.png',
  'public/assets/aistudio/grafik_3_hash_30e7ee2f.png',
  'public/assets/aistudio/grafik_4_ukuran_dokumen_6813eec9.png',
];
const charts = chartPaths.map(
  (p) => 'data:image/png;base64,' + fs.readFileSync(path.join(rootDir, p)).toString('base64')
);

const embeddedScript = `window.__VERISIGN_EMBEDDED__ = ${JSON.stringify({
  cvBase64,
  charts,
})};`;

console.log('3/4 Bundling React + RSA-PSS app as browser IIFE...');
const result = await esbuild.build({
  entryPoints: [path.join(rootDir, 'src/main.tsx')],
  bundle: true,
  minify: true,
  format: 'iife',
  target: ['es2020'],
  jsx: 'automatic',
  write: false,
  define: {
    'process.env.NODE_ENV': '"production"',
  },
  loader: {
    '.css': 'empty',
  },
});

const bundleJs = result.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
const safeEmbedded = embeddedScript.replace(/<\/script/gi, '<\\/script');

console.log('4/4 Writing standalone VeriSignCV_Offline.html...');
const html = `<!doctype html>
<html lang="id">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>VeriSignCV — Verifikasi & Tanda Tangan Digital RSA-PSS (Offline)</title>
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link
      href="https://fonts.googleapis.com/css2?family=DM+Sans:ital,opsz,wght@0,9..40,400..700;1,9..40,400..700&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@500;600;700&display=swap"
      rel="stylesheet"
    />
    <style>${compiledCss}</style>
  </head>
  <body class="bg-slate-50 text-slate-900 antialiased selection:bg-blue-100 selection:text-blue-900">
    <div id="root"></div>
    <script>${safeEmbedded}</script>
    <script>${bundleJs}</script>
  </body>
</html>
`;

fs.writeFileSync(path.join(rootDir, 'public/VeriSignCV_Offline.html'), html, 'utf8');
fs.writeFileSync(path.join(rootDir, 'VeriSignCV_Offline.html'), html, 'utf8');
console.log(
  `Done! Generated VeriSignCV_Offline.html (${(Buffer.byteLength(html, 'utf8') / 1024).toFixed(1)} KB)`
);
