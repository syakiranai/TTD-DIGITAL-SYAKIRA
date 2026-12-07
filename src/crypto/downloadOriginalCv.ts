import { base64ToBytes } from './rsapss';
import { REFERENCE_OWNER } from '../data/referenceData';

export async function downloadOriginalCv(): Promise<void> {
  const embedded = (
    window as unknown as { __VERISIGN_EMBEDDED__?: { cvBase64?: string } }
  ).__VERISIGN_EMBEDDED__;

  let docBytes: Uint8Array;
  if (embedded?.cvBase64) {
    docBytes = base64ToBytes(embedded.cvBase64);
  } else {
    const response = await fetch(REFERENCE_OWNER.documentPath);
    if (!response.ok) {
      throw new Error('Gagal mengunduh berkas CV asli.');
    }
    docBytes = new Uint8Array(await response.arrayBuffer());
  }

  const copy = new Uint8Array(docBytes.length);
  copy.set(docBytes);
  const blob = new Blob([copy], { type: 'application/pdf' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = REFERENCE_OWNER.documentName;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
