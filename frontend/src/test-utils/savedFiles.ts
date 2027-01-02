// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { vi } from 'vitest';

/** The files a page hands to the browser, in order. Call it before the button is pressed. */
export function savedFiles() {
  const files: { name: string; text: string; bytes: Uint8Array }[] = [];
  const parts: Promise<void>[] = [];
  let last: Blob;
  vi.spyOn(URL, 'createObjectURL').mockImplementation((blob) => { last = blob as Blob; return 'blob:x'; });
  vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    const { download } = this;
    parts.push(last.arrayBuffer().then((data) => {
      const bytes = new Uint8Array(data);
      files.push({ name: download, bytes, text: new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes) });
    }));
  });
  return {
    files,
    /** The only file, once it is there. */
    one: async () => {
      await vi.waitFor(() => { if (!parts.length) throw new Error('No file was saved'); }, { timeout: 5000 });
      await Promise.all(parts);
      if (files.length !== 1) throw new Error(`${files.length} files were saved`);
      return files[0];
    },
  };
}
