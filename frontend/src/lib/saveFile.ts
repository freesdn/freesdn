// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** What no file name may hold on Windows, control characters, and marks that turn the reading direction. */
// eslint-disable-next-line no-control-regex
const NOT_IN_A_NAME = /[\\/:*?"<>|\u0000-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g;

/**
 * A name somebody gave a camera or a recorder, as a part of a file name. Accents and Chinese stay: "前门" was saved
 * as "__", and "Entrée" as "Entr_e".
 */
export function fileNamePart(name: string | null | undefined, fallback: string): string {
  const part = (name ?? '').normalize('NFC').replace(NOT_IN_A_NAME, ' ').trim().replace(/\s+/g, '_').replace(/^[._]+|[._]+$/g, '');
  return [...part].slice(0, 80).join('') || fallback;
}

/** The instant with its zone, "2026-12-31_16-05-09Z": the same on every computer, and in order in a folder. */
export function fileNameTime(at: number | Date = Date.now()): string {
  return new Date(at).toISOString().slice(0, 19).replace('T', '_').replace(/:/g, '-') + 'Z';
}

/** Hands a file to the browser to save. */
export function saveFile(filename: string, file: Blob): void {
  const url = URL.createObjectURL(file);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  // Safari reads a large file only after the click.
  const revoke = URL.revokeObjectURL.bind(URL);
  setTimeout(() => revoke(url), 1000);
}
