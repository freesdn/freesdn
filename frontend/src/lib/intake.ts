// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Files a person gives to FreeSDN: what is said before one is sent, and when the answer to it is lost. */
import i18n from 'i18next';
import { formatBytes } from './bytes';
import { getApiErrorMessage, parseApiError } from './api/errors';

/**
 * The web server in front takes a request up to 50 MB, with the lines around the file (Caddyfile, nginx.conf and
 * nginx/*.conf; four routes have a limit of their own). It hangs up on a longer one while the browser still sends, so
 * the page read "Could not reach the FreeSDN server".
 */
export const UPLOAD_MAX = 50_000_000 - 10_000;
/** The first restore and a firmware image: the server's own limits, for which the web server has room. */
export const VAULT_MAX = 200 * 1024 ** 2;
export const FIRMWARE_MAX = 500 * 1024 ** 2;
/** How much of a packed configuration file the server unpacks (MAX_BACKUP_IMPORT_BYTES). */
export const CONFIG_UNPACKED_MAX = 200 * 1024 ** 2;

interface Rules {
  max?: number;
  /** The endings this place takes, in small letters: ['.zip']. */
  ends?: string[];
  /** What it takes, in words, for the sentence: "a ZIP file". Goes with `ends`. */
  takes?: string;
}

/** Why this file cannot be right here, or undefined. */
export function fileProblem(file: File, { max = UPLOAD_MAX, ends, takes }: Rules = {}): string | undefined {
  const name = file.name, unit = max === UPLOAD_MAX ? { base: 1000 as const } : {};
  if (ends && !ends.some((end) => name.toLowerCase().endsWith(end))) {
    return i18n.t('common:intake.file.type', { name, takes: takes ?? ends.join(', ') });
  }
  if (file.size === 0) return i18n.t('common:intake.file.empty', { name });
  if (file.size > max) return i18n.t('common:intake.file.tooBig', { name, size: formatBytes(file.size, unit), max: formatBytes(max === UPLOAD_MAX ? 50_000_000 : max, unit) });
  return undefined;
}

/** A picture, a film, a PDF or an Office file, by what the browser calls it. */
export const isDocument = (file: File) =>
  /^(image|audio|video)\/|pdf|msword|ms-excel|ms-powerpoint|officedocument|opendocument|text\/(csv|html)/.test(file.type)
  || /\.(xlsx?|docx?|pptx?|pdf|csv|html?|png|jpe?g|gif|webp|svg|mp4)$/i.test(file.name);

/**
 * The text of a file as its editor saved it. Notepad and Excel write UTF-16 or put a mark in front of UTF-8. Null when
 * the bytes are neither: an old code page such as Windows-1252, or no text at all.
 */
export async function textOf(file: Blob): Promise<string | null> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const utf16 = bytes[0] === 0xff && bytes[1] === 0xfe ? 'utf-16le' : bytes[0] === 0xfe && bytes[1] === 0xff ? 'utf-16be' : null;
  try {
    return new TextDecoder(utf16 ?? 'utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** The same file, packed with gzip. */
export async function packed(file: File): Promise<File> {
  const bytes = await new Response(file.stream().pipeThrough(new CompressionStream('gzip'))).blob();
  return new File([bytes], `${file.name}.gz`, { type: 'application/gzip' });
}

/**
 * A text file as it is, packed, without the mark in front of UTF-8. It never stands in the page: a file of 200 MB, read
 * and written again, took several times that. Null for UTF-16, which the server does not read.
 */
export async function packedText(file: File): Promise<File | null> {
  const head = new Uint8Array(await file.slice(0, 3).arrayBuffer());
  if ((head[0] === 0xff && head[1] === 0xfe) || (head[0] === 0xfe && head[1] === 0xff)) return null;
  const marked = head[0] === 0xef && head[1] === 0xbb && head[2] === 0xbf;
  return packed(marked ? new File([file.slice(3)], file.name) : file);
}

/** The request left, and no answer came: the server may have done the work. */
export const answerLost = (error: unknown) => {
  const { kind, unanswered } = parseApiError(error);
  return unanswered || kind === 'network' || kind === 'timeout';
};

/** Chrome refuses to send a file that was saved again after it was chosen, and calls that a network error. */
async function changedSince(file: File): Promise<boolean> {
  try {
    await file.slice(0, 1).arrayBuffer();
    return false;
  } catch {
    return true;
  }
}

/** Why the file did not get in: `lost` when no answer came, for the server may have done the work. */
export async function uploadFailure(error: unknown, file: File, lost: string, fallback?: string): Promise<{ text: string; chooseAgain?: boolean }> {
  if (!answerLost(error)) return { text: getApiErrorMessage(error, fallback) };
  if (await changedSince(file)) return { text: i18n.t('common:intake.changed', { name: file.name }), chooseAgain: true };
  return { text: lost };
}

/** A box that stops at a length cuts a pasted text there without a word. It takes the text, and this says what is too much. */
export function tooLong(text: string, max: number): string | undefined {
  if (text.length <= max) return undefined;
  // As the server counts: a character outside the first plane is one.
  const length = Array.from(text).length;
  return length > max ? i18n.t('common:intake.tooLong', { length, max }) : undefined;
}
