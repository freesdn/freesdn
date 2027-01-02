// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Minimal client-side CSV export helpers.
 *
 * Used by inventory/detail tables (channels, SMART attributes, recording
 * segments, etc.) to let operators export a manifest for ticketing/compliance.
 */

import { saveFile } from './saveFile';

export interface CsvColumn<T> {
  key: keyof T | string;
  header: string;
  /** Optional value accessor; defaults to row[key]. */
  value?: (row: T) => unknown;
}

/**
 * What a spreadsheet can take for a formula: = + - @, also after blanks, and in the full width a Chinese keyboard
 * types. A Spanish or German one starts a new cell after each semicolon, so what follows one counts as a start too.
 */
const SIGN = '[=+\\-@\uFF1D\uFF0B\uFF0D\uFF20]';
const FORMULA = new RegExp(`^[\\s\\u200B]*${SIGN}|^[\\t\\r\\n]`);
const FORMULA_AFTER_SEMICOLON = new RegExp(`;(?=[\\s\\u200B]*${SIGN})`, 'g');

export function escapeCell(v: unknown): string {
  let s = v == null ? '' : String(v);
  // neutralize spreadsheet formula injection. A cell that starts
  // with = + - @ (or tab/CR) is interpreted as a formula by Excel/LibreOffice/
  // Sheets and can execute (DDE / data exfil). Our exports carry untrusted,
  // device-reported data (channel/SMART names, etc.), so prefix a single quote
  // to force text, the displayed value is unchanged.
  // ...but a NEGATIVE NUMBER is not a formula. Prefixing one turns the cell into
  // text, so a signal_strength of -67 dBm exported as '-67 and could no longer be
  // sorted, filtered or charted. This surfaced when 18 pages were routed onto this
  // helper: their own escapers had no guard, so numbers had always come through.
  // A bare numeric literal cannot execute -- a formula needs an operator or
  // function after the sign ("-1+1", "-CMD()"), neither of which matches the
  // numeric pattern. Exempt strict numerics only.
  const isPlainNumber = /^-?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(s);
  if (!isPlainNumber && FORMULA.test(s)) {
    s = `'${s}`;
  }
  s = s.replace(FORMULA_AFTER_SEMICOLON, ";'");
  // Quote if the cell contains a comma, quote, CR or LF (RFC 4180).
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** Serialize rows to a CSV string. With columns, controls order + headers. */
export function toCsv<T>(rows: T[], columns?: CsvColumn<T>[]): string {
  const cols: CsvColumn<T>[] =
    columns ??
    (rows.length
      ? Object.keys(rows[0] as Record<string, unknown>).map((k) => ({ key: k, header: k }))
      : []);
  if (!cols.length) return '';
  const head = cols.map((c) => escapeCell(c.header)).join(',');
  const body = rows
    .map((r) =>
      cols
        .map((c) =>
          escapeCell(c.value ? c.value(r) : (r as Record<string, unknown>)[c.key as string]),
        )
        .join(','),
    )
    .join('\n');
  return `${head}\n${body}`;
}

/** The name of a file that does not hold every row says so. The file is read later, when no message is on the screen. */
export function cutFileName(name: string, rows: number, total: number | 'more'): string {
  if (total === 'more') return `${name}-first-${rows}`;
  return total > rows ? `${name}-first-${rows}-of-${total}` : name;
}

/** A moment that a device wrote, with its zone. A recorder can leave the zone out; the page reads such a time the same way. */
export function csvTime(value: string | null | undefined): string {
  const at = new Date(value ?? '');
  return Number.isNaN(at.getTime()) ? (value ?? '') : at.toISOString();
}

const BOM = '\uFEFF';

/** Trigger a browser download of CSV content. */
export function downloadCsv(filename: string, csv: string): void {
  // Prepend a UTF-8 BOM so Excel renders non-ASCII correctly.
  saveFile(filename.endsWith('.csv') ? filename : `${filename}.csv`, new Blob([BOM, csv], { type: 'text/csv;charset=utf-8;' }));
}

/** Saves a CSV the server wrote. It has no byte-order mark, and without one Excel reads "交换机" and "é" in the local code page. */
export async function saveServerCsv(filename: string, file: Blob): Promise<void> {
  const [a, b, c] = new Uint8Array(await file.slice(0, 3).arrayBuffer());
  const marked = a === 0xef && b === 0xbb && c === 0xbf;
  saveFile(filename, new Blob(marked ? [file] : [BOM, file], { type: 'text/csv;charset=utf-8;' }));
}
