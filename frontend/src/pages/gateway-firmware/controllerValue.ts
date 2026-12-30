// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Values of the /gateway/* tool pages as the controller sends them. FreeSDN passes these rows through, and several
 * of their fields have no documented shape (a backup's time and size, a tunnel's last handshake), so each helper
 * formats a value it can read and prints any other as it was sent, never "Invalid Date" or a made-up zero.
 */
import { formatBytes } from '@/lib/bytes';
import { formatDateTime } from '@/lib/formatLocale';
import { formatMeasure } from '@/lib/number';

const isMissing = (value: unknown): boolean => value === null || value === undefined || value === '';

/** A number, or a string that is one; null for anything else. */
function asNumber(value: unknown): number | null {
  const n = typeof value === 'string' && value.trim() !== '' ? Number(value) : value;
  return typeof n === 'number' && Number.isFinite(n) ? n : null;
}

/** An ISO timestamp, or an epoch in seconds or milliseconds, as a date and time; a day without a time as that day. */
export function controllerTime(value: unknown): string {
  if (isMissing(value)) return '-';
  const n = asNumber(value);
  // Epochs of this century: below 1e9 it is some other count (seconds since the handshake), not a moment.
  if (n !== null) {
    if (n >= 1e12) return formatDateTime(n);
    if (n >= 1e9 && n < 1e11) return formatDateTime(n * 1000);
    return String(value);
  }
  const text = String(value);
  const day = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
  if (day) return formatDateTime(new Date(Number(day[1]), Number(day[2]) - 1, Number(day[3])), 'date');
  if (/^\d{4}-\d{2}-\d{2}[T ]/.test(text) && Number.isFinite(Date.parse(text))) return formatDateTime(new Date(text));
  return text;
}

/** A count of bytes as a size. */
export function controllerBytes(value: unknown): string {
  if (isMissing(value)) return '-';
  const n = asNumber(value);
  return n === null ? String(value) : formatBytes(n);
}

/** A number with the unit the controller documents for it. */
export function controllerMeasure(value: unknown, unit: string): string {
  if (isMissing(value)) return '-';
  const n = asNumber(value);
  return n === null ? String(value) : formatMeasure(n, unit);
}

/** The state of a row that has one: its own word, or its on/off switch; null when it says neither. */
export function controllerState(row: Record<string, unknown>): string | null {
  if (!isMissing(row.status)) return String(row.status);
  if (typeof row.enable === 'boolean') return row.enable ? 'enabled' : 'disabled';
  return null;
}
