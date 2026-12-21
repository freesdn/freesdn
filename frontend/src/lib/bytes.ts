// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Byte sizes in the reader's number format. Seventeen pages each had their own copy built on toFixed, so a Spanish
 * page wrote "1.5 MB" beside counts that read "1,5". The options keep what each page chose: how many decimals,
 * whether trailing zeros stay ("2.0 GB", like toFixed) or go ("2 GB", like parseFloat), IEC labels (KiB) where a
 * vendor reports binary units, and base 1000 where a page counted in decimal units.
 */
import { formatLocale } from '@/lib/formatLocale';

const LABELS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
const IEC_LABELS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];

export interface FormatBytesOptions {
  /** Most digits after the decimal point (default 1). */
  decimals?: number;
  /** Keep trailing zeros, as toFixed did (default false: "2 GB", as parseFloat(toFixed) did). */
  fixed?: boolean;
  /** 1024 (default) or 1000. */
  base?: 1000 | 1024;
  /** KiB/MiB labels instead of KB/MB. */
  iec?: boolean;
  /** Language override, mostly for tests. */
  lng?: string;
}

export function formatBytes(bytes: number, options: FormatBytesOptions = {}): string {
  const { decimals = 1, fixed = false, base = 1024, iec = false, lng } = options;
  if (!Number.isFinite(bytes)) return '-';
  if (bytes < 0) return `-${formatBytes(-bytes, options)}`;
  const labels = iec ? IEC_LABELS : LABELS;
  const i = bytes < base ? 0 : Math.min(Math.floor(Math.log(bytes) / Math.log(base)), labels.length - 1);
  const digits = i === 0 ? 0 : decimals;
  const value = new Intl.NumberFormat(formatLocale(lng), {
    minimumFractionDigits: fixed ? digits : 0,
    maximumFractionDigits: digits,
    useGrouping: false,
  }).format(bytes / base ** i);
  return `${value} ${labels[i]}`;
}
