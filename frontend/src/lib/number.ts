// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A decimal in the reader's number format with a fixed number of digits, like toFixed: toFixed always wrote a dot,
 * so a Spanish page showed "45.2%" and "12.5W" beside counts reading "45,2". Display only: never feed the result to
 * CSS or arithmetic.
 */
import { formatLocale } from '@/lib/formatLocale';

export function formatDecimal(value: number, digits = 1, lng?: string): string {
  return new Intl.NumberFormat(formatLocale(lng), {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  }).format(value);
}

/**
 * A percentage for display: the reader's number format, at most `maxDigits` decimals, then "%". Values reach the UI
 * as raw ratios (a Proxmox node's CPU as 41.27272727272727, an RRD average as 12.000000001), which pages printed whole
 * ("41.2727272727%"), wider than their cards. A missing or non-numeric value is "-", never "null%" or "NaN%".
 */
export function formatPercent(value: number | string | null | undefined, maxDigits = 1, lng?: string): string {
  const n = typeof value === 'string' ? Number(value) : value;
  if (n === null || n === undefined || !Number.isFinite(n)) return '-';
  return `${new Intl.NumberFormat(formatLocale(lng), { maximumFractionDigits: maxDigits }).format(n)}%`;
}

/**
 * A measured value with its unit symbol for display: the reader's number format with grouping, at most `maxDigits`
 * decimals, a space before the unit ("45 °C", "12 500 kbps", "87,5 MB/s"). Pages wrote the raw number glued to the
 * unit ("45.123°C", "12500 kbps"); a missing or non-numeric value is "-".
 */
export function formatMeasure(
  value: number | string | null | undefined,
  unit: string,
  maxDigits = 1,
  lng?: string,
): string {
  const n = typeof value === 'string' && value.trim() !== '' ? Number(value) : value;
  if (typeof n !== 'number' || !Number.isFinite(n)) return '-';
  return `${new Intl.NumberFormat(formatLocale(lng), { maximumFractionDigits: maxDigits }).format(n)} ${unit}`;
}
