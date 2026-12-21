// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A WireGuard transfer counter. OPNsense 26.x answers byte counts as integers (0 when the counter is missing);
 * an older box passes its own answer through, which may be a string or absent: that is shown as it is.
 */
import { formatDecimal } from '@/lib/number';

export function transferBytes(value: unknown): string {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    return typeof value === 'string' && value ? value : '-';
  }
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let n = value;
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i += 1; }
  return i === 0 ? `${n} B` : `${formatDecimal(n, n < 10 ? 1 : 0)} ${units[i]}`;
}
