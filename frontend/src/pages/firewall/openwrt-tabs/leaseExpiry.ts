// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * When an OpenWrt DHCP lease runs out. The adapter reads leases through `luci-rpc getDHCPLeases`, which sends
 * `expires` as the seconds left (0 once it has run out) and `false` for a lease without an end. The page read it as
 * an epoch time and showed every lease expiring in January 1970. A dnsmasq lease file does carry epoch times, so a
 * value that can only be one (after 2001) is still read as a moment.
 */
export type LeaseExpiry =
  | { kind: 'unknown' }
  | { kind: 'unlimited' }
  | { kind: 'expired' }
  | { kind: 'in'; seconds: number }
  | { kind: 'at'; date: Date };

const EPOCH_FLOOR = 1_000_000_000;

export function leaseExpiry(expires: unknown, now: number = Date.now()): LeaseExpiry {
  if (expires === false) return { kind: 'unlimited' };
  const n = typeof expires === 'number' ? expires : typeof expires === 'string' && expires.trim() !== '' ? Number(expires) : NaN;
  if (!Number.isFinite(n)) return { kind: 'unknown' };
  if (n >= EPOCH_FLOOR) {
    const date = new Date(n * 1000);
    return date.getTime() <= now ? { kind: 'expired' } : { kind: 'at', date };
  }
  if (n <= 0) return { kind: 'expired' };
  return { kind: 'in', seconds: n };
}

/**
 * A lease row's expiry. Since bcc0a18fb the backend also sends `status` ("expired" once run out), `expires_in`
 * (seconds, null when unlimited) and `expires_at` (ISO end time); they win over reading `expires` here, which stays
 * the fallback for an older backend. `expires_in` is null for both an unlimited and an unreadable value, so the
 * unlimited case is still told by `expires === false`.
 */
export function leaseRowExpiry(row: Record<string, unknown>, now: number = Date.now()): LeaseExpiry {
  if (row.status === 'expired') return { kind: 'expired' };
  if (typeof row.expires_in === 'number') return row.expires_in > 0 ? { kind: 'in', seconds: row.expires_in } : { kind: 'expired' };
  return leaseExpiry(row.expires, now);
}

/** The lease's end time as the backend computed it, for a tooltip; null when it has none. */
export function leaseEndsAt(row: Record<string, unknown>): Date | null {
  if (typeof row.expires_at !== 'string' || !row.expires_at) return null;
  const d = new Date(row.expires_at);
  return Number.isNaN(d.getTime()) ? null : d;
}
