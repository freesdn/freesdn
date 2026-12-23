// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { formatSpan, formatUnit } from '@/lib/duration';

/**
 * How often the server syncs at most, whatever interval a controller or gateway has stored. These are the defaults of
 * CONTROLLER_SYNC_MIN_INTERVAL_SECONDS and GATEWAY_SYNC_MIN_INTERVAL_SECONDS (backend/app/core/config.py). An operator
 * can change them: GET /system/sync-intervals tells the value in force (hooks/useSyncFloor.ts), and where a server does
 * not have it yet, the texts say "by default".
 */
export const CONTROLLER_SYNC_FLOOR = 600;
export const GATEWAY_SYNC_FLOOR = 1800;

export type SyncKind = 'controller' | 'gateway';

/**
 * The stored interval, with the server's default minimum behind it where the stored one is shorter. Where the server
 * tells its minimum (`known`), the interval that applies.
 */
export function syncIntervalText(seconds: number, kind: SyncKind, t: (key: string) => string, known?: number): string {
  const floor = kind === 'controller' ? CONTROLLER_SYNC_FLOOR : GATEWAY_SYNC_FLOOR;
  const own = formatUnit(Math.max(seconds, known ?? 0), 'second');
  if (known !== undefined) return own;
  return seconds < floor ? `${own} (${t(`common:syncFloor.${kind}`)})` : own;
}

/** Beside the box for an interval: the minimum the server told, and what becomes of a shorter one. */
export function shortestIntervalText(known: number, t: (key: string, values: Record<string, unknown>) => string): string {
  const time = formatSpan(known, { smallest: known % 60 === 0 ? 'minute' : 'second' });
  return t('common:syncFloor.raised', { seconds: known, time });
}
