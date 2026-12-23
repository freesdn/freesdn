// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { StorageInventory } from '@/lib/api';

/** Alert levels that mean trouble now; EMERGENCY is TrueNAS's highest. */
const SEVERE = new Set(['CRITICAL', 'ALERT', 'EMERGENCY']);
/** Pool states in which its data cannot be reached. */
const POOL_DOWN = new Set(['FAULTED', 'OFFLINE', 'REMOVED', 'UNAVAIL', 'SUSPENDED']);

export const severeAlerts = (inv: StorageInventory): number =>
  inv.alerts.filter((a) => SEVERE.has((a.level ?? '').toUpperCase())).length;

/** Read over the WebSocket API only: over REST a backend without `unread` answers them empty. */
const WS_ONLY = new Set(['alerts', 'services', 'snapshot_tasks', 'replication', 'cloudsync']);

/** Whether the appliance gave this part. An empty list it did not give says nothing about the appliance. */
export const wasRead = (inv: StorageInventory, part: string): boolean =>
  inv.unread ? !inv.unread.includes(part) : inv.transport === 'ws' || !WS_ONLY.has(part);

/** The server's summary, raised by what the same answer shows: it calls UNAVAIL a warning and passes over SUSPENDED and EMERGENCY. */
export function applianceHealth(inv: StorageInventory): 'ok' | 'warning' | 'error' {
  if (inv.health.status === 'error' || severeAlerts(inv) > 0 || inv.pools.some((p) => POOL_DOWN.has((p.status ?? '').toUpperCase()))) return 'error';
  return inv.health.status === 'warning' || inv.pools.some((p) => !p.healthy) ? 'warning' : 'ok';
}
