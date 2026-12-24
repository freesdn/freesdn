// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { GatewayConnection } from '@/lib/api';

/**
 * Whether a gateway answers, or null while nobody knows: a new record starts with `is_online: false` although FreeSDN
 * has neither reached nor synchronized it yet, and a red "Offline" there reads like a fault.
 */
export function gatewayOnline(gw: Pick<GatewayConnection, 'is_online' | 'last_seen_at' | 'last_sync_at'>): boolean | null {
  if (gw.is_online) return true;
  return gw.is_online === false && (gw.last_seen_at || gw.last_sync_at) ? false : null;
}
