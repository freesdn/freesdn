// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

const REACHABLE = new Set(['online', 'registered', 'ringing', 'in_call', 'dnd']);

/**
 * Whether a phone answers. A phone that rings, is in a call or is set to "do not disturb" does: the server's own
 * device list counts it as online too (modules/voip/module.py, status_map).
 */
export function isPhoneOnline(status: string | null | undefined): boolean {
  return REACHABLE.has(status ?? '');
}
