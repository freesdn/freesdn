// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A service OPNsense marks locked (pf, webgui, configd, login, routing,
 * sysctl): its own GUI offers only Restart for it, and FreeSDN refuses to stop
 * it (a 409), as stopping one can switch the firewall off or cut FreeSDN off.
 * The flag comes in the service row's ``raw`` (OPNsense's own row).
 */
export function serviceIsLocked(svc: unknown): boolean {
  if (!svc || typeof svc !== 'object') return false;
  const row = svc as { locked?: unknown; raw?: { locked?: unknown } | null };
  const value = row.locked ?? row.raw?.locked;
  return value === true || value === 1 || value === '1';
}
