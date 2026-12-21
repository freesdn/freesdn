// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The IDS service state, or null when the answer does not say. OPNsense's service status answers
 * `{"status": "running" | "stopped" | "disabled"}`; a boolean `running` is read too. A failed read answers `{}`,
 * which is not "Stopped".
 */
export function idsServiceState(status: unknown): 'running' | 'stopped' | 'disabled' | null {
  if (!status || typeof status !== 'object') return null;
  const s = status as { running?: unknown; status?: unknown };
  if (typeof s.running === 'boolean') return s.running ? 'running' : 'stopped';
  return s.status === 'running' || s.status === 'stopped' || s.status === 'disabled' ? s.status : null;
}
