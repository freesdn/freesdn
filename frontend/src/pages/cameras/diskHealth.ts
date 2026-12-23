// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What a recorder's disks say about themselves. A disk that says nothing is not known: neither fine nor at fault. */

export type DiskState = 'ok' | 'bad' | 'unknown';

interface Disk { status?: string | null; smart_status?: string | null }

const GOOD = new Set(['ok', 'good', 'normal', 'passed']);
/** No news about its health: a sleeping disk, or a test that is still running. */
const NO_NEWS = new Set(['', 'unknown', 'idle', 'testing']);

/** One word from the recorder. ISAPI sends lower case ("ok"); other firmware and the demo send "OK". */
export function diskState(word?: string | null): DiskState {
  const s = (word ?? '').trim().toLowerCase();
  if (NO_NEWS.has(s)) return 'unknown';
  return GOOD.has(s) ? 'ok' : 'bad';
}

/**
 * All disks together, from the disks themselves. The server's own counts are used only without a list: they took a
 * missing S.M.A.R.T. answer for a healthy disk and "testing" for a fault, or leave out a disk they know nothing about.
 */
export function diskHealth(storage: { disks?: Disk[] | null; unhealthy_count?: number }): { state: DiskState; bad: number; unknown: number; ok: number } {
  const states = (storage.disks ?? []).map((d) => {
    const both = [diskState(d.status), diskState(d.smart_status)];
    return both.includes('bad') ? 'bad' : both.includes('ok') ? 'ok' : 'unknown';
  });
  const count = (state: DiskState) => states.filter((s) => s === state).length;
  const bad = states.length ? count('bad') : storage.unhealthy_count ?? 0;
  const unknown = count('unknown');
  return { state: bad ? 'bad' : unknown || !states.length ? 'unknown' : 'ok', bad, unknown, ok: count('ok') };
}
