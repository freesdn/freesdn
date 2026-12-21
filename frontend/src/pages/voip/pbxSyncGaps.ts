// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a FreePBX full sync could not read. Since db506d619 the sync result (and its "done" progress event) lists
 * every read it could not make in `errors`, each "<label>: <reason>" ("Trunk: FreePBX offers this only on its admin
 * web pages..."). A PBX with only the API application gets about sixteen with the same reason, so entries that share
 * a reason are grouped: the reason once, with the parts it covers.
 */
import { formatLocale } from '@/lib/formatLocale';

export type SyncGapGroup = { reason: string; labels: string[] };

export function groupSyncGaps(errors: unknown): SyncGapGroup[] {
  if (!Array.isArray(errors)) return [];
  const groups = new Map<string, string[]>();
  for (const entry of errors) {
    if (typeof entry !== 'string' || !entry.trim()) continue;
    const at = entry.indexOf(': ');
    // An entry without a label is its own reason.
    const label = at > 0 ? entry.slice(0, at).trim() : '';
    const reason = (at > 0 ? entry.slice(at + 2) : entry).trim();
    const labels = groups.get(reason) ?? [];
    if (label && !labels.includes(label)) labels.push(label);
    groups.set(reason, labels);
  }
  return [...groups].map(([reason, labels]) => ({ reason, labels }));
}

/** How many reads failed (entries, not groups). */
export function countSyncGaps(errors: unknown): number {
  return Array.isArray(errors) ? errors.filter((e) => typeof e === 'string' && e.trim()).length : 0;
}

/** "Trunk, Queues and IVRs" in the reader's language. */
export function joinLabels(labels: string[], lng?: string): string {
  // Intl.ListFormat is in every browser FreeSDN supports; the project's TypeScript lib predates its types.
  const ListFormat = (Intl as unknown as {
    ListFormat?: new (locale: string, opts: { type: 'conjunction' }) => { format(items: string[]): string };
  }).ListFormat;
  try {
    if (ListFormat) return new ListFormat(formatLocale(lng), { type: 'conjunction' }).format(labels);
  } catch {
    // fall through
  }
  return labels.join(', ');
}
