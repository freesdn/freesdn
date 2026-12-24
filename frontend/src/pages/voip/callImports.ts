// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the last import of call records left out, per PBX. The server keeps the outcome on the PBX
 * (`settings.cdr_sync`), because a PBX that gives no call records and one that nobody called look the same in the
 * list. The page never read it until 2026-12-23.
 */
import { formatDateTime } from '@/lib/formatLocale';
import type { PBXSystem } from './types';

export interface CallImportGaps {
  /** PBXs without a FreePBX Admin API application: they are not asked for calls. */
  none: string[];
  /** The last import failed; `through` is the last day read, when there is one. */
  failed: { name: string; reason: string; through: string | null }[];
  /** Days with more calls than an import takes. */
  partial: { name: string; days: string[] }[];
}

const DAY = /^\d{4}-\d{2}-\d{2}$/;
/** A calendar day of the PBX, whatever the browser's time zone. */
const shownDay = (day: string) => formatDateTime(new Date(`${day}T12:00:00`), 'date');

export function callImportGaps(systems: PBXSystem[] | undefined): CallImportGaps {
  const gaps: CallImportGaps = { none: [], failed: [], partial: [] };
  for (const { name, is_active, settings } of systems ?? []) {
    const state = settings?.cdr_sync as { status?: unknown; error?: unknown; read_through?: unknown; truncated_days?: unknown } | null | undefined;
    // A PBX that is switched off is not imported from; what its last run said is old.
    if (!is_active || !state || typeof state !== 'object') continue;
    if (state.status === 'unsupported') gaps.none.push(name);
    if (state.status === 'error') {
      const through = typeof state.read_through === 'string' && DAY.test(state.read_through) ? shownDay(state.read_through) : null;
      gaps.failed.push({ name, reason: typeof state.error === 'string' ? state.error : '', through });
    }
    const days = Array.isArray(state.truncated_days) ? state.truncated_days.filter((d): d is string => typeof d === 'string' && DAY.test(d)) : [];
    if (days.length > 0) gaps.partial.push({ name, days: days.map(shownDay) });
  }
  return gaps;
}
