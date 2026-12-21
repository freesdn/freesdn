// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
//
// The rule form's action rows and the actions they save. The form edits one target per action (a webhook's URL, an
// email address, a Slack channel); everything else an action holds is kept as stored. The backend hides a stored
// webhook URL or recipient behind a mask ("***REDACTED:<hex>***") and keeps the stored value when the same mask
// comes back at the same place, so a hidden target is shown empty and, left empty, saved back unchanged.
import type { AutomationAction } from '@/lib/api/types';

export const MASK_RE = /^\*\*\*REDACTED:[0-9a-f]+\*\*\*$/i;

/** Where each action type reads its target; types not listed have no target the form edits. */
export const TARGET_KEY: Record<string, 'url' | 'to' | 'channel'> = {
  'notify.webhook': 'url',
  'notify.email': 'to',
  'notify.slack': 'channel',
};

/** Plain text an action carries over a change of type; anything else (targets, hidden settings) is dropped. */
const CARRIED = ['title', 'subject', 'body', 'message'] as const;

export interface ActionRow {
  /** Index of the stored action this row edits; null for an action added in this form. */
  origin: number | null;
  action_type: string;
  /** The target as typed; empty for a hidden stored target the user has not replaced. */
  target: string;
  /** The stored target is hidden behind a mask (only while the row keeps its stored type). */
  hidden: boolean;
}

export function newActionRow(actionType = 'notify.in_app'): ActionRow {
  return { origin: null, action_type: actionType, target: '', hidden: false };
}

function storedTarget(action: AutomationAction): unknown {
  const key = TARGET_KEY[action.action_type];
  if (!key) return undefined;
  const params = action.params ?? {};
  return params[key] ?? params.recipient;
}

export function rowsFromActions(actions: AutomationAction[] | undefined): ActionRow[] {
  if (!actions || actions.length === 0) return [newActionRow()];
  return actions.map((a, i) => {
    const raw = storedTarget(a);
    const hidden = typeof raw === 'string' && MASK_RE.test(raw);
    return { origin: i, action_type: a.action_type, target: !hidden && typeof raw === 'string' ? raw : '', hidden };
  });
}

/** Whether a row still holds its stored, hidden target (stored type, nothing typed over it). */
export function keepsHidden(row: ActionRow, original: AutomationAction[] | undefined): boolean {
  if (row.origin === null || !row.hidden || row.target.trim() !== '') return false;
  return original?.[row.origin]?.action_type === row.action_type;
}

export type TargetProblem = 'required' | 'url' | 'email' | null;

export function targetProblem(row: ActionRow, original: AutomationAction[] | undefined): TargetProblem {
  const key = TARGET_KEY[row.action_type];
  if (!key || keepsHidden(row, original)) return null;
  const v = row.target.trim();
  // Only email needs a target here. An empty Slack channel or webhook URL is sent to the provider's own channel
  // or URL (notification.py: `recipient or self.default_channel`, `recipient or self.url`), as the old form saved
  // them with no params; requiring one blocked editing such a rule's name (review 2026-12-19).
  if (!v) return key === 'to' ? 'required' : null;
  if (key === 'url') {
    try {
      const u = new URL(v);
      return u.protocol === 'http:' || u.protocol === 'https:' ? null : 'url';
    } catch {
      return 'url';
    }
  }
  if (key === 'to' && !/^[^\s@]+@[^\s@]+$/.test(v)) return 'email';
  return null;
}

/** The actions to save. A stored action keeps its params; a changed type keeps only plain text; new ones get the target. */
export function actionsFromRows(rows: ActionRow[], original: AutomationAction[] | undefined): AutomationAction[] {
  return rows.map((row) => {
    const key = TARGET_KEY[row.action_type];
    const target = row.target.trim();
    const stored = row.origin !== null ? original?.[row.origin] : undefined;
    if (stored && stored.action_type === row.action_type) {
      const params = { ...(stored.params ?? {}) };
      if (key && target) params[key] = target;
      return { ...stored, params };
    }
    const params: Record<string, unknown> = {};
    if (stored) for (const k of CARRIED) if (typeof stored.params?.[k] === 'string') params[k] = stored.params[k];
    if (key && target) params[key] = target;
    const base = stored ? { delay_seconds: stored.delay_seconds, continue_on_error: stored.continue_on_error } : {};
    return { ...base, action_type: row.action_type, params };
  });
}

/**
 * A stored action that still holds a hidden setting must stay where it is: the backend refuses a mask that moved.
 * Removing a row shifts every row after it, so a row can go only when no row after it would still send a mask back
 * (typing a later hidden target again replaces its mask and frees the removal).
 */
export function canRemoveRow(rows: ActionRow[], index: number, original: AutomationAction[] | undefined): boolean {
  if (rows.length <= 1) return false;
  return !rows.slice(index + 1).some((r) => holdsHiddenSetting(r, original));
}

/** The row saves a stored action whose params still hold a mask anywhere (a target, a fabric setting, a header). */
export function holdsHiddenSetting(row: ActionRow, original: AutomationAction[] | undefined): boolean {
  // What this row would save: a hidden target typed over is replaced, so only masks that would be sent back count.
  return JSON.stringify(actionsFromRows([row], original)[0].params ?? {}).includes('***REDACTED:');
}
