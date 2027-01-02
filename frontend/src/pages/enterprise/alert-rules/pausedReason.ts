// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { AlertRule } from '@/lib/api/types';

type Translate = (key: string, options?: Record<string, unknown>) => string;

const KNOWN_CODES = new Set([
  'author_cannot_edit', 'author_lacks_all_sites', 'author_lacks_site',
  'conditions_unreadable', 'comparison_unreadable', 'targets_gone', 'event_never_recorded',
  'pattern_unreadable',
]);

/**
 * Why the worker no longer evaluates a rule, in the reader's language; null while the rule runs.
 * A code this page does not know, or a site reason without the site's name, falls back to the
 * backend's English text rather than saying nothing.
 */
export function pausedReasonText(
  t: Translate,
  rule: Pick<AlertRule, 'paused_reason' | 'paused_reason_code' | 'paused_site_name'>,
): string | null {
  const code = rule.paused_reason_code ?? null;
  if (!code && !rule.paused_reason) return null;
  if (code && KNOWN_CODES.has(code) && (code !== 'author_lacks_site' || rule.paused_site_name)) {
    return t(`AlertRulesPage.paused.reasons.${code}`, { site: rule.paused_site_name ?? '' });
  }
  return rule.paused_reason ?? null;
}

/**
 * Whether the rule itself is the reason, not its author: a reason without a code, or with one that is not about the
 * author. It counts an event nobody records,
 * its comparison, its conditions, its count or its window cannot be read, or everything it names is deleted (its alerts
 * ended with that).
 * The reason says what to change; saving the rule unchanged does not make it run.
 */
export function pausedByItsConditions(rule: Pick<AlertRule, 'paused_reason' | 'paused_reason_code'>): boolean {
  return !!rule.paused_reason && !rule.paused_reason_code?.startsWith('author_');
}
