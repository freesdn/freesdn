// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { pausedByItsConditions, pausedReasonText } from '../pausedReason';

const t = (key: string) => key;

describe('who has to do something about a paused rule', () => {
  it('is somebody with access when the author lost it', () => {
    for (const paused_reason_code of ['author_cannot_edit', 'author_lacks_all_sites', 'author_lacks_site'] as const) {
      expect(pausedByItsConditions({ paused_reason: 'x', paused_reason_code })).toBe(false);
    }
  });

  it('is the rule itself for a reason without a code, and for a code that is not about the author', () => {
    expect(pausedByItsConditions({ paused_reason: 'Everything it names is deleted' })).toBe(true);
    const rule = { paused_reason: 'Everything it names is deleted', paused_reason_code: 'targets_deleted' as never };
    expect(pausedByItsConditions(rule)).toBe(true);
    expect(pausedReasonText(t, rule)).toBe('Everything it names is deleted');
  });

  it('has a text for every reason the server knows, in place of its English sentence', () => {
    for (const code of ['conditions_unreadable', 'comparison_unreadable', 'targets_gone', 'event_never_recorded'] as const) {
      const rule = { paused_reason: 'English', paused_reason_code: code };
      expect(pausedReasonText(t, rule)).toBe(`AlertRulesPage.paused.reasons.${code}`);
      expect(pausedByItsConditions(rule)).toBe(true);
    }
  });

  it('is nobody while the rule runs', () => {
    expect(pausedByItsConditions({ paused_reason: null, paused_reason_code: null })).toBe(false);
  });
});
