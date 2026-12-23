// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The worker stops evaluating a rule whose last author can no longer act on it, and the API says why
 * (paused_reason_code, paused_site_name, paused_reason as English fallback). Owner decision G05-4 (a):
 * the page shows it, so nothing stops silently, and says a save runs the rule again.
 */
import { describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { RuleFormDialog } from '../AlertRulesPage';
import { pausedReasonText } from '../pausedReason';
import { renderWithProviders } from '@/test-utils';

const stored = {
  id: 'rule-1',
  organization_id: 'org-1',
  name: 'Link down',
  description: null,
  rule_type: 'threshold',
  severity: 'warning',
  scope: 'organization',
  scope_ids: [],
  conditions: { metric: 'interface.up', operator: '<=', value: 0 },
  notification_channels: {},
  check_interval_seconds: 300,
  for_duration_seconds: 0,
  cooldown_seconds: 300,
  dedupe_window_seconds: 3600,
  auto_resolve: true,
  auto_resolve_after_seconds: null,
  notify_on_resolve: false,
  status: 'active',
  tags: [],
  is_system: false,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
};

const paused = {
  ...stored,
  paused_reason: 'its author can no longer edit rules for site Branch Office',
  paused_reason_code: 'author_lacks_site',
  paused_site_name: 'Branch Office',
};

function open(rule: Record<string, unknown>) {
  const onSubmit = vi.fn();
  renderWithProviders(
    <RuleFormDialog
      open
      onOpenChange={() => {}}
      onSubmit={onSubmit}
      isPending={false}
      providers={[]}
      title="Edit rule"
      initialData={rule as never}
    />,
  );
  return onSubmit;
}

describe('a paused alert rule', () => {
  it('says in the editor why it is paused and that a save runs it again', async () => {
    const onSubmit = open(paused);
    const banner = await screen.findByRole('status');
    expect(banner).toHaveTextContent('Paused: its author can no longer edit rules for site Branch Office.');
    expect(banner).toHaveTextContent('Save it to run it again.');
    // An unchanged save still goes out: any edit by someone allowed to edit the rule runs it again.
    await userEvent.setup().click(screen.getByRole('button', { name: 'Update rule' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  });

  it('says to change the rule when the rule itself is why, not its author', async () => {
    const why = 'no event of the type "device.offline" is recorded, so it can never fire';
    open({
      ...stored, rule_type: 'pattern', conditions: { event_type: 'device.offline', count: 3, window_seconds: 300 },
      paused_reason: why, paused_reason_code: null, paused_site_name: null,
    });
    const banner = await screen.findByRole('status');
    expect(banner).toHaveTextContent(`Paused: ${why}.`);
    expect(banner).toHaveTextContent('Change what it counts and save it to run it again.');
    // The events a rule can count are offered at the field, and named under it.
    const field = screen.getByRole('combobox', { name: 'Event type' });
    expect(field).toHaveValue('device.offline');
    expect([...document.querySelectorAll('#countable-events option')].map((o) => o.getAttribute('value'))).toEqual([
      'device.status.changed', 'camera.alert.face', 'camera.alert.intrusion', 'camera.alert.line_cross', 'camera.alert.tamper',
    ]);
    expect(field).toHaveAccessibleDescription(/records only these events.*camera\.alert\.line_cross/);
  });

  it('shows no banner while the rule runs', async () => {
    open(stored);
    await screen.findByRole('button', { name: 'Update rule' });
    expect(screen.queryByText(/Save it to run it again/)).not.toBeInTheDocument();
  });
});

describe('pausedReasonText', () => {
  const t = (key: string, opts?: Record<string, unknown>) => `${key}|${String(opts?.site ?? '')}`;

  it('translates each known code', () => {
    expect(pausedReasonText(t, { paused_reason_code: 'author_cannot_edit', paused_reason: 'x' }))
      .toBe('AlertRulesPage.paused.reasons.author_cannot_edit|');
    expect(pausedReasonText(t, { paused_reason_code: 'author_lacks_all_sites', paused_reason: 'x' }))
      .toBe('AlertRulesPage.paused.reasons.author_lacks_all_sites|');
    expect(pausedReasonText(t, { paused_reason_code: 'author_lacks_site', paused_site_name: 'HQ, Branch', paused_reason: 'x' }))
      .toBe('AlertRulesPage.paused.reasons.author_lacks_site|HQ, Branch');
  });

  it('falls back to the English text for an unknown code or a site reason without a name', () => {
    expect(pausedReasonText(t, { paused_reason_code: 'author_gone' as never, paused_reason: 'its author left' }))
      .toBe('its author left');
    expect(pausedReasonText(t, { paused_reason_code: 'author_lacks_site', paused_site_name: null, paused_reason: 'site text' }))
      .toBe('site text');
  });

  it('is null while the rule runs', () => {
    expect(pausedReasonText(t, { paused_reason: null, paused_reason_code: null })).toBeNull();
    expect(pausedReasonText(t, {})).toBeNull();
  });
});
