// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The edit form belongs to the rule it opened with. Until 2026-12-12 it stayed mounted
 * while closed: a draft typed into rule A and cancelled was what opening rule B showed,
 * and saving B sent A's conditions and channels to B's id.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import AlertRulesPage from '../AlertRulesPage';
import { renderWithProviders } from '@/test-utils';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const api = vi.hoisted(() => ({
  listRules: vi.fn(),
  updateRule: vi.fn(),
  getStats: vi.fn(),
  listAlerts: vi.fn(),
  getProviders: vi.fn(),
  getProviderTypes: vi.fn(),
}));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    alertRulesApi: {
      ...actual.alertRulesApi,
      listRules: api.listRules,
      updateRule: api.updateRule,
      getStats: api.getStats,
      listAlerts: api.listAlerts,
    },
    notificationApi: {
      ...actual.notificationApi,
      getProviders: api.getProviders,
      getProviderTypes: api.getProviderTypes,
    },
  };
});

// What the editor sends as opened with a change to what a check counts (LINKED_FIELDS).
const LINKED = ['check_interval_seconds', 'conditions', 'device_types', 'for_duration_seconds', 'rule_type', 'scope', 'scope_ids'];

const rule = (over: Record<string, unknown>) => ({
  organization_id: 'org-1',
  description: null,
  rule_type: 'threshold',
  severity: 'warning',
  scope: 'organization',
  scope_ids: [],
  notification_channels: {},
  check_interval_seconds: 300,
  for_duration_seconds: 0,
  dedupe_window_seconds: 3600,
  auto_resolve: true,
  auto_resolve_after_seconds: null,
  notify_on_resolve: false,
  status: 'active',
  tags: [],
  is_system: false,
  last_evaluated_at: null,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
  ...over,
});

// A: CPU over 90, mailed, a five-minute cooldown. B: an interface down (value 0), no
// channel, no cooldown.
const ruleA = rule({
  id: 'rule-a',
  name: 'CPU high',
  conditions: { metric: 'device.cpu_usage', operator: '>', value: 90 },
  notification_channels: { email: { enabled: true, recipients: ['ops@example.test'] } },
  cooldown_seconds: 300,
  severity: 'critical',
});
const ruleB = rule({
  id: 'rule-b',
  name: 'Link down',
  conditions: { metric: 'interface.up', operator: '<=', value: 0 },
  cooldown_seconds: 0,
});

beforeEach(() => {
  api.listRules.mockReset().mockResolvedValue({ data: { rules: [ruleA, ruleB], total: 2 } });
  api.updateRule.mockReset().mockResolvedValue({ data: ruleB });
  api.getStats.mockReset().mockResolvedValue({
    data: { total_rules: 2, active_rules: 2, firing_alerts: 0, acknowledged_alerts: 0, resolved_today: 0 },
  });
  api.listAlerts.mockReset().mockResolvedValue({ data: { alerts: [], total: 0 } });
  api.getProviders.mockReset().mockResolvedValue({ data: [] });
  api.getProviderTypes.mockReset().mockResolvedValue({ data: [] });
});

it('sends only the rule it opened, after a cancelled draft of another', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  // A draft of A, then Cancel.
  await user.click(await screen.findByRole('button', { name: 'Edit CPU high' }));
  const nameA = await screen.findByRole('textbox', { name: 'Rule name *' });
  expect(nameA).toHaveValue('CPU high');
  await user.clear(nameA);
  await user.type(nameA, 'A draft');
  await user.clear(screen.getByRole('spinbutton', { name: 'Threshold value' }));
  await user.type(screen.getByRole('spinbutton', { name: 'Threshold value' }), '55');
  await user.click(screen.getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

  // B, with only its name changed.
  await user.click(screen.getByRole('button', { name: 'Edit Link down' }));
  const nameB = await screen.findByRole('textbox', { name: 'Rule name *' });
  expect(nameB).toHaveValue('Link down');
  expect(screen.getByRole('spinbutton', { name: 'Threshold value' })).toHaveValue(0);
  expect(screen.getByRole('spinbutton', { name: 'Cooldown (seconds)' })).toHaveValue(0);
  await user.clear(nameB);
  await user.type(nameB, 'Uplink down');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [id, body] = api.updateRule.mock.calls[0];
  expect(id).toBe('rule-b');
  // Only what changed: nothing of A's draft, and B's other fields keep what is stored.
  // With the name B had when the form opened: changed meanwhile, the API answers 409.
  expect(body).toEqual({ name: 'Uplink down', expected: { name: 'Link down' } });
});

it('opens a rule with its own values the first time', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Link down' }));

  expect(await screen.findByRole('textbox', { name: 'Rule name *' })).toHaveValue('Link down');
  expect(screen.getByRole('spinbutton', { name: 'Cooldown (seconds)' })).toHaveValue(0);
});

it('does not save a rule whose cooldown is not a number', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Link down' }));
  await user.clear(await screen.findByRole('spinbutton', { name: 'Cooldown (seconds)' }));

  expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();
});

it('a save of another rule that finishes late leaves the open form alone', async () => {
  const user = userEvent.setup();
  let finish: (v: unknown) => void = () => {};
  api.updateRule.mockReset().mockImplementationOnce(() => new Promise((r) => { finish = r; }));
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  // A is saved; the answer is slow, and the form is dismissed meanwhile.
  await user.click(await screen.findByRole('button', { name: 'Edit CPU high' }));
  await user.click(await screen.findByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

  // B is opened and edited; then A's save finishes.
  await user.click(screen.getByRole('button', { name: 'Edit Link down' }));
  const nameB = await screen.findByRole('textbox', { name: 'Rule name *' });
  await user.clear(nameB);
  await user.type(nameB, 'Uplink down');
  finish({ data: ruleA });
  await new Promise((r) => setTimeout(r, 50));

  expect(screen.getByRole('dialog')).toBeInTheDocument();
  expect(screen.getByRole('textbox', { name: 'Rule name *' })).toHaveValue('Uplink down');
});

it('a slow save of a rule leaves the form alone once the rule is opened again', async () => {
  // the save closed whatever form held the same rule.
  const user = userEvent.setup();
  let finish: (v: unknown) => void = () => {};
  api.updateRule.mockReset().mockImplementationOnce(() => new Promise((r) => { finish = r; }));
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit CPU high' }));
  await user.click(await screen.findByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

  await user.click(screen.getByRole('button', { name: 'Edit CPU high' }));
  const name = await screen.findByRole('textbox', { name: 'Rule name *' });
  await user.clear(name);
  await user.type(name, 'CPU very high');
  finish({ data: ruleA });
  await new Promise((r) => setTimeout(r, 50));

  expect(screen.getByRole('dialog')).toBeInTheDocument();
  expect(screen.getByRole('textbox', { name: 'Rule name *' })).toHaveValue('CPU very high');
});

it('lists a stored channel without an enabled of its own as a channel', async () => {
  // The editor shows it on (the worker sends to it); the table said the rule had none.
  api.listRules.mockReset().mockResolvedValue({
    data: {
      rules: [rule({ id: 'rule-c', name: 'Mailed', conditions: { metric: 'm', operator: '>', value: 1 }, cooldown_seconds: 0, notification_channels: { email: { to: ['ops@example.test'] }, slack: { enabled: false, channel: '#x' } } })],
      total: 1,
    },
  });
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  expect(await screen.findByTitle('Email')).toBeInTheDocument();
  expect(screen.queryByTitle('Slack')).not.toBeInTheDocument();
});

it('opens a rule again with its stored values after a cancelled draft of it', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit CPU high' }));
  const name = await screen.findByRole('textbox', { name: 'Rule name *' });
  await user.clear(name);
  await user.type(name, 'A draft');
  await user.click(screen.getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

  await user.click(screen.getByRole('button', { name: 'Edit CPU high' }));
  expect(await screen.findByRole('textbox', { name: 'Rule name *' })).toHaveValue('CPU high');
  expect(screen.getByRole('spinbutton', { name: 'Threshold value' })).toHaveValue(90);
});

// a type change clears the held duration. Opened at 0, the form
// left it out of what it opened, and a duration saved meanwhile was cleared unseen.
it('sends the duration it opened with a type change', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Link down' }));
  await user.click(await screen.findByRole('combobox', { name: 'Type' }));
  await user.click(await screen.findByRole('option', { name: 'Pattern' }));
  await user.type(screen.getByRole('combobox', { name: 'Event type' }), 'camera.motion');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.rule_type).toBe('pattern');
  expect(body.expected).toMatchObject({ rule_type: 'threshold', for_duration_seconds: 0 });
  // a type change counts over the interval as opened.
  expect(Object.keys(body.expected).sort()).toEqual(LINKED);
});

// a pattern stored with a duration (an older rule)
// opens with 0 in the snapshot; changed to a threshold with 0 typed, the 0 matched and
// was dropped, and the stored five minutes stayed on the new threshold.
it('sends a duration typed for a type change, whatever the snapshot held', async () => {
  const pattern = rule({
    id: 'rule-p',
    name: 'Motion burst',
    rule_type: 'pattern',
    conditions: { event_type: 'camera.motion', min_count: 3, time_window_seconds: 60 },
    for_duration_seconds: 300,
    cooldown_seconds: 0,
  });
  api.listRules.mockResolvedValue({ data: { rules: [pattern], total: 1 } });
  api.updateRule.mockResolvedValue({ data: pattern });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Motion burst' }));
  await user.click(await screen.findByRole('combobox', { name: 'Type' }));
  await user.click(await screen.findByRole('option', { name: 'Threshold' }));
  const duration = screen.getByRole('spinbutton', { name: 'For duration (seconds)' });
  expect(duration).toHaveValue(300);
  await user.clear(duration);
  await user.type(duration, '0');
  await user.type(screen.getByRole('textbox', { name: 'Metric' }), 'device.cpu_usage');
  await user.type(screen.getByRole('spinbutton', { name: 'Threshold value' }), '90');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.rule_type).toBe('threshold');
  expect(body.for_duration_seconds).toBe(0);
  expect(body.expected).toMatchObject({ rule_type: 'pattern', for_duration_seconds: 300 });
});

// an older rule's 90 s interval opens as 120 (whole
// minutes); 120 typed over it matched the snapshot and was dropped, leaving 90 stored.
it('sends an interval typed over an older one that the form showed rounded', async () => {
  const older = rule({ id: 'rule-o', name: 'Old cadence', check_interval_seconds: 90 });
  api.listRules.mockResolvedValue({ data: { rules: [older], total: 1 } });
  api.updateRule.mockResolvedValue({ data: older });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Old cadence' }));
  const interval = screen.getByRole('spinbutton', { name: 'Check interval (seconds)' });
  expect(interval).toHaveValue(90);
  await user.clear(interval);
  await user.type(interval, '120');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.check_interval_seconds).toBe(120);
  expect(body.expected).toMatchObject({ check_interval_seconds: 90 });
});

it('keeps an older interval the user did not touch', async () => {
  const older = rule({ id: 'rule-o', name: 'Old cadence', check_interval_seconds: 90 });
  api.listRules.mockResolvedValue({ data: { rules: [older], total: 1 } });
  api.updateRule.mockResolvedValue({ data: older });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Old cadence' }));
  const name = await screen.findByRole('textbox', { name: 'Rule name *' });
  await user.type(name, ' 2');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body).not.toHaveProperty('check_interval_seconds');
  expect(body).not.toHaveProperty('for_duration_seconds');
});

// a duration typed while the type was threshold, then
// the type put back to pattern, was sent as 0 and cleared the stored duration.
it('sends no duration for a pattern whose type went to threshold and back', async () => {
  const pattern = rule({
    id: 'rule-q',
    name: 'Motion again',
    rule_type: 'pattern',
    conditions: { event_type: 'camera.motion', min_count: 3, time_window_seconds: 60 },
    for_duration_seconds: 300,
    cooldown_seconds: 0,
  });
  api.listRules.mockResolvedValue({ data: { rules: [pattern], total: 1 } });
  api.updateRule.mockResolvedValue({ data: pattern });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Motion again' }));
  await user.click(await screen.findByRole('combobox', { name: 'Type' }));
  await user.click(await screen.findByRole('option', { name: 'Threshold' }));
  const duration = screen.getByRole('spinbutton', { name: 'For duration (seconds)' });
  await user.clear(duration);
  await user.type(duration, '600');
  await user.click(screen.getByRole('combobox', { name: 'Type' }));
  await user.click(await screen.findByRole('option', { name: 'Pattern' }));
  const name = screen.getByRole('textbox', { name: 'Rule name *' });
  await user.clear(name);
  await user.type(name, 'Motion burst again');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.name).toBe('Motion burst again');
  expect(body).not.toHaveProperty('rule_type');
  expect(body).not.toHaveProperty('for_duration_seconds');
  expect(body.expected).not.toHaveProperty('for_duration_seconds');
});

// clearing every tag left the field out of the
// request, and the stored tags stayed.
it('sends no tags when the user clears them', async () => {
  const tagged = rule({ id: 'rule-t', name: 'Tagged', tags: ['edge', 'uplink'] });
  api.listRules.mockResolvedValue({ data: { rules: [tagged], total: 1 } });
  api.updateRule.mockResolvedValue({ data: tagged });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Tagged' }));
  await user.click(await screen.findByRole('button', { name: 'Remove tag edge' }));
  await user.click(screen.getByRole('button', { name: 'Remove tag uplink' }));
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.tags).toEqual([]);
  expect(body.expected).toMatchObject({ tags: ['edge', 'uplink'] });
});

// -60 was taken as a whole number and saved rounded up
// to a minute, where the API refused a negative interval before.
it.each(['-60', '0'])('does not save a check interval of %s', async (typed) => {
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Link down' }));
  const interval = await screen.findByRole('spinbutton', { name: 'Check interval (seconds)' });
  await user.clear(interval);
  await user.type(interval, typed);

  expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();
});

// a stored count past 2^53 opens rounded; the rounded
// number typed over it matched what the form opened with, the conditions were left out
// and the stored count stayed. A count JavaScript cannot hold exactly is not saved.
it.each(['9007199254740992', '99999999999999999999'])(
  'does not save a count of %s',
  async (typed) => {
    const huge = rule({
      id: 'rule-h',
      name: 'Huge count',
      rule_type: 'pattern',
      conditions: { event_type: 'camera.motion', min_count: 2 ** 53, time_window_seconds: 60 },
      cooldown_seconds: 0,
    });
    api.listRules.mockResolvedValue({ data: { rules: [huge], total: 1 } });
    const user = userEvent.setup();
    renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

    await user.click(await screen.findByRole('button', { name: 'Edit Huge count' }));
    const count = await screen.findByRole('spinbutton', { name: 'Minimum count' });
    await user.clear(count);
    await user.type(count, typed);

    expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();
  },
);

// the threshold took any number, so a stored threshold
// past 2^53 retyped as the browser read it was left out of the edit, and one typed past
// 2^53 was sent as another number.
it.each([
  ['a stored threshold retyped as the browser read it', 2 ** 53, '9007199254740992'],
  ['a threshold past 2^53', 90, '9007199254740993'],
])('does not save %s', async (_label, stored, typed) => {
  const big = rule({
    id: 'rule-v',
    name: 'Big threshold',
    conditions: { metric: 'device.cpu_usage', operator: '>=', value: stored },
  });
  api.listRules.mockResolvedValue({ data: { rules: [big], total: 1 } });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Big threshold' }));
  const threshold = await screen.findByRole('spinbutton', { name: 'Threshold value' });
  await user.clear(threshold);
  await user.type(threshold, typed);

  expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();
});

// a stored tag "edge," corrected to "edge" was left
// out. Tags are edited one by one: removed and typed again.
it('sends a stored tag corrected', async () => {
  const tagged = rule({ id: 'rule-c', name: 'Comma tag', tags: ['edge,'] });
  api.listRules.mockResolvedValue({ data: { rules: [tagged], total: 1 } });
  api.updateRule.mockResolvedValue({ data: tagged });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Comma tag' }));
  await user.click(await screen.findByRole('button', { name: 'Remove tag edge,' }));
  await user.type(screen.getByRole('textbox', { name: 'Tags (comma-separated)' }), 'edge');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.tags).toEqual(['edge']);
  expect(body.expected).toMatchObject({ tags: ['edge,'] });
});

it('sends no tags when they are left as they opened', async () => {
  const tagged = rule({ id: 'rule-k', name: 'Kept tags', tags: ['edge,', ' uplink '] });
  api.listRules.mockResolvedValue({ data: { rules: [tagged], total: 1 } });
  api.updateRule.mockResolvedValue({ data: tagged });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Kept tags' }));
  const name = await screen.findByRole('textbox', { name: 'Rule name *' });
  await user.clear(name);
  await user.type(name, 'Kept tags too');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body).not.toHaveProperty('tags');
});

// correcting one stored tag ("edge," to "edge")
// split another stored tag ("London, UK") in two.
it('keeps a stored tag with a comma whole when another tag is corrected', async () => {
  const tagged = rule({ id: 'rule-l', name: 'Two tags', tags: ['London, UK', 'edge,'] });
  api.listRules.mockResolvedValue({ data: { rules: [tagged], total: 1 } });
  api.updateRule.mockResolvedValue({ data: tagged });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Two tags' }));
  await user.click(await screen.findByRole('button', { name: 'Remove tag edge,' }));
  await user.type(
    screen.getByRole('textbox', { name: 'Tags (comma-separated)' }),
    'edge, new one,other',
  );
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.tags).toEqual(['London, UK', 'edge', 'new one', 'other']);
  expect(body.expected).toMatchObject({ tags: ['London, UK', 'edge,'] });
});

// (High 6): a decimal with more digits than a double keeps was read as another
// number (4503599627370496.5 as 4503599627370496) and, matching the stored threshold,
// left out of the edit.
it.each([
  ['the stored threshold and a half', '4503599627370496.5'],
  ['seventeen significant digits', '0.30000000000000001'],
])('does not save a threshold with more digits than it keeps: %s', async (_label, typed) => {
  const big = rule({
    id: 'rule-w',
    name: 'Wide threshold',
    conditions: { metric: 'device.cpu_usage', operator: '>=', value: 4503599627370496 },
  });
  api.listRules.mockResolvedValue({ data: { rules: [big], total: 1 } });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Wide threshold' }));
  const threshold = await screen.findByRole('spinbutton', { name: 'Threshold value' });
  // Set as a browser keeps it: typed, jsdom's number field holds the number's own text.
  fireEvent.change(threshold, { target: { value: typed } });
  expect((threshold as HTMLInputElement).value).toBe(typed);

  expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();
});

it.each([
  ['90.50', 90.5],
  ['1e2', 100],
  ['0.30000000000000004', 0.30000000000000004],
])('saves a threshold typed as %s', async (typed, sent) => {
  const plain = rule({
    id: 'rule-p',
    name: 'Plain threshold',
    conditions: { metric: 'device.cpu_usage', operator: '>', value: 90 },
  });
  api.listRules.mockResolvedValue({ data: { rules: [plain], total: 1 } });
  api.updateRule.mockResolvedValue({ data: plain });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Plain threshold' }));
  const threshold = await screen.findByRole('spinbutton', { name: 'Threshold value' });
  fireEvent.change(threshold, { target: { value: typed } });
  expect((threshold as HTMLInputElement).value).toBe(typed);
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.conditions.value).toBe(sent);
});

// (Medium 7): the editor took a count the API refuses.
describe('a count above a million', () => {
  const stored = (count: number) =>
    rule({
      id: 'rule-m',
      name: 'Million',
      rule_type: 'pattern',
      conditions: { event_type: 'camera.motion', min_count: count, time_window_seconds: 60 },
      cooldown_seconds: 0,
    });

  it('is not saved when typed', async () => {
    api.listRules.mockResolvedValue({ data: { rules: [stored(2)], total: 1 } });
    const user = userEvent.setup();
    renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

    await user.click(await screen.findByRole('button', { name: 'Edit Million' }));
    const count = await screen.findByRole('spinbutton', { name: 'Minimum count' });
    await user.clear(count);
    await user.type(count, '1000001');
    expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();

    await user.clear(count);
    await user.type(count, '1000000');
    expect(screen.getByRole('button', { name: 'Update rule' })).toBeEnabled();
  });

  it('stored, is corrected before another condition is saved, not before a rename', async () => {
    api.listRules.mockResolvedValue({ data: { rules: [stored(2_000_000)], total: 1 } });
    api.updateRule.mockResolvedValue({ data: stored(2_000_000) });
    const user = userEvent.setup();
    renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

    await user.click(await screen.findByRole('button', { name: 'Edit Million' }));
    const name = await screen.findByRole('textbox', { name: 'Rule name *' });
    await user.type(name, ' renamed');
    expect(screen.getByRole('button', { name: 'Update rule' })).toBeEnabled();

    await user.type(screen.getByRole('combobox', { name: 'Event type' }), '.x');
    expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();
  });
});

// read back from one text field, separate stored tags
// "London", "UK" and "London, UK" were sent as two "London, UK" when only "edge" was
// changed, and ",edge" typed after "London, UK" split it. Tags are edited one by one.
it('keeps every stored tag as it is when another is changed', async () => {
  const tagged = rule({
    id: 'rule-m',
    name: 'Many tags',
    tags: ['London', 'UK', 'London, UK', 'edge'],
  });
  api.listRules.mockResolvedValue({ data: { rules: [tagged], total: 1 } });
  api.updateRule.mockResolvedValue({ data: tagged });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Many tags' }));
  await user.click(await screen.findByRole('button', { name: 'Remove tag edge' }));
  await user.type(screen.getByRole('textbox', { name: 'Tags (comma-separated)' }), 'core');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.tags).toEqual(['London', 'UK', 'London, UK', 'core']);
  expect(body.expected).toMatchObject({ tags: ['London', 'UK', 'London, UK', 'edge'] });
});

it('adds a typed tag without a space after the comma beside a stored one', async () => {
  const tagged = rule({ id: 'rule-n', name: 'One tag', tags: ['London, UK'] });
  api.listRules.mockResolvedValue({ data: { rules: [tagged], total: 1 } });
  api.updateRule.mockResolvedValue({ data: tagged });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit One tag' }));
  const field = await screen.findByRole('textbox', { name: 'Tags (comma-separated)' });
  await user.type(field, ',edge{Enter}');
  expect(field).toHaveValue('');
  expect(screen.getByRole('button', { name: 'Remove tag edge' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Remove tag London, UK' })).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.tags).toEqual(['London, UK', 'edge']);
});

// an anomaly changed to a threshold over the same
// metric left its conditions out (they equalled what it opened), and a metric another
// operator saved meanwhile became the threshold's. The conditions it opened go along.
it('sends the conditions it opened with a type change', async () => {
  const anomaly = rule({
    id: 'rule-a',
    name: 'CPU odd',
    rule_type: 'anomaly',
    conditions: { metric: 'device.cpu_usage', operator: '>', value: 90 },
  });
  api.listRules.mockResolvedValue({ data: { rules: [anomaly], total: 1 } });
  api.updateRule.mockResolvedValue({ data: anomaly });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit CPU odd' }));
  await user.click(await screen.findByRole('combobox', { name: 'Type' }));
  await user.click(await screen.findByRole('option', { name: 'Threshold' }));
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.rule_type).toBe('threshold');
  expect(body.expected).toMatchObject({
    rule_type: 'anomaly',
    conditions: { metric: 'device.cpu_usage', operator: '>', value: 90 },
  });
});

it('sends the type it opened with a condition change', async () => {
  const threshold = rule({
    id: 'rule-v',
    name: 'CPU high again',
    conditions: { metric: 'device.cpu_usage', operator: '>', value: 90 },
  });
  api.listRules.mockResolvedValue({ data: { rules: [threshold], total: 1 } });
  api.updateRule.mockResolvedValue({ data: threshold });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit CPU high again' }));
  const value = await screen.findByRole('spinbutton', { name: 'Threshold value' });
  await user.clear(value);
  await user.type(value, '95');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.conditions).toMatchObject({ value: 95 });
  expect(body).not.toHaveProperty('rule_type');
  expect(body.expected).toMatchObject({
    rule_type: 'threshold',
    conditions: { metric: 'device.cpu_usage', operator: '>', value: 90 },
  });
});

// (Medium 6): Enter also confirms what an input method composes.
it('adds no tag on the Enter that confirms a composition', async () => {
  const tagged = rule({ id: 'rule-i', name: 'Composed', tags: [] });
  api.listRules.mockResolvedValue({ data: { rules: [tagged], total: 1 } });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Composed' }));
  const field = await screen.findByRole('textbox', { name: 'Tags (comma-separated)' });
  await user.type(field, 'edge');
  fireEvent.keyDown(field, { key: 'Enter', isComposing: true });
  expect(field).toHaveValue('edge');
  expect(screen.queryByRole('button', { name: 'Remove tag edge' })).not.toBeInTheDocument();
  fireEvent.keyDown(field, { key: 'Enter' });
  expect(field).toHaveValue('');
  expect(screen.getByRole('button', { name: 'Remove tag edge' })).toBeInTheDocument();
});

// a pattern without a window counts over its check
// interval; one operator's window edit and another's interval edit each went through
// unseen, and the rule counted over neither's choice.
describe('a pattern counting over its interval', () => {
  const pattern = () =>
    rule({
      id: 'rule-w',
      name: 'Motion window',
      rule_type: 'pattern',
      conditions: { event_type: 'camera.motion', min_count: 3 },
      check_interval_seconds: 300,
    });

  it('sends the interval it opened with a condition change', async () => {
    api.listRules.mockResolvedValue({ data: { rules: [pattern()], total: 1 } });
    api.updateRule.mockResolvedValue({ data: pattern() });
    const user = userEvent.setup();
    renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

    await user.click(await screen.findByRole('button', { name: 'Edit Motion window' }));
    const count = await screen.findByRole('spinbutton', { name: 'Minimum count' });
    await user.clear(count);
    await user.type(count, '4');
    await user.click(screen.getByRole('button', { name: 'Update rule' }));

    await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
    const [, body] = api.updateRule.mock.calls[0];
    expect(body.conditions).toMatchObject({ min_count: 4 });
    expect(body).not.toHaveProperty('check_interval_seconds');
    expect(body.expected).toMatchObject({ check_interval_seconds: 300 });
  });

  it('sends the conditions it opened with an interval change', async () => {
    api.listRules.mockResolvedValue({ data: { rules: [pattern()], total: 1 } });
    api.updateRule.mockResolvedValue({ data: pattern() });
    const user = userEvent.setup();
    renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

    await user.click(await screen.findByRole('button', { name: 'Edit Motion window' }));
    const interval = await screen.findByRole('spinbutton', { name: 'Check interval (seconds)' });
    await user.clear(interval);
    await user.type(interval, '60');
    await user.click(screen.getByRole('button', { name: 'Update rule' }));

    await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
    const [, body] = api.updateRule.mock.calls[0];
    expect(body.check_interval_seconds).toBe(60);
    expect(body).not.toHaveProperty('conditions');
    expect(body.expected).toMatchObject({
      check_interval_seconds: 300,
      rule_type: 'pattern',
      conditions: { event_type: 'camera.motion', min_count: 3 },
    });
  });
});

// another operator made the threshold a pattern
// without a window of its own; this editor's interval change became its window unseen.
it('sends the type and conditions it opened with an interval change of a threshold', async () => {
  const threshold = rule({
    id: 'rule-t',
    name: 'CPU interval',
    conditions: { metric: 'device.cpu_usage', operator: '>', value: 90 },
    check_interval_seconds: 300,
  });
  api.listRules.mockResolvedValue({ data: { rules: [threshold], total: 1 } });
  api.updateRule.mockResolvedValue({ data: threshold });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit CPU interval' }));
  const interval = await screen.findByRole('spinbutton', { name: 'Check interval (seconds)' });
  await user.clear(interval);
  await user.type(interval, '60');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body).not.toHaveProperty('conditions');
  expect(body).not.toHaveProperty('rule_type');
  expect(Object.keys(body.expected).sort()).toEqual(LINKED);
  expect(body.expected).toMatchObject({
    rule_type: 'threshold',
    conditions: { metric: 'device.cpu_usage', operator: '>', value: 90 },
  });
});

it('sends the interval it opened with a condition change of a threshold', async () => {
  const threshold = rule({
    id: 'rule-t2',
    name: 'CPU limit',
    conditions: { metric: 'device.cpu_usage', operator: '>', value: 90 },
    check_interval_seconds: 300,
  });
  api.listRules.mockResolvedValue({ data: { rules: [threshold], total: 1 } });
  api.updateRule.mockResolvedValue({ data: threshold });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit CPU limit' }));
  const value = await screen.findByRole('spinbutton', { name: 'Threshold value' });
  await user.clear(value);
  await user.type(value, '95');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body).not.toHaveProperty('check_interval_seconds');
  // and the duration, which decides whether the
  // condition may be read from events.
  expect(body.expected).toMatchObject({ check_interval_seconds: 300, for_duration_seconds: 0 });
});

// one operator changed the condition to an event-only
// name while another held the original metric for a duration; both saved, and the rule
// could never fire.
it('sends the type, conditions and interval it opened with a duration change', async () => {
  const threshold = rule({
    id: 'rule-t3',
    name: 'CPU held',
    conditions: { metric: 'device.cpu_usage', operator: '>', value: 90 },
    check_interval_seconds: 300,
  });
  api.listRules.mockResolvedValue({ data: { rules: [threshold], total: 1 } });
  api.updateRule.mockResolvedValue({ data: threshold });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit CPU held' }));
  const duration = await screen.findByRole('spinbutton', { name: 'For duration (seconds)' });
  await user.clear(duration);
  await user.type(duration, '600');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.for_duration_seconds).toBe(600);
  expect(body).not.toHaveProperty('conditions');
  expect(body.expected).toEqual({
    rule_type: 'threshold',
    conditions: { metric: 'device.cpu_usage', operator: '>', value: 90 },
    check_interval_seconds: 300,
    for_duration_seconds: 0,
    scope: 'organization',
    scope_ids: [],
    device_types: null,
  });
});

// one operator widened a site pattern to the
// organization while another lowered its count for the site; both saved, and the rule
// fired on single events from every site.
it('sends the scope it opened with a condition change, and the conditions with a scope change', async () => {
  const sitePattern = rule({
    id: 'rule-s',
    name: 'Site motion',
    rule_type: 'pattern',
    scope: 'site',
    scope_ids: ['site-1'],
    conditions: { event_type: 'camera.motion', min_count: 3, time_window_seconds: 60 },
  });
  api.listRules.mockResolvedValue({ data: { rules: [sitePattern], total: 1 } });
  api.updateRule.mockResolvedValue({ data: sitePattern });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Site motion' }));
  await user.click(await screen.findByRole('combobox', { name: 'Scope' }));
  await user.click(await screen.findByRole('option', { name: 'Organization' }));
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.scope).toBe('organization');
  expect(Object.keys(body.expected).sort()).toEqual(LINKED);
  expect(body.expected).toMatchObject({
    scope: 'site',
    scope_ids: ['site-1'],
    conditions: { event_type: 'camera.motion', min_count: 3, time_window_seconds: 60 },
  });
});

// the other way round, a condition change sends the
// scope, targets and device types it opened.
it('sends the scope, targets and device types it opened with a condition change', async () => {
  const sitePattern = rule({
    id: 'rule-t',
    name: 'Site camera motion',
    rule_type: 'pattern',
    scope: 'site',
    scope_ids: ['site-1'],
    device_types: ['camera'],
    conditions: { event_type: 'camera.motion', min_count: 3, time_window_seconds: 60 },
  });
  api.listRules.mockResolvedValue({ data: { rules: [sitePattern], total: 1 } });
  api.updateRule.mockResolvedValue({ data: sitePattern });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });

  await user.click(await screen.findByRole('button', { name: 'Edit Site camera motion' }));
  const count = await screen.findByRole('spinbutton', { name: 'Minimum count' });
  await user.clear(count);
  await user.type(count, '1');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));

  await waitFor(() => expect(api.updateRule).toHaveBeenCalledTimes(1));
  const [, body] = api.updateRule.mock.calls[0];
  expect(body.conditions).toMatchObject({ min_count: 1 });
  expect(Object.keys(body.expected).sort()).toEqual(LINKED);
  expect(body.expected).toMatchObject({
    scope: 'site',
    scope_ids: ['site-1'],
    device_types: ['camera'],
    conditions: { event_type: 'camera.motion', min_count: 3, time_window_seconds: 60 },
  });
});
