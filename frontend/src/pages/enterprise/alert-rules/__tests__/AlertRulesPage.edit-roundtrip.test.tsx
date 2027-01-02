// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Editing a rule and saving it unchanged sends back what was stored. Until 2026-12-12 a
 * cooldown of 0 came back as 300, a threshold of 0 as null (the field started blank), and
 * a pattern without a window of its own (it counts over its check interval) as 300 s.
 */
import { expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { RuleFormDialog } from '../AlertRulesPage';
import { renderWithProviders } from '@/test-utils';

// Whole pages: a test takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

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
  cooldown_seconds: 0,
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

async function saveUnchanged(rule: Record<string, unknown>) {
  const onSubmit = open(rule);
  await userEvent.setup().click(await screen.findByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  // Nothing changed, nothing sent; the rule as the form reads it is the first argument.
  expect(onSubmit.mock.calls[0][1]).toEqual({});
  return onSubmit.mock.calls[0][0];
}

it('sends only the field the user changed', async () => {
  // a rename saved a stored 90 s interval as 120 s, split
  // a tag with a comma in it into two, and wrote the form's opening values over a
  // change another operator saved meanwhile.
  const onSubmit = open({
    ...stored,
    check_interval_seconds: 90,
    tags: ['London, UK'],
    notification_channels: { email: { to: ['ops@example.test'] } },
  });
  const user = userEvent.setup();
  const name = await screen.findByRole('textbox', { name: 'Rule name *' });
  await user.clear(name);
  await user.type(name, 'Uplink down');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({ name: 'Uplink down' });
});

it('saves an interval the user enters in whole minutes', async () => {
  const onSubmit = open(stored);
  const user = userEvent.setup();
  const input = await screen.findByRole('spinbutton', { name: 'Check interval (seconds)' });
  await user.clear(input);
  await user.type(input, '90');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({ check_interval_seconds: 120 });
});

it.each(['090', '0090', '90'])(
  'leaves an older 90 s interval stored when it is entered again as %j',
  async (entered) => {
    // the editor compared the interval as entered, sent 090 as
    // 120, and a pattern counting over its interval restarted its count. A browser keeps
    // the leading zero a number field is given (user-event drops it, a change event
    // does not).
    const onSubmit = open({
      ...stored,
      rule_type: 'pattern',
      conditions: { event_type: 'camera.motion', min_count: 3 },
      check_interval_seconds: 90,
    });
    const user = userEvent.setup();
    const input = await screen.findByRole('spinbutton', { name: 'Check interval (seconds)' });
    fireEvent.change(input, { target: { value: entered } });
    expect(input).toHaveValue(90);
    expect((input as HTMLInputElement).value).toBe(entered);
    await user.click(screen.getByRole('button', { name: 'Update rule' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit.mock.calls[0][1]).toEqual({});
  },
);

it('sends an older 90 s interval changed to 120', async () => {
  const onSubmit = open({ ...stored, check_interval_seconds: 90 });
  const user = userEvent.setup();
  const input = await screen.findByRole('spinbutton', { name: 'Check interval (seconds)' });
  await user.clear(input);
  await user.type(input, '120');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({ check_interval_seconds: 120 });
});

it('sends a condition change with the conditions it does not show', async () => {
  const onSubmit = open({
    ...stored,
    rule_type: 'anomaly',
    conditions: { metric: 'device.cpu_usage', std_dev_threshold: 3, baseline_window_seconds: 7200 },
  });
  const user = userEvent.setup();
  const input = await screen.findByRole('spinbutton', { name: 'Threshold value' });
  await user.clear(input);
  await user.type(input, '4');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({
    conditions: { metric: 'device.cpu_usage', std_dev_threshold: 4, baseline_window_seconds: 7200 },
  });
});

it('keeps a cooldown of 0 and a threshold of 0', async () => {
  const sent = await saveUnchanged(stored);
  expect(sent.cooldown_seconds).toBe(0);
  expect(sent.conditions).toEqual({ metric: 'interface.up', operator: '<=', value: 0 });
});

it('keeps a pattern without a window of its own without one', async () => {
  // It counts over its check interval, and goes on doing so when the interval changes.
  const sent = await saveUnchanged({
    ...stored,
    rule_type: 'pattern',
    conditions: { event_type: 'camera.motion', min_count: 3 },
    check_interval_seconds: 60,
  });
  expect(sent.conditions).toEqual({ event_type: 'camera.motion', min_count: 3 });
  expect(sent.check_interval_seconds).toBe(60);
});

it('keeps a pattern window of its own', async () => {
  const sent = await saveUnchanged({
    ...stored,
    rule_type: 'pattern',
    conditions: { event_type: 'camera.motion', min_count: 3, time_window_seconds: 600 },
    check_interval_seconds: 60,
  });
  expect(sent.conditions.time_window_seconds).toBe(600);
});

it('keeps an existing pattern without a count of its own without one', async () => {
  const sent = await saveUnchanged({
    ...stored,
    rule_type: 'pattern',
    conditions: { event_type: 'camera.motion', time_window_seconds: 600 },
    check_interval_seconds: 60,
  });
  expect(sent.conditions).toEqual({ event_type: 'camera.motion', time_window_seconds: 600 });
});

it('does not save a threshold the user cleared', async () => {
  const onSubmit = open(stored);
  const user = userEvent.setup();
  await user.clear(await screen.findByRole('spinbutton', { name: 'Threshold value' }));
  expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();
  expect(onSubmit).not.toHaveBeenCalled();
});

it('renames a threshold rule stored without a threshold, leaving its conditions as stored', async () => {
  const conditions = { metric: 'interface.up', operator: '<=' };
  const onSubmit = open({ ...stored, conditions });
  const user = userEvent.setup();
  const name = await screen.findByRole('textbox', { name: 'Rule name *' });
  await user.clear(name);
  await user.type(name, 'Uplink down');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({ name: 'Uplink down' });
  expect(onSubmit.mock.calls[0][0].conditions).toEqual(conditions);
});

it('keeps stored channels the user did not touch exactly as stored', async () => {
  // The worker sends to any channel that names a recipient, with or without an `enabled`
  // of its own; one this form does not show is kept too.
  const channels = {
    email: { to: ['ops@example.test'] },
    slack: { enabled: false, channel: '#noc' },
    pagerduty: { routing_key: 'kept' },
  };
  const sent = await saveUnchanged({ ...stored, notification_channels: channels });
  expect(sent.notification_channels).toEqual(channels);
});

it('switches a stored channel on and off as the user says', async () => {
  const onSubmit = open({
    ...stored,
    notification_channels: { email: { to: ['ops@example.test'] }, slack: { enabled: false, channel: '#noc' } },
  });
  const user = userEvent.setup();
  expect(await screen.findByRole('switch', { name: 'Enable Email' })).toBeChecked();
  expect(screen.getByRole('switch', { name: 'Enable Slack' })).not.toBeChecked();
  await user.click(screen.getByRole('switch', { name: 'Enable Email' }));
  await user.click(screen.getByRole('switch', { name: 'Enable Slack' }));
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].notification_channels).toEqual({
    slack: { enabled: true, channel: '#noc' },
  });
});

it('keeps an anomaly rule\'s baseline window and a deviation of 0', async () => {
  const conditions = { metric: 'device.cpu_usage', std_dev_threshold: 0, baseline_window_seconds: 7200 };
  const sent = await saveUnchanged({ ...stored, rule_type: 'anomaly', conditions });
  expect(sent.conditions).toEqual(conditions);
});

it.each([
  ['Cooldown (seconds)', '90.5'],
  ['Check interval (seconds)', '600.5'],
  ['Cooldown (seconds)', ' '],
])('does not save %s entered as %j', async (label, value) => {
  const onSubmit = open(stored);
  const user = userEvent.setup();
  const input = await screen.findByRole('spinbutton', { name: label });
  await user.clear(input);
  await user.paste(value);
  expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();
  expect(onSubmit).not.toHaveBeenCalled();
});

it.each([
  ['cooldown_seconds', 'Cooldown (seconds)', '1e2', 100],
  ['dedupe_window_seconds', 'Dedupe window (seconds)', '36e2', 3600],
])('saves %s entered as %s as the %d it reads', async (field, label, value, saved) => {
  // A browser that keeps "1e2" as typed gets no Save (digits only); the test DOM reads
  // it as 100 first. Either way what is saved is the number entered, never 1.
  const onSubmit = open(stored);
  const user = userEvent.setup();
  const input = await screen.findByRole('spinbutton', { name: label });
  await user.clear(input);
  await user.paste(value);
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0][field]).toBe(saved);
});

it.each([
  ['Time window (seconds)', '600.5'],
  ['Time window (seconds)', '86401'],
  ['Time window (seconds)', '0'],
  ['Minimum count', '3.5'],
  ['Minimum count', '0'],
])('does not save a pattern whose %s is %s', async (label, value) => {
  const onSubmit = open({
    ...stored,
    rule_type: 'pattern',
    conditions: { event_type: 'camera.motion', min_count: 3, time_window_seconds: 600 },
  });
  const user = userEvent.setup();
  const input = await screen.findByRole('spinbutton', { name: label });
  await user.clear(input);
  await user.paste(value);
  expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();
  expect(onSubmit).not.toHaveBeenCalled();
});

it('saves a pattern window of a day', async () => {
  const onSubmit = open({
    ...stored,
    rule_type: 'pattern',
    conditions: { event_type: 'camera.motion', min_count: 3, time_window_seconds: 600 },
  });
  const user = userEvent.setup();
  const input = await screen.findByRole('spinbutton', { name: 'Time window (seconds)' });
  await user.clear(input);
  await user.type(input, '86400');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].conditions.time_window_seconds).toBe(86400);
});

// a condition change sent the conditions as the form rebuilt them.

it('sends a changed condition with every other one as stored', async () => {
  // A count stored as null (the worker skips the rule) was sent back as 1 and the rule
  // fired on one event; a window it never had was sent as the interval.
  const onSubmit = open({
    ...stored,
    rule_type: 'pattern',
    conditions: { event_type: 'camera.motion', min_count: null },
    check_interval_seconds: 60,
  });
  const user = userEvent.setup();
  expect(await screen.findByRole('spinbutton', { name: 'Minimum count' })).toHaveValue(null);
  const kind = screen.getByRole('combobox', { name: 'Event type' });
  await user.clear(kind);
  await user.type(kind, 'camera.tamper');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({
    conditions: { event_type: 'camera.tamper', min_count: null },
  });
});

it('needs a count entered to change one stored as null', async () => {
  const onSubmit = open({
    ...stored,
    rule_type: 'pattern',
    conditions: { event_type: 'camera.motion', min_count: null },
  });
  const user = userEvent.setup();
  const count = await screen.findByRole('spinbutton', { name: 'Minimum count' });
  await user.type(count, '4');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({
    conditions: { event_type: 'camera.motion', min_count: 4 },
  });
});

it('writes every condition shown when the rule changes type', async () => {
  const onSubmit = open({ ...stored, conditions: { metric: 'interface.up', operator: '<=', value: 0 } });
  const user = userEvent.setup();
  await user.click(await screen.findByRole('combobox', { name: 'Type' }));
  await user.click(await screen.findByRole('option', { name: 'Pattern' }));
  await user.type(screen.getByRole('combobox', { name: 'Event type' }), 'camera.motion');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1].conditions).toEqual({
    event_type: 'camera.motion',
    min_count: 1,
    time_window_seconds: 300,
  });
});

it('offers only the scopes it can save', async () => {
  // It names no sites, devices or groups: a rule for one that named none never fired.
  open(stored);
  const user = userEvent.setup();
  await user.click(await screen.findByRole('combobox', { name: 'Scope' }));
  expect((await screen.findAllByRole('option')).map((o) => o.textContent)).toEqual(['Organization']);
});

it('keeps the scope of a rule made for a device', async () => {
  const onSubmit = open({ ...stored, scope: 'device', scope_ids: ['dev-1'] });
  const user = userEvent.setup();
  await user.click(await screen.findByRole('combobox', { name: 'Scope' }));
  expect((await screen.findAllByRole('option')).map((o) => o.textContent)).toEqual([
    'Organization',
    'Device',
  ]);
  await user.keyboard('{Escape}');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({});
});

// a pattern's window it inherits from its interval, touched and
// put back to what it was shown as, was saved as a window of its own; a later interval
// change left the rule counting over the old one.

it.each(['120', '090', '90'])(
  'keeps a pattern window inherited after it is changed and put back (last %j)',
  async (between) => {
    const onSubmit = open({
      ...stored,
      rule_type: 'pattern',
      conditions: { event_type: 'camera.motion', min_count: 3 },
      check_interval_seconds: 90,
    });
    const user = userEvent.setup();
    const input = await screen.findByRole('spinbutton', { name: 'Time window (seconds)' });
    expect(input).toHaveValue(90);
    fireEvent.change(input, { target: { value: between } });
    fireEvent.change(input, { target: { value: between === '120' ? '90' : between } });
    await user.click(screen.getByRole('button', { name: 'Update rule' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit.mock.calls[0][1]).toEqual({});
    expect(onSubmit.mock.calls[0][0].conditions).toEqual({ event_type: 'camera.motion', min_count: 3 });
  },
);

it('saves a window of its own for a pattern that inherited one', async () => {
  const onSubmit = open({
    ...stored,
    rule_type: 'pattern',
    conditions: { event_type: 'camera.motion', min_count: 3 },
    check_interval_seconds: 90,
  });
  const user = userEvent.setup();
  const input = await screen.findByRole('spinbutton', { name: 'Time window (seconds)' });
  fireEvent.change(input, { target: { value: '120' } });
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({
    conditions: { event_type: 'camera.motion', min_count: 3, time_window_seconds: 120 },
  });
});

it('sends a held duration only when it changes in number', async () => {
  // the duration is compared as the number it is.
  const onSubmit = open({ ...stored, for_duration_seconds: 300 });
  const user = userEvent.setup();
  const input = await screen.findByRole('spinbutton', { name: 'For duration (seconds)' });
  fireEvent.change(input, { target: { value: '0300' } });
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({});
  fireEvent.change(input, { target: { value: '600' } });
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(2));
  expect(onSubmit.mock.calls[1][1]).toEqual({ for_duration_seconds: 600 });
});

it.each([
  ['a threshold stored as text', 'threshold', { metric: 'device.cpu', operator: '>', value: '90' }, 'Threshold value', '90', '91'],
  ['a window stored as null', 'pattern', { event_type: 'camera.motion', min_count: 3, time_window_seconds: null }, 'Time window (seconds)', '', '600'],
  ['a count it never had', 'pattern', { event_type: 'camera.motion' }, 'Minimum count', '1', '5'],
])('keeps %s as stored when its field is changed and put back', async (_what, kind, conditions, label, shown, other) => {
  // a field touched and restored sent what it
  // showed, not what was stored.
  const onSubmit = open({ ...stored, rule_type: kind, conditions });
  const user = userEvent.setup();
  const input = await screen.findByRole('spinbutton', { name: label });
  // A window stored as null is not counted by the worker, so the field is empty.
  expect(input).toHaveValue(shown === '' ? null : Number(shown));
  fireEvent.change(input, { target: { value: other } });
  fireEvent.change(input, { target: { value: shown } });
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({});
  expect(onSubmit.mock.calls[0][0].conditions).toEqual(conditions);
});

it('keeps a stored channel that is off as stored when it is switched on and off again', async () => {
  // switched back, it was left out and its settings lost.
  const channels = { slack: { enabled: false, channel: '#noc' } };
  const onSubmit = open({ ...stored, notification_channels: channels });
  const user = userEvent.setup();
  const slack = await screen.findByRole('switch', { name: 'Enable Slack' });
  await user.click(slack);
  await user.click(slack);
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({});
  expect(onSubmit.mock.calls[0][0].notification_channels).toEqual(channels);
});

it.each([
  ['a window', 'pattern', { event_type: 'camera.motion', min_count: 3, time_window_seconds: 60.5 }, 'Time window (seconds)', '120.5'],
  ['a count', 'pattern', { event_type: 'camera.motion', min_count: null }, 'Minimum count', '2.5'],
])('checks %s stored as no whole number and changed to another', async (_what, kind, conditions, label, other) => {
  // two entries that read as no number were taken for
  // the same, and the change was left out while the rest of the edit was saved.
  const onSubmit = open({ ...stored, rule_type: kind, conditions });
  const input = await screen.findByRole('spinbutton', { name: label });
  fireEvent.change(input, { target: { value: other } });
  expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();
  expect(onSubmit).not.toHaveBeenCalled();
});

it('keeps a window stored as no whole number when it is changed and put back', async () => {
  const conditions = { event_type: 'camera.motion', min_count: 3, time_window_seconds: 60.5 };
  const onSubmit = open({ ...stored, rule_type: 'pattern', conditions });
  const user = userEvent.setup();
  const input = await screen.findByRole('spinbutton', { name: 'Time window (seconds)' });
  fireEvent.change(input, { target: { value: '120.5' } });
  fireEvent.change(input, { target: { value: '60.5' } });
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].conditions).toEqual(conditions);
});

it('keeps a stored channel that is off when a setting it lacked is typed and erased', async () => {
  // a setting typed and erased stayed as an empty
  // setting, the channel read as changed, and the channel that was off was dropped.
  const channels = { slack: { enabled: false, mention: '@noc' } };
  const onSubmit = open({ ...stored, notification_channels: channels });
  const user = userEvent.setup();
  const slack = await screen.findByRole('switch', { name: 'Enable Slack' });
  await user.click(slack);
  const channel = screen.getByRole('textbox', { name: 'Slack channel' });
  await user.type(channel, '#ops');
  await user.clear(channel);
  await user.click(slack);
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].notification_channels).toEqual(channels);
});

it('saves a stored channel whose setting was changed, with a stored setting the form does not show', async () => {
  const channels = { slack: { enabled: true, mention: '@noc' } };
  const onSubmit = open({ ...stored, notification_channels: channels });
  const user = userEvent.setup();
  await user.type(await screen.findByRole('textbox', { name: 'Slack channel' }), '#ops');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].notification_channels).toEqual({
    slack: { enabled: true, channel: '#ops', mention: '@noc' },
  });
});

it('saves the first value entered for a setting an SMS channel lacked', async () => {
  // what a field shows when nothing is stored must not
  // hide a change (the minimum severity it was found on is gone: the server never read it).
  const onSubmit = open({ ...stored, notification_channels: { sms: { enabled: true, min_severity: 'critical' } } });
  const user = userEvent.setup();
  await user.type(await screen.findByRole('textbox', { name: 'Phone numbers (comma-separated)' }), '+15550100');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].notification_channels).toEqual({
    sms: { enabled: true, phone_numbers: '+15550100', min_severity: 'critical' },
  });
});

it('keeps a Slack channel that is off when its channel is changed and put back', async () => {
  const channels = { slack: { enabled: false, channel: '#noc' } };
  const onSubmit = open({ ...stored, notification_channels: channels });
  const user = userEvent.setup();
  const slack = await screen.findByRole('switch', { name: 'Enable Slack' });
  await user.click(slack);
  const channel = screen.getByRole('textbox', { name: 'Slack channel' });
  fireEvent.change(channel, { target: { value: '#ops' } });
  fireEvent.change(channel, { target: { value: '#noc' } });
  await user.click(slack);
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].notification_channels).toEqual(channels);
});

it.each([
  ['Email', 'Recipients (comma-separated)', { email: { enabled: false, recipients: ['ops@example.test'] } }, 'ops@example.test', 'noc@example.test'],
  ['SMS', 'Phone numbers (comma-separated)', { sms: { enabled: false, phone_numbers: ['+15550100', '+15550101'] } }, '+15550100,+15550101', '+15550102'],
])('keeps a stored %s channel that is off when a listed setting is changed and put back', async (name, label, channels, shown, other) => {
  // a stored list showed as its entries, but typed back
  // it read as a change from the list, and the channel that was off was dropped.
  const onSubmit = open({ ...stored, notification_channels: channels });
  const user = userEvent.setup();
  const toggle = await screen.findByRole('switch', { name: `Enable ${name}` });
  await user.click(toggle);
  const field = screen.getByRole('textbox', { name: label });
  expect(field).toHaveValue(shown);
  fireEvent.change(field, { target: { value: other } });
  fireEvent.change(field, { target: { value: shown } });
  await user.click(toggle);
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].notification_channels).toEqual(channels);
});

it('keeps a stored list typed back when its channel is switched on', async () => {
  // G04-1: once any setting changed, the channel was
  // sent with every setting as the form held it, and the list typed back went out as one
  // string.
  const onSubmit = open({
    ...stored,
    notification_channels: { email: { enabled: false, recipients: ['a@example.test', 'b@example.test'] } },
  });
  const user = userEvent.setup();
  await user.click(await screen.findByRole('switch', { name: 'Enable Email' }));
  const field = await screen.findByRole('textbox', { name: 'Recipients (comma-separated)' });
  fireEvent.change(field, { target: { value: 'c@example.test' } });
  fireEvent.change(field, { target: { value: 'a@example.test,b@example.test' } });
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].notification_channels).toEqual({
    email: { enabled: true, recipients: ['a@example.test', 'b@example.test'] },
  });
});

it('keeps a setting a channel lacked absent when it is typed and erased and the channel is switched on', async () => {
  const onSubmit = open({ ...stored, notification_channels: { sms: { enabled: false, min_severity: 'critical' } } });
  const user = userEvent.setup();
  await user.click(await screen.findByRole('switch', { name: 'Enable SMS' }));
  const numbers = screen.getByRole('textbox', { name: 'Phone numbers (comma-separated)' });
  await user.type(numbers, '+15550101');
  await user.clear(numbers);
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].notification_channels).toEqual({
    sms: { enabled: true, min_severity: 'critical' },
  });
});

it('replaces a stored operator of null when one is chosen, the one it shows included', async () => {
  // G04-2: a stored null shows as ">" (the worker
  // refuses it; only an absent operator is read as ">"); "<" and then ">" chosen read as
  // put back, the null was kept, and the rule never fired.
  const onSubmit = open({ ...stored, conditions: { metric: 'interface.up', operator: null, value: 0 } });
  const user = userEvent.setup();
  await user.click(await screen.findByRole('combobox', { name: 'Operator' }));
  await user.click(await screen.findByRole('option', { name: /Less than/ }));
  await user.click(screen.getByRole('combobox', { name: 'Operator' }));
  await user.click(await screen.findByRole('option', { name: /Greater than/ }));
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].conditions).toEqual({ metric: 'interface.up', operator: '>', value: 0 });
});

it.each([null, '', '='])('replaces a stored operator of %j when ">" is chosen at once', async (storedOperator) => {
  // G04-2: shown as ">", choosing ">" was no change in the
  // select, and the stored value stayed. It opens with none chosen.
  const onSubmit = open({ ...stored, conditions: { metric: 'interface.up', operator: storedOperator, value: 0 } });
  const user = userEvent.setup();
  await user.click(await screen.findByRole('combobox', { name: 'Operator' }));
  await user.click(await screen.findByRole('option', { name: /Greater than/ }));
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].conditions).toEqual({ metric: 'interface.up', operator: '>', value: 0 });
});

it('keeps a channel stored without "enabled" without it when another setting changes', async () => {
  // an edit of another setting added enabled: true.
  const onSubmit = open({ ...stored, notification_channels: { slack: { mention: '@noc' } } });
  const user = userEvent.setup();
  await user.type(await screen.findByRole('textbox', { name: 'Slack channel' }), '#ops');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].notification_channels).toEqual({
    slack: { channel: '#ops', mention: '@noc' },
  });
});

it('saves a channel stored as text with the setting the user entered', async () => {
  // the stored text was compared as settings and
  // the submit threw.
  const onSubmit = open({ ...stored, notification_channels: { slack: '#noc' } });
  const user = userEvent.setup();
  fireEvent.change(await screen.findByRole('textbox', { name: 'Slack channel' }), {
    target: { value: '#ops' },
  });
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][0].notification_channels).toEqual({ slack: { channel: '#ops' } });
});

it('keeps a channel stored as text as stored when it is not touched', async () => {
  const notification_channels = { slack: '#noc' };
  expect((await saveUnchanged({ ...stored, notification_channels })).notification_channels).toEqual(
    notification_channels,
  );
});

it('refuses a rule changed to a threshold rule with a stored operator the worker does not take', async () => {
  // "=" stored on an anomaly rule
  // passed the check once the rule became a threshold rule, and the worker refused it.
  const onSubmit = open({
    ...stored,
    rule_type: 'anomaly',
    conditions: { metric: 'cpu', operator: '=', std_dev_threshold: 3 },
  });
  const user = userEvent.setup();
  await user.click(await screen.findByRole('combobox', { name: 'Type' }));
  await user.click(await screen.findByRole('option', { name: 'Threshold' }));
  fireEvent.change(screen.getByRole('spinbutton', { name: 'Threshold value' }), { target: { value: '90' } });
  expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();
  await user.click(screen.getByRole('combobox', { name: 'Operator' }));
  await user.click(await screen.findByRole('option', { name: /Greater than/ }));
  expect(screen.getByRole('button', { name: 'Update rule' })).toBeEnabled();
  // and the rule is sent with the operator chosen.
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({
    rule_type: 'threshold',
    conditions: { metric: 'cpu', operator: '>', value: 90 },
  });
});

it('refuses an edit of the threshold alone while the stored operator is one the worker does not take', async () => {
  // the threshold edit sent the stored "="
  // with it, and the worker refused the rule.
  const onSubmit = open({ ...stored, conditions: { metric: 'cpu', operator: '=', value: 80 } });
  const user = userEvent.setup();
  fireEvent.change(await screen.findByRole('spinbutton', { name: 'Threshold value' }), {
    target: { value: '90' },
  });
  expect(screen.getByRole('button', { name: 'Update rule' })).toBeDisabled();
  await user.click(screen.getByRole('combobox', { name: 'Operator' }));
  await user.click(await screen.findByRole('option', { name: /Greater than/ }));
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({ conditions: { metric: 'cpu', operator: '>', value: 90 } });
});

it('saves a rename of a rule whose operator the worker refuses after a type switch and back', async () => {
  // the event type edited under Pattern stayed touched
  // after the switch back, and the operator check refused the rename.
  const onSubmit = open({ ...stored, conditions: { metric: 'cpu', operator: '=', value: 80 } });
  const user = userEvent.setup();
  await user.click(await screen.findByRole('combobox', { name: 'Type' }));
  await user.click(await screen.findByRole('option', { name: 'Pattern' }));
  await user.type(screen.getByRole('combobox', { name: 'Event type' }), 'camera.motion');
  await user.click(screen.getByRole('combobox', { name: 'Type' }));
  await user.click(await screen.findByRole('option', { name: 'Threshold' }));
  const name = screen.getByRole('textbox', { name: 'Rule name *' });
  await user.clear(name);
  await user.type(name, 'CPU');
  await user.click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({ name: 'CPU' });
});

it('keeps a stored operator of null when the operator is not touched', async () => {
  const conditions = { metric: 'interface.up', operator: null, value: 0 };
  expect((await saveUnchanged({ ...stored, conditions })).conditions).toEqual(conditions);
});

it('lets a window the pattern never had follow the check interval', async () => {
  // The field kept the old interval after it was changed, so the form said one window and the rule counted another.
  const pattern = { ...stored, rule_type: 'pattern', conditions: { event_type: 'camera.motion', min_count: 3 } };
  const onSubmit = open(pattern);
  const interval = await screen.findByRole('spinbutton', { name: 'Check interval (seconds)' });
  const window = screen.getByRole('spinbutton', { name: 'Time window (seconds)' });
  expect(window).toHaveValue(300);
  fireEvent.change(interval, { target: { value: '550' } });
  // As the interval is saved: in whole minutes.
  expect(window).toHaveValue(600);
  await userEvent.setup().click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({ check_interval_seconds: 600 });
});

it('saves the old interval as a window of its own when it is typed after the change', async () => {
  const conditions = { event_type: 'camera.motion', min_count: 3 };
  const onSubmit = open({ ...stored, rule_type: 'pattern', conditions });
  fireEvent.change(await screen.findByRole('spinbutton', { name: 'Check interval (seconds)' }), { target: { value: '600' } });
  fireEvent.change(screen.getByRole('spinbutton', { name: 'Time window (seconds)' }), { target: { value: '300' } });
  await userEvent.setup().click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1]).toEqual({
    check_interval_seconds: 600,
    conditions: { ...conditions, time_window_seconds: 300 },
  });
});

it('saves the interval typed as the window of a rule whose window is stored as null', async () => {
  // The worker counts no such rule. The field followed the interval, so typing its number was no change.
  const conditions = { event_type: 'camera.motion', min_count: 3, time_window_seconds: null };
  const onSubmit = open({ ...stored, rule_type: 'pattern', conditions });
  fireEvent.change(await screen.findByRole('spinbutton', { name: 'Check interval (seconds)' }), { target: { value: '600' } });
  const window = screen.getByRole('spinbutton', { name: 'Time window (seconds)' });
  expect(window).toHaveValue(null);
  fireEvent.change(window, { target: { value: '600' } });
  await userEvent.setup().click(screen.getByRole('button', { name: 'Update rule' }));
  await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  expect(onSubmit.mock.calls[0][1].conditions).toEqual({ ...conditions, time_window_seconds: 600 });
});
