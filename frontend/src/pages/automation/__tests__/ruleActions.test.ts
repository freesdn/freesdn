// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import type { AutomationAction } from '@/lib/api/types';
import { actionsFromRows, canRemoveRow, newActionRow, rowsFromActions, targetProblem } from '../ruleActions';

const MASK = '***REDACTED:0123456789ab***';
const STORED: AutomationAction[] = [
  { action_type: 'notify.email', params: { to: 'ops@example.com', title: 'Down' }, delay_seconds: 30, continue_on_error: false },
  { action_type: 'notify.webhook', params: { url: MASK, title: 'Hook' } },
];

describe('rowsFromActions', () => {
  it('shows a plain target and hides a masked one', () => {
    expect(rowsFromActions(STORED)).toEqual([
      { origin: 0, action_type: 'notify.email', target: 'ops@example.com', hidden: false },
      { origin: 1, action_type: 'notify.webhook', target: '', hidden: true },
    ]);
  });
  it('reads a target stored under recipient', () => {
    expect(rowsFromActions([{ action_type: 'notify.slack', params: { recipient: '#ops' } }])[0].target).toBe('#ops');
  });
  it('starts a new rule with one in-app action', () => {
    expect(rowsFromActions(undefined)).toEqual([newActionRow()]);
  });
});

describe('actionsFromRows', () => {
  it('saves stored actions unchanged when nothing is typed, the mask in its place', () => {
    expect(actionsFromRows(rowsFromActions(STORED), STORED)).toEqual(STORED);
  });
  it('replaces a hidden URL with a typed one and keeps the rest', () => {
    const rows = rowsFromActions(STORED);
    rows[1].target = 'https://hooks.example.com/new';
    expect(actionsFromRows(rows, STORED)[1]).toEqual({
      action_type: 'notify.webhook',
      params: { url: 'https://hooks.example.com/new', title: 'Hook' },
    });
  });
  it('changes an email recipient', () => {
    const rows = rowsFromActions(STORED);
    rows[0].target = 'noc@example.com';
    expect(actionsFromRows(rows, STORED)[0].params).toEqual({ to: 'noc@example.com', title: 'Down' });
  });
  it('appends a new action with its target only', () => {
    const rows = [...rowsFromActions(STORED), { ...newActionRow('notify.slack'), target: '#alerts' }];
    const out = actionsFromRows(rows, STORED);
    expect(out).toHaveLength(3);
    expect(out[2]).toEqual({ action_type: 'notify.slack', params: { channel: '#alerts' } });
  });
  it('on a type change carries plain text only, never a hidden setting', () => {
    const rows = rowsFromActions(STORED);
    rows[1] = { ...rows[1], action_type: 'notify.slack', target: '#ops', hidden: false };
    const out = actionsFromRows(rows, STORED)[1];
    expect(out.params).toEqual({ title: 'Hook', channel: '#ops' });
    expect(JSON.stringify(out)).not.toContain('REDACTED');
  });
  it('drops a fabric operation\'s hidden settings when its type changes', () => {
    const fabric: AutomationAction[] = [
      { action_type: 'fabric.operation', params: { operation_id: 'fabric.webhook', operation_params: { url: MASK } } },
    ];
    const rows = rowsFromActions(fabric);
    rows[0] = { ...rows[0], action_type: 'notify.in_app' };
    expect(actionsFromRows(rows, fabric)[0].params).toEqual({});
  });
});

describe('targetProblem', () => {
  it("needs a target only for email; Slack and webhook fall back to the provider's own", () => {
    const rows = rowsFromActions(STORED);
    expect(targetProblem(rows[1], STORED)).toBeNull();
    expect(targetProblem(newActionRow('notify.email'), undefined)).toBe('required');
    expect(targetProblem(newActionRow('notify.webhook'), undefined)).toBeNull();
    expect(targetProblem(newActionRow('notify.slack'), undefined)).toBeNull();
    expect(targetProblem(newActionRow('notify.in_app'), undefined)).toBeNull();
  });
  it('checks the URL and the email address', () => {
    expect(targetProblem({ ...newActionRow('notify.webhook'), target: 'ftp://x.example.com' }, undefined)).toBe('url');
    expect(targetProblem({ ...newActionRow('notify.webhook'), target: 'not a url' }, undefined)).toBe('url');
    expect(targetProblem({ ...newActionRow('notify.webhook'), target: 'https://x.example.com/h' }, undefined)).toBeNull();
    expect(targetProblem({ ...newActionRow('notify.email'), target: 'ops' }, undefined)).toBe('email');
  });
  it('needs a target again once a hidden one changes type', () => {
    const rows = rowsFromActions(STORED);
    expect(targetProblem({ ...rows[1], action_type: 'notify.email', hidden: false }, STORED)).toBe('required');
  });
});

describe('canRemoveRow', () => {
  it('keeps a hidden setting in its place', () => {
    const rows = rowsFromActions(STORED);
    expect(canRemoveRow(rows, 0, STORED)).toBe(false);
    expect(canRemoveRow(rows, 1, STORED)).toBe(true);
  });
  it('never removes the last action', () => {
    expect(canRemoveRow([newActionRow()], 0, undefined)).toBe(false);
  });
  it('frees removal once the hidden target is typed again', () => {
    const rows = rowsFromActions(STORED);
    rows[1].target = 'https://hooks.example.com/again';
    expect(canRemoveRow(rows, 0, STORED)).toBe(true);
  });
  it('keeps a hidden fabric setting in place even when nothing is typed', () => {
    const fabric: AutomationAction[] = [
      { action_type: 'notify.in_app', params: {} },
      { action_type: 'fabric.operation', params: { operation_id: 'fabric.webhook', operation_params: { url: MASK } } },
    ];
    expect(canRemoveRow(rowsFromActions(fabric), 0, fabric)).toBe(false);
  });
  it('frees removal once the hidden action changed type', () => {
    const rows = rowsFromActions(STORED);
    rows[1] = { ...rows[1], action_type: 'notify.slack', hidden: false };
    expect(canRemoveRow(rows, 0, STORED)).toBe(true);
  });
});
