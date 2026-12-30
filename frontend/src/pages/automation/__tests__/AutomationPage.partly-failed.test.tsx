// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The rules and the run history are two reads. When either failed, the page showed neither: the rules were gone because
 * the history could not be read, and the tab said "Rules 0". Each part now stands on its own read.
 */
import { screen } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { automationApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import AutomationPage from '../AutomationPage';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, automationApi: { ...actual.automationApi, listRules: vi.fn(), listExecutions: vi.fn() } };
});

const rule = {
  id: 'r-1', name: 'Reboot at night', description: '', trigger_type: 'manual', trigger_config: {}, actions: [], status: 'active',
  priority: 0, cooldown_seconds: 0, trigger_count: 3, last_triggered: null,
};
const run = {
  id: 'e-1', rule_id: 'r-1', rule_name: 'Reboot at night', success: true, triggered_at: '2026-12-20T00:00:00Z', actions_executed: [], duration_ms: 12, error: null,
};
const page = (items: unknown[]) => ({ data: { items, total: items.length } }) as never;
const open = (path: string) => renderWithProviders(<AutomationPage />, { initialPath: path, routePath: '/automation/:tab?' });

beforeEach(() => {
  vi.clearAllMocks();
  vi.spyOn(console, 'error').mockImplementation(() => {});
  vi.mocked(automationApi.listRules).mockResolvedValue(page([rule]));
  vi.mocked(automationApi.listExecutions).mockResolvedValue(page([run]));
});

it('shows the rules when the history could not be read, and says so in the history', async () => {
  vi.mocked(automationApi.listExecutions).mockRejectedValue(new Error('503'));
  const { unmount } = open('/automation');
  expect(await screen.findByRole('heading', { name: 'Reboot at night' })).toBeInTheDocument();
  expect(screen.queryByText('Failed to load automation data')).toBeNull();
  unmount();
  open('/automation/history');
  expect(await screen.findByRole('button', { name: /Try again|Retry/ })).toBeInTheDocument();
  expect(screen.queryByText('No execution history yet')).toBeNull();
});

it('counts no rules when they could not be read, and still shows the history', async () => {
  vi.mocked(automationApi.listRules).mockRejectedValue(new Error('503'));
  open('/automation/history');
  expect(await screen.findByText('Reboot at night')).toBeInTheDocument();
  expect(screen.getByRole('tab', { name: /^Rules/ })).toHaveTextContent(/^Rules$/);
});

it('names the rule on the button of its menu', async () => {
  open('/automation');
  expect(await screen.findByRole('button', { name: 'More actions for Reboot at night' })).toBeInTheDocument();
});
