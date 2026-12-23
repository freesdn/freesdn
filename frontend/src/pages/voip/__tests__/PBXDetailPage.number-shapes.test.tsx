// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The PBX API takes an extension or ring group number as digits (up to 20), a caller ID number as digits, "*", "#"
 * or "+", and a voicemail PIN as 4 to 10 digits. Until 2026-12-08 the dialogs sent anything and the server answered
 * Create with a raw pattern message. The fields say what they take now, and Create waits for it.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { netProblem } from '@/lib/netInput';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PBXDetailPage from '../PBXDetailPage';

// A whole page with dialogs: a busy machine needs more than the usual 5 s.
vi.setConfig({ testTimeout: 20_000 });

const PBX_ID = '5b6c7d8e-1111-4222-8333-444455556666';
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    const data = config.url === `/voip/pbx/${PBX_ID}`
      ? { id: PBX_ID, name: 'Main PBX', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true }
      : {};
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});
afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('the shapes match the PBX API', () => {
  expect(['205', ' 205 ', ''].map((v) => netProblem('dialNumber', v))).toEqual([false, false, false]);
  expect(['20a', '1'.repeat(21), '*1'].map((v) => netProblem('dialNumber', v))).toEqual([true, true, true]);
  expect(['+15550100', '*97', '#1'].map((v) => netProblem('callerIdNumber', v))).toEqual([false, false, false]);
  expect(['555-0100', 'abc'].map((v) => netProblem('callerIdNumber', v))).toEqual([true, true]);
  expect(['1234', '1234567890', ''].map((v) => netProblem('pin', v))).toEqual([false, false, false]);
  expect(['123', '12345678901', '12a4', ' 1234'].map((v) => netProblem('pin', v))).toEqual([true, true, true, true]);
});

it('the extension dialog says what each number field takes and Create waits for it', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/extensions`, routePath: '/voip/pbx/:id/:tab' });
  await user.click(await screen.findByRole('button', { name: /Create extension/ }));
  const dialog = await screen.findByRole('dialog');
  const create = within(dialog).getByRole('button', { name: /^Create/ });
  await user.type(within(dialog).getByLabelText('Display name'), 'Front desk');
  await user.type(within(dialog).getByLabelText('Extension number'), '20a');
  expect(within(dialog).getByText('Use digits only, up to 20.')).toBeInTheDocument();
  expect(create).toBeDisabled();
  await user.clear(within(dialog).getByLabelText('Extension number'));
  await user.type(within(dialog).getByLabelText('Extension number'), '205');
  expect(create).toBeEnabled();
  // The PIN field shows with voicemail on (SORT E100: FreePBX turns voicemail on only with a PIN).
  await user.click(within(dialog).getByRole('switch', { name: 'Voicemail' }));
  await user.type(within(dialog).getByLabelText('Voicemail PIN'), '12');
  expect(within(dialog).getByText('Use 4 to 10 digits.')).toBeInTheDocument();
  expect(create).toBeDisabled();
});

it('a call takes the extension and destination shapes the PBX API takes', async () => {
  expect(['100', '*97', 'ext1'].map((v) => netProblem('callFrom', v))).toEqual([false, false, false]);
  expect(['10 0', '+100'].map((v) => netProblem('callFrom', v))).toEqual([true, true]);
  expect(['+15550100', '5550100', '*72'].map((v) => netProblem('callTo', v))).toEqual([false, false, false]);
  expect(['555-0100', '555 0100', '(555)0100'].map((v) => netProblem('callTo', v))).toEqual([true, true, true]);

  const user = userEvent.setup();
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/active-calls`, routePath: '/voip/pbx/:id/:tab' });
  await user.click(await screen.findByRole('button', { name: 'Originate call' }));
  const dialog = await screen.findByRole('dialog');
  const call = within(dialog).getByRole('button', { name: 'Call' });
  await user.type(within(dialog).getByLabelText('From extension'), '100');
  await user.type(within(dialog).getByLabelText('Destination'), '555-0100');
  expect(within(dialog).getByText('Use digits, letters, *, # or +, up to 40, without spaces or dashes.')).toBeInTheDocument();
  expect(call).toBeDisabled();
  await user.clear(within(dialog).getByLabelText('Destination'));
  await user.type(within(dialog).getByLabelText('Destination'), '5550100');
  expect(call).toBeEnabled();
});
