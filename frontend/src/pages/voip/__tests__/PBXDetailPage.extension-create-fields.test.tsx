// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SORT E100 (lab PBX, 2026-12-21): FreePBX 17 turns voicemail on only with a PIN; a create with voicemail on and no PIN
 * is answered success with no voicemail. The create dialog always sent voicemail on. It now has a Voicemail switch
 * (off by default) that requires the PIN. Caller ID went as `callerID`, a field FreePBX's extension read never
 * returns; it now goes as `outboundcid` ("Name" <number>), and a name needs its number.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PBXDetailPage from '../PBXDetailPage';

// A whole page with dialogs: a busy machine needs more than the usual 5 s.
vi.setConfig({ testTimeout: 20_000 });

const PBX_ID = '5b6c7d8e-1111-4222-8333-444455556666';
const oldAdapter = api.defaults.adapter;
const staged: Array<{ url: string; body: { payload?: Record<string, unknown> } }> = [];

beforeEach(() => {
  staged.length = 0;
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = {};
    if (config.method === 'post' && String(config.url).includes('/changes/')) {
      staged.push({ url: String(config.url), body: JSON.parse(String(config.data)) });
      data = { id: 'c1', status: 'pending' };
    } else if (config.url === `/voip/pbx/${PBX_ID}`) {
      data = { id: PBX_ID, name: 'Main PBX', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true };
    }
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

async function openDialog() {
  const user = userEvent.setup();
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/extensions`, routePath: '/voip/pbx/:id/:tab' });
  await user.click(await screen.findByRole('button', { name: /Create extension/ }));
  const dialog = await screen.findByRole('dialog');
  await user.type(within(dialog).getByLabelText('Extension number'), '205');
  await user.type(within(dialog).getByLabelText('Display name'), 'Front desk');
  return { user, dialog };
}

it('sends no voicemail by default', async () => {
  const { user, dialog } = await openDialog();
  expect(within(dialog).getByRole('switch', { name: 'Voicemail' })).not.toBeChecked();
  expect(within(dialog).queryByLabelText('Voicemail PIN')).toBeNull();
  await user.click(within(dialog).getByRole('button', { name: /^Create/ }));
  await waitFor(() => expect(staged).toHaveLength(1));
  expect(staged[0].body.payload).toEqual({ name: 'Front desk' });
});

it('requires the PIN when voicemail is on and sends both', async () => {
  const { user, dialog } = await openDialog();
  await user.click(within(dialog).getByRole('switch', { name: 'Voicemail' }));
  expect(within(dialog).getByText('FreePBX turns voicemail on only with a PIN.')).toBeInTheDocument();
  const create = within(dialog).getByRole('button', { name: /^Create/ });
  expect(create).toBeDisabled();
  await user.type(within(dialog).getByLabelText('Voicemail PIN'), '4321');
  expect(create).toBeEnabled();
  await user.click(create);
  await waitFor(() => expect(staged).toHaveLength(1));
  expect(staged[0].body.payload).toEqual({ name: 'Front desk', vmEnable: true, vmPassword: '4321' });
});

it('sends the number alone as <number>', async () => {
  const { user, dialog } = await openDialog();
  await user.type(within(dialog).getByLabelText('Caller ID number'), '5551000');
  await user.click(within(dialog).getByRole('button', { name: /^Create/ }));
  await waitFor(() => expect(staged).toHaveLength(1));
  expect(staged[0].body.payload).toEqual({ name: 'Front desk', outboundcid: '<5551000>' });
});

it('sends caller ID as outboundcid and needs the number for a name', async () => {
  const { user, dialog } = await openDialog();
  const create = within(dialog).getByRole('button', { name: /^Create/ });
  await user.type(within(dialog).getByLabelText('Caller ID name'), 'Front "desk"');
  expect(within(dialog).getByRole('alert')).toHaveTextContent('cannot contain ", < or >');
  expect(create).toBeDisabled();
  await user.clear(within(dialog).getByLabelText('Caller ID name'));
  await user.type(within(dialog).getByLabelText('Caller ID name'), 'Front desk');
  expect(within(dialog).getByRole('alert')).toHaveTextContent('Add the caller ID number');
  expect(create).toBeDisabled();
  await user.type(within(dialog).getByLabelText('Caller ID number'), '5551000');
  expect(within(dialog).queryByRole('alert')).toBeNull();
  await user.click(create);
  await waitFor(() => expect(staged).toHaveLength(1));
  expect(staged[0].body.payload).toEqual({ name: 'Front desk', outboundcid: '"Front desk" <5551000>' });
  expect(JSON.stringify(staged[0].body)).not.toContain('callerID');
});
