// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreePBX takes changes only from an API application (client ID and secret). The add form asks for it, and the settings
 * of a saved PBX did not: whoever added the PBX without it, or moved it, which forgets the secret, had to delete it.
 * A saved password also stayed in the form as "unsaved", so the connection test stayed off until a reload.
 */
import type { UseMutationResult } from '@tanstack/react-query';
import { act, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { PBXSettingsTab } from '../pbx-tabs/PBXSettingsTab';
import type { PBXSystem } from '../types';

const mutation = <V,>(mutate = vi.fn()) => ({ mutate, isPending: false }) as unknown as UseMutationResult<unknown, unknown, V, unknown>;
const pbx: PBXSystem = { id: 'p1', name: 'Main PBX', description: '', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true, settings: { api_username: 'admin' } };

it('takes the API application and a new password, and can be tested once they are saved', async () => {
  const user = userEvent.setup();
  const save = vi.fn();
  renderWithProviders(<PBXSettingsTab pbx={pbx} pbxName="Main PBX" updatePBXMutation={mutation(save)} connectMutation={mutation()} deletePBXMutation={mutation()} />);
  const test = () => screen.getByRole('button', { name: /Test connection/ });
  await screen.findByRole('button', { name: 'Save settings' });
  expect(test()).toBeEnabled();
  await user.type(screen.getByLabelText('Client ID'), 'client-1');
  await user.type(screen.getByLabelText('Client secret'), 'synthetic-secret');
  await user.type(screen.getByLabelText('Password'), 'synthetic-pass');
  expect(test()).toBeDisabled();
  await user.click(screen.getByRole('button', { name: 'Save settings' }));
  expect(save).toHaveBeenCalledWith(expect.objectContaining({ api_client_id: 'client-1', api_client_secret: 'synthetic-secret', api_password: 'synthetic-pass' }), expect.anything());

  const { onSuccess } = save.mock.calls[0][1] as { onSuccess: (saved: unknown) => void };
  // The question about a public address was answered with no: nothing was saved, nothing is forgotten.
  act(() => onSuccess(undefined));
  expect(screen.getByLabelText('Client ID')).toHaveValue('client-1');
  act(() => onSuccess({ data: pbx }));
  expect(screen.getByLabelText('Client ID')).toHaveValue('');
  expect(screen.getByLabelText('Password')).toHaveValue('');
  expect(test()).toBeEnabled();
});

it('keeps the saved application when its fields stay empty', async () => {
  const user = userEvent.setup();
  const save = vi.fn();
  renderWithProviders(<PBXSettingsTab pbx={pbx} pbxName="Main PBX" updatePBXMutation={mutation(save)} connectMutation={mutation()} deletePBXMutation={mutation()} />);
  await user.click(await screen.findByRole('button', { name: 'Save settings' }));
  expect(save.mock.calls[0][0]).toMatchObject({ api_client_id: undefined, api_client_secret: undefined, api_password: undefined });
});
