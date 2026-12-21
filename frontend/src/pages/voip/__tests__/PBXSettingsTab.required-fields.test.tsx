// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Adding a PBX requires a name and an address; until 2026-12-08 its settings tab saved either emptied (or the address
 * as "192.168.1"), leaving a PBX FreeSDN could not reach. Save now waits for both, and the address field says when it
 * is malformed.
 */
import type { UseMutationResult } from '@tanstack/react-query';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { PBXSettingsTab } from '../pbx-tabs/PBXSettingsTab';
import type { PBXSystem } from '../types';

const mutation = <V,>(mutate = vi.fn()) => ({ mutate, isPending: false }) as unknown as UseMutationResult<unknown, unknown, V, unknown>;
const pbx: PBXSystem = { id: 'p1', name: 'Main PBX', description: '', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true, settings: {} };

it('will not save the PBX without a name or a valid address', async () => {
  const mutate = vi.fn();
  const user = userEvent.setup();
  renderWithProviders(<PBXSettingsTab pbx={pbx} pbxName="Main PBX" updatePBXMutation={mutation(mutate)} connectMutation={mutation()} deletePBXMutation={mutation()} />);
  const save = await screen.findByRole('button', { name: 'Save settings' });
  const name = screen.getByLabelText('Display name');
  const address = screen.getByLabelText('IP address / hostname');

  await user.clear(name);
  expect(save).toBeDisabled();
  await user.type(name, 'Main PBX');

  await user.clear(address);
  expect(save).toBeDisabled();
  await user.type(address, '192.168.1');
  expect(save).toBeDisabled();
  expect(screen.getByText('Not a valid IP address or network.')).toBeInTheDocument();

  await user.clear(address);
  await user.type(address, ' 198.51.100.31 ');
  await user.click(save);
  expect(mutate).toHaveBeenCalledTimes(1);
  expect(mutate.mock.calls[0][0]).toMatchObject({ name: 'Main PBX', ip_address: '198.51.100.31' });
});

// Test connection checks the saved settings (the connect call takes no values); until 2026-12-08 it ran with an edited,
// unsaved address on screen and its result said nothing about it.
it('holds Test connection while the address or login is unsaved', async () => {
  const connect = vi.fn();
  const user = userEvent.setup();
  renderWithProviders(<PBXSettingsTab pbx={pbx} pbxName="Main PBX" updatePBXMutation={mutation()} connectMutation={mutation(connect)} deletePBXMutation={mutation()} />);
  // The button is wrapped for its reason tooltip while held, so look it up again after each change.
  const test = () => screen.getByRole('button', { name: 'Test connection' });
  expect(await screen.findByRole('button', { name: 'Test connection' })).toBeEnabled();
  const address = screen.getByLabelText('IP address / hostname');
  await user.clear(address);
  await user.type(address, '198.51.100.31');
  expect(test()).toBeDisabled();
  await user.clear(address);
  await user.type(address, '198.51.100.30');
  expect(test()).toBeEnabled();
  await user.type(screen.getByLabelText('Description'), 'Front office');
  expect(test()).toBeEnabled();
});
