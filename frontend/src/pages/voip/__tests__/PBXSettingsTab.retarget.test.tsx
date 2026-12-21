// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A PBX moved to a new address or API port forgets every saved credential, the AMI and ARI secrets included, and a
 * save without a new password is refused when any was saved (service.update_pbx). The settings tab said nothing, so
 * the move failed with a bare error, or saved and then lost the AMI secret unannounced. It now says so on a move.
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
const NOTE = /A new address or API port forgets every saved credential, the AMI and ARI secrets included/;

it('says a new address forgets the saved credentials, and not for a name change', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PBXSettingsTab pbx={pbx} pbxName="Main PBX" updatePBXMutation={mutation()} connectMutation={mutation()} deletePBXMutation={mutation()} />);
  await screen.findByRole('button', { name: 'Save settings' });
  const name = screen.getByLabelText('Display name');
  await user.type(name, ' 2');
  expect(screen.queryByText(NOTE)).toBeNull();
  const address = screen.getByLabelText('IP address / hostname');
  await user.clear(address);
  await user.type(address, '198.51.100.31');
  expect(screen.getByText(NOTE)).toBeInTheDocument();
  await user.clear(address);
  await user.type(address, '198.51.100.30');
  expect(screen.queryByText(NOTE)).toBeNull();
});

it('says so on a new API port too', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PBXSettingsTab pbx={pbx} pbxName="Main PBX" updatePBXMutation={mutation()} connectMutation={mutation()} deletePBXMutation={mutation()} />);
  const port = await screen.findByLabelText('API port');
  await user.clear(port);
  await user.type(port, '8443');
  expect(screen.getByText(NOTE)).toBeInTheDocument();
});
