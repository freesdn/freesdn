// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Clearing a field on an edit form clears it. Until 2026-12-08 the PBX settings tab and the phone template dialog
 * sent an emptied description (and username, and model pattern) as "not set", so the server kept the old value while
 * the page said saved. The PBX password is never read back, so its empty box still means "keep the current one".
 */
import type { UseMutationResult } from '@tanstack/react-query';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { PBXSettingsTab } from '../pbx-tabs/PBXSettingsTab';
import type { PBXSystem } from '../types';
import templatesSource from '../TemplatesPage.tsx?raw';

const mutation = <V,>(mutate = vi.fn()) => ({ mutate, isPending: false }) as unknown as UseMutationResult<unknown, unknown, V, unknown>;

it('the PBX settings tab sends an emptied description and username as cleared, and keeps an unread password', async () => {
  const mutate = vi.fn();
  const pbx: PBXSystem = { id: 'p1', name: 'Main PBX', description: 'Old note', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true, settings: { api_username: 'admin' } };
  const user = userEvent.setup();
  renderWithProviders(<PBXSettingsTab pbx={pbx} pbxName="Main PBX" updatePBXMutation={mutation(mutate)} connectMutation={mutation()} deletePBXMutation={mutation()} />);
  await user.clear(await screen.findByLabelText('Description'));
  await user.clear(screen.getByLabelText('Username'));
  await user.click(screen.getByRole('button', { name: 'Save settings' }));
  expect(mutate).toHaveBeenCalledTimes(1);
  const sent = mutate.mock.calls[0][0];
  expect(sent).toMatchObject({ description: '', api_username: '' });
  expect(sent.api_password).toBeUndefined();
});

it('the template dialog sends an emptied description and model pattern on an edit', () => {
  expect(templatesSource).toMatch(/const optional = \(v: string\) => \(editingId \? v\.trim\(\) : v\.trim\(\) \|\| undefined\)/);
  expect(templatesSource).toContain('description: optional(form.description)');
  expect(templatesSource).toContain('model_pattern: optional(form.model_pattern)');
});
