// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Duplicating a phone template. Until 2026-12-21 the copy left out the description, the provisioning, feature and
 * line key settings, the raw overrides and the firmware version, went to the selected (or oldest) site instead of the
 * template's own, and said nothing about the saved passwords, which cannot be copied.
 */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import TemplatesPage from '../TemplatesPage';
import { fakeApi } from './fakeApi';

const template = {
  id: 't1', site_id: 's1', name: 'Desk phones', description: 'Second floor', vendor: 'yealink', model_pattern: 'T5*', is_default: true,
  sip_settings: { transport: 'tls' }, network_settings: { vlan_id: 30 }, provisioning_settings: { resync: 60 },
  feature_settings: { dnd: false }, line_key_settings: [{ line: 1 }], raw_overrides: { P1: 'x' }, firmware_version: '96.86.0.70',
  phones_count: 4,
};
const { writes } = fakeApi(({ method, path }) => {
  if (method === 'GET' && path === '/voip/templates') return { items: [template], total: 1 };
  if (method === 'POST') return { ...template, id: 't2' };
  return undefined;
});
const NOTE = /Saved passwords are not copied/;

it('copies every setting to the template\'s own site and says what it cannot copy', async () => {
  const user = userEvent.setup();
  renderWithProviders(<TemplatesPage />, { initialPath: '/voip/templates' });
  await user.click(within((await screen.findByText('Desk phones')).closest('tr')!).getByRole('button', { name: /^Actions for Desk phones/ }));
  await user.click(await screen.findByRole('menuitem', { name: 'Duplicate' }));
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).getByText(NOTE)).toBeInTheDocument();
  await user.click(within(dialog).getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(writes()).toHaveLength(1));
  const { id: _id, phones_count: _count, name: _name, is_default: _default, ...settings } = template;
  expect(writes()[0].body).toMatchObject({ ...settings, is_default: false });
});

it('a new template after a cancelled copy starts empty', async () => {
  const user = userEvent.setup();
  renderWithProviders(<TemplatesPage />, { initialPath: '/voip/templates' });
  await user.click(within((await screen.findByText('Desk phones')).closest('tr')!).getByRole('button', { name: /^Actions for Desk phones/ }));
  await user.click(await screen.findByRole('menuitem', { name: 'Duplicate' }));
  await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Cancel' }));
  await user.click(screen.getByRole('button', { name: /New template/ }));
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).queryByText(NOTE)).not.toBeInTheDocument();
  await user.type(within(dialog).getByRole('textbox', { name: /name/i }), 'Fresh');
  await user.click(within(dialog).getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(writes()).toHaveLength(1));
  expect(writes()[0].body).not.toHaveProperty('raw_overrides');
});
