// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A connection test the server refuses gives its reason. The dialog said only "Connection failed". */
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import PBXPage from '../PBXPage';
import { failWith, fakeApi } from './fakeApi';

// A whole page with dialogs: a busy machine needs more than the usual 5 s.
vi.setConfig({ testTimeout: 20_000 });

fakeApi(({ method }) => {
  if (method === 'POST') throw failWith(422, 'The address 192.0.2.60 is not allowed for a PBX');
  return undefined;
});

it('gives the reason of the server when a connection test is refused', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PBXPage />, { initialPath: '/voip/pbx' });
  await user.click((await screen.findAllByRole('button', { name: 'Add PBX' }))[0]);
  await user.type(await screen.findByRole('textbox', { name: 'IP address / hostname' }), '192.0.2.60');
  await user.click(screen.getByRole('button', { name: 'Test connection' }));
  expect(await screen.findByText('The address 192.0.2.60 is not allowed for a PBX')).toBeInTheDocument();
});
