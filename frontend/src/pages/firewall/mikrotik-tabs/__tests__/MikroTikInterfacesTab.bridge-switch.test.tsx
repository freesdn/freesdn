// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A bridge can be switched off and on. The server refuses to delete a bridge that may carry FreeSDN's own connection to
 * the router until it is off, and until 2026-12-22 the page had only Edit and Delete for it.
 */
import { beforeEach, expect, it } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeApi } from '@/pages/voip/__tests__/fakeApi';
import { renderWithProviders } from '@/test-utils';
import { MikroTikInterfacesTab } from '../MikroTikInterfacesTab';

let disabled: string;
const { writes } = fakeApi(({ method, path }) => {
  if (method !== 'GET') return { id: 'change-1', status: 'pending' };
  const items = /bridges$/.test(path) ? [{ '.id': '*B', name: 'bridge-lan', disabled, running: 'true' }] : [];
  return { controller_id: 'c1', items, fetched_at: '', limit: 200, offset: 0, total: items.length };
});
beforeEach(() => { disabled = 'false'; });

const open = () => renderWithProviders(<MikroTikInterfacesTab controllerId="c1" isActive={true} gatewayName="edge-rtr-1" />);

it.each([['Disable', 'Stage disable', 'false', false], ['Enable', 'Stage enable', 'true', true]])('stages %s for a bridge', async (button, confirm, now, enabled) => {
  disabled = now;
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: `${button}: bridge-lan` }));
  const dialog = await screen.findByRole('dialog', { name: `${confirm} for bridge?` });
  expect(dialog).toHaveTextContent('bridge-lan');
  await user.click(within(dialog).getByRole('button', { name: confirm }));
  await waitFor(() => expect(writes()).toHaveLength(1));
  expect(writes()[0]).toMatchObject({
    path: '/gateway-mikrotik-interfaces/c1/changes/mikrotik.interfaces.toggle',
    body: { target_id: '*B', payload: { enabled } },
  });
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
});

it.each([['false', true], ['true', false]])('the delete dialog says to switch it off first only while it is on (disabled %s)', async (now, says) => {
  disabled = now;
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: 'Delete bridge bridge-lan' }));
  const dialog = await screen.findByRole('dialog', { name: 'Delete bridge?' });
  expect(/refused until the bridge is disabled/.test(dialog.textContent ?? '')).toBe(says);
});
