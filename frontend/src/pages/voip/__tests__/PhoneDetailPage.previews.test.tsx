// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a preview says goes with what it was asked for. The SIP preview kept "FreePBX's own" secret after a password
 * was typed, and the preview of a move to one site arrived after another site was chosen and stood there for that one.
 */
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import PhoneDetailPage from '../PhoneDetailPage';
import { fakeApi } from './fakeApi';

const ID = '7a1b2c3d-1111-4222-8333-444455556668';
const answers: Array<() => void> = [];
const { writes } = fakeApi(({ path, body }) => {
  if (path === `/voip/phones/${ID}`) {
    return {
      id: ID, name: 'Front desk', ip_address: '198.51.100.21', mac_address: '02:0b:82:00:00:03', vendor: 'grandstream',
      status: 'online', lifecycle_state: 'managed', site_id: 's1', extension_id: 'e1', extension: '101', pbx_id: 'p1', pbx_system_name: 'Main PBX',
    };
  }
  if (path === '/sites') return { items: [['s1', 'Main office'], ['s2', 'Warehouse'], ['s3', 'Shop']].map(([id, name]) => ({ id, name })), total: 3 };
  if (path.endsWith('/push-sip-config')) {
    return { status: 'dry_run', secret_source: 'sip_password' in (body as object) ? 'given' : 'pbx', plan: {}, message: 'Dry run' };
  }
  if (path.endsWith('/migrate')) {
    const name = (body as { target_site_id: string }).target_site_id === 's2' ? 'Warehouse' : 'Shop';
    return new Promise((resolve) => { answers.push(() => resolve({ target_site_name: name, firmware_records_updated: 0 })); });
  }
  return undefined;
});

const open = async (name: RegExp) => {
  const user = userEvent.setup();
  renderWithProviders(<PhoneDetailPage />, { initialPath: `/voip/phones/${ID}/actions`, routePath: '/voip/phones/:id/:tab' });
  await user.click(await screen.findByRole('button', { name }));
  return { user, dialog: within(await screen.findByRole('dialog')) };
};

it('the SIP preview is gone once another password is typed', async () => {
  const { user, dialog } = await open(/Push SIP config from PBX/);
  await user.click(dialog.getByRole('button', { name: /Preview/ }));
  expect(await dialog.findByText(/Secret: FreePBX's own/)).toBeInTheDocument();
  await user.type(dialog.getByLabelText('SIP password (optional)'), 'x');
  expect(dialog.queryByText(/Secret: FreePBX's own/)).not.toBeInTheDocument();
});

it('the preview of a move shows for the site it was asked for', async () => {
  const { user, dialog } = await open(/site/i);
  const site = dialog.getByRole('combobox');
  await waitFor(() => expect(dialog.getByRole('option', { name: 'Shop' })).toBeInTheDocument());
  await user.selectOptions(site, 'Warehouse');
  await user.click(dialog.getByRole('button', { name: /Preview/ }));
  await waitFor(() => expect(writes()).toHaveLength(1));
  await user.selectOptions(site, 'Shop');
  await act(async () => answers.shift()!());
  expect(dialog.queryByText(/→ Warehouse/)).not.toBeInTheDocument();
  await waitFor(() => expect(dialog.getByRole('button', { name: /Preview/ })).toBeEnabled());
  await user.click(dialog.getByRole('button', { name: /Preview/ }));
  await waitFor(() => expect(answers).toHaveLength(1));
  await act(async () => answers.shift()!());
  expect(await dialog.findByText(/→ Shop/)).toBeInTheDocument();
});
