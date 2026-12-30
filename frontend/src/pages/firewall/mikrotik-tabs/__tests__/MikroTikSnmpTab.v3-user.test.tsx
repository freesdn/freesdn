// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The SNMPv3 user dialog. An edit used to send every filled field and leave an emptied one out, so a removed comment
 * stayed on the router while the page said the change was staged. It also showed "AES" for a user without encryption,
 * and offered to create a user without the password the server needs at the apply.
 */
import { beforeEach, expect, it, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MikroTikSnmpTab } from '../MikroTikSnmpTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      getSnmpSettings: vi.fn(() => Promise.resolve({ data: { item: {} } })),
      getSnmpTrapTargets: vi.fn(() => Promise.resolve({ data: [] })),
      getSnmpV3Users: vi.fn(),
      addSnmpV3User: vi.fn(() => Promise.resolve({ data: {} })),
      updateSnmpV3User: vi.fn(() => Promise.resolve({ data: {} })),
      deleteSnmpV3User: vi.fn(),
    },
  };
});

const update = mikrotikApi.updateSnmpV3User as unknown as Mock;
const add = mikrotikApi.addSnmpV3User as unknown as Mock;

const PRIVATE_USER = {
  '.id': '*1',
  name: 'monitor',
  'auth-protocol': 'SHA1',
  'encryption-protocol': 'AES',
  addresses: '10.0.0.0/24',
  comment: 'noc',
};
const AUTH_ONLY_USER = { ...PRIVATE_USER, 'encryption-protocol': '-' };

beforeEach(() => {
  vi.clearAllMocks();
});

const type = (label: RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });

async function openEdit(user: Record<string, unknown>) {
  (mikrotikApi.getSnmpV3Users as unknown as Mock).mockResolvedValue({ data: [user] });
  renderWithProviders(<MikroTikSnmpTab controllerId="c1" isActive={true} />);
  await screen.findByText('monitor');
  fireEvent.click(screen.getByRole('button', { name: 'Edit: monitor' }));
  await screen.findByLabelText('Comment');
}

async function openAdd() {
  (mikrotikApi.getSnmpV3Users as unknown as Mock).mockResolvedValue({ data: [] });
  renderWithProviders(<MikroTikSnmpTab controllerId="c1" isActive={true} />);
  fireEvent.click((await screen.findAllByRole('button', { name: /Add (SNMPv3 |v3 )?user/i }))[0]);
  await screen.findByLabelText('Comment');
}

const save = () => fireEvent.click(screen.getByRole('button', { name: 'Stage update' }));

it('sends only what was changed', async () => {
  await openEdit(PRIVATE_USER);
  type(/^Allowed addresses/, '10.0.0.0/16');
  save();
  await waitFor(() => expect(update).toHaveBeenCalledWith('c1', '*1', { addresses: '10.0.0.0/16' }));
});

it('sends an emptied comment as empty, which clears it on the router', async () => {
  await openEdit(PRIVATE_USER);
  type(/^Comment/, '');
  save();
  await waitFor(() => expect(update).toHaveBeenCalledWith('c1', '*1', { comment: '' }));
});

it('asks for the addresses to be written out instead of leaving an emptied box out', async () => {
  await openEdit(PRIVATE_USER);
  type(/^Allowed addresses/, '');
  expect(screen.getByText(/To allow every address, enter 0\.0\.0\.0\/0/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Stage update' })).toBeDisabled();
  type(/^Allowed addresses/, '0.0.0.0/0');
  save();
  await waitFor(() => expect(update).toHaveBeenCalledWith('c1', '*1', { addresses: '0.0.0.0/0' }));
});

it('sends nothing when nothing was changed', async () => {
  await openEdit(PRIVATE_USER);
  save();
  await waitFor(() => expect(screen.queryByLabelText('Comment')).not.toBeInTheDocument());
  expect(update).not.toHaveBeenCalled();
});

it('shows a user without encryption as such, and does not send a protocol for it', async () => {
  await openEdit(AUTH_ONLY_USER);
  expect(screen.getByLabelText('Encryption protocol')).toHaveTextContent('None (not encrypted)');
  expect(screen.getByLabelText(/^Privacy password/)).toBeDisabled();
  type(/^Comment/, 'monitoring');
  save();
  await waitFor(() => expect(update).toHaveBeenCalledWith('c1', '*1', { comment: 'monitoring' }));
});

it('asks for both passwords before an encrypted user can be added', async () => {
  await openAdd();
  const create = screen.getByRole('button', { name: 'Stage create' });
  type(/^Name/, 'monitor');
  expect(create).toBeDisabled();
  type(/^Auth password/, 'example-auth-1');
  expect(create).toBeDisabled();
  type(/^Privacy password/, 'example-priv-1');
  expect(create).toBeEnabled();
  fireEvent.click(create);
  await waitFor(() =>
    expect(add).toHaveBeenCalledWith('c1', {
      name: 'monitor',
      'authentication-protocol': 'SHA1',
      'encryption-protocol': 'AES',
      'authentication-password': 'example-auth-1',
      'encryption-password': 'example-priv-1',
    }),
  );
});
