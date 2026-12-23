// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The scopes offered for a key are permissions the server knows: a key with any other scope is refused everywhere. */
import { expect, it, vi, type Mock } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { APIKeysTab } from '../APIKeysTab';
import { api } from '@/lib/api';
import { fillIn, renderWithProviders } from '@/test-utils';

// Whole pages: the first render takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async (original) => ({
  ...(await original<typeof import('@/lib/api')>()),
  api: { get: vi.fn(async () => ({ data: [] })), post: vi.fn(async () => ({ data: { id: 'k', name: 'n', key: 'made-up', key_prefix: 'm', scopes: [] } })), delete: vi.fn() },
}));

it('sends only scopes the server grants', async () => {
  const user = userEvent.setup();
  renderWithProviders(<APIKeysTab />);
  await user.click((await screen.findAllByRole('button', { name: /create.*key/i }))[0]);
  await fillIn(user, await screen.findByLabelText(/^name/i), 'Camera kiosk');
  expect(screen.queryByLabelText(/backup|automation/i)).not.toBeInTheDocument();
  for (const box of screen.getAllByRole('checkbox')) await user.click(box);
  const buttons = screen.getAllByRole('button', { name: /create/i });
  await user.click(buttons[buttons.length - 1]);
  await waitFor(() => expect(api.post).toHaveBeenCalled());
  expect((api.post as unknown as Mock).mock.calls[0][1].scopes).toEqual([
    'device:read', 'device:write', 'network:read', 'network:write', 'cameras.view', 'cameras.manage',
  ]);
});
