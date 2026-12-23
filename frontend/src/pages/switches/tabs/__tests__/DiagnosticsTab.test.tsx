// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The switch tests answer 200 also when the controller refused or could not run the test, with success false and the
 * reason in message. The tab said "Ping test complete" then. It now says that the test failed, and why.
 */
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { switchesApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { DiagnosticsTab } from '../DiagnosticsTab';

const toast = vi.fn();
const reply = (data: unknown) => ({ data }) as never;

beforeEach(() => {
  toast.mockClear();
  useAuthStore.setState({ user: makeUser({ is_superuser: true }), isAuthenticated: true });
});
afterEach(() => vi.restoreAllMocks());

const pingFrom = async () => {
  const user = userEvent.setup();
  renderWithProviders(<DiagnosticsTab selectedSwitchId="sw-1" totalPorts={8} toast={toast} />);
  await fillIn(user, screen.getAllByRole('textbox', { name: /target/i })[0], '192.0.2.10');
  await user.click(screen.getByRole('button', { name: /run ping/i }));
  await waitFor(() => expect(toast).toHaveBeenCalledTimes(1));
};

it('says that a test failed when the controller did not run it', async () => {
  vi.spyOn(switchesApi, 'runPing').mockResolvedValue(reply({ success: false, message: 'The switch is offline', data: null }));
  await pingFrom();
  expect(toast).toHaveBeenCalledWith({ title: 'Ping test failed', description: 'The switch is offline', variant: 'destructive' });
});

it('says that a test is complete when it ran', async () => {
  vi.spyOn(switchesApi, 'runPing').mockResolvedValue(reply({ success: true, message: 'ok', data: { received: 4 } }));
  await pingFrom();
  expect(toast).toHaveBeenCalledWith({ title: 'Ping test complete' });
});

it('shows the reason of a refused request', async () => {
  vi.spyOn(switchesApi, 'runPing').mockRejectedValue(Object.assign(new Error('502'), {
    isAxiosError: true, response: { status: 502, data: { error: { code: 502, message: 'Controller error' } } },
  }));
  await pingFrom();
  expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Ping test failed', variant: 'destructive' }));
});
