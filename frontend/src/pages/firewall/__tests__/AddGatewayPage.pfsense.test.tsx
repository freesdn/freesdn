// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Add Gateway wizard takes a pfSense REST API v2 key on its own (no
 * secret) or a local user's username and password, and sends only the chosen
 * set. OPNsense still needs a key and a secret. API calls are doubles.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import AddGatewayPage from '../AddGatewayPage';
import { gatewayApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    gatewayApi: {
      testConnection: vi.fn(),
      create: vi.fn(),
    },
  };
});

const testConnection = vi.mocked(gatewayApi.testConnection);

beforeEach(() => {
  vi.clearAllMocks();
  testConnection.mockResolvedValue({ data: { success: false, message: 'Synthetic failure' } } as never);
});

async function openCredentials(user: ReturnType<typeof userEvent.setup>, vendor: string) {
  renderWithProviders(<AddGatewayPage />, { initialPath: '/firewall/gateways/add' });
  await user.click(await screen.findByText(vendor));
  await user.type(screen.getByLabelText('Host / IP address'), 'gateway.example.test');
}

describe('AddGatewayPage pfSense credentials', () => {
  it('accepts an API key with no secret and sends the key alone', async () => {
    const user = userEvent.setup();
    await openCredentials(user, 'pfSense');
    expect(screen.getByRole('radio', { name: 'API key' })).toHaveAttribute('aria-checked', 'true');
    expect(screen.queryByLabelText('API secret')).not.toBeInTheDocument();
    const next = screen.getByRole('button', { name: /Next/ });
    expect(next).toBeDisabled();
    await user.type(screen.getByLabelText('API key'), 'fixture-key');
    expect(next).toBeEnabled();
    await user.click(next);
    await user.click(await screen.findByRole('button', { name: /Test connection/ }));
    await waitFor(() => expect(testConnection).toHaveBeenCalledOnce());
    const sent = testConnection.mock.calls[0][0];
    expect(sent).toMatchObject({ vendor: 'pfsense', api_key: 'fixture-key' });
    expect(sent).not.toHaveProperty('api_secret');
    expect(sent).not.toHaveProperty('username');
  });

  it('takes a local user instead, without the key typed before', async () => {
    const user = userEvent.setup();
    await openCredentials(user, 'pfSense');
    await user.type(screen.getByLabelText('API key'), 'fixture-key');
    await user.click(screen.getByRole('radio', { name: 'Username and password' }));
    const next = screen.getByRole('button', { name: /Next/ });
    expect(next).toBeDisabled();
    await user.type(screen.getByLabelText('Username'), 'fixture-operator');
    expect(next).toBeDisabled();
    await user.type(screen.getByLabelText('Password'), 'fixture-password');
    expect(next).toBeEnabled();
    await user.click(next);
    await user.click(await screen.findByRole('button', { name: /Test connection/ }));
    await waitFor(() => expect(testConnection).toHaveBeenCalledOnce());
    const sent = testConnection.mock.calls[0][0];
    expect(sent).toMatchObject({ vendor: 'pfsense', username: 'fixture-operator', password: 'fixture-password' });
    expect(sent).not.toHaveProperty('api_key');
  });

  it('still requires a key and a secret for OPNsense', async () => {
    const user = userEvent.setup();
    await openCredentials(user, 'OPNsense');
    expect(screen.queryByRole('radiogroup')).not.toBeInTheDocument();
    const next = screen.getByRole('button', { name: /Next/ });
    await user.type(screen.getByLabelText('API key'), 'fixture-key');
    expect(next).toBeDisabled();
    await user.type(screen.getByLabelText('API secret'), 'fixture-secret');
    expect(next).toBeEnabled();
  });
});
