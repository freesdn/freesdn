// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Both Tailscale logins can name a self-hosted control server (Headscale): the backend took `login_server` on
 * 2026-12-08 (aeba40988) and the form had no field for it. An address the backend would refuse (not http or https, a
 * login, a query or a fragment) is caught beside the field and nothing is sent; empty means Tailscale's own.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils/render';
import TailscaleSetupWizard from '../TailscaleSetupWizard';
import { controlServerProblem, controlServerValue } from '../controlServer';

// Typing two addresses takes longer than the usual five seconds on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api/vpn', () => ({
  vpnApi: {
    tailscale: {
      setup: {
        getStatus: vi.fn(),
        loginAuthKey: vi.fn(),
        loginInteractive: vi.fn(),
      },
    },
  },
}));

import { vpnApi } from '@/lib/api/vpn';

const needsLogin = {
  state: 'needs_login',
  installed: true,
  daemon_running: true,
  authenticated: false,
  connected: false,
  version: '1.104.5',
  hostname: null,
  tailscale_ip: null,
  tailnet: null,
  login_url: null,
  message: 'Log in to Tailscale.',
};

describe('control server address', () => {
  it('accepts http and https with a host, refuses the rest, and treats empty as Tailscale', () => {
    expect(controlServerProblem('')).toBe(false);
    expect(controlServerProblem('  ')).toBe(false);
    expect(controlServerProblem('https://headscale.example.com')).toBe(false);
    expect(controlServerProblem('http://10.0.0.5:8080/')).toBe(false);
    expect(controlServerProblem('headscale.example.com')).toBe(true);
    expect(controlServerProblem('ftp://headscale.example.com')).toBe(true);
    expect(controlServerProblem('https://user:secret@headscale.example.com')).toBe(true);
    expect(controlServerProblem('https://headscale.example.com/?a=1')).toBe(true);
    expect(controlServerProblem('https://headscale.example.com/#x')).toBe(true);
    expect(controlServerValue('  https://headscale.example.com ')).toBe('https://headscale.example.com');
    expect(controlServerValue(' ')).toBeUndefined();
  });
});

describe('TailscaleSetupWizard control server', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(vpnApi.tailscale.setup.getStatus).mockResolvedValue({ data: needsLogin } as never);
    vi.mocked(vpnApi.tailscale.setup.loginAuthKey).mockResolvedValue({
      data: { success: true, message: 'Connected.', state: 'connected' },
    } as never);
    vi.mocked(vpnApi.tailscale.setup.loginInteractive).mockResolvedValue({
      data: { success: false, message: 'Open the link.', state: 'awaiting_auth', login_url: 'http://headscale.example.test/register/abc' },
    } as never);
  });

  it('sends the auth-key login with the control server, and holds back an address it would refuse', async () => {
    const user = userEvent.setup();
    renderWithProviders(<TailscaleSetupWizard />);
    await user.type(await screen.findByPlaceholderText('tskey-auth-...'), 'tskey-auth-example');
    await user.click(screen.getByRole('button', { name: /Advanced options/ }));
    const server = await screen.findByLabelText('Control server (optional)');

    await user.type(server, 'headscale.example.com');
    expect(screen.getByText(/Enter an http:\/\/ or https:\/\/ address/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Connect with auth key' })).toBeDisabled();

    await user.clear(server);
    await user.type(server, 'https://headscale.example.com');
    await user.click(screen.getByRole('button', { name: 'Connect with auth key' }));
    await waitFor(() => expect(vpnApi.tailscale.setup.loginAuthKey).toHaveBeenCalledTimes(1));
    expect(vi.mocked(vpnApi.tailscale.setup.loginAuthKey).mock.calls[0][0]).toMatchObject({
      auth_key: 'tskey-auth-example',
      login_server: 'https://headscale.example.com',
    });
  });

  it('sends the browser login with the control server', async () => {
    const user = userEvent.setup();
    renderWithProviders(<TailscaleSetupWizard />);
    await user.click(await screen.findByRole('tab', { name: 'Browser login' }));
    await user.type(await screen.findByLabelText('Control server (optional)'), 'http://headscale.example.test');
    await user.click(screen.getByRole('button', { name: 'Log in via browser' }));
    await waitFor(() => expect(vpnApi.tailscale.setup.loginInteractive).toHaveBeenCalledTimes(1));
    expect(vi.mocked(vpnApi.tailscale.setup.loginInteractive).mock.calls[0][0]).toMatchObject({
      login_server: 'http://headscale.example.test',
    });
  });
});
