// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page review of 2026-12-21. The setup routes answer 200 with `success: false` when the command failed, and
 * Disconnect and Log out said it had worked. The Configuration form showed fixed defaults as if they were the node's
 * settings and Apply sent them all, so renaming the node turned Shields Up off: the server does not report the
 * current settings, so the form now says "No change" and sends only what was chosen. A user without the VPN write
 * permission was told the backend might be down.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils/render';
import TailscaleSetupWizard from '../TailscaleSetupWizard';

vi.mock('@/lib/api/vpn', () => ({
  vpnApi: {
    tailscale: {
      setup: {
        getStatus: vi.fn(),
        disconnect: vi.fn(),
        logout: vi.fn(),
        configure: vi.fn(),
        loginInteractive: vi.fn(),
      },
    },
  },
}));

import { vpnApi } from '@/lib/api/vpn';

const setup = vpnApi.tailscale.setup;
const connected = {
  state: 'connected',
  installed: true,
  daemon_running: true,
  authenticated: true,
  connected: true,
  version: '1.104.5',
  hostname: 'office-controller',
  tailscale_ip: '100.64.0.10',
  tailscale_ips: ['100.64.0.10'],
  tailnet: 'example.ts.net',
  magic_dns_enabled: true,
  peer_count: 2,
  login_url: null,
  message: 'Connected.',
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(setup.getStatus).mockResolvedValue({ data: connected } as never);
  vi.mocked(setup.configure).mockResolvedValue({ data: { success: true, message: 'Configuration applied.' } } as never);
});

async function confirmAction(user: ReturnType<typeof userEvent.setup>, name: string) {
  await user.click(await screen.findByRole('button', { name }));
  const dialog = await screen.findByRole('alertdialog');
  await user.click(within(dialog).getByRole('button', { name }));
}

describe('a setup command the server says failed', () => {
  it('Disconnect says it failed, with the reason', async () => {
    vi.mocked(setup.disconnect).mockResolvedValue({ data: { success: false, message: 'Disconnect failed: access denied' } } as never);
    const user = userEvent.setup();
    renderWithProviders(<TailscaleSetupWizard />);
    await confirmAction(user, 'Disconnect');
    expect(await screen.findByText('Disconnect failed: access denied')).toBeInTheDocument();
    expect(screen.getByText('Disconnect failed')).toBeInTheDocument();
    expect(screen.queryByText('Disconnected')).toBeNull();
  });

  it('Log out says it failed, with the reason', async () => {
    vi.mocked(setup.logout).mockResolvedValue({ data: { success: false, message: 'Logout failed: timeout' } } as never);
    const user = userEvent.setup();
    renderWithProviders(<TailscaleSetupWizard />);
    await confirmAction(user, 'Logout');
    expect(await screen.findByText('Logout failed: timeout')).toBeInTheDocument();
    expect(screen.getByText('Logout failed')).toBeInTheDocument();
    expect(screen.queryByText('Logged out')).toBeNull();
  });

  it('a browser login without a link says why', async () => {
    vi.mocked(setup.getStatus).mockResolvedValue({ data: { ...connected, state: 'needs_login', connected: false, authenticated: false } } as never);
    vi.mocked(setup.loginInteractive).mockResolvedValue({
      data: { success: false, message: 'Could not obtain login URL. Check tailscaled logs.', login_url: null, state: 'error' },
    } as never);
    const user = userEvent.setup();
    renderWithProviders(<TailscaleSetupWizard />);
    await user.click(await screen.findByRole('tab', { name: 'Browser login' }));
    await user.click(screen.getByRole('button', { name: 'Log in via browser' }));
    expect(await screen.findByText('Could not obtain login URL. Check tailscaled logs.')).toBeInTheDocument();
  });
});

describe('Configuration', () => {
  it('sends only the hostname when only the hostname was changed', async () => {
    const user = userEvent.setup();
    renderWithProviders(<TailscaleSetupWizard />);
    const hostname = await screen.findByRole('textbox', { name: 'Hostname' });
    await user.clear(hostname);
    await user.type(hostname, 'hq-controller');
    await user.click(screen.getByRole('button', { name: 'Apply configuration' }));
    await waitFor(() => expect(setup.configure).toHaveBeenCalledTimes(1));
    expect(vi.mocked(setup.configure).mock.calls[0][0]).toEqual({ hostname: 'hq-controller' });
  });

  it('starts every other setting at "No change", and sends a chosen one alone', async () => {
    const user = userEvent.setup();
    renderWithProviders(<TailscaleSetupWizard />);
    const shields = await screen.findByRole('combobox', { name: 'Shields Up' });
    for (const name of ['Accept routes', 'Advertise routes', 'Accept DNS', 'Advertise as exit node', 'Shields Up']) {
      expect(screen.getByRole('combobox', { name })).toHaveTextContent('No change');
    }
    expect(screen.getByRole('button', { name: 'Apply configuration' })).toBeDisabled();
    await user.click(shields);
    await user.click(await screen.findByRole('option', { name: 'Turn off' }));
    await user.click(screen.getByRole('button', { name: 'Apply configuration' }));
    await waitFor(() => expect(setup.configure).toHaveBeenCalledTimes(1));
    expect(vi.mocked(setup.configure).mock.calls[0][0]).toEqual({ shields_up: false });
  });

  it('can stop advertising routes, and does not offer to turn the exit node off (the server ignores that)', async () => {
    const user = userEvent.setup();
    renderWithProviders(<TailscaleSetupWizard />);
    await user.click(await screen.findByRole('combobox', { name: 'Advertise as exit node' }));
    expect(await screen.findByRole('option', { name: 'Turn on' })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'Turn off' })).toBeNull();
    await user.keyboard('{Escape}');
    await user.click(screen.getByRole('combobox', { name: 'Advertise routes' }));
    await user.click(await screen.findByRole('option', { name: 'Stop advertising routes' }));
    await user.click(screen.getByRole('button', { name: 'Apply configuration' }));
    await waitFor(() => expect(setup.configure).toHaveBeenCalledTimes(1));
    expect(vi.mocked(setup.configure).mock.calls[0][0]).toEqual({ advertise_routes: [] });
  });
});

it('tells a user without the write permission so, not that the backend is down', async () => {
  vi.mocked(setup.getStatus).mockRejectedValue({
    isAxiosError: true,
    message: 'Request failed with status code 403',
    response: { status: 403, data: { detail: "Permission 'vpn:write' required" } },
  });
  renderWithProviders(<TailscaleSetupWizard />);
  expect(await screen.findByText(/needs permission to change VPN settings/)).toBeInTheDocument();
  expect(screen.queryByText(/Ensure the backend is running/)).toBeNull();
});
