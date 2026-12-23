// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Bug hunt for 27.01. The setup status now says whether the node is an exit node (`advertise_exit_node`, null when it
 * could not be read), and switching that off needs `confirm_exit_node_off`. The form offers "Turn off" then, asks
 * first and sends only that. A login keeps what the node has where a switch is off, and its reply names the settings
 * it could not keep: the page dropped that text. A server that does not send the field behaves as before
 * (TailscaleSetupWizard.truthful-results.test.tsx).
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils/render';
import TailscaleSetupWizard from '../TailscaleSetupWizard';

vi.mock('@/lib/api/vpn', () => ({
  vpnApi: { tailscale: { setup: { getStatus: vi.fn(), configure: vi.fn(), loginAuthKey: vi.fn(), loginInteractive: vi.fn() } } },
}));

import { vpnApi } from '@/lib/api/vpn';

const setup = vpnApi.tailscale.setup;
const node = {
  state: 'connected', installed: true, daemon_running: true, authenticated: true, connected: true, version: '1.104.5',
  hostname: 'office-controller', tailscale_ip: '100.64.0.10', tailnet: 'example.ts.net', peer_count: 2, message: 'Connected.',
};
const loggedOut = { ...node, state: 'needs_login', connected: false, authenticated: false };
const status = (extra: Record<string, unknown>) => vi.mocked(setup.getStatus).mockResolvedValue({ data: { ...node, ...extra } } as never);

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(setup.configure).mockResolvedValue({ data: { success: true, message: 'Configuration applied.' } } as never);
});

const chooseOff = async (user: ReturnType<typeof userEvent.setup>) => {
  await user.click(await screen.findByRole('combobox', { name: 'Advertise as exit node' }));
  await user.click(await screen.findByRole('option', { name: 'Turn off' }));
  await user.click(screen.getByRole('button', { name: 'Apply configuration' }));
  return screen.findByRole('alertdialog');
};

it('turns a running exit node off after asking, and sends nothing else', async () => {
  status({ advertise_exit_node: true });
  const user = userEvent.setup();
  renderWithProviders(<TailscaleSetupWizard />);
  expect(await screen.findByText('This node is an exit node now.')).toBeInTheDocument();
  const dialog = await chooseOff(user);
  expect(setup.configure).not.toHaveBeenCalled();
  await user.click(within(dialog).getByRole('button', { name: 'Turn off' }));
  await waitFor(() => expect(setup.configure).toHaveBeenCalledTimes(1));
  expect(vi.mocked(setup.configure).mock.calls[0][0]).toEqual({ advertise_exit_node: false, confirm_exit_node_off: true });
});

it('sends nothing when the question is cancelled', async () => {
  status({ advertise_exit_node: null });
  const user = userEvent.setup();
  renderWithProviders(<TailscaleSetupWizard />);
  expect(await screen.findByText('FreeSDN could not read whether this node is an exit node.')).toBeInTheDocument();
  const dialog = await chooseOff(user);
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  expect(setup.configure).not.toHaveBeenCalled();
});

it('has nothing to turn off on a node that is no exit node', async () => {
  status({ advertise_exit_node: false });
  const user = userEvent.setup();
  renderWithProviders(<TailscaleSetupWizard />);
  expect(await screen.findByText('This node is not an exit node now.')).toBeInTheDocument();
  await user.click(screen.getByRole('combobox', { name: 'Advertise as exit node' }));
  expect(await screen.findByRole('option', { name: 'Turn on' })).toBeInTheDocument();
  expect(screen.queryByRole('option', { name: 'Turn off' })).toBeNull();
});

it.each([
  ['a server that keeps the settings', { advertise_exit_node: null }, true],
  ['a server that does not', {}, false],
])('the login form says that off keeps what the node has: %s', async (_name, extra, said) => {
  status({ ...loggedOut, ...extra });
  const user = userEvent.setup();
  renderWithProviders(<TailscaleSetupWizard />);
  await user.click(await screen.findByRole('button', { name: /Advanced options/ }));
  expect(await screen.findByRole('switch', { name: 'Shields Up' })).toBeInTheDocument();
  expect(screen.queryAllByText(/off keeps what this node has now/)).toHaveLength(said ? 1 : 0);
});

const GONE = 'Not kept, set it again if this node needs it: its tags.';

it('shows what an auth-key login could not keep', async () => {
  status({ ...loggedOut, advertise_exit_node: null });
  vi.mocked(setup.loginAuthKey).mockResolvedValue({
    data: { success: true, state: 'connected', hostname: 'hq', message: `Tailscale connected successfully. ${GONE}` },
  } as never);
  const user = userEvent.setup();
  renderWithProviders(<TailscaleSetupWizard />);
  await user.type(await screen.findByPlaceholderText('tskey-auth-...'), 'tskey-auth-example');
  await user.click(screen.getByRole('button', { name: 'Connect with auth key' }));
  expect(await screen.findByText(new RegExp(GONE))).toBeInTheDocument();
});

it('shows what a browser login could not keep, beside the link', async () => {
  status({ ...loggedOut, advertise_exit_node: null });
  vi.mocked(setup.loginInteractive).mockResolvedValue({
    data: {
      success: true, state: 'awaiting_auth', login_url: 'https://login.tailscale.com/a/example',
      message: `Open this URL in your browser to authorize this device. ${GONE}`,
    },
  } as never);
  const user = userEvent.setup();
  renderWithProviders(<TailscaleSetupWizard />);
  await user.click(await screen.findByRole('tab', { name: 'Browser login' }));
  await user.click(screen.getByRole('button', { name: 'Log in via browser' }));
  expect(await screen.findByText(GONE)).toBeInTheDocument();
});
