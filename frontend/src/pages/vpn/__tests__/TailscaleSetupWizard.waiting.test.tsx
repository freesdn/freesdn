// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A node that waits for an administrator of the tailnet, or whose Tailscale still starts, needs no new login here. */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils/render';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';
import TailscaleSetupWizard from '../TailscaleSetupWizard';

vi.mock('@/lib/api/vpn', () => ({ vpnApi: { tailscale: { setup: { getStatus: vi.fn() } } } }));
import { vpnApi } from '@/lib/api/vpn';

it.each([
  ['needs_approval', 'Waiting for approval', /must approve it on the Machines page/],
  ['starting', 'Tailscale is starting', /checks again by itself/],
])('%s says what is waited for', async (state, title, text) => {
  useAuthStore.setState({ user: makeUser(), isAuthenticated: true });
  vi.mocked(vpnApi.tailscale.setup.getStatus).mockResolvedValue({
    data: { state, installed: true, daemon_running: true, authenticated: true, connected: false, version: '1.104.5', hostname: 'node-1', message: 'English' },
  } as never);
  renderWithProviders(<TailscaleSetupWizard />);
  expect(await screen.findByRole('heading', { name: title })).toBeInTheDocument();
  expect(screen.getAllByText(text).length).toBeGreaterThan(0);
  expect(screen.queryByText(/unexpected/i)).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /log ?in|reconnect/i })).not.toBeInTheDocument();
});
