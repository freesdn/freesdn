// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Since 1502b01c2 (main agent) a MikroTik gateway answers the IPsec view in pfSense's shapes: phase 1 peers, phase 2
 * policies, and live status (SAs and installed policies). Until 2026-12-08 its VPN tab left the IPsec cards out
 * ("IPsec it does not read"). They show now, read-only: the rows carry no RouterOS ids, so there is no Connect,
 * Disconnect or Apply changes.
 */
import { expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import GatewayDetailPage from '../GatewayDetailPage';
import { renderWithProviders } from '@/test-utils';

const { ID } = vi.hoisted(() => ({ ID: '12345678-1234-4123-8123-123456789abc' }));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const getById = vi.fn(async (id: string) => ({ data: { id, name: 'Branch router', vendor: 'mikrotik', host: 'chr.example.test', port: 443, is_online: true, settings: {} } }));
  const getIPsec = vi.fn().mockResolvedValue({ data: {
    phase1: [{ description: 'to-hq', remote_gateway: '198.51.100.20', ike_version: 'ikev2', protocol: 'inet', interface: 'ether1', mode: 'main', authentication_method: 'pre-shared-key', passive: false, enabled: true, connected: true }],
    phase2: [{ description: 'to-hq', peer: 'to-hq', mode: 'tunnel', protocol: 'esp', action: 'encrypt', level: 'require', proposal: 'aes-256-cbc/sha256/modp2048', local: '10.10.0.0/24', remote: '10.20.0.0/24', enabled: true, connected: true }],
  } });
  const getIPsecStatus = vi.fn().mockResolvedValue({ data: { vendor: 'mikrotik', status: {
    sad: [{ connection: 'to-hq', state: 'established', version: 2, local_host: '192.0.2.10', remote_host: '198.51.100.20', remote_id: '198.51.100.20', encryption: 'aes-256-cbc', integrity: 'sha256', dh_group: '', established: 420, child_sas: 1 }],
    spd: [{ src: '10.10.0.0/24', dst: '10.20.0.0/24', proto: 'all', connection: 'to-hq', state: 'established' }],
  } } });
  const empty = vi.fn().mockResolvedValue({ data: {} });
  return {
    ...actual,
    gatewayApi: new Proxy({ getById, getIPsec, getIPsecStatus }, { get: (target, name) => (name in target ? target[name as keyof typeof target] : empty) }),
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

it("shows a MikroTik gateway's IPsec peers, policies and live status, with no write buttons", async () => {
  renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${ID}/mtk-vpn`, routePath: '/firewall/gateways/:id/:tab' });
  const title = await screen.findByText('IPsec');
  const card = title.closest('.border-border\\/50') as HTMLElement;
  expect(await within(card).findByText('198.51.100.20')).toBeInTheDocument();
  expect(within(card).getByText('IKEv2')).toBeInTheDocument();
  expect(within(card).getByText('aes-256-cbc/sha256/modp2048')).toBeInTheDocument();
  expect(within(card).getByText('1 active SA')).toBeInTheDocument();
  expect(screen.getByText('IPsec live status')).toBeInTheDocument();
  for (const name of ['Connect', 'Disconnect', 'Apply changes']) {
    expect(within(card).queryByRole('button', { name: new RegExp(name) })).toBeNull();
  }
});
