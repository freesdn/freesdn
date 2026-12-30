// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A rule or port forward without a description was called by the id a write names it by: "Are you sure you want to
 * delete pfref.eyJkZXN0...?" on a pfSense, a tracker number or a UUID elsewhere. Nothing in the table shows that id,
 * so the question did not say which row it was about. It says what the row shows now.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import GatewayDetailPage from '../GatewayDetailPage';
import { renderWithProviders } from '@/test-utils';

const ID = '12345678-1234-4123-8123-123456789abc';
const REF = 'pfref.eyJkZXN0aW5hdGlvbl9wb3J0IjoiNDQzIn0';
const api = vi.hoisted(() => ({ rules: vi.fn(), forwards: vi.fn(), deleteRule: vi.fn(), deleteForward: vi.fn() }));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const empty = vi.fn().mockResolvedValue({ data: {} });
  const methods = {
    getById: vi.fn(async (id: string) => ({ data: { id, name: 'Edge one', vendor: 'pfsense', host: 'gateway.example.test', port: 443, is_online: true, settings: {}, sync_enabled: true, sync_status: 'success', sync_interval_seconds: 300, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z' } })),
    getFirewallRules: api.rules, getPortForwards: api.forwards, deleteVendorRule: api.deleteRule, deletePortForward: api.deleteForward,
  };
  return {
    ...actual,
    gatewayApi: new Proxy(methods, { get: (target, name) => (name in target ? target[name as keyof typeof target] : empty) }),
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset().mockResolvedValue({ data: { success: true, message: 'OK' } }));
  api.rules.mockResolvedValue({ data: { rules: [{ tracker: 1700000123, type: 'pass', interface: ['lan'], protocol: 'tcp', source: 'any', destination: '192.0.2.10', destination_port: '443', descr: '' }], total: 1 } });
  api.forwards.mockResolvedValue({ data: { port_forwards: [{ uuid: REF, interface: 'wan', protocol: 'tcp', dst_port: '443', target: '192.0.2.10', local_port: '8443', description: '' }] } });
});
const open = (tab: string) => renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${ID}/${tab}`, routePath: '/firewall/gateways/:id/:tab' });

it.each([
  ['rules', 'pass any → 192.0.2.10:443', () => expect(api.deleteRule.mock.calls[0][1]).toBe('1700000123')],
  ['nat', 'tcp 443 → 192.0.2.10:8443', () => expect(api.deleteForward.mock.calls[0][1]).toBe(REF)],
])('%s: a row without a description is named by what it shows', async (tab, name, sent) => {
  open(tab);
  fireEvent.click(await screen.findByRole('button', { name: `Delete ${name}` }, { timeout: 8000 }));
  const dialog = await screen.findByRole('dialog');
  expect(dialog).toHaveTextContent(`Are you sure you want to delete ${name}?`);
  fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
  await waitFor(sent);
}, 20_000);
