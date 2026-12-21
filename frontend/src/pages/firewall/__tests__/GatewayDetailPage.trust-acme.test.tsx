// SPDX-License-Identifier: AGPL-3.0-only
/** Real page/query panels; device data and transport are synthetic. */
import { beforeEach, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import GatewayDetailPage from '../GatewayDetailPage';
import { renderWithProviders } from '@/test-utils';
import { formatDateTime } from '@/lib/formatLocale';

const state = vi.hoisted(() => ({ trust: vi.fn(), acme: vi.fn(), ha: vi.fn() }));
const ID = '12345678-1234-4123-8123-123456789abc';
const emptyTrust = { gateway_id: ID, trust: { certificates: [], certificate_authorities: [], crls: [], cert_count: 0, ca_count: 0, crl_count: 0 } };
const emptyACME = { gateway_id: ID, acme: { settings: { enabled: false, auto_renewal: true }, certificates: [], accounts: [], validations: [], actions: [], cert_count: 0, account_count: 0 } };
const panel = (kind: string) => screen.getByText(kind === 'trust' ? 'Certificate management' : "ACME / Let's Encrypt").closest('[class*="rounded-lg"]') as HTMLElement;

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const getById = vi.fn(async (id: string) => ({ data: { id, name: 'Owned trust gateway', vendor: 'opnsense', host: 'gateway.example.test', port: 443, is_online: true, settings: {} } }));
  const empty = vi.fn().mockResolvedValue({ data: {} });
  return { ...actual, gatewayApi: new Proxy({ getById, getTrustOverview: state.trust, getACMEOverview: state.acme, getHAStatus: state.ha }, { get: (target, name) => name in target ? target[name as keyof typeof target] : empty }), sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) } };
});

beforeEach(() => {
  state.trust.mockReset().mockResolvedValue({ data: structuredClone(emptyTrust) });
  state.acme.mockReset().mockResolvedValue({ data: structuredClone(emptyACME) });
  state.ha.mockReset().mockResolvedValue({ data: { gateway_id: ID, vendor: 'opnsense' } });
});
async function show(kind: string) {
  const view = renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${ID}/system`, routePath: '/firewall/gateways/:id/:tab' });
  await screen.findByText('Owned trust gateway');
  await waitFor(() => expect(view.queryClient.getQueryState(['gateways', ID, `${kind}-overview`])?.fetchStatus).toBe('idle'));
  return view;
}

it.each(['trust', 'acme'] as const)('renders only confirmed empty %s inventories', async (kind) => {
  await show(kind);
  expect(within(panel(kind)).getByText(kind === 'trust' ? /No certificates/ : /No ACME/)).toBeInTheDocument();
  expect(state[kind]).toHaveBeenCalledWith(ID);
});

it.each(['trust', 'acme'] as const)('does not show failed %s reads as empty and can retry', async (kind) => {
  state[kind].mockRejectedValueOnce(new Error('owned-private-trust-device-error'));
  await show(kind);
  expect(within(panel(kind)).getByText(/inventory is unavailable/)).toBeInTheDocument();
  expect(screen.queryByText(/owned-private-trust-device-error/)).not.toBeInTheDocument();
  fireEvent.click(within(panel(kind)).getByRole('button', { name: /Retry/ }));
  await waitFor(() => expect(state[kind]).toHaveBeenCalledTimes(2));
  expect(await within(panel(kind)).findByText(kind === 'trust' ? /No certificates/ : /No ACME/)).toBeInTheDocument();
});

it.each(['trust', 'acme'] as const)('does not retain stale %s counts during refresh or after failure', async (kind) => {
  const view = await show(kind);
  let fail!: (error: Error) => void;
  state[kind].mockReturnValue(new Promise((_resolve, reject) => { fail = reject; }));
  let request!: Promise<void>;
  await act(async () => { request = view.queryClient.refetchQueries({ queryKey: ['gateways', ID, `${kind}-overview`], exact: true }); });
  await waitFor(() => expect(within(panel(kind)).queryAllByText('0')).toHaveLength(0));
  await act(async () => { fail(new Error('owned-private-trust-device-error')); await request; });
  expect(await within(panel(kind)).findByText(/inventory is unavailable/)).toBeInTheDocument();
  expect(within(panel(kind)).queryAllByText('0')).toHaveLength(0);
});

it.each(['trust', 'acme'] as const)('rejects malformed %s data instead of showing zero counts', async (kind) => {
  state[kind].mockResolvedValue({ data: {} });
  await show(kind);
  expect(within(panel(kind)).getByText(/inventory is unavailable/)).toBeInTheDocument();
  expect(within(panel(kind)).queryAllByText('0')).toHaveLength(0);
});

it.each(['trust', 'acme'] as const)('rejects data for a different gateway in the %s panel', async (kind) => {
  state[kind].mockResolvedValue({ data: { ...(kind === 'trust' ? emptyTrust : emptyACME), gateway_id: 'other' } });
  await show(kind);
  expect(within(panel(kind)).getByText(/inventory is unavailable/)).toBeInTheDocument();
});

it.each((['trust', 'acme'] as const).flatMap((kind) =>
  ['missing-list', 'non-list', 'null-row', 'nested-field', 'negative-count', 'bool-count', 'missing-count'].map((bad) => [kind, bad] as const)
))('rejects %s inventory with %s', async (kind, bad) => {
  const data = structuredClone(kind === 'trust' ? emptyTrust : emptyACME);
  const inventory = (kind === 'trust' ? (data as typeof emptyTrust).trust : (data as typeof emptyACME).acme) as Record<string, unknown>;
  if (bad === 'missing-list') delete inventory.certificates;
  else if (bad === 'non-list') inventory.certificates = {};
  else if (bad === 'null-row' || bad === 'nested-field') {
    inventory.certificates = bad === 'null-row' ? [null] : [{ uuid: 'owned', enabled: true, name: { secret: 'owned-private-trust-device-error' } }];
    inventory.cert_count = 1;
  } else if (bad === 'negative-count') inventory.cert_count = -1;
  else if (bad === 'bool-count') inventory.cert_count = false;
  else delete inventory.cert_count;
  state[kind].mockResolvedValue({ data });
  await show(kind);
  expect(within(panel(kind)).getByText(/inventory is unavailable/)).toBeInTheDocument();
  expect(screen.queryByText(/owned-private-trust-device-error/)).not.toBeInTheDocument();
});

it('uses the normalized CRL field and count', async () => {
  state.trust.mockResolvedValue({ data: { ...emptyTrust, trust: { ...emptyTrust.trust, crls: [{ uuid: 'owned', caref: 'owned', descr: 'Owned CRL' }], crl_count: 1 } } });
  await show('trust');
  expect(within(panel('trust')).getByText('1')).toBeInTheDocument();
  expect(within(panel('trust')).queryByText(/No certificates/)).not.toBeInTheDocument();
});

it('renders normalized ACME domains and timestamps', async () => {
  state.acme.mockResolvedValue({ data: { ...emptyACME, acme: { ...emptyACME.acme, certificates: [{ uuid: 'owned', name: 'Owned certificate', enabled: true, alt_names: 'owned.example.test', last_update: 'owned-last-update' }], cert_count: 1 } } });
  await show('acme');
  expect(within(panel('acme')).getByText('owned.example.test')).toBeInTheDocument();
  expect(within(panel('acme')).getByText('owned-last-update')).toBeInTheDocument();
});

// The OPNsense adapter answers HA under `ha_settings` (get_live_ha_status spreads it into the envelope).
it('shows the HA settings the gateway returns', async () => {
  state.ha.mockResolvedValue({ data: { gateway_id: ID, vendor: 'opnsense', ha_settings: { pfsync_enabled: true, pfsync_peer: '10.10.255.2' } } });
  await show('trust');
  expect(await screen.findByText('10.10.255.2')).toBeInTheDocument();
  expect(screen.queryByText(/Config Sync not available/)).not.toBeInTheDocument();
});

it('formats the epoch seconds OPNsense keeps as the ACME last update', async () => {
  state.acme.mockResolvedValue({ data: { ...emptyACME, acme: { ...emptyACME.acme, certificates: [{ uuid: 'c1', name: 'Epoch certificate', enabled: true, alt_names: '', last_update: '1779328200' }], cert_count: 1 } } });
  await show('acme');
  expect(await screen.findByText(formatDateTime(new Date(1779328200 * 1000)))).toBeInTheDocument();
  expect(screen.queryByText('1779328200')).not.toBeInTheDocument();
});

// pfSense (96608d9a) reports valid_to but not in_use: the table shows the expiry and "-", never a made-up "No".
it('shows pfSense certificate expiry and does not invent in-use', async () => {
  state.trust.mockResolvedValue({ data: { ...emptyTrust, trust: { ...emptyTrust.trust, certificates: [{ uuid: 'pf1', refid: 'pf1', descr: 'webConfigurator default', type: 'server', caref: '', valid_from: '2026-01-15 10:22:04', valid_to: '2027-02-17 10:22:04', days_remaining: 255 }], cert_count: 1 } } });
  await show('trust');
  const row = (await within(panel('trust')).findByText('webConfigurator default')).closest('tr') as HTMLElement;
  expect(within(row).getByText(formatDateTime(new Date(Date.UTC(2027, 1, 17, 10, 22, 4)), 'date'))).toBeInTheDocument();
  expect(within(row).queryByText('No')).not.toBeInTheDocument();
  expect(within(panel('trust')).getByText('Expires')).toBeInTheDocument();
});

it('shows a CA subject and key length under the names the adapters send', async () => {
  // OPNsense and pfSense send dn_commonname and key_size; the table read only dn and key_length.
  const ca = { uuid: 'ca1', refid: 'ca1', descr: 'Lab CA', trust: false, dn_commonname: 'fsdn-lab-ca', key_type: 'RSA', key_size: 2048, valid_from: '2026-12-05 00:00:00', valid_to: '2027-12-05 00:00:00' };
  state.trust.mockResolvedValue({ data: { gateway_id: ID, trust: { ...emptyTrust.trust, certificate_authorities: [ca], ca_count: 1 } } });
  await show('trust');
  const row = (await within(panel('trust')).findByText('Lab CA')).closest('tr') as HTMLElement;
  expect(within(row).getByText('fsdn-lab-ca')).toBeInTheDocument();
  expect(within(row).getByText('RSA 2048')).toBeInTheDocument();
});
