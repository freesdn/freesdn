// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the page lists and what its buttons send. It read five of the feature lists, so a staged reboot, factory
 * reset, controller restore or port change was in no queue; and its Apply was one click for every change, naming
 * neither the feature nor the target.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, AxiosHeaders } from 'axios';

import PendingChangesPage from '../PendingChangesPage';
import { applyPermission, FIRMWARE_FEATURES } from '@/lib/applyPermission';
import { discardPendingChange } from '@/lib/api';
import { controllersApi } from '@/lib/api/controllers';
import { gatewayVpnApi } from '@/lib/api/gatewayVpn';
import { gatewayFirmwareApi } from '@/lib/api/gatewayFirmware';
import { gatewayProfilesApi } from '@/lib/api/gatewayProfiles';
import { gatewayFirewallApi } from '@/lib/api/gatewayFirewall';
import { gatewayWifiApi } from '@/lib/api/gatewayWifi';
import { gatewayBulkApi } from '@/lib/api/gatewayBulk';
import { gatewayHotspotApi } from '@/lib/api/gatewayHotspot';
import { gatewayRoutingApi } from '@/lib/api/gatewayRouting';
import { gatewaySwitchAdvancedApi } from '@/lib/api/gatewaySwitchAdvanced';
import { gatewaySystemApi } from '@/lib/api/gatewaySystem';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';

vi.mock('@/lib/api', async () => ({
  ...(await vi.importActual<typeof import('@/lib/api')>('@/lib/api')),
  discardPendingChange: vi.fn(),
}));
vi.mock('@/lib/api/controllers', () => ({ controllersApi: { getAll: vi.fn() } }));
vi.mock('@/lib/api/gatewayVpn', () => ({
  gatewayVpnApi: { listPendingChanges: vi.fn(), discardChange: vi.fn(), applyChange: vi.fn() },
}));
vi.mock('@/lib/api/gateway', () => ({ gatewayApi: { getAll: vi.fn().mockResolvedValue({ data: { items: [], total: 0 } }) } }));
vi.mock('@/lib/api/gatewayFirmware', () => ({ gatewayFirmwareApi: { listPendingChanges: vi.fn() } }));
vi.mock('@/lib/api/gatewayProfiles', () => ({ gatewayProfilesApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewayFirewall', () => ({ gatewayFirewallApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewayWifi', () => ({ gatewayWifiApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewayBulk', () => ({ gatewayBulkApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewayHotspot', () => ({ gatewayHotspotApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewayRouting', () => ({ gatewayRoutingApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewaySwitchAdvanced', () => ({ gatewaySwitchAdvancedApi: { listPending: vi.fn() } }));
vi.mock('@/lib/api/gatewaySystem', () => ({ gatewaySystemApi: { listPending: vi.fn() } }));

const firmware = vi.mocked(gatewayFirmwareApi.listPendingChanges);
const vpn = vi.mocked(gatewayVpnApi.listPendingChanges);
const bulk = vi.mocked(gatewayBulkApi.listPending);
const hotspot = vi.mocked(gatewayHotspotApi.listPending);
const routing = vi.mocked(gatewayRoutingApi.listPending);
const switches = vi.mocked(gatewaySwitchAdvancedApi.listPending);
const system = vi.mocked(gatewaySystemApi.listPending);
const apply = vi.mocked(gatewayVpnApi.applyChange);
const forceDiscard = vi.mocked(discardPendingChange);

const row = (id: string, feature: string, over: Record<string, unknown> = {}) => ({
  id,
  controller_id: 'c1',
  site_id: 's1',
  omada_site_id: null,
  feature,
  operation: 'create',
  status: 'pending',
  target_id: null,
  payload: {},
  notes: null,
  created_at: '2026-12-15T08:00:00Z',
  failure_reason: null,
  ...over,
});
const list = (...rows: unknown[]) => ({ data: rows }) as never;
const open = () => renderWithProviders(<PendingChangesPage />, { initialPath: '/gateway/pending?controller=c1&site=s1' });

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(controllersApi.getAll).mockResolvedValue({ data: { items: [{ id: 'c1', name: 'HQ Omada' }] } } as never);
  for (const source of [vpn, firmware, bulk, hotspot, routing, switches, system,
    vi.mocked(gatewayProfilesApi.listPending), vi.mocked(gatewayFirewallApi.listPending), vi.mocked(gatewayWifiApi.listPending)]) {
    source.mockResolvedValue(list());
  }
  apply.mockResolvedValue({ data: {} } as never);
  forceDiscard.mockResolvedValue({ data: {} } as never);
});

describe('the changes the page lists', () => {
  it('holds every kind a gateway page stages, each change once', async () => {
    // site.* is in the bulk list, and the demo and an older backend answer it for system too.
    bulk.mockResolvedValue(list(row('b1', 'bulk.device.reboot'), row('b2', 'site.clone')));
    hotspot.mockResolvedValue(list(row('h1', 'hotspot.voucher_group')));
    routing.mockResolvedValue(list(row('r1', 'routing.static_route')));
    switches.mockResolvedValue(list(row('w1', 'switch.port')));
    system.mockImplementation(((_id: string, params: { feature_prefix?: string }) =>
      Promise.resolve(
        params.feature_prefix === 'monitoring.'
          ? list(row('m1', 'monitoring.snmp'), row('m2', 'monitoring.syslog', { site_id: 'another-site' }))
          : list(row('y1', 'system.smtp', { site_id: null }), row('b2', 'site.clone')),
      )) as never);
    open();

    expect(await screen.findByText('bulk.device.reboot')).toBeInTheDocument();
    for (const feature of ['site.clone', 'hotspot.voucher_group', 'routing.static_route', 'switch.port', 'monitoring.snmp', 'system.smtp']) {
      expect(screen.getAllByText(feature)).toHaveLength(1);
    }
    // The system list is not per site: another site's change is not this one's.
    expect(screen.queryByText('monitoring.syslog')).not.toBeInTheDocument();
    expect(screen.getByText('7 changes')).toBeInTheDocument();
  });
});

describe('Apply', () => {
  it('asks for the typed word before a destructive change, and names the change and its target', async () => {
    const user = userEvent.setup();
    firmware.mockResolvedValue(list(row('f1', 'firmware.upgrade', { target_id: 'AA-BB-CC-00-11-22', payload: { url: 'x' } })));
    open();

    await user.click(await screen.findByRole('button', { name: /^Apply / }));
    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByText('firmware.upgrade')).toBeInTheDocument();
    expect(within(dialog).getByText('AA-BB-CC-00-11-22')).toBeInTheDocument();

    const confirm = within(dialog).getByRole('button', { name: 'Apply' });
    expect(confirm).toBeDisabled();
    await user.click(confirm);
    expect(apply).not.toHaveBeenCalled();

    await user.type(within(dialog).getByRole('textbox', { name: /destructive change.*APPLY/ }), 'APPLY');
    expect(confirm).toBeEnabled();
    await user.click(confirm);
    await waitFor(() => expect(apply).toHaveBeenCalledWith('f1', expect.objectContaining({ force: true, confirmed: true })));
  });

  it('keeps the plain confirm for a change that destroys nothing', async () => {
    const user = userEvent.setup();
    vpn.mockResolvedValue(list(row('v1', 'vpn.site_to_site', { operation: 'update', target_id: 'tunnel-7' })));
    open();

    await user.click(await screen.findByRole('button', { name: /^Apply / }));
    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByText('vpn.site_to_site')).toBeInTheDocument();
    expect(within(dialog).getByText('tunnel-7')).toBeInTheDocument();
    expect(within(dialog).queryByRole('textbox')).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Apply' }));
    await waitFor(() => expect(apply).toHaveBeenCalledWith('v1', expect.objectContaining({ force: true, confirmed: false })));
  });
});

describe('a change whose outcome is unknown', () => {
  it('is found under "Needs verification" and can be marked as resolved', async () => {
    const user = userEvent.setup();
    vpn.mockImplementation(((_c: string, _s: string, params: { status?: string }) =>
      Promise.resolve(
        params.status === 'reconciliation_required'
          ? list(row('u1', 'vpn.site_to_site', { status: 'reconciliation_required', failure_reason: 'The outcome is unknown.' }))
          : list(),
      )) as never);
    open();

    expect(await screen.findByText('Inbox zero')).toBeInTheDocument();
    await user.click(screen.getByRole('combobox', { name: 'Status' }));
    await user.click(await screen.findByRole('option', { name: 'Needs verification' }));

    expect(await screen.findByText('The outcome is unknown.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Apply / })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /^Mark as resolved: / }));
    const dialog = await screen.findByRole('alertdialog');
    expect(dialog).toHaveTextContent('does not undo anything');
    expect(forceDiscard).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole('button', { name: 'Mark as resolved' }));
    await waitFor(() => expect(forceDiscard).toHaveBeenCalledWith('u1', { force: true }));
  });

  it('names the state in the list\'s own language when there is none', async () => {
    const user = userEvent.setup();
    open();
    await screen.findByText('Inbox zero');
    await user.click(screen.getByRole('combobox', { name: 'Status' }));
    await user.click(await screen.findByRole('option', { name: 'Needs verification' }));
    expect(await screen.findByText('No changes need verification')).toBeInTheDocument();
  });
});

describe('the controller list', () => {
  it('says it could not be read instead of offering an empty menu', async () => {
    vi.mocked(controllersApi.getAll).mockRejectedValue(
      Object.assign(new Error('boom'), { response: { status: 502, data: { detail: 'upstream down' } } }),
    );
    renderWithProviders(<PendingChangesPage />, { initialPath: '/gateway/pending' });
    expect(await screen.findByText(/upstream down|could not be loaded|failed to load/i)).toBeInTheDocument();
  });
});

describe('a change the server asks about', () => {
  it('stays pending, shows the question, and goes out confirmed after the typed word', async () => {
    const user = userEvent.setup();
    vpn.mockResolvedValue(list(row('v1', 'vpn.site_to_site', { operation: 'update', target_id: 'tunnel-7' })));
    apply.mockRejectedValueOnce(new AxiosError('Request failed', 'ERR_BAD_REQUEST', { headers: new AxiosHeaders() }, undefined, {
      status: 409, statusText: 'Conflict', headers: {}, config: { headers: new AxiosHeaders() },
      data: { error: { code: 409, type: 'confirmation_required', message: 'This ends the tunnel FreeSDN comes in through.' } },
    }));
    open();

    await user.click(await screen.findByRole('button', { name: /^Apply / }));
    const dialog = await screen.findByRole('alertdialog');
    await user.click(within(dialog).getByRole('button', { name: 'Apply' }));
    expect(await within(dialog).findByText('This ends the tunnel FreeSDN comes in through.')).toBeInTheDocument();
    expect(screen.queryByText('Apply refused')).not.toBeInTheDocument();
    expect(apply).toHaveBeenLastCalledWith('v1', expect.objectContaining({ confirmed: false }));

    const confirm = within(dialog).getByRole('button', { name: 'Apply' });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: /apply it anyway.*APPLY/ }), 'APPLY');
    await user.click(confirm);
    await waitFor(() => expect(apply).toHaveBeenLastCalledWith('v1', expect.objectContaining({ confirmed: true })));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
  });

  it('keeps its dialog until the answer is there: the question could end up on the next change', async () => {
    const user = userEvent.setup();
    vpn.mockResolvedValue(list(row('v1', 'vpn.site_to_site', { operation: 'update', target_id: 'tunnel-7' }), row('v2', 'vpn.site_to_site', { operation: 'update', target_id: 'tunnel-8' })));
    let refuse: (reason: unknown) => void = () => {};
    apply.mockImplementationOnce(() => new Promise((_, reject) => { refuse = reject; }));
    open();
    await user.click((await screen.findAllByRole('button', { name: /^Apply / }))[0]);
    const dialog = await screen.findByRole('alertdialog');
    await user.click(within(dialog).getByRole('button', { name: 'Apply' }));

    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled());
    await user.keyboard('{Escape}');
    expect(dialog).toBeInTheDocument();

    act(() => refuse(new AxiosError('Request failed', 'ERR_BAD_REQUEST', { headers: new AxiosHeaders() }, undefined, {
      status: 409, statusText: 'Conflict', headers: {}, config: { headers: new AxiosHeaders() },
      data: { error: { code: 409, type: 'confirmation_required', message: 'This ends the tunnel.' } },
    })));
    expect(await within(dialog).findByText('This ends the tunnel.')).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
  });

  it('is the only one that gets the question and the yes, whatever dialog is open when the answer comes', async () => {
    vpn.mockResolvedValue(list(row('v1', 'vpn.site_to_site', { operation: 'update', target_id: 'tunnel-7' }), row('v2', 'vpn.site_to_site', { operation: 'update', target_id: 'tunnel-8' })));
    let refuse: (reason: unknown) => void = () => {};
    apply.mockImplementationOnce(() => new Promise((_, reject) => { refuse = reject; }));
    open();
    const [first, second] = await screen.findAllByRole('button', { name: /^Apply / });
    fireEvent.click(first);
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Apply' }));
    await waitFor(() => expect(apply).toHaveBeenCalledTimes(1));

    fireEvent.click(second); // with the keyboard it was reached behind the dialog
    expect(await within(dialog).findByText('tunnel-8')).toBeInTheDocument();
    await act(async () => refuse(new AxiosError('Request failed', 'ERR_BAD_REQUEST', { headers: new AxiosHeaders() }, undefined, {
      status: 409, statusText: 'Conflict', headers: {}, config: { headers: new AxiosHeaders() },
      data: { error: { code: 409, type: 'confirmation_required', message: 'This ends the tunnel.' } },
    })));

    expect(within(dialog).queryByText('This ends the tunnel.')).not.toBeInTheDocument();
    expect(within(dialog).queryByRole('textbox')).not.toBeInTheDocument();
    const confirm = within(dialog).getByRole('button', { name: 'Apply' });
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    await waitFor(() => expect(apply).toHaveBeenLastCalledWith('v2', expect.objectContaining({ confirmed: false })));
  });

  it('is asked about again when the dialog is opened again', async () => {
    const user = userEvent.setup();
    vpn.mockResolvedValue(list(row('v1', 'vpn.site_to_site', { operation: 'update', target_id: 'tunnel-7' })));
    apply.mockRejectedValue(new AxiosError('Request failed', 'ERR_BAD_REQUEST', { headers: new AxiosHeaders() }, undefined, {
      status: 409, statusText: 'Conflict', headers: {}, config: { headers: new AxiosHeaders() },
      data: { error: { code: 409, type: 'confirmation_required', message: 'This ends the tunnel.' } },
    }));
    open();
    for (let time = 1; time <= 2; time += 1) {
      await user.click(await screen.findByRole('button', { name: /^Apply / }));
      const dialog = await screen.findByRole('alertdialog');
      expect(within(dialog).queryByRole('textbox')).not.toBeInTheDocument();
      await user.click(within(dialog).getByRole('button', { name: 'Apply' }));
      expect(await within(dialog).findByText('This ends the tunnel.')).toBeInTheDocument();
      expect(apply).toHaveBeenCalledTimes(time);
      expect(apply).toHaveBeenLastCalledWith('v1', expect.objectContaining({ confirmed: false }));
      await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
      await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    }
  });
});

describe('a waiting change of a removed switch setting', () => {
  // The settings left the product with the Advanced Switching page: the server lists what still waits, refuses to
  // apply it and takes the discard.
  const REFUSAL = 'FreeSDN no longer writes this switch setting: no supported Omada controller offers it. Nothing was sent. Discard this change.';
  const refusal = (data: unknown) => new AxiosError('Request failed', 'ERR_BAD_REQUEST', { headers: new AxiosHeaders() }, undefined, {
    status: 409, statusText: 'Conflict', headers: {}, config: { headers: new AxiosHeaders() }, data,
  });

  it.each([
    ['switch.sflow', 'update', { detail: REFUSAL }],
    ['switch.mstp', 'update', { error: { code: 409, type: 'conflict', message: REFUSAL } }],
    ['switch.mirror_session', 'delete', { detail: REFUSAL }],
  ])('%s (%s): the refusal is shown and no question, the row stays, and Discard takes it away', async (feature, operation, data) => {
    const user = userEvent.setup();
    const discard = vi.mocked(gatewayVpnApi.discardChange);
    let waiting = [row('w1', feature, { operation, target_id: 'AA-BB-CC-00-11-22' })];
    switches.mockImplementation((() => Promise.resolve({ data: waiting })) as never);
    discard.mockImplementation((() => { waiting = []; return Promise.resolve({ data: {} }); }) as never);
    apply.mockRejectedValue(refusal(data));
    open();

    await user.click(await screen.findByRole('button', { name: /^Apply / }));
    let dialog = await screen.findByRole('alertdialog');
    if (operation === 'delete') await user.type(within(dialog).getByRole('textbox'), 'APPLY');
    await user.click(within(dialog).getByRole('button', { name: 'Apply' }));
    expect(await screen.findByText(REFUSAL)).toBeInTheDocument();
    expect(screen.getByText('Apply refused')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(apply).toHaveBeenCalledTimes(1);

    const kept = screen.getByText(feature).closest('tr')!;
    expect(within(kept).getByText('Pending')).toBeInTheDocument();
    expect(within(kept).getByText('AA-BB-CC-00-11-22')).toBeInTheDocument();
    await user.click(within(kept).getByRole('button', { name: /^Discard this change: / }));
    dialog = await screen.findByRole('alertdialog', { name: 'Discard change?' });
    await user.click(within(dialog).getByRole('button', { name: 'Discard' }));
    await waitFor(() => expect(discard).toHaveBeenCalledWith('w1'));
    expect(await screen.findByText('Inbox zero')).toBeInTheDocument();
  });
});

describe('discarding a change', () => {
  it('asks first: the trash button threw the staged work away with one press', async () => {
    const discard = vi.mocked(gatewayVpnApi.discardChange);
    discard.mockResolvedValue({ data: {} } as never);
    vpn.mockResolvedValue(list(row('v1', 'vpn.site_to_site', { target_id: 'branch' })));
    open();
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: /^Discard this change: / }));
    let dialog = await screen.findByRole('alertdialog', { name: 'Discard change?' });
    expect(dialog).toHaveTextContent('vpn.site_to_site (branch)');
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(discard).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: /^Discard this change: / }));
    dialog = await screen.findByRole('alertdialog', { name: 'Discard change?' });
    await user.click(within(dialog).getByRole('button', { name: 'Discard' }));
    await waitFor(() => expect(discard).toHaveBeenCalledWith('v1'));
  });
});

describe('an account without the permission of a change', () => {
  const NOTE = 'Your access lets you view this page, but not change anything on it.';
  const as = (role: 'operator' | 'org_admin', permissions: string[]) =>
    useAuthStore.setState({ user: makeUser({ role, is_org_admin: role === 'org_admin', permissions }) });
  const button = (feature: string, name: string) =>
    within(screen.getByText(feature).closest('tr') as HTMLElement).getByRole('button', { name });
  let before: ReturnType<typeof useAuthStore.getState>['user'];
  beforeEach(() => { before = useAuthStore.getState().user; });
  afterEach(() => act(() => useAuthStore.setState({ user: before })));

  it('gets no button that works when it may only look', async () => {
    as('operator', ['network:read', 'vpn:read', 'firmware:read']);
    vpn.mockResolvedValue(list(row('v1', 'vpn.site_to_site')));
    open();
    expect(await screen.findByText('vpn.site_to_site')).toBeInTheDocument();
    expect(button('vpn.site_to_site', 'Apply vpn.site_to_site')).toBeDisabled();
    expect(button('vpn.site_to_site', 'Discard this change: vpn.site_to_site')).toBeDisabled();
    expect(screen.getByText(NOTE)).toBeInTheDocument();
  });

  it('gets the buttons of the changes it may apply, and not those of a firmware upgrade', async () => {
    as('org_admin', ['network:*', 'vpn:write', 'firmware:read']);
    vpn.mockResolvedValue(list(row('v1', 'vpn.site_to_site')));
    firmware.mockResolvedValue(list(row('f1', 'firmware.upgrade')));
    open();
    expect(await screen.findByText('firmware.upgrade')).toBeInTheDocument();
    const allowed = button('vpn.site_to_site', 'Apply vpn.site_to_site');
    expect(allowed).toBeEnabled();
    expect(allowed).toHaveAttribute('title', 'Apply to live controller');
    // The page as a whole can be changed, so no note stands above it: the row says why its buttons are off.
    const why = 'Your access does not let you apply or discard this change.';
    for (const name of ['Apply firmware.upgrade', 'Discard this change: firmware.upgrade']) {
      expect(button('firmware.upgrade', name)).toBeDisabled();
      expect(button('firmware.upgrade', name)).toHaveAccessibleDescription(why);
    }
    expect(within(screen.getByText('firmware.upgrade').closest('tr') as HTMLElement).getByText(why)).toBeInTheDocument();
    expect(screen.queryByText(NOTE)).not.toBeInTheDocument();
  });
});

it('takes a change only at a site where the account may write', async () => {
  const before = useAuthStore.getState().user;
  const at = (level: 'read' | 'write') => act(() => useAuthStore.setState({ user: {
    ...makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['*'] }), site_access: { s1: level, s2: 'admin' },
  } }));
  const note = 'Your access lets you view this page, but not change anything on it.';
  try {
    at('read');
    vpn.mockResolvedValue(list(row('v1', 'vpn.site_to_site')));
    open();
    const apply = await screen.findByRole('button', { name: /^Apply / });
    expect(apply).toBeDisabled();
    expect(screen.getByText(note)).toBeInTheDocument();
    at('write');
    expect(apply).toBeEnabled();
    expect(screen.queryByText(note)).not.toBeInTheDocument();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});

it('knows the firmware installs of the server, each with a permission of its own', () => {
  const guards = readFileSync(resolve(process.cwd(), '../backend/app/api/v1/endpoints/staging_guards.py'), 'utf8');
  const list = guards.match(/^FIRMWARE_FEATURES = frozenset\(\s*\{([^}]+)\}/m)![1];
  const server = [...list.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  expect(server.length).toBeGreaterThan(5);
  expect([...FIRMWARE_FEATURES].sort()).toEqual(server.sort());
  for (const feature of server) expect(applyPermission(feature)).toBe('firmware:upgrade');
});

it('asks the permission the server asks', () => {
  expect(Object.fromEntries(['system.smtp', 'mikrotik.security.user', 'mikrotik.dns', 'unifi.clients.forget', 'unifi.devices.upgrade',
    'unifi.wlan', 'overlay.up', 'openwrt.dhcp', 'storage.scrub', 'proxmox.vm.start', 'pbx.trunk.create', 'site.clone']
    .map((f) => [f, applyPermission(f)]))).toEqual({
    'system.smtp': 'controller:write', 'mikrotik.security.user': 'controller:write', 'mikrotik.dns': 'network:write',
    'unifi.clients.forget': 'controller:write', 'unifi.devices.upgrade': 'firmware:upgrade', 'unifi.wlan': 'network:write',
    'overlay.up': 'vpn:write', 'openwrt.dhcp': 'firewall:write', 'storage.scrub': 'storage.write',
    'proxmox.vm.start': 'hypervisor:write', 'pbx.trunk.create': 'voip.manage_phones', 'site.clone': 'network:write',
  });
});
