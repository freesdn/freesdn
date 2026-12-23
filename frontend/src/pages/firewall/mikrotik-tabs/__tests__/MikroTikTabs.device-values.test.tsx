// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * MikroTik tabs that said something the router did not say, or saved over what they do not show:
 * - firmware: a staged install read as "in flight", locked its button and polled every 5 s until the tab was left;
 * - system: "Upgrade available" also when the boot firmware is the newest, and an NTP edit that replaces the router's
 *   whole server list without saying so;
 * - SNMP: the card never said whether SNMP is on;
 * - VPN: an emptied profile was left out of the change while the page said it was staged;
 * - DNS: an A record, whose type RouterOS leaves out, had no type.
 */
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MikroTikFirmwareTab } from '../MikroTikFirmwareTab';
import { MikroTikSystemTab } from '../MikroTikSystemTab';
import { MikroTikSnmpTab } from '../MikroTikSnmpTab';
import { MikroTikVpnTab } from '../MikroTikVpnTab';
import { MikroTikDnsTab } from '../MikroTikDnsTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

const toast = vi.hoisted(() => vi.fn());
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      getFirmwareStatus: vi.fn(), getInstalledPackages: vi.fn(), installFirmwareUpdate: vi.fn(),
      getSystemInfo: vi.fn(), stageNtpUpdate: vi.fn(),
      getSnmpSettings: vi.fn(), getSnmpTrapTargets: vi.fn(), getSnmpV3Users: vi.fn(),
      getL2TPServer: vi.fn(), getPPTPServer: vi.fn(), updateL2TPServer: vi.fn(), updatePPTPServer: vi.fn(),
      getDNSStatic: vi.fn(), getDNSCache: vi.fn(),
    },
  };
});

const api = mikrotikApi as unknown as Record<string, Mock>;
const item = (value: unknown) => ({ data: { controller_id: 'c1', fetched_at: '', item: value } });
const items = (value: unknown[]) => ({ data: { controller_id: 'c1', fetched_at: '', items: value, limit: 200, offset: 0, total: value.length } });

const systemInfo = (routerboard: Record<string, unknown>) => ({
  data: { identity: { name: 'edge' }, resource: { version: '7.21.3 (stable)' }, routerboard, clock: {}, health: [] },
});

beforeEach(() => {
  toast.mockReset();
  for (const fn of Object.values(api)) fn.mockReset?.();
  api.getInstalledPackages.mockResolvedValue({ data: [] });
  api.getSnmpTrapTargets.mockResolvedValue({ data: [] });
  api.getSnmpV3Users.mockResolvedValue({ data: [] });
});

describe('firmware', () => {
  const update = { data: { channel: 'stable', 'installed-version': '7.21.3', 'latest-version': '7.22', status: 'New version is available' } };

  it('says that an install is staged, not running, and leaves the button usable', async () => {
    const user = userEvent.setup();
    api.getFirmwareStatus.mockResolvedValue(update);
    api.installFirmwareUpdate.mockResolvedValue({ data: {} });
    renderWithProviders(<MikroTikFirmwareTab controllerId="c1" isActive />);
    const install = await screen.findByRole('button', { name: /Install \+ reboot/ });
    await waitFor(() => expect(install).toBeEnabled());
    await user.click(install);
    await user.type(await screen.findByRole('textbox'), 'ROUTEROS');
    await user.click(screen.getByRole('button', { name: 'Stage install' }));
    await waitFor(() => expect(api.installFirmwareUpdate).toHaveBeenCalled());
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(screen.queryByText(/in flight/i)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Install \+ reboot/ })).toBeEnabled();
    const said = JSON.stringify(toast.mock.calls);
    expect(said).toContain('Nothing is installed yet');
    expect(said).not.toMatch(/Polling/);
  });

  it('has no "Last error" row: the server never sends one', async () => {
    api.getFirmwareStatus.mockResolvedValue(update);
    renderWithProviders(<MikroTikFirmwareTab controllerId="c1" isActive />);
    expect(await screen.findByText('Latest available')).toBeInTheDocument();
    expect(screen.queryByText('Last error')).not.toBeInTheDocument();
  });
});

describe('system', () => {
  const upgrade = async (routerboard: Record<string, unknown>) => {
    api.getSystemInfo.mockResolvedValue(systemInfo(routerboard));
    renderWithProviders(<MikroTikSystemTab controllerId="c1" isActive />);
    return (await screen.findByText('Boot firmware upgrade')).nextElementSibling?.textContent;
  };

  it('has no upgrade when the newest boot firmware is installed', async () => {
    expect(await upgrade({ 'current-firmware': '7.21.3', 'upgrade-firmware': '7.21.3' })).toBe('None');
  });
  it('shows the boot firmware an upgrade would bring', async () => {
    expect(await upgrade({ 'current-firmware': '7.20', 'upgrade-firmware': '7.21.3' })).toBe('7.21.3');
  });
  it('does not claim either way for a router without a RouterBOARD', async () => {
    expect(await upgrade({})).toBe('-');
  });

  it('does not replace the router\'s time servers without a yes, and says that it does', async () => {
    const user = userEvent.setup();
    api.getSystemInfo.mockResolvedValue(systemInfo({}));
    api.stageNtpUpdate.mockResolvedValue({ data: {} });
    renderWithProviders(<MikroTikSystemTab controllerId="c1" isActive />);
    await user.click(await screen.findByRole('button', { name: /Edit NTP/ }));
    const dialog = within(await screen.findByRole('dialog'));
    await user.type(dialog.getByLabelText('Primary NTP server'), '192.0.2.123');
    const save = dialog.getByRole('button', { name: 'Stage change' });
    expect(save).toBeDisabled();
    expect(dialog.getByText(/every server that is not entered here is removed/)).toBeInTheDocument();
    fireEvent.submit(save.closest('form') as HTMLFormElement);
    expect(api.stageNtpUpdate).not.toHaveBeenCalled();
    await user.click(dialog.getByRole('checkbox', { name: "Replace all of the router's time servers" }));
    await user.click(save);
    await waitFor(() => expect(api.stageNtpUpdate).toHaveBeenCalledWith('c1', '192.0.2.123', null));
  });
});

describe('SNMP', () => {
  const card = async () => (await screen.findByText('SNMP server')).closest('.border-border\\/50') as HTMLElement;

  it.each([['true', 'On'], ['false', 'Off']])('says whether SNMP is on (enabled=%s)', async (enabled, word) => {
    api.getSnmpSettings.mockResolvedValue(item({ enabled, contact: 'noc@example.com', location: 'Rack 4' }));
    renderWithProviders(<MikroTikSnmpTab controllerId="c1" isActive />);
    const server = within(await card());
    expect(await server.findByText(word)).toBeInTheDocument();
    expect(server.getByText('noc@example.com')).toBeInTheDocument();
    expect(server.getByText('Rack 4')).toBeInTheDocument();
  });

  it('says that the read failed instead of a state', async () => {
    api.getSnmpSettings.mockRejectedValue(Object.assign(new Error('x'), { isAxiosError: true, response: { status: 502, data: { detail: 'The router did not answer' } } }));
    renderWithProviders(<MikroTikSnmpTab controllerId="c1" isActive />);
    const server = within(await card());
    expect(await server.findByText('The router did not answer')).toBeInTheDocument();
    expect(server.queryByText(/^(On|Off)$/)).not.toBeInTheDocument();
  });
});

describe('VPN', () => {
  it.each([['l2tp', 0, 'updateL2TPServer'], ['pptp', 1, 'updatePPTPServer']] as const)(
    'does not say that an emptied %s profile was staged', async (_name, index, update) => {
      const server = { enabled: 'true', 'default-profile': 'default-encryption', authentication: 'mschap2', 'use-ipsec': 'required' };
      api.getL2TPServer.mockResolvedValue(item(server));
      api.getPPTPServer.mockResolvedValue(item(server));
      renderWithProviders(<MikroTikVpnTab controllerId="c1" isActive />);
      await waitFor(() => expect(screen.getAllByRole('button', { name: /Edit settings/ })).toHaveLength(2));
      fireEvent.click(screen.getAllByRole('button', { name: /Edit settings/ })[index]);
      fireEvent.change(await screen.findByLabelText('Default profile'), { target: { value: '' } });
      fireEvent.click(screen.getByRole('button', { name: 'Stage update' }));
      await waitFor(() => expect(toast).toHaveBeenCalled());
      expect(JSON.stringify(toast.mock.calls)).toContain('default-profile');
      expect(api[update]).not.toHaveBeenCalled();
      expect(screen.getByRole('dialog')).toBeInTheDocument();
    });

  it('sends only what was changed', async () => {
    api.getL2TPServer.mockResolvedValue(item({ enabled: 'true', 'default-profile': 'default-encryption', authentication: 'mschap2', 'use-ipsec': 'required' }));
    api.getPPTPServer.mockResolvedValue(item(undefined));
    api.updateL2TPServer.mockResolvedValue({ data: {} });
    renderWithProviders(<MikroTikVpnTab controllerId="c1" isActive />);
    fireEvent.click((await screen.findAllByRole('button', { name: /Edit settings/ }))[0]);
    fireEvent.change(await screen.findByLabelText('Authentication'), { target: { value: 'mschap2,mschap1' } });
    fireEvent.click(screen.getByRole('button', { name: 'Stage update' }));
    await waitFor(() => expect(api.updateL2TPServer).toHaveBeenCalledWith('c1', { authentication: 'mschap2,mschap1' }));
  });

  it('points at no page this gateway does not have', async () => {
    api.getL2TPServer.mockResolvedValue(item(undefined));
    api.getPPTPServer.mockResolvedValue(item(undefined));
    renderWithProviders(<MikroTikVpnTab controllerId="c1" isActive />);
    const sstp = (await screen.findByText('SSTP server')).closest('.border-border\\/50') as HTMLElement;
    expect(sstp.textContent).not.toMatch(/security tab|certificates panel|planned|future release/i);
  });
});

describe('DNS', () => {
  it('names an A record, whose type RouterOS leaves out', async () => {
    api.getDNSStatic.mockResolvedValue(items([{ '.id': '*1', name: 'nas.example.test', address: '192.0.2.10', disabled: 'false' }]));
    api.getDNSCache.mockResolvedValue(items([{ '.id': '*2', name: 'www.example.test', data: '192.0.2.11', type: 'AAAA' }]));
    renderWithProviders(<MikroTikDnsTab controllerId="c1" isActive />);
    const row = within((await screen.findByText('nas.example.test')).closest('tr') as HTMLElement);
    expect(row.getByText('A')).toBeInTheDocument();
    expect(within((await screen.findByText('www.example.test')).closest('tr') as HTMLElement).getByText('AAAA')).toBeInTheDocument();
  });
});
