// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The buttons in the rows of the MikroTik tabs were all called alike ("Delete", "Delete", "Make static"), and an
 * interface that runs or not was told by a coloured icon alone: a screen reader could not tell either.
 */
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { screen } from '@testing-library/react';
import { MikroTikBackupTab } from '../MikroTikBackupTab';
import { MikroTikDhcpTab } from '../MikroTikDhcpTab';
import { MikroTikFirmwareTab } from '../MikroTikFirmwareTab';
import { MikroTikInterfacesTab } from '../MikroTikInterfacesTab';
import { MikroTikSnmpTab } from '../MikroTikSnmpTab';
import { MikroTikVpnTab } from '../MikroTikVpnTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      listMikrotikBackups: vi.fn(),
      getDHCPServers: vi.fn(), getDHCPLeases: vi.fn(),
      getFirmwareStatus: vi.fn(), getInstalledPackages: vi.fn(),
      getEthernet: vi.fn(), getBridges: vi.fn(), getAllInterfaces: vi.fn(),
      getSnmpSettings: vi.fn(), getSnmpTrapTargets: vi.fn(), getSnmpV3Users: vi.fn(),
      getL2TPServer: vi.fn(), getPPTPServer: vi.fn(),
    },
  };
});

const api = mikrotikApi as unknown as Record<string, Mock>;
const item = (value: unknown) => ({ data: { controller_id: 'c1', fetched_at: '', item: value } });
const items = (value: unknown[]) => ({ data: { controller_id: 'c1', fetched_at: '', items: value, limit: 200, offset: 0, total: value.length } });
const button = (name: string) => screen.findByRole('button', { name });

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset().mockResolvedValue(items([]));
});

describe('the buttons of a MikroTik row name the row', () => {
  it('backups', async () => {
    api.listMikrotikBackups.mockResolvedValue({ data: [
      { '.id': '*1', name: 'monday.backup', size: '1000', 'creation-time': '2026-12-28 04:00:00' },
      { '.id': '*2', name: 'tuesday.backup', size: '1000', 'creation-time': '2026-12-29 04:00:00' },
    ] });
    renderWithProviders(<MikroTikBackupTab controllerId="c1" isActive />);
    for (const name of ['monday.backup', 'tuesday.backup']) {
      expect(await button(`Download: ${name}`)).toBeInTheDocument();
      expect(await button(`Restore: ${name}`)).toBeInTheDocument();
      expect(await button(`Delete: ${name}`)).toBeInTheDocument();
    }
  });

  it('DHCP leases', async () => {
    api.getDHCPLeases.mockResolvedValue(items([
      { '.id': '*1', address: '10.20.10.101', 'mac-address': '02:00:00:00:20:41', dynamic: 'true', status: 'bound' },
      { '.id': '*2', address: '10.20.10.102', 'mac-address': '02:00:00:00:20:42', dynamic: 'true', status: 'bound' },
    ]));
    renderWithProviders(<MikroTikDhcpTab controllerId="c1" isActive gatewayName="edge" />);
    expect(await button('Make static: 10.20.10.101')).toBeInTheDocument();
    expect(await button('Make static: 10.20.10.102')).toBeInTheDocument();
  });

  it('packages', async () => {
    api.getFirmwareStatus.mockResolvedValue({ data: { channel: 'stable', 'installed-version': '7.21.3', 'latest-version': '7.21.3' } });
    api.getInstalledPackages.mockResolvedValue({ data: [
      { '.id': '*2', name: 'wireless', version: '7.21.3', disabled: 'false' },
      { '.id': '*3', name: 'container', version: '7.21.3', disabled: 'true' },
    ] });
    renderWithProviders(<MikroTikFirmwareTab controllerId="c1" isActive />);
    expect(await button('Disable: wireless')).toBeInTheDocument();
    expect(await button('Uninstall: wireless')).toBeInTheDocument();
    expect(await button('Enable: container')).toBeInTheDocument();
    expect(await button('Uninstall: container')).toBeInTheDocument();
  });

  it('SNMP traps and users', async () => {
    api.getSnmpSettings.mockResolvedValue(item({ enabled: 'true' }));
    api.getSnmpTrapTargets.mockResolvedValue({ data: [{ host: '192.0.2.10' }, { host: '192.0.2.11' }] });
    api.getSnmpV3Users.mockResolvedValue({ data: [{ '.id': '*1', name: 'monitor' }] });
    renderWithProviders(<MikroTikSnmpTab controllerId="c1" isActive />);
    expect(await button('Delete: 192.0.2.10')).toBeInTheDocument();
    expect(await button('Delete: 192.0.2.11')).toBeInTheDocument();
    expect(await button('Edit: monitor')).toBeInTheDocument();
    expect(await button('Delete: monitor')).toBeInTheDocument();
  });

  it('the two VPN servers', async () => {
    api.getL2TPServer.mockResolvedValue(item({ enabled: 'true' }));
    api.getPPTPServer.mockResolvedValue(item({ enabled: 'false' }));
    renderWithProviders(<MikroTikVpnTab controllerId="c1" isActive />);
    expect(await button('Edit settings: L2TP server')).toBeInTheDocument();
    expect(await button('Edit settings: PPTP server')).toBeInTheDocument();
  });

  it('interfaces, and whether each one runs', async () => {
    api.getEthernet.mockResolvedValue(items([{ '.id': '*1', name: 'ether1', running: 'true' }, { '.id': '*2', name: 'ether2', running: 'false' }]));
    api.getBridges.mockResolvedValue(items([{ '.id': '*3', name: 'bridge-lan', running: 'true', disabled: 'false' }]));
    api.getAllInterfaces.mockResolvedValue(items([{ '.id': '*4', name: 'wlan1', type: 'wlan', running: 'false', disabled: 'true' }]));
    renderWithProviders(<MikroTikInterfacesTab controllerId="c1" isActive />);
    expect(await button('Disable: bridge-lan')).toBeInTheDocument();
    expect(await button('Enable: wlan1')).toBeInTheDocument();
    const running = (name: string) => screen.getByText(name).closest('tr')!.querySelector('[role="img"]')?.getAttribute('aria-label');
    expect(['ether1', 'ether2', 'bridge-lan', 'wlan1'].map(running)).toEqual(['Yes', 'No', 'Yes', 'No']);
  });
});
