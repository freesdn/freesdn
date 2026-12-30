// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * An edit form shows every value the device has, and does not save over one that would be lost (2026-12-22).
 *
 * The rows are the ones the API sends (pfSense: `local_port` and `disabled` on a port forward, `ip` on a host and a
 * domain override; OPNsense: the record type only inside `raw`). Before, a pfSense forward opened with no target port,
 * and a disabled one was sent as enabled; a host override with two addresses lost one of them; an MX record became an A
 * record. Addresses are documentation ranges.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  AliasFormDialog,
  DHCPStaticMappingFormDialog,
  DNSDomainOverrideFormDialog,
  DNSOverrideFormDialog,
  OpenVPNInstanceFormDialog,
  PortForwardFormDialog,
  ShaperRuleFormDialog,
  WireGuardServerFormDialog,
} from '../GatewayResourceDialogs';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({
  createAlias: vi.fn(),
  updateAlias: vi.fn(),
  updateDNSOverride: vi.fn(),
  updateDNSDomainOverride: vi.fn(),
  createDHCPStaticMapping: vi.fn(),
  updateDHCPStaticMapping: vi.fn(),
  createPortForward: vi.fn(),
  updatePortForward: vi.fn(),
  createWireGuardServer: vi.fn(),
  getCertificates: vi.fn(),
}));
const toast = vi.hoisted(() => vi.fn());
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));

const GW = '12345678-1234-4123-8123-123456789abc';
const close = vi.fn();
beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset().mockResolvedValue({ data: { success: true, message: 'OK', data: {} } }));
  toast.mockReset();
  close.mockReset();
});

const box = (name: string | RegExp) => screen.getByRole('textbox', { name }) as HTMLInputElement;
const update = () => screen.getByRole('button', { name: 'Update' });

async function saved(fn: ReturnType<typeof vi.fn>) {
  fireEvent.click(update());
  await waitFor(() => expect(fn).toHaveBeenCalledTimes(1));
  return fn.mock.calls[0];
}

/** Enter in a field submits the form without the button, so a blocked save is tried both ways. */
async function cannotSave(fn: ReturnType<typeof vi.fn>) {
  expect(update()).toBeDisabled();
  fireEvent.click(update());
  fireEvent.submit(update().closest('form')!);
  await new Promise((r) => setTimeout(r, 20));
  expect(fn).not.toHaveBeenCalled();
}

const PF_FORWARD = {
  uuid: 'pfref.forward', id: 0, interface: 'wan', protocol: 'tcp', source: 'any', destination: 'wan:ip', destination_port: '8443',
  target: '192.0.2.30', local_port: '443', descr: 'NAS', description: 'NAS', disabled: false, associated_rule_id: 'nat_1',
};

describe('port forward', () => {
  it('opens a pfSense forward with its target port', () => {
    renderWithProviders(<PortForwardFormDialog open onOpenChange={close} gatewayId={GW} item={PF_FORWARD} />);
    expect(box('Target port').value).toBe('443');
  });

  it('says why a forward without a target port needs one before it can be saved', () => {
    const { unmount } = renderWithProviders(
      <PortForwardFormDialog open onOpenChange={close} gatewayId={GW} item={{ ...PF_FORWARD, local_port: null }} />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent(/no target port, so traffic keeps the external port/);
    expect(update()).toBeDisabled();
    unmount();
    renderWithProviders(<PortForwardFormDialog open onOpenChange={close} gatewayId={GW} item={PF_FORWARD} />);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it.each([
    ['GRE', { protocol: 'gre' }, 'GRE'],
    // pfSense: null is every protocol. The box said TCP.
    ['every protocol', { protocol: null }, 'every protocol'],
  ])('a forward of %s, which has no ports, can be read here and not saved', (_what, extra, named) => {
    renderWithProviders(
      <PortForwardFormDialog open onOpenChange={close} gatewayId={GW} item={{ ...PF_FORWARD, destination_port: null, local_port: null, ...extra }} />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent(new RegExp(`This forward takes ${named} and has no ports`));
    expect(update()).toBeDisabled();
    expect(box('Description')).toBeDisabled();
    expect(screen.getByRole('combobox', { name: 'Protocol' })).toHaveTextContent(named === 'GRE' ? 'GRE' : 'Any');
  });

  it('shows the protocol as the gateway writes it, and sends it back unchanged', async () => {
    renderWithProviders(<PortForwardFormDialog open onOpenChange={close} gatewayId={GW} item={{ ...PF_FORWARD, protocol: 'tcp udp' }} />);
    expect(screen.getByRole('combobox', { name: 'Protocol' })).toHaveTextContent('TCP UDP');
    const [, , body] = await saved(api.updatePortForward);
    expect(body).toMatchObject({ protocol: 'tcp udp' });
  });

  it('never sends an edited disabled forward as enabled', async () => {
    renderWithProviders(<PortForwardFormDialog open onOpenChange={close} gatewayId={GW} item={{ ...PF_FORWARD, disabled: true }} />);
    // The page may not know the target port of an older row; the disabled flag must hold in that case too.
    fireEvent.change(box('Target port'), { target: { value: '443' } });
    fireEvent.change(box('Description'), { target: { value: 'NAS (paused)' } });
    const [, , body] = await saved(api.updatePortForward);
    expect(body).toMatchObject({ target_port: '443', description: 'NAS (paused)', enabled: false });
  });

  it('shows whether the forward is on, and switches it only when asked', async () => {
    renderWithProviders(<PortForwardFormDialog open onOpenChange={close} gatewayId={GW} item={{ ...PF_FORWARD, disabled: true }} />);
    const enabled = screen.getByRole('switch', { name: 'Enabled' });
    expect(enabled).not.toBeChecked();
    await userEvent.click(enabled);
    const [, , body] = await saved(api.updatePortForward);
    expect(body).toMatchObject({ enabled: true });
  });

  it('keeps an enabled forward enabled, on both vendors', async () => {
    const opn = {
      uuid: 'f-1', interface: 'wan', protocol: 'tcp', source_net: 'any', destination_net: 'wanip', destination_port: '8443',
      target_ip: '192.0.2.30', target_port: '443', description: 'NAS', enabled: true,
    };
    for (const item of [PF_FORWARD, opn]) {
      const { unmount } = renderWithProviders(<PortForwardFormDialog open onOpenChange={close} gatewayId={GW} item={item} />);
      const [, , body] = await saved(api.updatePortForward);
      expect(body).toMatchObject({ target_port: '443', enabled: true });
      api.updatePortForward.mockClear();
      unmount();
    }
  });

  it.each([
    ['pfSense', { ...PF_FORWARD, destination: '198.51.100.7' }, '198.51.100.7'],
    ['OPNsense', { ...PF_FORWARD, destination: undefined, destination_net: '198.51.100.7', target_port: '443' }, '198.51.100.7'],
  ])('names the other address a %s forward answers on, and sends the row with the edit so that it stays', async (_v, item, address) => {
    renderWithProviders(<PortForwardFormDialog open onOpenChange={close} gatewayId={GW} item={item} />);
    expect(screen.getByText(/leaves that as it is/)).toHaveTextContent(address);
    fireEvent.change(box('Description'), { target: { value: 'NAS, new' } });
    const [, , body] = await saved(api.updatePortForward);
    // The server keeps the destination of the row it is given (gateway_bodies.port_forward_edit).
    expect(body).toMatchObject({ description: 'NAS, new', opened: item });
  });
});

it('a shaper rule shows a protocol the form does not offer, which was an empty box', () => {
  const rule = { uuid: 's-1', description: 'Multicast', sequence: 1, interface: 'wan', proto: 'igmp', source: 'any', destination: 'any', target_pipe: 'p-1' };
  renderWithProviders(<ShaperRuleFormDialog open onOpenChange={close} gatewayId={GW} item={rule} pipes={[{ uuid: 'p-1', description: 'Up' }]} queues={[]} />);
  expect(screen.getByRole('combobox', { name: 'Protocol' })).toHaveTextContent('IGMP');
});

it('an edited WireGuard server is not described as a new one', () => {
  renderWithProviders(<WireGuardServerFormDialog open onOpenChange={close} gatewayId={GW} item={{ uuid: 'w-1', name: 'wg0', port: 51820, tunnel_address: '10.10.10.1/24', enabled: true }} />);
  expect(screen.getByRole('dialog')).toHaveAccessibleDescription(/writes this to the gateway at once/);
  expect(screen.getByRole('dialog')).not.toHaveAccessibleDescription(/Create a new/);
});

describe('a new OpenVPN instance', () => {
  // Create stayed off without the network and the certificate, and neither field said that it is needed.
  it.each([['opnsense', true], ['openwrt', false]] as const)('on %s marks what it needs: %s', async (vendor, needed) => {
    api.getCertificates.mockResolvedValue({ data: { certificates: [{ refid: 'a', caref: 'ca', descr: 'One' }, { refid: 'b', caref: 'ca', descr: 'Two' }] } });
    renderWithProviders(<OpenVPNInstanceFormDialog open onOpenChange={close} gatewayId={GW} vendor={vendor} />);
    if (!needed) {
      expect(screen.queryByRole('textbox', { name: 'Tunnel network' })).toBeNull();
      return;
    }
    expect(box('Tunnel network')).toBeRequired();
    expect(await screen.findByRole('combobox', { name: 'Certificate' })).toHaveAttribute('aria-required', 'true');
  });
});

describe('DNS domain override without a server', () => {
  const DOMAIN = { uuid: 'pfref.domain', id: 0, domain: 'lab.invalid', descr: 'Lab', description: 'Lab' };

  it('says that a save needs a server, and says nothing when there is one', () => {
    const { unmount } = renderWithProviders(
      <DNSDomainOverrideFormDialog open onOpenChange={close} gatewayId={GW} item={{ ...DOMAIN, ip: null }} />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent(/This entry has no DNS server/);
    expect(update()).toBeDisabled();
    unmount();
    renderWithProviders(<DNSDomainOverrideFormDialog open onOpenChange={close} gatewayId={GW} item={{ ...DOMAIN, ip: ['192.0.2.53'] }} />);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});

describe('DNS host override', () => {
  const HOST = { uuid: 'pfref.host', id: 0, host: 'nas', domain: 'lab.invalid', descr: 'NAS', description: 'NAS', aliases: null };

  it('edits the first address of a pfSense host and names the others, which stay', async () => {
    renderWithProviders(<DNSOverrideFormDialog open onOpenChange={close} gatewayId={GW} item={{ ...HOST, ip: ['192.0.2.30', '192.0.2.31', '2001:db8::31'] }} />);
    expect(screen.getByText(/leaves the others as they are/)).toHaveTextContent('192.0.2.31, 2001:db8::31');
    expect(box('IP address')).toHaveValue('192.0.2.30');
    fireEvent.change(box('IP address'), { target: { value: '192.0.2.40' } });
    // One address as text takes the place of the first; the server keeps the rest of the list.
    expect((await saved(api.updateDNSOverride))[2]).toMatchObject({ server: '192.0.2.40' });
  });

  it('still saves a host with one address', async () => {
    renderWithProviders(<DNSOverrideFormDialog open onOpenChange={close} gatewayId={GW} item={{ ...HOST, ip: ['192.0.2.30'] }} />);
    expect(screen.queryByRole('alert')).toBeNull();
    const [, ref, body] = await saved(api.updateDNSOverride);
    expect(ref).toBe('pfref.host');
    expect(body).toMatchObject({ hostname: 'nas', server: '192.0.2.30' });
  });

  it.each([
    ['MX', { rr: 'MX', mxprio: '10', mx: 'mail.lab.invalid' }],
    ['MX', { rr: 'MX (Mail server)', mxprio: '10', mx: 'mail.lab.invalid' }],
    ['TXT', { rr: 'TXT', txtdata: 'v=spf1 -all' }],
  ])('does not turn an OPNsense %s record into an address record', async (type, raw) => {
    const item = { uuid: 'h-1', hostname: '', domain: 'lab.invalid', server: '', description: '', enabled: true, record_type: 'A', raw };
    renderWithProviders(<DNSOverrideFormDialog open onOpenChange={close} gatewayId={GW} item={item} />);
    expect(screen.getByRole('alert')).toHaveTextContent(type);
    fireEvent.change(box('Hostname'), { target: { value: 'mail' } });
    fireEvent.change(box('IP address'), { target: { value: '192.0.2.25' } });
    await cannotSave(api.updateDNSOverride);
  });
});

describe('DNS domain override', () => {
  it('opens a pfSense override with its server and port, and sends them back', async () => {
    const item = { uuid: 'pfref.domain', id: 0, domain: 'corp.invalid', ip: '192.0.2.53@5353', descr: 'corp', description: 'corp' };
    renderWithProviders(<DNSDomainOverrideFormDialog open onOpenChange={close} gatewayId={GW} item={item} />);
    expect(box('DNS server').value).toBe('192.0.2.53');
    const [, , body] = await saved(api.updateDNSDomainOverride);
    expect(body).toEqual({ domain: 'corp.invalid', server: '192.0.2.53@5353', description: 'corp', enabled: true });
  });
});

describe('DHCP static mapping', () => {
  const OPN = { uuid: 'd-1', mac_address: '02:00:00:00:00:01', ip_address: '192.0.2.40', hostname: 'printer', description: '' };

  it('does not name an interface OPNsense never sent', async () => {
    renderWithProviders(<DHCPStaticMappingFormDialog open onOpenChange={close} gatewayId={GW} item={OPN} />);
    expect(screen.queryByRole('textbox', { name: 'Interface' })).toBeNull();
    const [, , body] = await saved(api.updateDHCPStaticMapping);
    expect(body).toMatchObject({ mac_address: OPN.mac_address, ip_address: OPN.ip_address });
    expect(body).not.toHaveProperty('interface');
  });

  it('keeps the box for a pfSense mapping and for a new one', () => {
    const item = { ...OPN, parent_id: 'opt1' };
    const { unmount } = renderWithProviders(<DHCPStaticMappingFormDialog open onOpenChange={close} gatewayId={GW} item={item} />);
    expect(box('Interface').value).toBe('opt1');
    unmount();
    renderWithProviders(<DHCPStaticMappingFormDialog open onOpenChange={close} gatewayId={GW} />);
    expect(box('Interface').value).toBe('lan');
  });
});

describe('alias types', () => {
  async function offered(vendor: string, item?: Record<string, unknown>) {
    const view = renderWithProviders(<AliasFormDialog open onOpenChange={close} gatewayId={GW} vendor={vendor} item={item} />);
    await userEvent.click(screen.getByRole('combobox'));
    const names = screen.getAllByRole('option').map((o) => o.textContent);
    view.unmount();
    return names;
  }

  it('offers on pfSense only the types its API takes', async () => {
    expect(await offered('pfsense')).toHaveLength(3);
    expect(await offered('opnsense')).toHaveLength(7);
  });

  it('keeps a type pfSense already has on an edit', async () => {
    const names = await offered('pfsense', { uuid: 'pfref.a', name: 'feeds', type: 'urltable', content: ['https://example.invalid/list'] });
    expect(names).toHaveLength(4);
  });
});

describe('what the server adds to a saved change', () => {
  const OFF = 'WireGuard tunnel tun_wg0 created; WireGuard is switched off on this pfSense, so it takes effect once Enable is on under VPN > WireGuard > Settings';

  async function createServer(message: string) {
    api.createWireGuardServer.mockResolvedValue({ data: { success: true, message, data: { id: 'tun_wg0' } } });
    renderWithProviders(<WireGuardServerFormDialog open onOpenChange={close} gatewayId={GW} />);
    fireEvent.change(screen.getAllByRole('textbox')[0], { target: { value: 'Office' } });
    screen.getAllByRole('textbox').slice(1).forEach((b) => {
      if (!(b as HTMLInputElement).value) fireEvent.change(b, { target: { value: '10.9.0.1/24' } });
    });
    fireEvent.submit(screen.getByRole('button', { name: 'Create' }).closest('form')!);
    await waitFor(() => expect(toast).toHaveBeenCalledTimes(1));
    return toast.mock.calls[0][0];
  }

  it('shows a warning under the translated text', async () => {
    const shown = await createServer(OFF);
    expect(shown).toEqual({ title: 'WireGuard server created', description: OFF });
  });

  it('does not repeat a plain success in the server’s English', async () => {
    const shown = await createServer('WireGuard tunnel created');
    expect(shown).toEqual({ title: 'Success', description: 'WireGuard server created' });
  });

  it('shows it for an alias too', async () => {
    api.updateAlias.mockResolvedValue({ data: { success: true, message: "Alias 'lab' updated (not loaded: the filter is off)", data: {} } });
    renderWithProviders(<AliasFormDialog open onOpenChange={close} gatewayId={GW} item={{ uuid: 'a-1', name: 'lab', type: 'host', content: ['192.0.2.4'] }} />);
    await saved(api.updateAlias);
    await waitFor(() => expect(toast).toHaveBeenCalledTimes(1));
    expect(toast.mock.calls[0][0]).toEqual({ title: 'Alias updated', description: "Alias 'lab' updated (not loaded: the filter is off)" });
  });
});
