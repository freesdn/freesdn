// SPDX-License-Identifier: AGPL-3.0-only
/**
 * OPNsense source NAT rules and OPNsense / pfSense static routes can be changed, not only created and deleted. The
 * edit opens on the row as the gateway lists it and sends only what changed (a route always carries its network and
 * gateway, which the API requires). Addresses are documentation ranges.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { AxiosError, type InternalAxiosRequestConfig } from 'axios';
import { PortForwardFormDialog, SourceNATFormDialog, StaticRouteFormDialog } from '../GatewayResourceDialogs';
import { routeEnabled, rowWriteId, sourceNatChanges, sourceNatFormFromRow, staticRouteChanges, staticRouteFormFromRow } from '../gateway-tabs/gatewayRowForms';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({
  createSourceNATRule: vi.fn(),
  updateSourceNATRule: vi.fn(),
  createPortForward: vi.fn(),
  updatePortForward: vi.fn(),
  createStaticRoute: vi.fn(),
  updateStaticRoute: vi.fn(),
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});

const GW = '12345678-1234-4123-8123-123456789abc';
const close = vi.fn();
beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset().mockResolvedValue({ data: {} }));
  close.mockReset();
});

// OPNsense's search_rule row, with the `source` / `destination` the backend adds beside its own names.
const opnSnat = {
  uuid: '4f81ba32-6c0d-4e77-91a2-8db3c5f9a101', enabled: '1', interface: 'wan', protocol: 'any',
  source_net: '10.10.0.0/16', source: '10.10.0.0/16', destination_net: 'any', destination: 'any',
  target: '203.0.113.10', description: 'HQ outbound',
};
const opnRoute = { uuid: 'c9d0e1f2-1a2b-4c3d-8e4f-5a6b7c8d9e01', network: '10.20.0.0/16', gateway: 'WG_DC_TUNNEL', descr: 'Datacenter', disabled: '0' };
const pfRoute = { id: 3, network: '10.30.0.0/16', gateway: 'WAN_DHCP', descr: 'Branch', disabled: true };

describe('row forms', () => {
  it("names pfSense's first row (id 0) as well as OPNsense's by uuid", () => {
    expect(rowWriteId({ id: 0 })).toBe('0');
    expect(rowWriteId({ uuid: 'a1', id: 4 })).toBe('a1');
    expect(rowWriteId({ uuid: '', id: '' })).toBeNull();
  });

  it('reads a route as on or off whichever field the vendor sends', () => {
    expect(routeEnabled({ disabled: '0' })).toBe(true);
    expect(routeEnabled({ disabled: true })).toBe(false);
    expect(routeEnabled({ enabled: '0' })).toBe(false); // OPNsense 26.7
    expect(routeEnabled({})).toBe(true);
  });

  it('reads an OPNsense source NAT row and sends only what changed', () => {
    const before = sourceNatFormFromRow(opnSnat);
    expect(before).toEqual({
      interface: 'wan', source_net: '10.10.0.0/16', destination_net: '', target: '203.0.113.10',
      description: 'HQ outbound', enabled: true,
    });
    expect(sourceNatChanges(before, before)).toEqual({});
    expect(sourceNatChanges(before, { ...before, source_net: '', enabled: false })).toEqual({ source_net: 'any', enabled: false });
  });

  it('a route edit carries network and gateway, and nothing when nothing changed', () => {
    const before = staticRouteFormFromRow(pfRoute);
    expect(before).toEqual({ network: '10.30.0.0/16', gateway: 'WAN_DHCP', description: 'Branch', enabled: false });
    expect(staticRouteChanges(before, before)).toBeNull();
    expect(staticRouteChanges(before, { ...before, enabled: true })).toEqual({ network: '10.30.0.0/16', gateway: 'WAN_DHCP', enabled: true });
  });
});

describe('edit dialogs', () => {
  it('changes an OPNsense source NAT rule by its uuid', async () => {
    renderWithProviders(<SourceNATFormDialog open onOpenChange={close} gatewayId={GW} item={opnSnat} />);
    expect(screen.getByText('Edit source NAT rule')).toBeInTheDocument();
    const update = screen.getByRole('button', { name: 'Update' });
    expect(update).toBeDisabled();
    fireEvent.change(screen.getByRole('textbox', { name: 'NAT target (IP)' }), { target: { value: '203.0.113.11' } });
    fireEvent.click(update);
    await waitFor(() => expect(api.updateSourceNATRule).toHaveBeenCalledTimes(1));
    expect(api.updateSourceNATRule).toHaveBeenCalledWith(GW, opnSnat.uuid, { target: '203.0.113.11', opened: opnSnat }, false);
    expect(vi.mocked(api.updateSourceNATRule).mock.calls[0][2].opened).toBe(opnSnat);
    expect(api.createSourceNATRule).not.toHaveBeenCalled();
  });

  it('asks when nothing could put the source NAT change back, and sends it again after a yes', async () => {
    vi.mocked(api.updateSourceNATRule).mockRejectedValueOnce(new AxiosError('x', 'ERR_BAD_REQUEST', undefined, {}, {
      status: 409, statusText: 'Conflict', headers: {}, config: {} as InternalAxiosRequestConfig,
      data: { error: { code: 409, type: 'confirmation_required', message: 'Nothing could put this change back.' } },
    }));
    renderWithProviders(<SourceNATFormDialog open onOpenChange={close} gatewayId={GW} item={opnSnat} />);
    fireEvent.change(screen.getByRole('textbox', { name: 'NAT target (IP)' }), { target: { value: '203.0.113.11' } });
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(await screen.findByRole('alertdialog')).toHaveTextContent('Nothing could put this change back.');
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    await waitFor(() => expect(api.updateSourceNATRule).toHaveBeenCalledTimes(2));
    expect(vi.mocked(api.updateSourceNATRule).mock.calls.map((call) => call[3])).toEqual([false, true]);
  });

  it('turns off an OPNsense static route', async () => {
    renderWithProviders(<StaticRouteFormDialog open onOpenChange={close} gatewayId={GW} item={opnRoute} />);
    expect(screen.getByRole('textbox', { name: 'Gateway' })).toHaveValue('WG_DC_TUNNEL');
    fireEvent.click(screen.getByRole('switch'));
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(api.updateStaticRoute).toHaveBeenCalledTimes(1));
    expect(api.updateStaticRoute).toHaveBeenCalledWith(GW, opnRoute.uuid, { network: '10.20.0.0/16', gateway: 'WG_DC_TUNNEL', enabled: false }, false);
  });

  it('still creates a route when opened without a row', async () => {
    renderWithProviders(<StaticRouteFormDialog open onOpenChange={close} gatewayId={GW} />);
    fireEvent.change(screen.getByRole('textbox', { name: 'Destination network' }), { target: { value: '10.40.0.0/16' } });
    fireEvent.change(screen.getByRole('textbox', { name: 'Gateway' }), { target: { value: '192.0.2.1' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(api.createStaticRoute).toHaveBeenCalledTimes(1));
    expect(api.createStaticRoute).toHaveBeenCalledWith(GW, { network: '10.40.0.0/16', gateway: '192.0.2.1', description: '', enabled: true }, false);
  });
});

// D5 (stale edits): every rule, port forward and source NAT save sends the row exactly as the list returned it as
// `opened`, so the gateway writes only while it still holds that row (409 otherwise). The OpenWrt source NAT editor
// sent only the changed fields, and an OpenWrt row's uci_options must arrive untouched.
describe('D5: the edit sends the row it opened', () => {
  const owSnat = {
    id: 'cfg0a1b2c', name: 'lan-out', interface: 'wan', source_net: '10.0.0.0/24', destination_net: 'any',
    target: '198.51.100.2', description: 'Office outbound', enabled: true,
    uci_options: { name: 'lan-out', src: 'lan', dest: 'wan', target: 'SNAT', snat_ip: '198.51.100.2', family: 'ipv4' },
  };

  it('sends an OpenWrt source NAT row untouched, uci_options included', async () => {
    const opened = structuredClone(owSnat);
    renderWithProviders(<SourceNATFormDialog open onOpenChange={close} gatewayId={GW} item={owSnat} />);
    fireEvent.change(screen.getByRole('textbox', { name: 'NAT target (IP)' }), { target: { value: '198.51.100.3' } });
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(api.updateSourceNATRule).toHaveBeenCalledTimes(1));
    const body = api.updateSourceNATRule.mock.calls[0][2];
    expect(body.target).toBe('198.51.100.3');
    expect(body.opened).toEqual(opened);
    expect(body).not.toHaveProperty('uci_options');
  });

  it('sends a port forward row untouched', async () => {
    const pf = { uuid: '7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d', interface: 'wan', protocol: 'tcp', destination_port: '443',
      target_ip: '10.0.0.20', target_port: '443', description: 'Web', enabled: '1' };
    renderWithProviders(<PortForwardFormDialog open onOpenChange={close} gatewayId={GW} item={pf} />);
    fireEvent.change(screen.getByRole('textbox', { name: /Description/ }), { target: { value: 'Web server' } });
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(api.updatePortForward).toHaveBeenCalledTimes(1));
    expect(api.updatePortForward.mock.calls[0][2].opened).toBe(pf);
  });
});
