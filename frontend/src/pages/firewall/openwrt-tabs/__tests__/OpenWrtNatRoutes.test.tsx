// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * OpenWrt source NAT and static routes on the OpenWrt page, read the way fw4 and netifd keep them (ea37f0235): the
 * NAT list's SNAT redirects with their source, and routes whose network is a CIDR target or a target with a netmask.
 * The shared edit dialogs open with the row's values; a new route names its interface (OpenWrtRouteDialog.test).
 */
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, within } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { SourceNATFormDialog } from '../../GatewayResourceDialogs';
import { OpenWrtSourceNat, OpenWrtStaticRoutes } from '../OpenWrtNatRoutes';
import { maskPrefix, openWrtRouteNetwork, sourceNatFormFromRow, staticRouteFormFromRow } from '../../gateway-tabs/gatewayRowForms';

const dnat = { id: 'cfg1', uci_name: 'cfg1', name: 'Signage HTTPS', target: 'DNAT', dest: 'lan', src_dport: '8443', dest_ip: '10.10.0.41', dest_port: '443', proto: 'tcp', enabled: true };
const snat = { id: 'cfg2', uci_name: 'cfg2', name: 'Camera uplink', target: 'SNAT', dest: 'wan', src_ip: '10.10.60.20', src_port: '40000-40100', dest_ip: '203.0.113.10', dest_port: '', src_dip: '198.51.100.36', proto: '', enabled: false };
const cells = (text: string) => within(screen.getByText(text).closest('tr')!).getAllByRole('cell').map((c) => c.textContent);

describe('OpenWrt row forms', () => {
  it("reads an SNAT redirect's zone, match and rewrite address, never its type as the target", () => {
    expect(sourceNatFormFromRow(snat)).toEqual({
      interface: 'wan', source_net: '10.10.60.20', destination_net: '203.0.113.10', target: '198.51.100.36', description: 'Camera uplink', enabled: false,
    });
    expect(sourceNatFormFromRow({ ...snat, src_dip: '' }).target).toBe('');
  });

  it("gives a route its network from a CIDR target or a target with its netmask", () => {
    expect(maskPrefix('255.255.255.192')).toBe(26);
    expect(maskPrefix('255.255.255.255')).toBe(32);
    expect(maskPrefix('255.0.255.0')).toBeNull();
    expect(openWrtRouteNetwork({ target: '10.40.0.0/16', netmask: '' })).toBe('10.40.0.0/16');
    expect(openWrtRouteNetwork({ target: '198.51.100.128', netmask: '255.255.255.192' })).toBe('198.51.100.128/26');
    expect(openWrtRouteNetwork({ target: '10.10.0.9' })).toBe('10.10.0.9/32');
    expect(staticRouteFormFromRow({ target: '198.51.100.128', netmask: '255.255.255.192', gateway: '198.51.100.33', description: 'Partner', enabled: false }))
      .toEqual({ network: '198.51.100.128/26', gateway: '198.51.100.33', description: 'Partner', enabled: false });
  });
});

/**
 * fw4 leaves out a source NAT rule without the address to rewrite to, so the server refuses one ("source NAT on
 * OpenWrt needs the translated address"). The dialog called the field optional ("interface address") and offered Create.
 */
describe('the source NAT dialog of an OpenWrt', () => {
  const dialog = (vendor?: 'openwrt', item?: typeof snat) => renderWithProviders(<SourceNATFormDialog open onOpenChange={vi.fn()} gatewayId="gw-1" vendor={vendor} item={item} />);
  const target = () => screen.getByLabelText('NAT target (IP)');

  it('asks for the address to rewrite to', () => {
    dialog('openwrt');
    const create = screen.getByRole('button', { name: 'Create' });
    expect(target()).toBeRequired();
    expect(target()).not.toHaveAttribute('placeholder', 'interface address');
    expect(create).toBeDisabled();
    fireEvent.change(target(), { target: { value: '198.51.100.36' } });
    expect(create).toBeEnabled();
  });

  it('does not offer to save an edit that takes it away', () => {
    dialog('openwrt', snat);
    fireEvent.change(target(), { target: { value: '' } });
    expect(screen.getByRole('button', { name: 'Update' })).toBeDisabled();
  });

  it('stays optional on a gateway that uses the address of its interface', () => {
    dialog();
    expect(target()).toHaveAttribute('placeholder', 'interface address');
    expect(screen.getByRole('button', { name: 'Create' })).toBeEnabled();
  });
});

describe('OpenWrt source NAT and routes', () => {
  it('lists only the SNAT redirects, with their source port and fw4 protocol default', () => {
    renderWithProviders(<OpenWrtSourceNat rules={[dnat, snat]} loading={false} onAdd={vi.fn()} onEdit={vi.fn()} onDelete={vi.fn()} />);
    expect(screen.queryByText('Signage HTTPS')).not.toBeInTheDocument();
    expect(cells('Camera uplink').slice(0, 6)).toEqual(['Camera uplink', 'wan', '10.10.60.20:40000-40100', '203.0.113.10', 'tcp udp', '198.51.100.36']);
    expect(screen.getByRole('button', { name: 'New source NAT' })).toBeInTheDocument();
  });

  it('lists routes with their network and offers add, edit and delete', () => {
    const onEdit = vi.fn();
    const onAdd = vi.fn();
    renderWithProviders(
      <OpenWrtStaticRoutes
        routes={[{ id: 'cfg3', uci_name: 'cfg3', interface: 'wan', target: '198.51.100.128', netmask: '255.255.255.192', gateway: '198.51.100.33', metric: 10, description: 'Partner range', enabled: true }]}
        loading={false}
        onAdd={onAdd}
        onEdit={onEdit}
        onDelete={vi.fn()}
      />,
    );
    expect(cells('Partner range').slice(0, 4)).toEqual(['198.51.100.128/26', '198.51.100.33', 'wan', '10']);
    screen.getByRole('button', { name: 'Edit: Partner range' }).click();
    expect(onEdit).toHaveBeenCalledTimes(1);
    screen.getByRole('button', { name: 'New route' }).click();
    expect(onAdd).toHaveBeenCalledTimes(1);
  });
});
