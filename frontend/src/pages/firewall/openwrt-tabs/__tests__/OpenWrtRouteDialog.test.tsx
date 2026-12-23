// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The OpenWrt routes sub-tab adds a route now that the request names its interface (135ff2334). The shared route
 * dialog asks for one only when the page gives it the router's logical networks: a new route starts on lan, as the
 * router would put it, and an edit sends the interface only when it changed. Other gateways never send one.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { StaticRouteFormDialog } from '../../GatewayResourceDialogs';
import { staticRouteChanges, staticRouteFormFromRow } from '../../gateway-tabs/gatewayRowForms';

const api = vi.hoisted(() => ({ createStaticRoute: vi.fn(), updateStaticRoute: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});

const GW = 'e0000009-0000-4000-8000-000000000001';
const route = { id: 'cfg3', uci_name: 'cfg3', interface: 'wan', target: '198.51.100.128', netmask: '255.255.255.192', gateway: '198.51.100.33', description: 'Partner range', enabled: true };
beforeEach(() => Object.values(api).forEach((fn) => fn.mockReset().mockResolvedValue({ data: {} })));

describe('OpenWrt route dialog', () => {
  it('creates a route on lan unless another network is picked', async () => {
    renderWithProviders(<StaticRouteFormDialog open onOpenChange={vi.fn()} gatewayId={GW} interfaces={['wan', 'lan', 'guest']} />);
    expect(screen.getByRole('combobox', { name: 'Interface' })).toHaveTextContent('lan');
    fireEvent.change(screen.getByRole('textbox', { name: 'Destination network' }), { target: { value: '10.40.0.0/16' } });
    fireEvent.change(screen.getByRole('textbox', { name: 'Gateway' }), { target: { value: '10.10.0.254' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(api.createStaticRoute).toHaveBeenCalledTimes(1));
    expect(api.createStaticRoute).toHaveBeenCalledWith(GW, { network: '10.40.0.0/16', gateway: '10.10.0.254', description: '', enabled: true, interface: 'lan' }, false);
  });

  it("opens an edit on the route's own interface", () => {
    renderWithProviders(<StaticRouteFormDialog open onOpenChange={vi.fn()} gatewayId={GW} item={route} interfaces={['lan', 'wan']} />);
    expect(screen.getByRole('combobox', { name: 'Interface' })).toHaveTextContent('wan');
  });

  it('sends the interface only when it changed', () => {
    const before = staticRouteFormFromRow(route);
    expect(before.interface).toBe('wan');
    expect(staticRouteChanges(before, before)).toBeNull();
    expect(staticRouteChanges(before, { ...before, interface: 'guest' })).toEqual({ network: '198.51.100.128/26', gateway: '198.51.100.33', interface: 'guest' });
  });

  // 4ca6cc6ca: fw4 can refuse a change the router has already saved; the lists are read again either way.
  it('reads the route lists again when a write is refused, and keeps the dialog open', async () => {
    api.createStaticRoute.mockRejectedValue(new Error('fw4 refused to load'));
    const onOpenChange = vi.fn();
    const { queryClient } = renderWithProviders(<StaticRouteFormDialog open onOpenChange={onOpenChange} gatewayId={GW} interfaces={['lan']} />);
    const invalidate = vi.spyOn(queryClient, 'invalidateQueries');
    fireEvent.change(screen.getByRole('textbox', { name: 'Destination network' }), { target: { value: '10.40.0.0/16' } });
    fireEvent.change(screen.getByRole('textbox', { name: 'Gateway' }), { target: { value: '10.10.0.254' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(invalidate).toHaveBeenCalledWith({ queryKey: ['gateways', GW, 'static-routes'] }));
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ['gateways', GW, 'routing-table'] });
    expect(onOpenChange).not.toHaveBeenCalledWith(false);
  });

  it('asks for no interface on other gateways', () => {
    renderWithProviders(<StaticRouteFormDialog open onOpenChange={vi.fn()} gatewayId={GW} />);
    expect(screen.queryByRole('combobox', { name: 'Interface' })).not.toBeInTheDocument();
  });
});
