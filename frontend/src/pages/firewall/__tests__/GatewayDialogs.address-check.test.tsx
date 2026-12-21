// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Gateway write dialogs say when an address, port or MAC is plainly malformed and send nothing until it is fixed.
 * The request schemas take any text, so `10.0.0.0/33` or `192.168.1` used to reach the firewall. Alias and gateway
 * names still pass (`WAN_DHCP`): only text that is plainly an address and malformed is refused.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import { DHCPStaticMappingFormDialog, StaticRouteFormDialog } from '../GatewayResourceDialogs';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({ createStaticRoute: vi.fn(), createDHCPStaticMapping: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});

const GW = '12345678-1234-4123-8123-123456789abc';
beforeEach(() => {
  api.createStaticRoute.mockReset().mockResolvedValue({ data: { success: true } });
  api.createDHCPStaticMapping.mockReset().mockResolvedValue({ data: { success: true } });
});

describe('gateway dialogs check addresses before sending', () => {
  it('a static route to 10.0.0.0/33 says so and cannot be created; a gateway name passes', () => {
    renderWithProviders(<StaticRouteFormDialog open onOpenChange={vi.fn()} gatewayId={GW} />);
    const network = screen.getByRole('textbox', { name: 'Destination network' });
    fireEvent.change(network, { target: { value: '10.0.0.0/33' } });
    fireEvent.change(screen.getByRole('textbox', { name: 'Gateway' }), { target: { value: 'WAN_DHCP' } });
    expect(network.getAttribute('aria-invalid')).toBe('true');
    expect(screen.getByText('Not a valid IP address or network.')).toBeInTheDocument();
    expect((screen.getByRole('button', { name: 'Create' }) as HTMLButtonElement).disabled).toBe(true);

    fireEvent.change(network, { target: { value: '10.0.0.0/8' } });
    expect(network.getAttribute('aria-invalid')).toBeNull();
    expect((screen.getByRole('button', { name: 'Create' }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('a DHCP mapping with a short MAC says so', () => {
    renderWithProviders(<DHCPStaticMappingFormDialog open onOpenChange={vi.fn()} gatewayId={GW} />);
    fireEvent.change(screen.getByRole('textbox', { name: 'MAC address' }), { target: { value: '02:00:00:aa:bb' } });
    expect(screen.getByText('Use a MAC address such as 02:00:00:aa:bb:cc.')).toBeInTheDocument();
  });
});

describe('gateway dialogs mark the fields Create waits for', () => {
  it('a static route marks its network and gateway required, and nothing else', () => {
    renderWithProviders(<StaticRouteFormDialog open onOpenChange={vi.fn()} gatewayId={GW} />);
    expect(screen.getByRole('textbox', { name: 'Destination network' })).toBeRequired();
    expect(screen.getByRole('textbox', { name: 'Gateway' })).toBeRequired();
    expect(screen.getByRole('textbox', { name: /description/i })).not.toBeRequired();
    // The asterisk is for the eye; the field's own `required` is what a screen reader announces.
    const marks = document.querySelectorAll('[role="dialog"] span[aria-hidden="true"].text-destructive');
    expect(marks).toHaveLength(2);
  });
});
