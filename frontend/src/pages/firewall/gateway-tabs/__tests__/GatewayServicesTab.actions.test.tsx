// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * OpenWrt lists every service of the router and names, per service, what FreeSDN does with it (`actions`). The buttons
 * of the others could only fail. A vendor that sends no `actions` keeps all its buttons.
 */
import { render, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { GatewayServicesTab, type GatewayServicesTabProps } from '../GatewayServicesTab';

vi.mock('../useGatewayNotSupported', () => ({
  useGatewayNotSupported: () => () => undefined,
  useGatewayReadNotice: () => () => undefined,
  useGatewayTableEmpty: () => () => null,
}));

const show = (services: unknown[]) => render(
  <GatewayServicesTab
    {...({ vendorLabel: 'OpenWrt', services, servicesLoading: false, onServiceAction: vi.fn(), serviceActionPending: false } as unknown as GatewayServicesTabProps)}
  />,
);
const buttons = (service: string) => screen.queryAllByRole('button', { name: new RegExp(`\\b${service}$`) }).map((b) => b.textContent?.trim());

it('offers what the row names, and says so where it is nothing', () => {
  show([
    { name: 'dnsmasq', status: 'running', running: true, actions: ['start', 'restart', 'stop'] },
    { name: 'uhttpd', status: 'running', running: true, actions: ['start', 'restart'] },
    { name: 'sqm', status: 'stopped', running: false, actions: ['start', 'restart', 'stop'] },
    { name: 'gpio_switch', status: 'stopped', running: false, actions: [] },
  ]);
  expect(buttons('dnsmasq')).toEqual(['Stop', 'Restart']);
  expect(buttons('uhttpd')).toEqual(['Restart']);
  expect(buttons('sqm')).toEqual(['Start', 'Restart']);
  expect(buttons('gpio_switch')).toEqual([]);
  expect(screen.getAllByText('Not controlled from FreeSDN')).toHaveLength(1);
});

it('keeps the buttons of a vendor that names none', () => {
  show([{ name: 'unbound', status: 'running', running: true }]);
  expect(buttons('unbound')).toEqual(['Stop', 'Restart']);
  expect(screen.queryByText('Not controlled from FreeSDN')).not.toBeInTheDocument();
});
