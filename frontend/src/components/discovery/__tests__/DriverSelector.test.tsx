// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The driver picker named what a driver can do by its code ("vlan_management") and dropped all but the first two. */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@/lib/i18n';
import { renderWithProviders } from '@/test-utils';
import DriverSelector from '../DriverSelector';

const driver = {
  id: 'd1', name: 'Test driver', vendor: 'omada', version: '1.0',
  device_types: ['switch', 'access_point', 'router', 'firewall'], capabilities: ['vlan_management', 'port_control', 'firewall_rules'],
};

it('names the capabilities and says how many more there are', async () => {
  renderWithProviders(<DriverSelector drivers={[driver] as never} onSelect={vi.fn()} />);
  expect(await screen.findByText('Test driver')).toBeInTheDocument();
  expect(screen.queryByText('vlan_management')).not.toBeInTheDocument();
  expect(screen.getAllByText('+1')).toHaveLength(2);
});

it('finds a driver by the device type it shows', async () => {
  const user = userEvent.setup();
  const other = { ...driver, id: 'd2', name: 'Phone driver', vendor: 'grandstream', device_types: ['voip_phone'], capabilities: [] };
  renderWithProviders(<DriverSelector drivers={[driver, other] as never} onSelect={vi.fn()} />);
  // The search compared the server's codes only: "access point" found nothing.
  await user.type(await screen.findByRole('textbox'), 'access point ');
  expect(await screen.findByText('Test driver')).toBeInTheDocument();
  expect(screen.queryByText('Phone driver')).not.toBeInTheDocument();
});

it('says which driver is chosen', async () => {
  renderWithProviders(<DriverSelector drivers={[driver, { ...driver, id: 'd2', name: 'Other driver' }] as never} selectedDriverId="d1" onSelect={vi.fn()} />);
  expect(await screen.findByRole('button', { name: /Test driver/, pressed: true })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: /Other driver/, pressed: false })).toBeInTheDocument();
});
