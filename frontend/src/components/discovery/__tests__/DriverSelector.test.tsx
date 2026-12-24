// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The driver picker named what a driver can do by its code ("vlan_management") and dropped all but the first two. */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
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
