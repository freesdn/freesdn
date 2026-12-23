// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A host without a suggested driver, such as every peer of a VPN, could not be adopted: its button stayed disabled. */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils';
import DiscoveredDeviceCard from '../DiscoveredDeviceCard';

const host = { ip: '100.64.0.7', hostname: 'store-pc' };

it('adopts a host that no driver matched, and shows no button that does nothing', async () => {
  const user = userEvent.setup();
  const onAdopt = vi.fn();
  renderWithProviders(<DiscoveredDeviceCard device={host} onAdopt={onAdopt} />);
  await user.click(screen.getByRole('button', { name: 'Adopt device' }));
  expect(onAdopt).toHaveBeenCalledWith(host);
  expect(screen.queryByRole('button', { name: 'Details' })).not.toBeInTheDocument();
});

it('opens the details where the page has them', async () => {
  const user = userEvent.setup();
  const onViewDetails = vi.fn();
  renderWithProviders(<DiscoveredDeviceCard device={host} onViewDetails={onViewDetails} />);
  await user.click(screen.getByRole('button', { name: 'Details' }));
  expect(onViewDetails).toHaveBeenCalledWith(host);
});
