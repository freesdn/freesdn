// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The scan wizard offers what the server can do. "Port scan" and "Auto-Adopt" were never sent, yet the review listed
 * them as chosen, and a controller scan showed options that are never sent for it either.
 */
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { useSiteStore } from '@/stores/siteStore';
import ScanWizard from '../ScanWizard';

const site = { id: 's-1', name: 'North', subnets: [{ cidr: '10.0.0.0/24' }] };
const controller = { id: 'c-1', name: 'Core Omada', controller_type: 'omada', host: '10.0.0.2', site_id: 's-1' };

function open() {
  useSiteStore.setState({ selectedSiteId: 's-1' });
  const onStartScan = vi.fn();
  const onStartControllerScan = vi.fn();
  renderWithProviders(
    <ScanWizard sites={[site]} controllers={[controller]} onStartScan={onStartScan} onStartControllerScan={onStartControllerScan} onCancel={vi.fn()} />,
  );
  return { onStartScan, onStartControllerScan };
}

it('offers only the options it sends', async () => {
  const user = userEvent.setup();
  const { onStartScan } = open();
  await user.click(screen.getByRole('button', { name: 'Next' }));
  await user.click(screen.getByRole('button', { name: 'Next' }));
  expect(screen.getAllByRole('checkbox')).toHaveLength(1);
  expect(screen.queryByText('Auto-Adopt')).not.toBeInTheDocument();
  await user.click(screen.getByRole('checkbox', { name: /Fingerprint devices/ }));
  await user.click(screen.getByRole('button', { name: 'Next' }));
  expect(screen.queryByText('Port scan')).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Start scan' }));
  expect(onStartScan).toHaveBeenCalledWith(expect.objectContaining({
    targets: ['10.0.0.0/24'], options: expect.objectContaining({ probe_services: false }),
  }));
}, 15_000);

it('has no options for a controller scan', async () => {
  const user = userEvent.setup();
  const { onStartControllerScan } = open();
  await user.click(screen.getByRole('button', { name: /Controller/ }));
  await user.click(screen.getByRole('button', { name: 'Next' }));
  await user.click(screen.getByRole('combobox', { name: 'Controller' }));
  await user.click(await screen.findByRole('option', { name: /Core Omada/ }));
  await user.click(screen.getByRole('button', { name: 'Next' }));
  expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
  expect(screen.queryByText(/timeout/i)).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Start scan' }));
  expect(onStartControllerScan).toHaveBeenCalledWith('c-1');
}, 15_000);

it('does not scan the subnets of the site before for a site without any', async () => {
  const user = userEvent.setup();
  useSiteStore.setState({ selectedSiteId: 's-1' });
  renderWithProviders(
    <ScanWizard sites={[site, { id: 's-2', name: 'South' }]} controllers={[]} onStartScan={vi.fn()} onStartControllerScan={vi.fn()} onCancel={vi.fn()} />,
  );
  await user.click(screen.getByRole('button', { name: 'Next' }));
  const targets = screen.getByRole('textbox');
  const choose = async (name: string) => {
    await user.click(screen.getByRole('combobox', { name: 'Site' }));
    await user.click(await screen.findByRole('option', { name }));
  };
  expect(targets).toHaveValue('10.0.0.0/24');
  await choose('South');
  expect(targets).toHaveValue('');
  // What was typed stays.
  await user.type(targets, '10.9.0.0/24');
  await choose('North');
  await user.type(targets, ', 10.8.0.1');
  await choose('South');
  expect(targets).toHaveValue('10.0.0.0/24, 10.8.0.1');
}, 15_000);

it('says which of the two kinds of scan is chosen, and at which step it is', async () => {
  const user = userEvent.setup();
  open();
  // Told by the colour of the border only.
  expect(screen.getByRole('button', { name: /Controller/, pressed: false })).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /Controller/ }));
  expect(screen.getByRole('button', { name: /Controller/, pressed: true })).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Next' }));
  expect(screen.getByRole('status')).toHaveTextContent('Target');
}, 15_000);
