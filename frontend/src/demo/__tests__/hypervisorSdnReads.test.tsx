// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The demo had no answer for the SDN inspections, so the Hypervisor SDN tab of demo.freesdn.org was only an error. */
import { cleanup, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { SdnTab } from '@/pages/hypervisor/components/SdnTab';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import { demoAxiosAdapter } from '../mockApi';

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { cleanup(); api.defaults.adapter = oldAdapter; });

it('the SDN tab shows zones and VNets, their references, guest interfaces and a dry run', async () => {
  const user = userEvent.setup();
  renderWithProviders(<SdnTab controllerId="77777777-7777-4777-8777-777777777777" />, { queryClient: makeTestQueryClient() });
  expect((await screen.findAllByText(/dczone/)).length).toBeGreaterThan(0);
  await user.click(screen.getByRole('button', { name: 'Inspect dependencies' }));
  await user.selectOptions(await screen.findByLabelText('Dependency family'), 'vnets');
  expect(screen.getByText('vprod · zone → zones/dczone')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Inspect guest and host attachments' }));
  expect(await screen.findByText('net0 → vmbr0')).toBeInTheDocument();
  await user.type(screen.getByPlaceholderText('pve1'), 'pve-node-01');
  await user.click(screen.getByRole('button', { name: 'Read dry-run' }));
  expect(await screen.findByText(/^pve-node-01: /)).toBeInTheDocument();
  expect(screen.queryByText(/Try again/)).toBeNull();
}, 20_000);
