// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A cluster picked on this page stayed picked after a switch to a site without it: the page went on showing, and
 * acting on, the other site's cluster, and with one cluster left there was no picker to change it.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useSiteStore } from '@/stores/siteStore';
import { guest, guests, installHypervisorFixture, node } from './hypervisorPageFixture';

vi.setConfig({ testTimeout: 20_000 });

const { state, mount, sent } = installHypervisorFixture();
const oldSite = useSiteStore.getState().selectedSiteId;

beforeEach(() => {
  useSiteStore.setState({ selectedSiteId: null });
  state.controllers = [
    { id: 'c1', name: 'North cluster', controller_type: 'proxmox', site_id: 'north' },
    { id: 'c2', name: 'South cluster', controller_type: 'proxmox', site_id: 'south' },
  ];
  state.answers['GET /hypervisor/controllers/c1/nodes'] = [node('north1')];
  state.answers['GET /hypervisor/controllers/c2/nodes'] = [node('south1')];
  state.answers['GET /hypervisor/controllers/c1/vms'] = guests([guest(101, { name: 'north-guest', node: 'north1' })]);
  state.answers['GET /hypervisor/controllers/c2/vms'] = guests([guest(201, { name: 'south-guest', node: 'south1' })]);
});
afterEach(() => { useSiteStore.setState({ selectedSiteId: oldSite }); });

it('after a switch to a site without the picked cluster the page shows a cluster of that site', async () => {
  const user = userEvent.setup();
  mount('vms');
  await user.click(await screen.findByRole('combobox', { name: 'Select cluster' }));
  await user.click(await screen.findByRole('option', { name: 'South cluster' }));
  expect(await screen.findByText('south-guest')).toBeInTheDocument();

  state.controllers = [state.controllers[0]!];
  act(() => useSiteStore.setState({ selectedSiteId: 'north' }));
  expect(await screen.findByText('north-guest')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByText('south-guest')).not.toBeInTheDocument());
  const before = sent('get', /\/controllers\/c2\//).length;
  await user.click(screen.getByRole('button', { name: 'Refresh' }));
  expect(sent('get', /\/controllers\/c2\//)).toHaveLength(before);
});

it('a list of clusters that could not be read says why', async () => {
  const answer = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (!/\/controllers\/$/.test(String(config.url))) return answer(config);
    throw Object.assign(new Error('failed'), { isAxiosError: true, config, response: { status: 503, data: { detail: 'The database is away' } } });
  };
  mount();
  expect(await screen.findByText('The database is away')).toBeInTheDocument();
});
