// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Switching clusters kept the node and store picked for the old one: the PBS and Backup age tabs (whose picks go into
 * a prune) and the storage, tasks and monitoring node pickers went on asking the new cluster for a node it does not
 * have, and with a single node there the picker is hidden, so nothing on the page could change it.
 */
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { installHypervisorFixture, node } from './hypervisorPageFixture';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const { state, mount, sent } = installHypervisorFixture();
const store = (name: string, storage_type = 'dir') => ({ node: '', storage: name, storage_type, content: 'backup,iso', active: true, shared: false, used: 1, total: 4, used_percent: 25 });

beforeEach(() => {
  state.controllers = [
    { id: 'c1', name: 'Old cluster', controller_type: 'proxmox' },
    { id: 'c2', name: 'New cluster', controller_type: 'proxmox' },
  ];
  state.answers['GET /hypervisor/controllers/c1/nodes'] = [node('old1'), node('old2')];
  state.answers['GET /hypervisor/controllers/c2/nodes'] = [node('new1')];
  for (const n of ['old1', 'old2']) state.answers[`GET /hypervisor/controllers/c1/nodes/${n}/storage`] = [store('oldpbs', 'pbs')];
  state.answers['GET /hypervisor/controllers/c2/nodes/new1/storage'] = [store('newpbs', 'pbs')];
});
const pick = async (user: ReturnType<typeof userEvent.setup>, name: string, option: string) => {
  await user.click(await screen.findByRole('combobox', { name }));
  await user.click(await screen.findByRole('option', { name: option }));
};
const asked = () => sent('get', /\/controllers\/c2\/nodes\/old/).map((c) => c.url);

it('the PBS tab starts over on the other cluster', async () => {
  const user = userEvent.setup();
  mount('pbs');
  await pick(user, 'Node:', 'old2');
  await pick(user, 'Select cluster', 'New cluster');
  await waitFor(() => expect(sent('get', /\/controllers\/c2\/nodes\/new1\/storage$/).length).toBeGreaterThan(0));
  expect(await screen.findByRole('combobox', { name: 'Node:' })).toHaveTextContent('new1');
  expect(asked()).toEqual([]);
});

it('the storage tab reads a node of the cluster shown', async () => {
  const user = userEvent.setup();
  mount('storage');
  await pick(user, 'Node:', 'old2');
  await pick(user, 'Select cluster', 'New cluster');
  expect(await screen.findByText('newpbs')).toBeInTheDocument();
  expect(asked()).toEqual([]);
});
