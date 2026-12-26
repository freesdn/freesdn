// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The VLAN matrix reports what the switch accepted, port by port.
 *
 * The answer is 200 with `success: true` as soon as one port was accepted (and 200 with every port refused in
 * read-only mode); the page read neither, said "VLAN assignments updated" and dropped the edits. Taking a VLAN
 * off a port was reported as done too, while the server sends nothing for an empty setting.
 */
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import SwitchesPage from '../SwitchesPage';
import { apiPort, fakeSwitchApi, refused, type Routes } from './fakeSwitchApi';

// A whole page with dialogs: a busy machine needs more than the usual 5 s.
vi.setConfig({ testTimeout: 20_000 });
const oldAdapter = api.defaults.adapter;
afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

const VLANS = [5, 10].map((v) => ({ id: `v${v}`, vlan_id: v, name: `Net ${v}`, untagged_ports: 1, tagged_ports: 0 }));
const ASSIGN = 'PUT /switches/sw-1/vlans/port-assignments';
const access = { vlan_config: { mode: 'access', native_vlan: 5, tagged_vlans: [] } };

async function openMatrix(routes: Routes = {}) {
  const writes = fakeSwitchApi({
    '/switches/sw-1/vlans': { data: VLANS },
    '/switches/sw-1/ports': { data: [apiPort(1, access), apiPort(2, access)] },
    ...routes,
  });
  const user = userEvent.setup();
  renderWithProviders(<SwitchesPage />, { initialPath: '/switches/sw-1/vlans', routePath: '/switches/:deviceId/:tab' });
  await user.click((await screen.findAllByRole('button', { name: 'View ports' }))[0]);
  const cell = (port: number, vlan: number) =>
    within(within(screen.getByRole('table')).getAllByRole('row')[port]).getAllByRole('button')[VLANS.findIndex((v) => v.vlan_id === vlan)];
  return { writes, user, cell, apply: () => user.click(screen.getByRole('button', { name: 'Apply changes' })) };
}

describe('VLAN matrix', { timeout: 20_000 }, () => {
  it('names the ports that were refused and keeps their edits', async () => {
    const { user, cell, apply } = await openMatrix({
      [ASSIGN]: { data: {
        success: true, total_ports: 2, succeeded: 1, failed: 1,
        results: [{ port: 1, success: true }, { port: 2, success: false, error: 'Port is a LAG member' }],
      } },
    });
    await user.click(cell(1, 10));
    await user.click(cell(2, 10));
    await apply();
    expect(await screen.findByText(/Port 2: Port is a LAG member/)).toBeInTheDocument();
    expect(screen.queryByText('VLAN assignments updated')).toBeNull();
    expect(screen.getByText('1 change')).toBeInTheDocument();
    expect(cell(2, 10)).toHaveTextContent('U');
  });

  it('keeps every edit when the whole request fails', async () => {
    const { user, cell, apply } = await openMatrix({ [ASSIGN]: refused(502, 'Controller error') });
    await user.click(cell(1, 10));
    await apply();
    expect(await screen.findByText('Controller error')).toBeInTheDocument();
    expect(screen.getByText('1 change')).toBeInTheDocument();
  });

  it('says the assignments were updated only when every port was accepted', async () => {
    const { writes, user, cell, apply } = await openMatrix({
      [ASSIGN]: { data: { success: true, total_ports: 1, succeeded: 1, failed: 0, results: [{ port: 1, success: true }] } },
    });
    await user.click(cell(1, 10));
    await apply();
    expect(await screen.findByText('VLAN assignments updated')).toBeInTheDocument();
    expect(writes.map((w) => w.body)).toEqual([{ assignments: [{ port_index: 1, native_vlan: 10, changed_fields: ['native_vlan'] }] }]);
    await waitFor(() => expect(screen.queryByText('1 change')).toBeNull());
  });

  it('does not send a port whose VLAN would only be taken off, and says why', async () => {
    const tagged = { vlan_config: { mode: 'trunk', native_vlan: 5, tagged_vlans: [10] } };
    const { writes, user, cell } = await openMatrix({ '/switches/sw-1/ports': { data: [apiPort(1, tagged), apiPort(2, access)] } });
    await user.click(cell(1, 10));
    expect(cell(1, 10)).toHaveTextContent('-');
    expect(await screen.findByText(/Port 1: FreeSDN cannot take the last tagged VLAN or the untagged VLAN off a port yet/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Apply changes' })).toBeDisabled();
    expect(writes).toEqual([]);
  });

  const newer = (over: Record<string, unknown>) => ({
    uncertain: false, vlan_config: { mode: 'trunk', native_vlan: 5, tagged_vlans: [10], tagged_mode: 'list', ...over },
  });

  it('takes the last tagged VLAN off a port when the server can', async () => {
    const { writes, user, cell, apply } = await openMatrix({
      '/switches/sw-1/ports': { data: [apiPort(1, newer({})), apiPort(2, newer({}))] },
      [ASSIGN]: { data: { success: true, results: [{ port: 1, success: true }] } },
    });
    await user.click(cell(1, 10));
    // Taking the untagged VLAN away still leaves nothing to write.
    await user.click(cell(2, 5));
    await user.click(cell(2, 5));
    expect(await screen.findByText(/Port 2: a port keeps its untagged VLAN/)).toBeInTheDocument();
    await apply();
    await waitFor(() => expect(writes.map((w) => w.body)).toEqual([
      { assignments: [{ port_index: 1, tagged_vlans: [], changed_fields: ['tagged_vlans'] }] },
    ]));
  });

  it('changes only the untagged VLAN of a port whose tagged list is not all it has', async () => {
    const { writes, user, cell, apply } = await openMatrix({
      '/switches/sw-1/ports': { data: [
        apiPort(1, newer({ tagged_vlans: [], tagged_mode: 'all' })), apiPort(2, newer({ tagged_mode: null })),
      ] },
      [ASSIGN]: { data: { success: true, results: [] } },
    });
    expect(screen.getByText(/Port 1: all VLANs are tagged/)).toBeInTheDocument();
    expect(screen.getByText(/Port 2: FreeSDN does not know all tagged VLANs/)).toBeInTheDocument();
    expect(cell(1, 10)).toHaveTextContent('T');
    await user.click(cell(1, 10));
    expect(cell(1, 10)).toHaveTextContent('U');
    await user.click(cell(1, 10));
    expect(cell(1, 10)).toHaveTextContent('T');
    await user.click(cell(1, 10));
    await user.click(cell(2, 10));
    await apply();
    await waitFor(() => expect(writes.map((w) => w.body)).toEqual([{ assignments: [
      { port_index: 1, native_vlan: 10, changed_fields: ['native_vlan'] },
      { port_index: 2, native_vlan: 10, changed_fields: ['native_vlan'] },
    ] }]));
  });

  it('names each cell after its port, its VLAN and what it holds', async () => {
    const { cell } = await openMatrix();
    expect(cell(1, 10)).toHaveAccessibleName('Port 1, VLAN 10: Excluded');
    expect(cell(1, 5)).toHaveAccessibleName('Port 1, VLAN 5: Untagged (native)');
  });

  it('names the view the button opens', async () => {
    await openMatrix();
    expect(screen.getByRole('button', { name: 'List view' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Matrix view' })).toBeNull();
  });
});
