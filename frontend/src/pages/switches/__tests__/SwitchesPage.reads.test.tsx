// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the switch tabs say when a read failed, is not served, or came back empty.
 *
 * One failed read replaced the whole Config or Network tab, and Omada 6.3 answers 501 for QoS and DHCP snooping, so
 * there the tab never showed. Values the switch did not report were shown as the usual defaults (RSTP, 32768), and a
 * failed list of LAGs or profiles as an empty one. An unknown capability counted as "not supported".
 */
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import SwitchesPage from '../SwitchesPage';
import { fakeSwitchApi, refused, SWITCH, type Routes } from './fakeSwitchApi';

const oldAdapter = api.defaults.adapter;
afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

const SW = '/switches/sw-1';
function open(tab: string, routes: Routes = {}) {
  fakeSwitchApi(routes);
  return renderWithProviders(<SwitchesPage />, { initialPath: `${SW}/${tab}`, routePath: '/switches/:deviceId/:tab' });
}

const CONFIG: Routes = {
  [`${SW}/stp`]: { data: { mode: 'rstp', priority: 4096 } },
  [`${SW}/igmp`]: { data: { enabled: true, version: 3 } },
  [`${SW}/qos`]: { data: { enabled: true } },
  [`${SW}/dhcp/snooping`]: { data: { enabled: true } },
  [`${SW}/acl`]: { data: [{ id: 'a1', name: 'Block guests', action: 'deny' }] },
};

describe('switch tabs', { timeout: 20_000 }, () => {
  it('keeps the Config cards that were read, and says which reads the controller does not serve', async () => {
    const unserved = refused(501, 'This controller does not serve this read');
    open('config', { ...CONFIG, [`${SW}/qos`]: unserved, [`${SW}/dhcp/snooping`]: unserved });
    expect(await screen.findByText('4096')).toBeInTheDocument();
    expect(screen.getByText('Block guests')).toBeInTheDocument();
    expect(await screen.findAllByText('This controller does not serve this.')).toHaveLength(2);
    expect(screen.queryByRole('button', { name: /try again|retry/i })).toBeNull();
  });

  it("shows the reason in the card whose read failed", async () => {
    open('config', { ...CONFIG, [`${SW}/igmp`]: refused(502, 'Controller error') });
    expect(await screen.findByText('Controller error')).toBeInTheDocument();
    expect(screen.getAllByRole('alert')).toHaveLength(1);
    expect(screen.getByText('4096')).toBeInTheDocument();
  });

  it('has no port mirroring: no controller offers it, and the server has no route for it', async () => {
    const asked: string[] = [];
    open('config', { ...CONFIG, [`${SW}/mirror`]: () => { asked.push('mirror'); return { data: {} }; } });
    expect(await screen.findByText('Block guests')).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'More actions' }));
    expect(await screen.findByRole('menuitem', { name: 'Configure STP' })).toBeInTheDocument();
    expect(screen.queryByText(/mirror/i)).toBeNull();
    expect(asked).toEqual([]);
  });

  it('shows no value for what the switch did not report', async () => {
    open('config', { ...CONFIG, [`${SW}/stp`]: { data: {} }, [`${SW}/igmp`]: { data: {} } });
    await screen.findByText('Block guests');
    for (const text of ['RSTP', '32768', '125 sec', 'Off']) expect(screen.queryByText(text)).toBeNull();
    expect(screen.getAllByText('-').length).toBeGreaterThanOrEqual(10);
  });

  it('does not claim that there are no ACL rules when the list came back empty', async () => {
    open('config', { ...CONFIG, [`${SW}/acl`]: { data: [] } });
    expect(await screen.findByText(/No ACL rules came back/)).toBeInTheDocument();
    expect(screen.queryByText('No ACL rules configured')).toBeNull();
    expect(screen.queryByText('0 rules configured')).toBeNull();
  });

  it('keeps the Network cards that were read', async () => {
    open('network', {
      [`${SW}/lldp`]: { data: [{ port_index: 1, port_name: 'Port 1', system_name: 'Access point' }] },
      [`${SW}/mac-table`]: refused(502, 'Controller error'),
    });
    expect(await screen.findByText('Access point')).toBeInTheDocument();
    expect(await screen.findByText('Controller error')).toBeInTheDocument();
    expect(screen.queryByText(/0 entries/)).toBeNull();
  });

  it.each([
    ['lags', `${SW}/lags`, 'No link aggregation groups'],
    ['profiles', '/switches/profiles', 'No port profiles'],
    ['logs', `${SW}/alerts`, 'No active alerts'],
    ['logs', `${SW}/events`, 'No events recorded'],
    ['config-history', '/enterprise/devices/sw-1/config-versions', 'No config history'],
  ])('shows why the %s could not be read (%s)', async (tab, path, empty) => {
    open(tab, { [path]: refused(502, 'Controller error') });
    expect(await screen.findByText('Controller error')).toBeInTheDocument();
    expect(screen.queryByText(empty)).toBeNull();
  });

  it('shows the name the opened switch has now, not the one it was opened with', async () => {
    let name = 'Core';
    const { queryClient } = open('overview', { '/switches': () => ({ data: { items: [{ ...SWITCH, name }], total: 1 } }) });
    expect((await screen.findAllByText('Core')).length).toBeGreaterThan(0);
    name = 'Core renamed';
    await queryClient.invalidateQueries({ queryKey: ['switches'] });
    expect((await screen.findAllByText('Core renamed')).length).toBeGreaterThan(0);
    await waitFor(() => expect(screen.queryByText('Core')).toBeNull());
  });

  it('writes no "null" under the title when the model or the site is not known', async () => {
    open('overview', { '/switches': { data: { items: [{ ...SWITCH, model: null, site_name: null }], total: 1 } } });
    expect(await screen.findByRole('heading', { level: 1, name: 'Core' })).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent('null');
  });

  it('gives no count of port profiles when they could not be read', async () => {
    fakeSwitchApi({ '/switches/profiles': refused(502, 'Controller error') });
    renderWithProviders(<SwitchesPage />, { initialPath: '/switches', routePath: '/switches' });
    const card = (await screen.findByText('Port profiles')).closest('[data-slot="card"]') as HTMLElement;
    await waitFor(() => expect(card).toHaveTextContent('Could not be read'));
    expect(within(card).queryByText('0')).toBeNull();
  });

  it('says that a control is not supported only when the capabilities were read', async () => {
    const limited = 'Limited capabilities';
    open('ports', { '/devices/sw-1/capabilities': refused(503, 'Busy') });
    await screen.findByRole('button', { name: '1' });
    await waitFor(() => expect(screen.getByText(/Could not check what this switch supports/)).toBeInTheDocument(), { timeout: 5000 });
    expect(screen.queryByText(limited)).toBeNull();
    expect(screen.queryByRole('button', { name: /^Actions/ })).toBeNull();
  });
});
