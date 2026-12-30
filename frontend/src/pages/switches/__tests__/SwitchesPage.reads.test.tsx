// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the switch tabs say when a read failed, is not served, or came back empty.
 *
 * One failed read replaced the whole Config or Network tab, and Omada 6.3 answers 501 for QoS and DHCP snooping, so
 * there the tab never showed. Values the switch did not report were shown as the usual defaults (RSTP, 32768), and a
 * failed list of LAGs or profiles as an empty one. An unknown capability counted as "not supported".
 */
import { act, cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { InternalAxiosRequestConfig } from 'axios';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { switchesApi } from '@/lib/api';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import SwitchesPage from '../SwitchesPage';
import { apiPort, fakeSwitchApi, refused, SWITCH, type Answer, type Routes } from './fakeSwitchApi';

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
  [`${SW}/qos`]: { data: { enabled: true } },
  [`${SW}/dhcp/snooping`]: { data: { enabled: true } },
  [`${SW}/acl`]: { data: [{ id: 'a1', name: 'Block guests', action: 'deny' }] },
};

// "Online" was blue in the header, while the list and every other device page show it green.
it.each([['online', 'Online', 'text-success'], ['degraded', 'Degraded', 'text-warning'], ['offline', 'Offline', 'text-destructive']])(
  'gives the state in the header the colour it has elsewhere (%s)', async (status, text, tone) => {
    open('overview', { '/switches': { data: { items: [{ ...SWITCH, status }], total: 1 } } });
    await screen.findByRole('heading', { level: 1, name: 'Core' });
    expect(screen.getAllByText(text)[0]).toHaveClass(tone);
  });

// On a phone the tabs start below the first screen and focus went back to the menu: the entry looked dead. It was also
// called "Configure STP", and the tab it opens only shows the values.
it.each([['View STP settings', 'Config'], ['View MAC table', 'Network']])('"%s" goes to the tab it opens', async (entry, tab) => {
  const user = userEvent.setup();
  open('overview', CONFIG);
  await user.click(await screen.findByRole('button', { name: 'More actions' }));
  const scrolled = vi.spyOn(Element.prototype, 'scrollIntoView');
  await user.click(await screen.findByRole('menuitem', { name: entry }));
  const opened = screen.getByRole('tab', { name: tab });
  expect(opened).toHaveAttribute('aria-selected', 'true');
  await waitFor(() => expect(opened).toHaveFocus());
  expect(scrolled.mock.contexts.some((el) => (el as HTMLElement).contains(opened))).toBe(true);
});

// The device's own word ("ok"), or the server's English one ("Warning"): it stood untranslated in es and zh.
it('writes the state of the fans as every other state', async () => {
  open('overview', { '/switches': { data: { items: [{ ...SWITCH, fan_status: 'ok' }], total: 1 } } });
  const label = await screen.findByText('Fan status');
  expect(label.parentElement).toHaveTextContent('Fan statusOK');
});

describe('switch tabs', { timeout: 20_000 }, () => {
  it('keeps the traffic of the ports when they could not be read again', async () => {
    let ports = { data: [apiPort(1, { name: 'Uplink', statistics: { tx_bytes: 2048, rx_bytes: 1024 } })] } as Answer;
    open('overview', { [`${SW}/ports`]: () => ports });
    expect(await screen.findByText('Total TX')).toBeInTheDocument();
    ports = refused(502, 'Controller error');
    const reads = vi.spyOn(switchesApi, 'listPorts');
    await userEvent.setup().click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(reads).toHaveBeenCalled());
    await expect(reads.mock.results[0].value).rejects.toThrow();
    await act(async () => { await new Promise((resolve) => setTimeout(resolve, 50)); });
    expect(screen.getByText('Total TX')).toBeInTheDocument();
    reads.mockRestore();
  });

  it('keeps the port choices that are not saved yet when the ports could not be read again', async () => {
    let ports = { data: [apiPort(1), apiPort(2)] } as Answer;
    open('vlans', {
      [`${SW}/ports`]: () => ports,
      [`${SW}/vlans`]: { data: [{ id: 'v5', vlan_id: 5, name: 'Voice', untagged_ports: 2, tagged_ports: 0 }] },
    });
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: /matrix/i }));
    const cells = () => within(screen.getByRole('table')).getAllByRole('button');
    await user.click(cells()[0]);
    const changed = screen.getByRole('button', { name: 'Apply changes' });
    ports = refused(502, 'Controller error');
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('Controller error')).toBeInTheDocument();
    expect(changed).toBeInTheDocument();
    expect(cells().length).toBeGreaterThan(0);
  });

  it('keeps the Config cards that were read, and says which reads the controller does not serve', async () => {
    const unserved = refused(501, 'This controller does not serve this read');
    open('config', { ...CONFIG, [`${SW}/qos`]: unserved, [`${SW}/dhcp/snooping`]: unserved });
    expect(await screen.findByText('4096')).toBeInTheDocument();
    expect(screen.getByText('Block guests')).toBeInTheDocument();
    expect(await screen.findAllByText('FreeSDN cannot read this from this controller.')).toHaveLength(2);
    expect(screen.queryByRole('button', { name: /try again|retry/i })).toBeNull();
  });

  it("shows the reason in the card whose read failed", async () => {
    open('config', { ...CONFIG, [`${SW}/qos`]: refused(502, 'Controller error') });
    expect(await screen.findByText('Controller error')).toBeInTheDocument();
    expect(screen.getAllByRole('alert')).toHaveLength(1);
    expect(screen.getByText('4096')).toBeInTheDocument();
  });

  // Port mirroring has no route on the server; no Omada version has IGMP snooping per switch, and no other vendor is asked.
  it.each([['mirror', /mirror/i], ['igmp', /IGMP/]])('neither shows nor asks for what no controller offers: %s', async (path, shown) => {
    const asked: string[] = [];
    open('config', { ...CONFIG, [`${SW}/${path}`]: () => { asked.push(path); return { data: {} }; } });
    expect(await screen.findByText('Block guests')).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'More actions' }));
    expect(await screen.findByRole('menuitem', { name: 'View STP settings' })).toBeInTheDocument();
    expect(screen.queryByText(shown)).toBeNull();
    expect(asked).toEqual([]);
  });

  it('shows no value for what the switch did not report', async () => {
    open('config', { ...CONFIG, [`${SW}/stp`]: { data: {} }, [`${SW}/qos`]: { data: {} } });
    await screen.findByText('Block guests');
    for (const text of ['RSTP', '32768']) expect(screen.queryByText(text)).toBeNull();
    // The first of the two states is the one of QoS, the second the one of DHCP snooping.
    expect(screen.getAllByText('Status', { selector: 'span' })[0].nextSibling).toHaveTextContent('-');
    expect(screen.getAllByText('-').length).toBeGreaterThanOrEqual(7);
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
    ['overview', `${SW}/ports`, 'No port data available'],
  ])('shows why the %s could not be read (%s)', async (tab, path, empty) => {
    open(tab, { [path]: refused(502, 'Controller error') });
    expect(await screen.findByText('Controller error')).toBeInTheDocument();
    expect(screen.queryByText(empty)).toBeNull();
  });

  it('does not say that there are no ports while they are still being read', async () => {
    open('overview');
    const answer = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<unknown>;
    api.defaults.adapter = ((config: InternalAxiosRequestConfig) => (
      config.url?.endsWith('/sw-1/ports') ? new Promise(() => {}) : answer(config))) as typeof api.defaults.adapter;
    const card = (await screen.findByText('Traffic summary')).closest('[data-slot="card"]')!;
    expect(card).toHaveTextContent('Loading');
    expect(card).not.toHaveTextContent('No port data available');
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
    // Refresh read only the switches again, so this stayed until the browser was reloaded.
    fakeSwitchApi({ '/switches/profiles': { data: [{ id: 'pp1', name: 'Desk' }] } });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(within(card).getByText('1')).toBeInTheDocument());
    expect(card).not.toHaveTextContent('Could not be read');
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
