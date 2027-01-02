// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The port dialog sends only what the user changed.
 *
 * It opened with made-up values (MTU 1500, PoE auto at 30 W, flow control, isolation, rate limiting and storm
 * control off) and sent all of them on every save, so renaming a port reset the rest of its settings on the
 * switch. The tagged VLAN text was parsed on every key: typing "10,20" left 1020. The description went nowhere.
 * And whatever the switch refused, the page said "Port configuration saved".
 *
 * From 27.01 on the server writes to the switch what `changed_fields` names, and only that part of the VLANs which is
 * in the request. An older one ignores the names and needs all of the VLANs. Both are tested: `newPort` is a port of
 * the newer server.
 */
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders, turns } from '@/test-utils';
import SwitchesPage from '../SwitchesPage';
import { apiPort, fakeSwitchApi, refused, type Routes } from './fakeSwitchApi';

// A whole page with dialogs: a busy machine needs more than the usual 5 s.
vi.setConfig({ testTimeout: 20_000 });
const oldAdapter = api.defaults.adapter;
afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

async function openPort(routes: Routes = {}) {
  const writes = fakeSwitchApi(routes);
  const user = userEvent.setup();
  renderWithProviders(<SwitchesPage />, { initialPath: '/switches/sw-1/ports', routePath: '/switches/:deviceId/:tab' });
  await user.click(await screen.findByRole('button', { name: '1' }));
  const dialog = await screen.findByRole('dialog');
  return { writes, user, dialog, tab: (name: string) => user.click(within(dialog).getByRole('tab', { name })) };
}

const save = (dialog: HTMLElement) => within(dialog).getByRole('button', { name: 'Save changes' });

/** Pick an option of one of the dialog's select fields. */
async function pick(user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement, field: string, option: string) {
  await user.click(within(dialog).getByRole('combobox', { name: field }));
  await user.click(await screen.findByRole('option', { name: option }));
}

/** A port as a server sends it that says what the port tags and whether a write failed half way. */
const newPort = (vlan: Record<string, unknown> | null = {}, over: Record<string, unknown> = {}) => apiPort(1, {
  uncertain: false,
  vlan_config: vlan && { mode: 'trunk', native_vlan: 5, tagged_vlans: [10, 20], tagged_mode: 'list', ...vlan },
  ...over,
});
const withPort = (port: unknown): Routes => ({ '/switches/sw-1/ports': { data: [port] } });

/** Answer the question that comes before something is switched off. */
async function answerOff(user: ReturnType<typeof userEvent.setup>, button: 'Switch off' | 'Cancel') {
  const ask = await screen.findByRole('alertdialog');
  const text = ask.textContent ?? '';
  await user.click(within(ask).getByRole('button', { name: button }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  return text;
}

describe('port dialog', { timeout: 20_000 }, () => {
  it('sends nothing when nothing was changed', async () => {
    const { writes, user, dialog } = await openPort();
    await user.click(save(dialog));
    await turns();
    expect(writes).toEqual([]);
  });

  it('sends only the name when only the name was changed', async () => {
    const { writes, user, dialog } = await openPort();
    const name = within(dialog).getByRole('textbox', { name: 'Port name' });
    await user.clear(name);
    await user.type(name, 'Uplink');
    await user.click(save(dialog));
    await screen.findByText('Port configuration saved');
    expect(writes).toEqual([
      { method: 'PATCH', path: '/switches/sw-1/ports/1', body: { name: 'Uplink', changed_fields: ['name'] } },
    ]);
  });

  it('shows what the switch did not report as not reported', async () => {
    const { dialog, tab } = await openPort({ '/switches/sw-1/ports': { data: [apiPort(1, { vlan_config: null, poe_config: null })] } });
    expect(within(dialog).getByText('MTU').parentElement).toHaveTextContent('MTUNot reported');
    await tab('VLAN');
    expect(within(dialog).getByRole('spinbutton', { name: 'Native VLAN (PVID)' })).toHaveValue(null);
    await tab('PoE');
    expect(within(dialog).getByRole('combobox', { name: 'PoE enabled' })).toHaveTextContent('Not reported');
    await tab('Security');
    for (const name of ['Rate limiting', 'Storm control', 'Port isolation'])
      expect(within(dialog).getByRole('combobox', { name })).toHaveTextContent('Not reported');
  });

  it('does not call an unknown flow control off, and sends it only when it was chosen', async () => {
    const { writes, user, dialog } = await openPort(withPort(newPort({}, { flow_control: null })));
    expect(within(dialog).getByRole('combobox', { name: 'Flow control' })).toHaveTextContent('Not reported');
    const name = within(dialog).getByRole('textbox', { name: 'Port name' });
    await user.clear(name);
    await user.type(name, 'Uplink');
    await user.click(save(dialog));
    await waitFor(() => expect(writes).toHaveLength(1));
    expect(JSON.stringify(writes)).not.toContain('flow_control');
  });

  it('shows what no switch takes from FreeSDN, without a control for it', async () => {
    const { user, dialog, tab } = await openPort(withPort(apiPort(1, { mtu: 9216, poe_config: { enabled: true, mode: 'auto', power_limit: 15 } })));
    expect(within(dialog).queryByRole('spinbutton', { name: 'MTU' })).toBeNull();
    expect(within(dialog).getByText('MTU').parentElement).toHaveTextContent('9216');
    await tab('PoE');
    expect(within(dialog).getByText('Power limit (W)').parentElement).toHaveTextContent('15');
    expect(within(dialog).queryByRole('spinbutton')).toBeNull();
    expect(within(dialog).queryByRole('combobox')).toBeNull();
    expect(within(dialog).getByText('FreeSDN cannot change this. Set it on the controller.')).toBeInTheDocument();
    await tab('Security');
    expect(within(dialog).queryByRole('combobox', { name: 'Port security' })).toBeNull();
    await user.click(within(dialog).getByRole('combobox', { name: 'Storm control' }));
    expect(await screen.findByRole('option', { name: 'Off' })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'On' })).toBeNull();
  });

  it('keeps the tagged VLANs as typed and sends them with the native VLAN', async () => {
    const { writes, user, dialog, tab } = await openPort();
    await tab('VLAN');
    const tagged = within(dialog).getByRole('textbox', { name: 'Tagged VLANs' });
    expect(tagged).toHaveValue('10, 20');
    await user.clear(tagged);
    await user.type(tagged, '10,30');
    expect(tagged).toHaveValue('10,30');
    await user.click(save(dialog));
    await waitFor(() => expect(writes).toHaveLength(1));
    expect(writes[0].body).toEqual({
      vlan_config: { mode: 'trunk', native_vlan: 5, tagged_vlans: [10, 30] }, changed_fields: ['vlan_config'],
    });
  });

  it('sends only the part of the VLANs that was changed to a server that leaves the rest alone', async () => {
    const { writes, user, dialog, tab } = await openPort(withPort(newPort()));
    await tab('VLAN');
    const native = within(dialog).getByRole('spinbutton', { name: 'Native VLAN (PVID)' });
    await user.clear(native);
    await user.type(native, '7');
    await user.click(save(dialog));
    await screen.findByText('Port configuration saved');
    expect(writes.map((w) => w.body)).toEqual([{ vlan_config: { native_vlan: 7 }, changed_fields: ['vlan_config'] }]);
  });

  it('sends "access" and no list for a trunk that becomes an access port', async () => {
    const { writes, user, dialog, tab } = await openPort(withPort(newPort()));
    await tab('VLAN');
    await pick(user, dialog, 'VLAN mode', 'Access');
    await user.click(save(dialog));
    await waitFor(() => expect(writes).toHaveLength(1));
    expect(writes[0].body).toEqual({ vlan_config: { mode: 'access' }, changed_fields: ['vlan_config'] });
  });

  it.each([
    ['carries all VLANs', { tagged_vlans: [], tagged_mode: 'all' }, /carries all VLANs tagged/],
    ['has tagged VLANs nobody knows', { tagged_vlans: [10], tagged_mode: null }, /does not know the tagged VLANs/],
  ])('offers no tagged list for a port that %s, and still changes its native VLAN', async (_name, vlan, text) => {
    const { writes, user, dialog, tab } = await openPort(withPort(newPort(vlan)));
    await tab('VLAN');
    expect(within(dialog).queryByRole('textbox', { name: 'Tagged VLANs' })).toBeNull();
    expect(within(dialog).getByText(text)).toBeInTheDocument();
    const native = within(dialog).getByRole('spinbutton', { name: 'Native VLAN (PVID)' });
    await user.clear(native);
    await user.type(native, '7');
    await user.click(save(dialog));
    await waitFor(() => expect(writes).toHaveLength(1));
    expect(writes[0].body).toMatchObject({ vlan_config: { native_vlan: 7 } });
    expect((writes[0].body as { vlan_config: object }).vlan_config).not.toHaveProperty('tagged_vlans');
  });

  it('says that the switch can differ after a write that failed half way', async () => {
    const { dialog } = await openPort(withPort(newPort({}, { uncertain: true })));
    expect(within(dialog).getByRole('status')).toHaveTextContent(/failed half way/);
  });

  it('refuses a tagged VLAN it cannot read, with a message', async () => {
    const { writes, user, dialog, tab } = await openPort();
    await tab('VLAN');
    const tagged = within(dialog).getByRole('textbox', { name: 'Tagged VLANs' });
    await user.clear(tagged);
    await user.type(tagged, '10, 5000');
    expect(await within(dialog).findByText(/“5000” is not a VLAN/)).toBeInTheDocument();
    await user.click(save(dialog));
    await turns();
    expect(writes).toEqual([]);
  });

  it('has no description field: nothing stores one', async () => {
    const { dialog } = await openPort();
    expect(within(dialog).queryByRole('textbox', { name: 'Description' })).toBeNull();
  });

  it('sends everything of one save in one request, so a port never has half of it', async () => {
    const { writes, user, dialog, tab } = await openPort(withPort(newPort()));
    const name = within(dialog).getByRole('textbox', { name: 'Port name' });
    await user.clear(name);
    await user.type(name, 'Uplink');
    await user.click(within(dialog).getByRole('switch', { name: 'Flow control' }));
    await tab('VLAN');
    const native = within(dialog).getByRole('spinbutton', { name: 'Native VLAN (PVID)' });
    await user.clear(native);
    await user.type(native, '7');
    await tab('PoE');
    await user.click(within(dialog).getByRole('switch', { name: 'PoE enabled' }));
    await tab('Security');
    await pick(user, dialog, 'Port isolation', 'On');
    await pick(user, dialog, 'Rate limiting', 'Off');
    await user.click(save(dialog));
    await answerOff(user, 'Switch off');
    await screen.findByText('Port configuration saved');
    expect(writes).toEqual([{ method: 'PATCH', path: '/switches/sw-1/ports/1', body: {
      name: 'Uplink', vlan_config: { native_vlan: 7 }, flow_control: true, port_isolation: true,
      rate_limit: { bandwidth_ctrl_type: 0, confirm_switch_off: true }, poe_config: { enabled: false },
      changed_fields: ['name', 'vlan_config', 'flow_control', 'port_isolation', 'rate_limit', 'poe_config'],
    } }]);
  });

  it('names all that was not saved when that request is refused, and sends all of it again', async () => {
    let answer = refused(502, 'Controller error');
    const { writes, user, dialog } = await openPort({ 'PATCH /switches/sw-1/ports/1': () => answer });
    const name = within(dialog).getByRole('textbox', { name: 'Port name' });
    await user.clear(name);
    await user.type(name, 'Uplink');
    await user.click(within(dialog).getByRole('switch', { name: 'Flow control' }));
    await user.click(save(dialog));
    expect(await screen.findByText(/Port name, Flow control: Controller error/)).toBeInTheDocument();
    expect(screen.queryByText('Port configuration saved')).toBeNull();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    answer = { data: apiPort(1) as never };
    await user.click(save(dialog));
    await screen.findByText('Port configuration saved');
    expect(writes).toHaveLength(2);
    expect(writes[1].body).toEqual(writes[0].body);
  });

  it('turns the port and its PoE off in the same request, after it asked', async () => {
    const { writes, user, dialog, tab } = await openPort();
    await user.click(within(dialog).getByRole('switch', { name: 'Port enabled' }));
    await tab('PoE');
    await user.click(within(dialog).getByRole('switch', { name: 'PoE enabled' }));
    await user.click(save(dialog));
    expect(await answerOff(user, 'Switch off')).toMatch(/Switch these off on Port 1\?.*loses its power.*PoE/);
    await screen.findByText('Port configuration saved');
    expect(writes).toEqual([{
      method: 'PATCH', path: '/switches/sw-1/ports/1',
      body: { poe_config: { enabled: false }, enabled: false, changed_fields: ['poe_config', 'enabled'] },
    }]);
  });

  it('asks before it switches settings off, and says to the server that it is meant', async () => {
    const { writes, user, dialog, tab } = await openPort(withPort(apiPort(1, { flow_control: true })));
    await user.click(within(dialog).getByRole('switch', { name: 'Flow control' }));
    await tab('Security');
    await pick(user, dialog, 'Rate limiting', 'Off');
    await pick(user, dialog, 'Storm control', 'Off');
    await user.click(save(dialog));
    const asked = await answerOff(user, 'Cancel');
    for (const name of ['Flow control', 'Rate limiting', 'Storm control']) expect(asked).toContain(name);
    expect(asked).not.toContain('loses its power');
    expect(writes).toEqual([]);

    await user.click(save(dialog));
    await answerOff(user, 'Switch off');
    await screen.findByText('Port configuration saved');
    expect(writes.map((w) => w.body)).toEqual([{
      flow_control: false,
      rate_limit: { bandwidth_ctrl_type: 0, confirm_switch_off: true },
      storm_control: {
        broadcast_enabled: false, multicast_enabled: false, unknown_unicast_enabled: false, confirm_switch_off: true,
      },
      changed_fields: ['flow_control', 'rate_limit', 'storm_control'],
    }]);
  });

  it('does not ask when something is switched on, and sends no confirmation with it', async () => {
    const { writes, user, dialog } = await openPort();
    await user.click(within(dialog).getByRole('switch', { name: 'Flow control' }));
    await user.click(save(dialog));
    await screen.findByText('Port configuration saved');
    expect(writes.map((w) => w.body)).toEqual([{ flow_control: true, changed_fields: ['flow_control'] }]);
  });

  it('sends a rate limit only when it limits something a switch can hold, and 0 for the way without one', async () => {
    const { writes, user, dialog, tab } = await openPort();
    await tab('Security');
    await pick(user, dialog, 'Rate limiting', 'On');
    expect(save(dialog)).toBeDisabled();
    const ingress = within(dialog).getByRole('spinbutton', { name: 'Ingress (kbps)' });
    await user.clear(ingress);
    await user.type(ingress, '63');
    expect(save(dialog)).toBeDisabled();
    await user.clear(ingress);
    await user.type(ingress, '640');
    await user.click(save(dialog));
    await waitFor(() => expect(writes.map((w) => w.body)).toEqual([
      { rate_limit: { bandwidth_ctrl_type: 1, ingress_rate: 640, egress_rate: 0 }, changed_fields: ['rate_limit'] },
    ]));
  });

  it('sends isolation when it is turned off', async () => {
    const { writes, user, dialog, tab } = await openPort();
    await tab('Security');
    await pick(user, dialog, 'Port isolation', 'Off');
    await user.click(save(dialog));
    await waitFor(() => expect(writes).toEqual([
      { method: 'PATCH', path: '/switches/sw-1/ports/1', body: { port_isolation: false, changed_fields: ['port_isolation'] } },
    ]));
  });
});
