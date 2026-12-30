// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the orchestration page can change and name (27.01):
 *
 * - A VLAN's record can be edited: the server asked for it ("set its range"), and the page had no way to.
 * - A template has no DHCP range, so it is asked for when the template is applied, and saved on the new VLAN.
 * - A drift check says what it could not compare (E446), and a refused "Re-apply" shows its reason.
 * - A VLAN that gateways can still have is deleted only after the server's question is answered (E1241).
 * - Imported rows name their gateway (E448), and an interface nobody asked about is not "Down".
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { canonicalVlans, distributions, driftEvents } from '@/demo/gatewayOrchFixtures';
import { demoIds } from '@/demo/identity';
import { api } from '@/lib/api/client';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { fillIn } from '@/test-utils/fill';
import GatewayPage from '../GatewayPage';

class Refusal {
  /** `question`: the flag the server names in a question, and wants for a yes. */
  constructor(readonly status: number, readonly detail: string, readonly question?: string) {}
}
const oldAdapter = api.defaults.adapter;
let answers: Array<{ method: string; path: RegExp; answer: unknown }> = [];
let sent: Array<{ method: string; path: string; body: Record<string, unknown>; params?: unknown }> = [];
const reply = (method: string, path: RegExp, answer: unknown) => answers.unshift({ method, path, answer });
const calls = (method: string, path: RegExp) => sent.filter((s) => s.method === method && path.test(s.path));

beforeEach(() => {
  answers = [];
  sent = [];
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const method = String(config.method);
    const path = String(config.url).split('?')[0];
    sent.push({ method, path, body: typeof config.data === 'string' && config.data ? JSON.parse(config.data) : {}, params: config.params });
    const hit = answers.find((a) => a.method === method && a.path.test(path));
    if (!hit) return (await demoAxiosAdapter(config)) as AxiosResponse;
    if (hit.answer instanceof Refusal) {
      const { status, detail, question } = hit.answer;
      const data = question ? { error: { code: status, type: 'confirmation_required', confirm_with: question, message: detail } } : { detail };
      const response = { config, status, statusText: '', headers: {}, data } as AxiosResponse;
      throw new AxiosError('Request failed', 'ERR', config, null, response);
    }
    return { config, status: 200, statusText: 'OK', headers: {}, data: hit.answer } as AxiosResponse;
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useSiteStore.setState({ selectedSiteId: null });
});

const open = (tab: string) =>
  renderWithProviders(<GatewayPage />, {
    initialPath: `/firewall/orchestration/${tab}`,
    routePath: '/firewall/orchestration/*',
  });
/** Replace what is in the field. */
async function setTo(user: ReturnType<typeof userEvent.setup>, field: Element, text: string) {
  await user.clear(field);
  await fillIn(user, field, text);
}
const page = (items: unknown[]) => ({ items, total: items.length, limit: 500, offset: 0 });
const vlan = {
  ...canonicalVlans[0], id: 'v-1', site_id: demoIds.hq, vlan_id: 30, name: 'Guest', subnet: '10.30.0.0/24', gateway_ip: '10.30.0.1',
  purpose: 'guest', dhcp_enabled: true, dhcp_range_start: '10.30.0.50', dhcp_range_end: '10.30.0.99',
};

describe('Distribution log', () => {
  const LIST = /^\/firewall\/distribution$/;
  const DETAIL = /^\/firewall\/distribution\/[^/]+$/;
  const run = { ...distributions.find((d) => d.site_id === demoIds.hq && d.action === 'create')!, id: 'run-1' };

  it('asks again while a run is under way, and stops when it has ended', async () => {
    reply('get', LIST, page([{ ...run, status: 'executing', completed_at: null }]));
    open('distribution');
    expect(await screen.findByText('Executing')).toBeInTheDocument();
    reply('get', LIST, page([{ ...run, status: 'completed' }]));
    expect(await screen.findByText('Completed', { selector: 'td *' }, { timeout: 8_000 })).toBeInTheDocument();
    const asked = calls('get', LIST).length;
    await new Promise((done) => { setTimeout(done, 5_500); });
    expect(calls('get', LIST)).toHaveLength(asked);
  }, 30_000);

  it('reads the list and the open run again when a rollback is refused', async () => {
    const user = userEvent.setup();
    reply('get', LIST, page([{ ...run, status: 'completed' }]));
    reply('get', DETAIL, { ...run, status: 'completed', plan: {}, step_results: [] });
    reply('post', /\/rollback$/, new Refusal(409, 'Another distribution is running at this site'));
    open('distribution');
    await user.click(await screen.findByRole('button', { name: /^Steps of / }));
    await waitFor(() => expect(calls('get', DETAIL)).toHaveLength(1));
    const asked = calls('get', LIST).length;
    await user.click(screen.getByRole('button', { name: /^Rollback / }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Rollback' }));
    expect(await screen.findByText('Another distribution is running at this site')).toBeInTheDocument();
    await waitFor(() => expect(calls('get', DETAIL)).toHaveLength(2));
    expect(calls('get', LIST).length).toBeGreaterThan(asked);
  }, 30_000);
});

describe('Delete a VLAN', () => {
  const ONE = /^\/firewall\/vlans\/v-1$/;
  const QUESTION = 'This VLAN was distributed to edge-a, edge-b, and deleting it here removes nothing there. To remove it there too, '
    + 'roll back its distribution first. Nothing was deleted';
  const flags = () => calls('delete', ONE).map((s) => s.params);

  async function askToDelete(user: ReturnType<typeof userEvent.setup>) {
    reply('get', /^\/firewall\/vlans$/, page([vlan]));
    open('vlans');
    await user.click(await screen.findByRole('button', { name: /^Actions for / }));
    await user.click(await screen.findByRole('menuitem', { name: 'Delete' }));
    const dialog = await screen.findByRole('alertdialog');
    await user.click(within(dialog).getByRole('button', { name: /delete/i }));
  }

  it('sends the delete of a VLAN that is on no gateway once', async () => {
    const user = userEvent.setup();
    reply('delete', ONE, null);
    await askToDelete(user);
    await waitFor(() => expect(flags()).toEqual([undefined]));
    await waitFor(() => expect(calls('get', /^\/firewall\/vlans$/).length).toBeGreaterThan(1));
    expect(screen.queryByText(/was distributed to/)).not.toBeInTheDocument();
  }, 30_000);

  it.each([['Continue', true], ['Cancel', false]])('shows which gateways can still have it, and on "%s" sends a yes: %s', async (button, agreed) => {
    const user = userEvent.setup();
    reply('delete', ONE, new Refusal(409, `${QUESTION}; send it again with confirmed=true to delete it in FreeSDN alone`, 'confirmed'));
    await askToDelete(user);
    // In the server's words, without the part for API callers.
    const question = (await screen.findByText(`${QUESTION}.`)).closest('[role="alertdialog"]') as HTMLElement;
    expect(flags()).toEqual([undefined]);
    reply('delete', ONE, null);
    await user.click(within(question).getByRole('button', { name: button }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    if (agreed) await waitFor(() => expect(flags()).toEqual([undefined, { confirmed: true }]));
    else expect(flags()).toEqual([undefined]);
    // A no is not a failure.
    expect(screen.queryByText('Failed to delete VLAN')).not.toBeInTheDocument();
  }, 30_000);

  it('shows any other refusal as it came, and asks nothing', async () => {
    const user = userEvent.setup();
    reply('delete', ONE, new Refusal(409, 'A distribution of this VLAN is running'));
    await askToDelete(user);
    expect(await screen.findByText('A distribution of this VLAN is running')).toBeInTheDocument();
    expect(flags()).toEqual([undefined]);
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
  }, 30_000);
});

describe('Edit a VLAN', () => {
  async function openEdit(user: ReturnType<typeof userEvent.setup>, row: Record<string, unknown> = vlan) {
    reply('get', /^\/firewall\/vlans$/, page([row]));
    open('vlans');
    await user.click(await screen.findByRole('button', { name: /^Actions for / }));
    await user.click(await screen.findByRole('menuitem', { name: 'Edit' }));
    return screen.findByRole('dialog', { name: /Edit VLAN 30/ });
  }

  it('sends only what changed, and says that nothing went to a gateway', async () => {
    reply('patch', /^\/firewall\/vlans\/v-1$/, vlan);
    const user = userEvent.setup();
    const dialog = await openEdit(user);
    expect(within(dialog).getByText(/stays as it is until you distribute the VLAN again/)).toBeInTheDocument();
    expect(within(dialog).getByLabelText('VLAN ID')).toBeDisabled();
    expect(within(dialog).getByLabelText('Site')).toBeDisabled();
    await setTo(user, within(dialog).getByLabelText('DHCP range end'), '10.30.0.150');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(calls('patch', /^\/firewall\/vlans\/v-1$/)).toHaveLength(1));
    expect(calls('patch', /vlans/)[0].body).toEqual({ dhcp_range_end: '10.30.0.150' });
    expect(await screen.findByText('VLAN saved in FreeSDN')).toBeInTheDocument();
    expect(screen.getByText(/Nothing was sent to a gateway/)).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(calls('post', /distribut/)).toHaveLength(0);
  }, 20_000);

  it('sends nothing when nothing changed, and refuses a word as an address', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user);
    await setTo(user, within(dialog).getByLabelText('Gateway IP'), 'LAN_NET');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByText('Not a valid IP address or network.')).toBeInTheDocument();
    await setTo(user, within(dialog).getByLabelText('Gateway IP'), '10.30.0.1');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(calls('patch', /vlans/)).toHaveLength(0);
  }, 20_000);

  it('keeps the dialog open with the server\'s reason when it is refused', async () => {
    reply('patch', /vlans/, new Refusal(422, 'Invalid DHCP range for this subnet'));
    const user = userEvent.setup();
    const dialog = await openEdit(user);
    await setTo(user, within(dialog).getByLabelText('Name'), 'Guests');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByText('Invalid DHCP range for this subnet')).toBeInTheDocument();
    expect(screen.queryByText('VLAN saved in FreeSDN')).not.toBeInTheDocument();
  }, 20_000);

  it('lets a VLAN that came without a range be renamed, but takes no half range', async () => {
    reply('patch', /vlans/, vlan);
    const user = userEvent.setup();
    const dialog = await openEdit(user, { ...vlan, dhcp_range_start: null, dhcp_range_end: null });
    await setTo(user, within(dialog).getByLabelText('Name'), 'Guests');
    await setTo(user, within(dialog).getByLabelText('DHCP range start'), '10.30.0.50');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findAllByText('Required')).toHaveLength(1);
    await user.clear(within(dialog).getByLabelText('DHCP range start'));
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(calls('patch', /vlans/)).toHaveLength(1));
    expect(calls('patch', /vlans/)[0].body).toEqual({ name: 'Guests' });
  }, 20_000);
});

describe('Apply a template with DHCP on', () => {
  const template = {
    id: 't-1', organization_id: 'o', name: 'Guest', description: null, vlan_id: 30, subnet_template: '10.30.0.0/24', gateway_ip_template: '',
    purpose: 'guest', dhcp_enabled: true, dhcp_options: {}, settings: {}, created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-01T00:00:00Z',
  };
  async function apply(user: ReturnType<typeof userEvent.setup>, range?: [string, string], message = '') {
    reply('get', /^\/firewall\/templates$/, page([template]));
    reply('post', /\/templates\/t-1\/apply/, { id: 'v-9', vlan_id: 30, name: 'Guest', site_id: demoIds.hq, message });
    open('templates');
    await user.click(await screen.findByRole('button', { name: /^Actions for / }));
    await user.click(await screen.findByRole('menuitem', { name: 'Apply to a site' }));
    const dialog = await screen.findByRole('dialog', { name: /Apply to a site/ });
    await user.click(within(dialog).getByRole('combobox'));
    await user.click((await screen.findAllByRole('option'))[0]);
    if (range) {
      await fillIn(user, within(dialog).getByLabelText('DHCP range start'), range[0]);
      await fillIn(user, within(dialog).getByLabelText('DHCP range end'), range[1]);
    }
    await user.click(within(dialog).getByRole('button', { name: 'Create VLAN' }));
  }

  it('saves the range on the VLAN it made', async () => {
    reply('patch', /vlans/, vlan);
    await apply(userEvent.setup(), ['10.30.0.50', '10.30.0.99']);
    expect(await screen.findByText('VLAN created in FreeSDN')).toBeInTheDocument();
    expect(calls('patch', /^\/firewall\/vlans\/v-9$/)[0].body).toEqual({ dhcp_range_start: '10.30.0.50', dhcp_range_end: '10.30.0.99' });
    expect(screen.queryByText(/no address range yet/)).not.toBeInTheDocument();
  }, 20_000);

  it('names the DHCP options of the template that the VLAN does not have', async () => {
    await apply(userEvent.setup(), undefined, 'Created canonical VLAN 30 from template, without these DHCP options: DHCP range (10.9.0.5 to 10.9.0.9): not two addresses in 10.30.0.0/24');
    expect(await screen.findByText(/does not have these DHCP options of the template: DHCP range \(10\.9\.0\.5 to 10\.9\.0\.9\): not two addresses in 10\.30\.0\.0\/24\./)).toBeInTheDocument();
  }, 20_000);

  it('says when the VLAN is there but its range is not', async () => {
    reply('patch', /vlans/, new Refusal(500, 'Database is busy'));
    await apply(userEvent.setup(), ['10.30.0.50', '10.30.0.99']);
    expect(await screen.findByText('VLAN created without its DHCP range')).toBeInTheDocument();
    expect(screen.queryByText('VLAN created in FreeSDN')).not.toBeInTheDocument();
  }, 20_000);

  it('says the VLAN still needs a range when none was given', async () => {
    await apply(userEvent.setup());
    expect(await screen.findByText(/no address range yet/)).toBeInTheDocument();
    expect(calls('patch', /vlans/)).toHaveLength(0);
  }, 20_000);
});

describe('Drift check', () => {
  const check = async () => {
    const user = userEvent.setup();
    open('drift');
    await user.click(await screen.findByRole('button', { name: /Run drift check/ }));
  };

  it('lists what it could not compare instead of saying there is no drift', async () => {
    reply('post', /\/drift\/check\//, {
      site_id: demoIds.hq, new_events: 0, events: [],
      not_checked: [
        { device_id: 'gw-1', device: 'HQ firewall', kind: 'dhcp_scope', reason: 'The gateway did not answer' },
        { device_id: null, device: null, kind: 'dns_record', reason: 'No gateway of this site has the brain role' },
      ],
    });
    await check();
    expect(await screen.findByText('Drift check incomplete')).toBeInTheDocument();
    expect(screen.queryByText(/no new drift events/)).not.toBeInTheDocument();
    expect(screen.getByText('DHCP scopes · HQ firewall').closest('li')).toHaveTextContent('The gateway did not answer');
    expect(screen.getByText('DNS records').closest('li')).toHaveTextContent('No gateway of this site has the brain role');
  });

  it('claims a clean result without a caveat only when everything was compared', async () => {
    reply('post', /\/drift\/check\//, { site_id: demoIds.hq, new_events: 0, events: [], not_checked: [] });
    await check();
    expect(await screen.findByText(/no new drift events/)).toBeInTheDocument();
    expect(screen.queryByText(/could not be read/)).not.toBeInTheDocument();
    expect(screen.queryByText('Not compared in this check')).not.toBeInTheDocument();
  });

  it.each([
    [404, 'Drift event not found'],
    [409, 'This event is already resolved. Reload the page to see how.'],
  ])('shows why a re-apply was refused, and reads the list again when the event is no longer open (%i)', async (status, why) => {
    const event = driftEvents.find((e) => e.site_id === demoIds.hq && e.resolution === 'pending')!;
    reply('get', /\/drift\/events$/, page([event]));
    reply('post', /\/resolve$/, new Refusal(409, 'This VLAN was deleted. Nothing was sent and the event stays open'));
    const user = userEvent.setup();
    open('drift');
    const reapply = async () => {
      await user.click(await screen.findByRole('button', { name: /^Actions for / }));
      await user.click(await screen.findByRole('menuitem', { name: /Re-apply/ }));
    };
    await reapply();
    expect(await screen.findByText(/Nothing was sent and the event stays open/)).toBeInTheDocument();
    expect(screen.queryByText('Event marked as fixed')).not.toBeInTheDocument();

    reply('post', /\/resolve$/, new Refusal(status, why));
    reply('get', /\/drift\/events$/, page([]));
    await reapply();
    expect(await screen.findByText(why)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('button', { name: /^Actions for / })).not.toBeInTheDocument());
  }, 20_000);
});

describe('Imported rows', () => {
  const iface = (id: string, more: Record<string, unknown>) => ({
    id, external_id: id, name: id, description: null, if_type: null, mac_address: null, mtu: null, is_enabled: true, is_up: false,
    ipv4_address: null, ipv4_subnet: null, ipv6_address: null, vlan_tag: null, parent_interface: null, stats: {}, last_synced_at: null, ...more,
  });
  beforeEach(() => reply('get', /^\/firewall\/gateways$/, { items: [{ id: 'gw-1', name: 'HQ firewall' }, { id: 'gw-2', name: 'Branch router' }], total: 2 }));

  it('name their gateway when the server says it, without the note about all gateways', async () => {
    reply('get', /interfaces$/, page([
      iface('ether1', { device_id: 'gw-1', status: 'up', is_up: true }),
      iface('ether2', { device_id: 'gw-2', status: 'unknown' }),
      iface('ether3', { device_id: 'gw-2', status: 'down' }),
    ]));
    open('interfaces');
    const row = async (name: string) => within((await screen.findByText(name)).closest('tr')!);
    expect(await (await row('ether1')).findByText('HQ firewall')).toBeInTheDocument();
    expect((await row('ether1')).getByText('Up')).toBeInTheDocument();
    expect((await row('ether2')).getByText('Branch router')).toBeInTheDocument();
    expect((await row('ether2')).queryByText('Down')).not.toBeInTheDocument();
    expect((await row('ether3')).getByText('Down')).toBeInTheDocument();
    expect(screen.queryByText(/gateways together/)).not.toBeInTheDocument();
  });

  it('stay as they were on a server that does not say it', async () => {
    reply('get', /interfaces$/, page([iface('ether1', {})]));
    open('interfaces');
    expect(await screen.findByText(/rows from all 2 gateways together/)).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Gateway' })).not.toBeInTheDocument();
    expect(screen.getByText('Down')).toBeInTheDocument();
  });
});
