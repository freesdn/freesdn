// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the orchestration page says is what the replies say (UI review 27.01, group gateway):
 *
 * - "Import from brain" and "Distribute to limbs" answer 200 with only `errors` when nothing was done; the page
 *   said "Import complete" / "Distribution complete".
 * - Alignment: devices that could not be read, a site with no role map and a failed read are not 100% or 0%.
 * - Resolving a drift event refreshes the list, and does not claim the device was changed.
 * - A new VLAN sends a DHCP range only when DHCP is on, and asks for it then.
 * - Applying a template creates a VLAN in FreeSDN; it distributes nothing.
 * - The distribution log names the VLAN and the site, a failed rollback is a failure, and a run without steps
 *   says so.
 * - Cut lists say so, and lists without a gateway in the reply say they cover every gateway.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { canonicalVlans, distributions, driftEvents } from '@/demo/gatewayOrchFixtures';
import { firewallGateways } from '@/demo/fixtures';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { fillIn } from '@/test-utils/fill';
import { useSiteStore } from '@/stores/siteStore';
import { demoIds } from '@/demo/identity';
import GatewayPage from '../GatewayPage';

type Answer = unknown | ((config: InternalAxiosRequestConfig) => unknown);
const oldAdapter = api.defaults.adapter;
let answers: Array<{ method: string; path: RegExp; answer: Answer }> = [];
let sent: Array<{ method: string; path: string; body: Record<string, unknown>; params: Record<string, unknown> }> = [];

/** The next requests that match answer this; the last one set wins. Everything else is the demo's. */
const reply = (method: string, path: RegExp, answer: Answer) => answers.unshift({ method, path, answer });
class Refusal {
  constructor(readonly status: number, readonly detail: unknown) {}
}
const calls = (method: string, path: RegExp) => sent.filter((s) => s.method === method && path.test(s.path));

beforeEach(() => {
  answers = [];
  sent = [];
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const method = String(config.method);
    const path = String(config.url).split('?')[0];
    const body = typeof config.data === 'string' && config.data ? JSON.parse(config.data) : {};
    sent.push({ method, path, body, params: (config.params ?? {}) as Record<string, unknown> });
    const hit = answers.find((a) => a.method === method && a.path.test(path));
    if (!hit) return (await demoAxiosAdapter(config)) as AxiosResponse;
    const value = typeof hit.answer === 'function' ? (hit.answer as (c: InternalAxiosRequestConfig) => unknown)(config) : hit.answer;
    if (value instanceof Refusal) {
      const response = { config, status: value.status, statusText: '', headers: {}, data: { detail: value.detail } } as AxiosResponse;
      throw new AxiosError('Request failed', 'ERR', config, null, response);
    }
    return { config, status: 200, statusText: 'OK', headers: {}, data: value } as AxiosResponse;
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useSiteStore.setState({ selectedSiteId: null });
});

const open = (tab: string) =>
  renderWithProviders(<GatewayPage />, {
    initialPath: `/firewall/orchestration${tab ? `/${tab}` : ''}`,
    routePath: '/firewall/orchestration/*',
  });

const ALIGNED = {
  site_id: demoIds.hq, total_vlans: 1, aligned: 1, missing: 0, modified: 0, extra: 0, errored: 0, score: 100, errors: [],
  items: [{ vlan_id: 30, vlan_name: 'Guest', device_id: 'dev-fw-hq', device_type: 'gateway', device_role: 'brain', status: 'aligned', details: {} }],
};

describe('Import from brain', () => {
  beforeEach(() => reply('get', /\/alignment$/, ALIGNED));

  it('is a failure when the reply only carries errors', async () => {
    reply('post', /reconciliation\/.*\/import$/, {
      created: 0, updated: 0, unchanged: 0, vlans: [], errors: ['Timeout reading VLANs from brain'],
    });
    const user = userEvent.setup();
    open('reconciliation');
    await user.click(await screen.findByRole('button', { name: /Import from brain/ }));
    expect(await screen.findByText('Import failed')).toBeInTheDocument();
    expect(screen.getByText(/Nothing was imported: Timeout reading VLANs from brain/)).toBeInTheDocument();
    expect(screen.queryByText('Import complete')).not.toBeInTheDocument();
  });

  it('is incomplete, not failed, when it read the VLANs and left something alone', async () => {
    reply('post', /reconciliation\/.*\/import$/, {
      created: 0, updated: 0, unchanged: 4, vlans: [], errors: ['VLAN 30 is on the brain more than once'],
    });
    const user = userEvent.setup();
    open('reconciliation');
    await user.click(await screen.findByRole('button', { name: /Import from brain/ }));
    expect(await screen.findByText('Import incomplete')).toBeInTheDocument();
    expect(screen.getByText(/4 unchanged. Problems: VLAN 30 is on the brain more than once/)).toBeInTheDocument();
    expect(screen.queryByText('Import failed')).not.toBeInTheDocument();
  });

  it('counts what it created, updated and left alone', async () => {
    reply('post', /reconciliation\/.*\/import$/, { created: 2, updated: 1, unchanged: 4, vlans: [], errors: [] });
    const user = userEvent.setup();
    open('reconciliation');
    await user.click(await screen.findByRole('button', { name: /Import from brain/ }));
    expect(await screen.findByText('Import complete')).toBeInTheDocument();
    expect(screen.getByText(/2 created, 1 updated, 4 unchanged/)).toBeInTheDocument();
    expect(screen.queryByText(/Not on the brain/)).not.toBeInTheDocument();
  });

  it('names the VLANs that only FreeSDN has: a distribution sends them all the same', async () => {
    reply('post', /reconciliation\/.*\/import$/, {
      created: 0, updated: 0, unchanged: 4, vlans: [], errors: [],
      orphaned: [{ canonical_vlan_uuid: 'v-40', vlan_id: 40, name: 'Guests', subnet: null, reason: 'exists in canonical state but not on brain' }],
    });
    const user = userEvent.setup();
    open('reconciliation');
    await user.click(await screen.findByRole('button', { name: /Import from brain/ }));
    expect(await screen.findByText('Import complete')).toBeInTheDocument();
    expect(screen.getByText(/4 unchanged\. Not on the brain: VLAN 40 \(Guests\)\./)).toBeInTheDocument();
  });
});

describe('Distribute to limbs', () => {
  it('is a failure with the reason when the reply only carries errors', async () => {
    reply('get', /\/alignment$/, ALIGNED);
    reply('post', /reconciliation\/.*\/distribute$/, {
      distributed: 0, skipped: 0, failed: 0, details: [], errors: ['No limb devices assigned'], partial_failure: false, failed_devices: [],
    });
    const user = userEvent.setup();
    open('reconciliation');
    await user.click(await screen.findByRole('button', { name: /Distribute to limbs/ }));
    expect(await screen.findByText('Distribution failed')).toBeInTheDocument();
    expect(screen.getByText(/Nothing was sent to the limbs: No limb devices assigned/)).toBeInTheDocument();
    expect(screen.queryByText(/0 failed/)).not.toBeInTheDocument();
  });

  it('counts VLAN writes, not devices, and says why the limb refused', async () => {
    // One limb, four VLANs: the reply counts each write, stops at the first refusal and gives the reason in `details`.
    reply('get', /\/alignment$/, ALIGNED);
    const write = (vlan_id: number, action: string, error?: string) => ({ device_id: 'sw-1', vlan_id, action, error });
    reply('post', /reconciliation\/.*\/distribute$/, {
      distributed: 2, skipped: 1, failed: 1, errors: [], partial_failure: true, failed_devices: ['sw-1'],
      details: [
        write(10, 'created'), write(20, 'created'), write(30, 'failed', 'the port profile is in use'),
        write(40, 'not_applied', 'not applied: sw-1:30 failed first'),
      ],
    });
    const user = userEvent.setup();
    open('reconciliation');
    await user.click(await screen.findByRole('button', { name: /Distribute to limbs/ }));
    expect(await screen.findByText('Distribution incomplete')).toBeInTheDocument();
    expect(screen.getByText('VLAN writes that landed and stay: 2. Not landed: 2. Reasons: the port profile is in use')).toBeInTheDocument();
    expect(screen.queryByText(/2 limb devices/)).not.toBeInTheDocument();
  });
});

describe('Alignment', () => {
  it('shows no score when no device could be read, and says why', async () => {
    reply('get', /\/alignment$/, {
      ...ALIGNED, total_vlans: 3, aligned: 0, errored: 1, score: 100,
      items: [{
        vlan_id: 0, vlan_name: '', device_id: 'dev-fw-hq', device_type: 'gateway', device_role: 'brain', status: 'error',
        details: { error: 'ConnectTimeout', message: 'The gateway did not answer within 15 s' },
      }],
    });
    open('reconciliation');
    const score = (await screen.findByText('Alignment score')).parentElement!;
    expect(within(score).getByText('-')).toBeInTheDocument();
    expect(screen.queryByText('100%')).not.toBeInTheDocument();
    const unread = screen.getByText('Not read', { selector: 'p' }).parentElement!;
    expect(within(unread).getByText('1')).toBeInTheDocument();
    expect(screen.getByText('The gateway did not answer within 15 s')).toBeInTheDocument();
    expect(screen.getByRole('cell', { name: 'Brain' })).toBeInTheDocument();
    expect(screen.queryByRole('cell', { name: '0' })).not.toBeInTheDocument();
  });

  it('counts modified VLANs and labels every status', async () => {
    const item = { ...ALIGNED.items[0], device_role: 'limb' };
    reply('get', /\/alignment$/, {
      ...ALIGNED, modified: 1, aligned: 1, score: 50,
      items: [item, { ...item, vlan_id: 40, status: 'modified' }],
    });
    open('reconciliation');
    const modified = (await screen.findByText('Modified', { selector: 'p' })).parentElement!;
    expect(within(modified).getByText('1')).toBeInTheDocument();
    expect(screen.getByText('50%')).toBeInTheDocument();
    expect(screen.getByRole('cell', { name: 'Modified' })).toBeInTheDocument();
    expect(screen.getAllByRole('cell', { name: 'Limb' })).toHaveLength(2);
  });

  // The reply names a device by its id only: two limbs read "dev-gw-h…" and "11111111…".
  it('names the gateway or controller of each row', async () => {
    const item = ALIGNED.items[0];
    reply('get', /\/alignment$/, {
      ...ALIGNED, aligned: 3,
      items: [{ ...item, device_id: firewallGateways[0].id }, { ...item, device_id: demoIds.omada, device_type: 'controller', device_role: 'limb' }, { ...item, device_id: 'gone-0001-2', device_role: 'limb' }],
    });
    open('reconciliation');
    expect(await screen.findByRole('cell', { name: firewallGateways[0].name })).toBeInTheDocument();
    expect(await screen.findByRole('cell', { name: 'Omada OC300 - HQ' })).toBeInTheDocument();
    expect(screen.getByRole('cell', { name: 'gone-000…' })).toBeInTheDocument();
  });

  it('points to the import wizard when the site has no role map', async () => {
    reply('get', /\/alignment$/, new Refusal(404, 'No role map for this site'));
    open('reconciliation');
    const link = await screen.findByRole('link', { name: /Import wizard/ });
    expect(link).toHaveAttribute('href', '/firewall/orchestration/import');
    expect(screen.queryByText('0%')).not.toBeInTheDocument();
  });

  it('says a failed read failed, with a retry', async () => {
    reply('get', /\/alignment$/, new Refusal(500, 'Alignment check failed'));
    const user = userEvent.setup();
    open('reconciliation');
    expect(await screen.findByText('Alignment check failed')).toBeInTheDocument();
    expect(screen.queryByText('0%')).not.toBeInTheDocument();
    reply('get', /\/alignment$/, ALIGNED);
    await user.click(screen.getByRole('button', { name: /Try again|Retry/ }));
    expect(await screen.findByText('100%')).toBeInTheDocument();
  });
});

describe('Drift', () => {
  it('shows no counts when the summary could not be read', async () => {
    reply('get', /\/drift\/summary$/, new Refusal(500, 'boom'));
    open('drift');
    expect(await screen.findByText('Some data failed to load. Results may be incomplete.')).toBeInTheDocument();
    const total = screen.getByText('Total').parentElement!;
    expect(within(total).getByText('-')).toBeInTheDocument();
  });

  it('shows no counts on the dashboard when the overview could not be read', async () => {
    reply('get', /\/dashboard\/overview$/, new Refusal(500, 'boom'));
    open('');
    expect(await screen.findByText('Some data failed to load. Results may be incomplete.')).toBeInTheDocument();
    expect(screen.queryByText('0', { exact: true })).not.toBeInTheDocument();
  });

  it('refreshes the list and the counts after a resolution, and does not say the device was changed', async () => {
    const event = driftEvents.find((e) => e.site_id === demoIds.hq && e.resolution === 'pending')!;
    let resolved = false;
    reply('get', /\/drift\/events$/, () => ({
      items: [resolved ? { ...event, resolution: 'manually_fixed' } : event], total: 1, limit: 100, offset: 0,
    }));
    reply('post', /\/drift\/events\/.*\/resolve$/, () => {
      resolved = true;
      return { ...event, resolution: 'manually_fixed' };
    });
    const user = userEvent.setup();
    open('drift');
    // The first counts are in: a refresh while they are still being read sends no second request.
    const total = (await screen.findByText('Total')).parentElement!;
    await waitFor(() => expect(within(total).queryByText('-')).not.toBeInTheDocument());
    await user.click(await screen.findByRole('button', { name: /^Actions for / }));
    const before = calls('get', /\/drift\/summary$/).length;
    await user.click(await screen.findByRole('menuitem', { name: /Re-apply/ }));
    expect(await screen.findByText('Manually fixed')).toBeInTheDocument();
    expect(calls('get', /\/drift\/summary$/).length).toBeGreaterThan(before);
    expect(screen.getByText(/FreeSDN has not changed the device yet/)).toBeInTheDocument();
  });

  it('asks before a re-apply that may cut FreeSDN off, and a "no" leaves the event open', async () => {
    const event = driftEvents.find((e) => e.site_id === demoIds.hq && e.resolution === 'pending')!;
    reply('get', /\/drift\/events$/, { items: [event], total: 1, limit: 100, offset: 0 });
    reply('post', /\/drift\/events\/.*\/resolve$/, (config: InternalAxiosRequestConfig) => (config.params?.confirmed
      ? { ...event, resolution: 'manually_fixed' }
      : new Refusal(409, { type: 'confirmation_required', message: 'This could cut FreeSDN off from the router edge-1: it comes in by vlan30. Nothing was changed; send it again with confirmed=true to proceed' })));
    const user = userEvent.setup();
    open('drift');
    const reapply = async () => {
      await user.click(await screen.findByRole('button', { name: /^Actions for / }));
      await user.click(await screen.findByRole('menuitem', { name: /Re-apply/ }));
      const dialog = await screen.findByRole('alertdialog', { name: /Continue anyway/ });
      expect(dialog).toHaveTextContent('it comes in by vlan30.');
      return dialog;
    };
    await user.click(within(await reapply()).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(screen.queryByText(/FreeSDN has not changed the device yet/)).not.toBeInTheDocument();
    await user.click(within(await reapply()).getByRole('button', { name: 'Continue' }));
    expect(await screen.findByText(/FreeSDN has not changed the device yet/)).toBeInTheDocument();
    expect(calls('post', /\/resolve$/).map((c) => c.params.confirmed)).toEqual([undefined, undefined, true]);
  }, 20_000);

  it.each([
    ['resource_modified', 'vlan'], ['resource_added', 'dhcp_scope'], ['resource_missing', 'dns_record'],
  ])('offers no re-apply for %s of a %s, which the server refuses', async (drift_type, resource_type) => {
    const missing = driftEvents.find((e) => e.drift_type === 'resource_missing' && e.resolution === 'pending')!;
    const other = { ...missing, id: 'c7300000-0000-4000-8000-0000000000aa', drift_type, resource_type, message: 'The other one.' };
    reply('get', /\/drift\/events$/, { items: [missing, other], total: 2, limit: 100, offset: 0 });
    const user = userEvent.setup();
    open('drift');
    const menuOf = async (message: string) => {
      const row = (await screen.findByText(message)).closest('tr')!;
      await user.click(within(row).getByRole('button', { name: /^Actions for / }));
      const names = (await screen.findAllByRole('menuitem')).map((item) => item.textContent?.trim());
      await user.keyboard('{Escape}');
      return names;
    };
    const offered = await menuOf(missing.message);
    expect(offered).toHaveLength(3);
    expect(await menuOf('The other one.')).toEqual(offered.filter((name) => !/Re-apply/.test(name!)));
  }, 20_000);

  it('does not say every device was checked when the check found nothing new', async () => {
    reply('post', /\/drift\/check\//, { new_events: 0, events: [] });
    const user = userEvent.setup();
    open('drift');
    await user.click(await screen.findByRole('button', { name: /Run drift check/ }));
    expect(await screen.findByText(/could not be read/)).toBeInTheDocument();
  });

  it('labels an event whose resource is gone', async () => {
    reply('get', /\/drift\/events$/, { items: [{ ...driftEvents[0], resolution: 'obsolete' }], total: 1, limit: 100, offset: 0 });
    open('drift');
    expect(await screen.findByText('No longer applies')).toBeInTheDocument();
  });
});

// The bar had no retry, and the dashboard has no refresh: only a reload of the browser brought the numbers back. It
// also stayed when the reader went on to a tab whose own reads had all come.
describe('some data failed to load', { timeout: 20_000 }, () => {
  const bar = 'Some data failed to load. Results may be incomplete.';

  it('reads again, on request, only what failed', async () => {
    let down = true;
    reply('get', /\/dashboard\/overview$/, () => (down ? new Refusal(503, 'Down') : { total_vlans: 41, total_role_maps: 1, total_distributions: 1, open_drift_events: 1 }));
    const user = userEvent.setup();
    open('');
    expect(await screen.findByText(bar)).toBeInTheDocument();
    down = false;
    const drift = calls('get', /\/drift\/summary$/).length;
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('41')).toBeInTheDocument();
    expect(screen.queryByText(bar)).toBeNull();
    expect(calls('get', /\/drift\/summary$/)).toHaveLength(drift);
  });

  it('is not said on a tab whose own reads all came', async () => {
    reply('get', /\/dashboard\/overview$/, () => new Refusal(503, 'Down'));
    const user = userEvent.setup();
    open('');
    expect(await screen.findByText(bar)).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: /Templates/ }));
    expect(await screen.findByRole('button', { name: /Create template/ })).toBeInTheDocument();
    expect(screen.queryByText(bar)).toBeNull();
  });
});

it('does not call a run that waits, or still runs, one that never started or ended', async () => {
  const run = { ...distributions[0], resource_type: 'vlan', site_id: demoIds.hq, status: 'pending', started_at: null, completed_at: null };
  reply('get', /\/firewall\/distribution$/, { items: [run], total: 1, limit: 100, offset: 0 });
  open('distribution');
  const row = (await screen.findByText('Pending')).closest('tr')!;
  expect(row).not.toHaveTextContent('Never');
  for (const button of within(row).queryAllByRole('button')) expect(button).not.toHaveAccessibleName(/Never/);
});

describe('Create VLAN', () => {
  async function fillVlan(user: ReturnType<typeof userEvent.setup>) {
    await user.click(await screen.findByRole('button', { name: /Create VLAN/ }));
    const dialog = await screen.findByRole('dialog');
    await user.clear(within(dialog).getByLabelText('VLAN ID'));
    await fillIn(user, within(dialog).getByLabelText('VLAN ID'), '77');
    await fillIn(user, within(dialog).getByLabelText('Name'), 'Lab');
    await fillIn(user, within(dialog).getByLabelText('Subnet'), '10.77.0.0/24');
    await fillIn(user, within(dialog).getByLabelText('Gateway IP'), '10.77.0.1');
    return dialog;
  }

  // It started as 0: no VLAN has that number, it hid the example, and 30 typed in front of it became 300.
  it.each([['vlans', /Create VLAN/], ['templates', /Create template/]] as const)('starts without a VLAN ID (%s)', async (tab, button) => {
    const user = userEvent.setup();
    open(tab);
    await user.click(await screen.findByRole('button', { name: button }));
    const dialog = await screen.findByRole('dialog');
    const id = within(dialog).getByLabelText('VLAN ID');
    expect(id).toHaveDisplayValue('');
    await user.click(within(dialog).getByRole('button', { name: button }));
    expect(await within(dialog).findByText('VLAN ID must be 1-4094')).toBeInTheDocument();
    expect(calls('post', /^\/firewall\//)).toHaveLength(0);
    await user.type(id, '30');
    expect(id).toHaveValue(30);
  }, 20_000);

  it('sends no DHCP range when DHCP is off', async () => {
    reply('post', /^\/firewall\/vlans$/, canonicalVlans[0]);
    const user = userEvent.setup();
    open('vlans');
    const dialog = await fillVlan(user);
    await user.click(within(dialog).getByRole('checkbox', { name: 'Enable DHCP' }));
    await user.click(within(dialog).getByRole('button', { name: 'Create VLAN' }));
    await waitFor(() => expect(calls('post', /^\/firewall\/vlans$/)).toHaveLength(1));
    expect(calls('post', /^\/firewall\/vlans$/)[0].body).toMatchObject({
      vlan_id: 77, dhcp_enabled: false, dhcp_range_start: null, dhcp_range_end: null,
    });
  }, 20_000);

  it('asks for the range when DHCP is on', async () => {
    reply('post', /^\/firewall\/vlans$/, canonicalVlans[0]);
    const user = userEvent.setup();
    open('vlans');
    const dialog = await fillVlan(user);
    await user.click(within(dialog).getByRole('button', { name: 'Create VLAN' }));
    expect(await within(dialog).findAllByText('Required')).toHaveLength(2);
    expect(calls('post', /^\/firewall\/vlans$/)).toHaveLength(0);
    await fillIn(user, within(dialog).getByLabelText('DHCP range start'), '10.77.0.50');
    await fillIn(user, within(dialog).getByLabelText('DHCP range end'), '10.77.0.99');
    await user.click(within(dialog).getByRole('button', { name: 'Create VLAN' }));
    await waitFor(() => expect(calls('post', /^\/firewall\/vlans$/)).toHaveLength(1));
    expect(calls('post', /^\/firewall\/vlans$/)[0].body).toMatchObject({
      dhcp_enabled: true, dhcp_range_start: '10.77.0.50', dhcp_range_end: '10.77.0.99',
    });
  }, 20_000);
});

describe('Apply a template', () => {
  it('says it creates the VLAN and distributes nothing', async () => {
    reply('post', /\/templates\/.*\/apply/, canonicalVlans[0]);
    const user = userEvent.setup();
    open('templates');
    await user.click((await screen.findAllByRole('button', { name: /^Actions for / }))[0]);
    await user.click(await screen.findByRole('menuitem', { name: 'Apply to a site' }));
    const dialog = await screen.findByRole('dialog', { name: /Apply to a site/ });
    expect(within(dialog).getByText(/Nothing is sent to a device/)).toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: /Distribute/ })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('combobox'));
    await user.click((await screen.findAllByRole('option'))[0]);
    await user.click(within(dialog).getByRole('button', { name: 'Create VLAN' }));
    expect(await screen.findByText('VLAN created in FreeSDN')).toBeInTheDocument();
    expect(screen.queryByText(/pushed|distributed/i)).not.toBeInTheDocument();
  });
});

describe('Distribution log', () => {
  const create = distributions.find((d) => d.site_id === demoIds.hq && d.action === 'create')!;
  const vlan = canonicalVlans.find((v) => v.id === create.resource_id)!;

  it('names the VLAN and the site of each run, in the rollback question too', async () => {
    const user = userEvent.setup();
    reply('get', /\/firewall\/distribution$/, { items: [create], total: 1, limit: 200, offset: 0 });
    open('distribution');
    expect(await screen.findByRole('cell', { name: `${vlan.vlan_id} ${vlan.name}` })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Rollback/ }));
    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByText(new RegExp(`${vlan.vlan_id} ${vlan.name}`))).toBeInTheDocument();
  });

  it('offers neither rollback nor retry on a run that was rolled back, and a retry on its failed removal', async () => {
    const rows = [
      { ...create, id: 'left', status: 'completed', rollback_executed: true },
      { ...create, id: 'failed', status: 'failed', rollback_executed: true },
      { ...create, id: 'undo', action: 'delete', status: 'failed', rollback_executed: false },
    ];
    reply('get', /\/firewall\/distribution$/, { items: rows, total: 3, limit: 200, offset: 0 });
    open('distribution');
    expect(await screen.findAllByRole('cell', { name: `${vlan.vlan_id} ${vlan.name}` })).toHaveLength(3);
    expect(screen.queryByRole('button', { name: /^Rollback / })).not.toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: /^Retry / })).toHaveLength(1);
  });

  it('says a deleted VLAN is deleted', async () => {
    reply('get', /\/firewall\/distribution$/, {
      items: [{ ...create, resource_id: '99999999-9999-4999-8999-999999999999' }], total: 1, limit: 200, offset: 0,
    });
    open('distribution');
    expect(await screen.findByText('Deleted VLAN')).toBeInTheDocument();
  });

  it('reports a failed rollback as failed, with its reason', async () => {
    reply('get', /\/firewall\/distribution$/, { items: [create], total: 1, limit: 200, offset: 0 });
    reply('post', /\/rollback$/, { ...create, id: 'undo-1', action: 'delete', status: 'failed', error_message: 'The gateway refused the delete' });
    const user = userEvent.setup();
    open('distribution');
    await user.click(await screen.findByRole('button', { name: /Rollback/ }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Rollback' }));
    expect(await screen.findByText('Rollback failed')).toBeInTheDocument();
    expect(screen.getByText('The gateway refused the delete')).toBeInTheDocument();
    expect(screen.queryByText('Rollback started')).not.toBeInTheDocument();
  });

  it('says so when a run recorded no steps', async () => {
    reply('get', /\/firewall\/distribution$/, { items: [create], total: 1, limit: 200, offset: 0 });
    reply('get', /\/firewall\/distribution\/[^/]+$/, { ...create, plan: {}, step_results: [] });
    const user = userEvent.setup();
    open('distribution');
    await user.click(await screen.findByRole('button', { name: /^Steps of / }));
    expect(await screen.findByText('No steps recorded for this run.')).toBeInTheDocument();
  });
});

describe('Imported lists', () => {
  const rule = (n: number) => ({
    id: `r-${n}`, external_id: `r-${n}`, rule_index: n, name: `Rule ${n}`, description: null, direction: 'in', action: 'pass',
    protocol: 'tcp', source: {}, destination: {}, is_enabled: n === 1, hit_count: 0, last_hit: null, last_synced_at: null,
  });

  it('asks for the most rows it may and says when the list is cut', async () => {
    reply('get', /firewall-rules$/, { items: [rule(1), rule(2)], total: 1234, limit: 1000, offset: 0 });
    open('firewall-rules');
    expect(await screen.findByText(/cut at 2 rows: there are 1,234 firewall rules/)).toBeInTheDocument();
    expect(calls('get', /firewall-rules$/)[0].params).toMatchObject({ limit: 1000 });
    expect(screen.getByRole('img', { name: 'On' })).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Off' })).toBeInTheDocument();
  });

  it('does not call a whole list cut', async () => {
    reply('get', /firewall-rules$/, { items: [rule(1)], total: 1, limit: 1000, offset: 0 });
    open('firewall-rules');
    expect(await screen.findByText('Rule 1')).toBeInTheDocument();
    expect(screen.queryByText(/cut at/)).not.toBeInTheDocument();
  });

  it('names the gateway of each row, or says the rows cover every gateway when an older server does not', async () => {
    useSiteStore.setState({ selectedSiteId: null });
    const { unmount } = open('firewall-rules');
    expect(await screen.findByRole('columnheader', { name: 'Gateway' })).toBeInTheDocument();
    expect(screen.queryByText(/gateways together/)).not.toBeInTheDocument();
    unmount();
    reply('get', /firewall-rules$/, { items: [rule(1)], total: 1, limit: 1000, offset: 0 });
    open('firewall-rules');
    expect(await screen.findByText(/rows from all \d+ gateways together/)).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Gateway' })).not.toBeInTheDocument();
  });

  it('names the gateway of a DHCP lease', async () => {
    reply('get', /^\/firewall\/gateways$/, { items: [{ id: 'gw-1', name: 'HQ firewall' }], total: 1 });
    reply('get', /dhcp-leases$/, {
      items: [{
        id: 'l-1', organization_id: 'o', site_id: demoIds.hq, device_id: 'gw-1', ip_address: '10.0.0.9', mac_address: '02:00:00:00:00:09',
        hostname: null, interface: 'lan', status: 'active', last_synced_at: null,
      }], total: 1, limit: 2000, offset: 0,
    });
    open('dhcp');
    expect(await screen.findByRole('cell', { name: 'HQ firewall' })).toBeInTheDocument();
  });

  it('shows no state for a tunnel whose state is not known', async () => {
    const tunnel = (id: string, status: string) => ({
      id, external_id: id, name: id, description: null, vpn_type: 'wireguard', status,
      local_config: {}, remote_config: {}, stats: {}, last_synced_at: null,
    });
    reply('get', /vpn-tunnels$/, { items: [tunnel('wg-a', 'unknown'), tunnel('wg-b', 'down')], total: 2, limit: 500, offset: 0 });
    open('vpn');
    const row = (await screen.findByText('wg-a')).closest('tr')!;
    expect(within(row).queryByText('Down')).not.toBeInTheDocument();
    expect(within(screen.getByText('wg-b').closest('tr')!).getByText('Down')).toBeInTheDocument();
  });
});

it('brings the steps of an opened run into view, named by its VLAN: their card stands under the whole list', async () => {
  const user = userEvent.setup();
  const shown: string[] = [];
  const run = distributions.find((d) => d.action === 'update' && canonicalVlans.some((v) => v.id === d.resource_id && v.vlan_id === 30))!;
  reply('get', new RegExp(`/firewall/distribution/${run.id}$`), {
    ...run, plan: {}, step_results: [{ tier: 0, device_id: 'dev-fw-hq', action: 'verify_reachable', status: 'success', duration_ms: 4 }],
  });
  const scroll = vi.spyOn(Element.prototype, 'scrollIntoView').mockImplementation(function (this: Element) {
    shown.push(this.textContent ?? '');
  });
  try {
    open('distribution');
    const row = (await screen.findAllByText('30 Voice'))[0].closest('tr')!;
    await user.click(within(row).getByRole('button', { name: /^Steps of / }));
    expect(await screen.findByText('Step details · Update VLAN 30 Voice')).toBeInTheDocument();
    expect(shown[shown.length - 1] ?? 'nothing').toContain('Step details · Update VLAN 30 Voice');
  } finally {
    scroll.mockRestore();
  }
});
