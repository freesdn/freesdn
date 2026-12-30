// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The PBX page, until 2026-12-21: a failed or running read showed 0 calls, "Disconnected" and "No extensions synced
 * yet"; a trunk set to register was "Registered"; queue numbers the PBX never sent were 0, an IVR's timeout 10 s, a
 * route's destination blank; and some changes were staged that FreePBX would never see.
 */
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { useUIStore } from '@/stores';
import { renderWithProviders } from '@/test-utils';
import PBXDetailPage from '../PBXDetailPage';
import { failWith, fakeApi } from './fakeApi';

const PBX_ID = 'cccccccc-1111-4222-8333-444455556670';
const pbx = { id: PBX_ID, name: 'Lab PBX', pbx_type: 'freepbx', ip_address: '192.0.2.60', api_port: 443, sip_port: 5060, is_active: true };
const dashboard = {
  pbx_id: PBX_ID, name: 'Lab PBX', pbx_type: 'freepbx', status: 'online', ip_address: '192.0.2.60', total_extensions: 12,
  online_extensions: 9, total_trunks: 2, active_calls: 0, calls_today: 3, voicemail_boxes: 0, unread_voicemails: 0,
  ring_groups: 1, queues: 1, ivrs: 1, dids: 1, ami_connected: true, ari_connected: false, rest_available: true,
  last_sync: '2026-12-21T10:00:00Z', needs_reload: false,
};
// The rows as today's backend passes them on: the PBX's own fields, nothing filled in.
const trunk = { trunkid: '1', name: 'Provider', tech: 'pjsip', registration: 'send', status: 'registered', maxchans: '8' };
const queue = { name: 'Support', extension: '700' };
const extension = { id: 'e1', extension_number: '101', display_name: 'Alice', is_active: true, voicemail_enabled: false, settings: {} };

let replies: Record<string, unknown>;
const { sent, writes } = fakeApi(({ method, path }) => {
  if (method !== 'GET') return { id: 'c1', status: 'pending' };
  if (path === `/voip/pbx/${PBX_ID}`) return pbx;
  if (path.startsWith('/gateway-freepbx-')) return [];
  const key = path.replace(`/voip/pbx/${PBX_ID}/`, '');
  const reply = replies[key];
  if (typeof reply === 'function') return (reply as () => unknown)();
  return reply;
});
const items = (...rows: unknown[]) => ({ items: rows, total: rows.length });
const fails = () => { throw failWith(502, 'The database did not answer.'); };
const open = (tab: string) =>
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/${tab}`, routePath: '/voip/pbx/:id/:tab' });

beforeEach(() => {
  replies = { dashboard, extensions: items(extension), trunks: items(trunk), queues: items(queue) };
  act(() => useUIStore.setState({ readOnlyMode: false }));
});

describe('the overview', () => {
  /** The value and the line under it of one stat card. */
  const card = async (title: string) => (await screen.findByText(title, { selector: 'p' })).parentElement!;

  it('says what was not read, not 0, disconnected or never', async () => {
    replies = { dashboard: fails, extensions: fails, trunks: fails, queues: fails };
    open('overview');
    expect((await screen.findAllByText('Could not be read', undefined, { timeout: 8000 })).length).toBeGreaterThan(5);
    expect(screen.getAllByText('Not read')).toHaveLength(3);
    await waitFor(() => expect(screen.getAllByText('The database did not answer.').length).toBeGreaterThanOrEqual(3));
    for (const wrong of ['Disconnected', 'Never', 'No extensions synced yet', /click Sync to load/, '0 online']) {
      expect(screen.queryByText(wrong)).not.toBeInTheDocument();
    }
  }, 15000);

  it('claims nothing while the reads run', async () => {
    const never = () => new Promise(() => {});
    replies = { dashboard: never, extensions: never, trunks: never, queues: never };
    open('overview');
    expect(await screen.findAllByText('Checking…')).toHaveLength(3);
    for (const wrong of ['Disconnected', 'Never', 'No extensions synced yet', /click Sync to load/, '0']) {
      expect(screen.queryByText(wrong)).not.toBeInTheDocument();
    }
  });

  it('counts calls and registered extensions only with the AMI connected', async () => {
    open('overview');
    expect(within(await card('Extensions')).getByText('9 registered')).toBeInTheDocument();
    expect(within(await card('Active calls')).getByText('0')).toBeInTheDocument();
  });

  it('cannot see calls when the AMI is not connected', async () => {
    replies.dashboard = { ...dashboard, ami_connected: false, online_extensions: 0 };
    open('overview');
    expect(within(await card('Active calls')).getByText('-')).toBeInTheDocument();
    expect(within(await card('Active calls')).getByText('Needs the AMI connection')).toBeInTheDocument();
    expect(within(await card('Extensions')).queryByText(/registered/i)).not.toBeInTheDocument();
  });

  it('shows no queue number the PBX did not send, and no trunk as online', async () => {
    open('overview');
    const queueCard = (await screen.findByText('Support')).closest('.bg-card') as HTMLElement;
    expect(within(queueCard).getAllByText('-')).toHaveLength(3);
    expect(within(await card('SIP trunks')).getByText('From the last sync')).toBeInTheDocument();
    expect(screen.getByText('Set to register')).toBeInTheDocument();
    expect(screen.getByText('- / 8 channels')).toBeInTheDocument();
  });
});

describe('trunks', () => {
  it('says what is set, not that the trunk is registered', async () => {
    replies.trunks = items(trunk, { ...trunk, trunkid: '2', name: 'Broken', status: 'unregistered' });
    replies['trunks/1'] = trunk;
    const user = userEvent.setup();
    open('trunks');
    const row = (await screen.findByText('Provider')).closest('tr')!;
    expect(within(row).getByText('Set to register')).toBeInTheDocument();
    expect(within(row).getByText('- / 8')).toBeInTheDocument();
    expect(screen.queryByText('Registered')).not.toBeInTheDocument();
    expect(screen.getByText('From the last sync')).toBeInTheDocument();
    await user.click(row);
    const sheet = await screen.findByRole('dialog');
    expect(within(sheet).getByText('Set to register')).toBeInTheDocument();
    expect(within(sheet).getByText('How many are in use is not read')).toBeInTheDocument();
  });
});

describe('queues', () => {
  it('shows "-" for what the PBX did not send, in the list and in the sheet', async () => {
    const user = userEvent.setup();
    open('queues');
    const row = (await screen.findByText('Support')).closest('tr')!;
    expect(within(row).getAllByText('-')).toHaveLength(5);
    expect(screen.getByText('From the last sync')).toBeInTheDocument();
    await user.click(row);
    const sheet = await screen.findByRole('dialog');
    expect(within(sheet).queryByText('0')).not.toBeInTheDocument();
    expect(within(sheet).queryByText('ringall')).not.toBeInTheDocument();
    expect(within(sheet).queryByText('No members in this queue')).not.toBeInTheDocument();
  });

  it('names the strategy in the sheet', async () => {
    replies.queues = items({ ...queue, strategy: 'leastrecent', members: [] });
    const user = userEvent.setup();
    open('queues');
    await user.click(await screen.findByText('Support'));
    const sheet = await screen.findByRole('dialog');
    expect(within(sheet).getByText('Least recent')).toBeInTheDocument();
    expect(within(sheet).getByText('No members in this queue')).toBeInTheDocument();
  });
});

it('shows no timeout, direct dial or options of an IVR menu that were not read, and no columns for them', async () => {
  replies.ivrs = items({ id: '1', name: 'Main menu' });
  const user = userEvent.setup();
  open('ivr');
  const row = (await screen.findByText('Main menu')).closest('tr')!;
  expect(within(row).queryByText('-')).not.toBeInTheDocument();
  for (const column of ['Timeout', 'Direct dial', 'Options']) expect(screen.queryByText(column)).not.toBeInTheDocument();
  await user.click(row);
  const sheet = await screen.findByRole('dialog');
  expect(within(sheet).queryByText('-')).not.toBeInTheDocument();
  expect(within(sheet).queryByText('Timeout')).not.toBeInTheDocument();
  expect(within(sheet).queryByText(/10 s/)).not.toBeInTheDocument();
  expect(within(sheet).queryByText('Disabled')).not.toBeInTheDocument();
  expect(within(sheet).queryByText('No menu options configured')).not.toBeInTheDocument();
});

it('shows what a server did read of an IVR menu', async () => {
  replies.ivrs = items({ id: '1', name: 'Main menu', timeout: 10, direct_dial: false }, { id: '2', name: 'Night' });
  open('ivr');
  const row = (await screen.findByText('Main menu')).closest('tr')!;
  expect(within(row).getByText(/^10\s?s/)).toBeInTheDocument();
  expect(within(row).getByText('No')).toBeInTheDocument();
  expect(within(screen.getByText('Night').closest('tr')!).getAllByText('-')).toHaveLength(2);
  expect(screen.queryByText('Options')).not.toBeInTheDocument();
});

describe('inbound routes', () => {
  it('says the destination and the CID prefix were not read', async () => {
    replies.dids = items({ extension: '15550100', cidnum: '' });
    open('dids');
    const row = (await screen.findByText('15550100')).closest('tr')!;
    expect(within(row).getAllByText('Not read')).toHaveLength(2);
    expect(within(row).getByRole('button', { name: 'Delete 15550100' })).toBeEnabled();
  });

  it.each([
    [true, 'Yes'], [false, 'No'], ['1', 'Yes'], ['0', 'No'], ['on', 'Yes'], ['off', 'No'], [undefined, '-'],
  ])('writes out the privacy manager the PBX answers with (%s)', async (privacyman, text) => {
    replies.dids = items({ extension: '15550100', cidnum: '', destination: 'x', grppre: 'P', alertinfo: 'A', privacyman });
    open('dids');
    const row = (await screen.findByText('15550100')).closest('tr')!;
    const column = screen.getAllByRole('columnheader').findIndex((h) => h.textContent === 'Privacy');
    expect(within(row).getAllByRole('cell')[column]).toHaveTextContent(new RegExp(`^${text}$`));
  });

  it('stages the delete of a route without a DID number by its empty number and its caller ID', async () => {
    replies.dids = items({ extension: '', cidnum: '15550123', description: 'Catch-all', destination: 'x', grppre: '' });
    const user = userEvent.setup();
    open('dids');
    await user.click(await screen.findByRole('button', { name: 'Delete Catch-all' }));
    await user.click(await screen.findByRole('button', { name: 'Stage delete' }));
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(writes()[0].path).toMatch(/^\/gateway-freepbx-inbound-routes\/.*\/changes\/pbx\.inbound_route\.delete/);
    expect(writes()[0].body).toMatchObject({ target_id: null, payload: { extension: '', cidnum: '15550123' } });
  });
});

describe('active calls', () => {
  it('says calls cannot be seen without the AMI, not that there are none', async () => {
    replies.dashboard = { ...dashboard, ami_connected: false };
    open('active-calls');
    expect(await screen.findByText(/Calls cannot be seen/)).toBeInTheDocument();
    expect(screen.queryByText('No active calls')).not.toBeInTheDocument();
    expect(screen.queryByText('Monitoring…')).not.toBeInTheDocument();
  });

  it('says the same when the server answers that with an error, with no banner', async () => {
    replies.dashboard = { ...dashboard, ami_connected: false };
    replies['active-calls'] = () => { throw failWith(503, 'The active calls could not be read: AMI is not connected for this PBX'); };
    open('active-calls');
    expect(await screen.findByText(/Calls cannot be seen/)).toBeInTheDocument();
    await waitFor(() => expect(sent.filter((r) => r.path.endsWith('/active-calls')).length).toBeGreaterThan(0));
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByText(/could not be read: AMI/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Retry|Try again/ })).not.toBeInTheDocument();
  });

  it('says why two rows are one call: the server counts calls, the rows are channels', async () => {
    replies.dashboard = { ...dashboard, active_calls: 1 };
    replies['active-calls'] = items(
      { channel: 'PJSIP/101-0001', caller_id_num: '101', state: 'Up', duration: 5 },
      { channel: 'PJSIP/102-0002', caller_id_num: '102', state: 'Up', duration: 5 },
    );
    open('active-calls');
    expect(await screen.findByText('PJSIP/102-0002')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /Active calls/ })).toHaveTextContent(/1$/);
    expect(screen.getByText(/One row per channel: a call between two parties has two/)).toBeInTheDocument();
  });

  it('shows no call from before once the AMI is gone, though the dashboard read is older', async () => {
    replies['active-calls'] = items({ channel: 'PJSIP/101-0001', caller_id_num: '101', state: 'Up', duration: 5 });
    const user = userEvent.setup();
    open('active-calls');
    expect(await screen.findByText('PJSIP/101-0001')).toBeInTheDocument();
    replies['active-calls'] = () => { throw failWith(503, 'The active calls could not be read', 'ami_not_connected'); };
    for (const refresh of screen.getAllByRole('button', { name: /Refresh/ })) await user.click(refresh);
    expect(await screen.findByText(/Calls cannot be seen/, undefined, { timeout: 8000 })).toBeInTheDocument();
    expect(screen.queryByText('PJSIP/101-0001')).not.toBeInTheDocument();
  }, 15000);

  it('shows the reason and a retry when the read failed with the AMI connected', async () => {
    replies['active-calls'] = fails;
    open('active-calls');
    expect(await screen.findByText('The database did not answer.', undefined, { timeout: 8000 })).toBeInTheDocument();
    expect(screen.queryByText(/Calls cannot be seen|No active calls/)).not.toBeInTheDocument();
  }, 15000);
});

describe('an extension', () => {
  const openEdit = async (user: ReturnType<typeof userEvent.setup>) => {
    open('extensions');
    await user.click(await screen.findByText('Alice'));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /Edit/ }));
    return screen.findByRole('dialog', { name: /Edit extension 101/ });
  };

  it('says its live state was not read when the reply leaves it out', async () => {
    replies['extensions/101'] = { ...extension, live: null };
    const user = userEvent.setup();
    open('extensions');
    await user.click(await screen.findByText('Alice'));
    expect(await screen.findByText(/live state was not read/)).toBeInTheDocument();
  });

  it('sends the caller ID only when one was typed, and says what a blank field does', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user);
    const stage = within(dialog).getByRole('button', { name: /Stage change/ });
    expect(stage).toBeDisabled();
    expect(within(dialog).getByText(/blank field leaves the caller ID/)).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText('Display name'), ' Smith');
    await user.click(stage);
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(writes()[0].body).toMatchObject({ payload: { name: 'Alice Smith' } });
    expect((writes()[0].body as { payload: object }).payload).not.toHaveProperty('outboundcid');
  });

  it('sends a typed caller ID', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user);
    await user.type(within(dialog).getByLabelText('Outbound caller ID'), '<100>');
    await user.click(within(dialog).getByRole('button', { name: /Stage change/ }));
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect((writes()[0].body as { payload: object }).payload).toEqual({ outboundcid: '<100>' });
  });
});

describe('a ring group', () => {
  const group = { id: 'g1', group_number: '600', name: 'Ring Group 600', ring_strategy: 'ringall', ring_time: 20, members: [], is_active: true };
  const openEdit = async (user: ReturnType<typeof userEvent.setup>) => {
    open('ring-groups');
    await user.click(await screen.findByText('Ring Group 600'));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /Edit/ }));
    return screen.findByRole('dialog', { name: /Edit ring group 600/ });
  };

  it('opens with the description FreePBX sent and stages only a change of it', async () => {
    replies['ring-groups'] = items({ ...group, settings: { synced_data: { description: 'Front desk' } } });
    const user = userEvent.setup();
    const dialog = await openEdit(user);
    const field = within(dialog).getByLabelText('Description');
    const stage = within(dialog).getByRole('button', { name: /Stage change/ });
    expect(field).toHaveValue('Front desk');
    expect(stage).toBeDisabled();
    await user.clear(field);
    expect(stage).toBeDisabled();
    await user.type(field, 'Reception');
    await user.click(stage);
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(writes()[0].body).toMatchObject({ target_id: '600', payload: { description: 'Reception' } });
  });

  it('does not offer an invented name as its description', async () => {
    replies['ring-groups'] = items(group);
    const user = userEvent.setup();
    expect(within(await openEdit(user)).getByLabelText('Description')).toHaveValue('');
  });

  it('is created with a strategy picked from a list, not typed', async () => {
    replies['ring-groups'] = items(group);
    const user = userEvent.setup();
    open('ring-groups');
    await screen.findByText('Ring Group 600');
    await user.click(screen.getByRole('button', { name: /New ring group|Create/ }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('combobox', { name: 'Strategy' })).toHaveTextContent('Ring all');
    fireEvent.keyDown(within(dialog).getByRole('combobox', { name: 'Strategy' }), { key: 'ArrowDown' });
    const options = (await screen.findAllByRole('option')).map((o) => o.textContent);
    expect(options).toEqual(['Ring all', 'Ring all (primary)', 'Hunt', 'Hunt (primary)', 'Memory hunt', 'Memory hunt (primary)', 'First available', 'First not on phone', 'Random']);
  });
});

it('does not offer a call from an extension in read-only mode, and says why', async () => {
  act(() => useUIStore.setState({ readOnlyMode: true }));
  const user = userEvent.setup();
  open('extensions');
  await user.click(await screen.findByText('Alice'));
  const sheet = await screen.findByRole('dialog');
  const call = within(sheet).getByRole('button', { name: 'Call' });
  expect(call).toBeDisabled();
  expect(within(sheet).getByText(/placing and hanging up calls is refused/)).toBeInTheDocument();
  expect(within(sheet).getByRole('button', { name: 'Edit' })).toBeEnabled();
});

it('does not offer Apply config in read-only mode, in either place', async () => {
  replies.dashboard = { ...dashboard, needs_reload: true };
  act(() => useUIStore.setState({ readOnlyMode: true }));
  open('trunks');
  await waitFor(() => expect(screen.getAllByRole('button', { name: /Apply config/i })).toHaveLength(2));
  for (const button of screen.getAllByRole('button', { name: /Apply config/i })) expect(button).toBeDisabled();
  expect(screen.getByText(/Read-only mode is on: the PBX refuses|Read-only mode is on: applying/)).toBeInTheDocument();
});

describe('the tab bar', () => {
  it('scrolls the open tab into view, sideways only, and moves with the arrow keys', async () => {
    const scrollTo = vi.fn();
    const old = Element.prototype.scrollTo;
    Element.prototype.scrollTo = scrollTo as unknown as typeof old;
    const intoView = vi.spyOn(Element.prototype, 'scrollIntoView').mockImplementation(() => {});
    try {
      const user = userEvent.setup();
      open('trunks');
      const tab = await screen.findByRole('tab', { name: 'Trunks' });
      await waitFor(() => expect(scrollTo).toHaveBeenCalledWith(expect.objectContaining({ left: expect.any(Number) })));
      expect(scrollTo.mock.calls.every(([o]) => !('top' in o))).toBe(true);
      expect(intoView).not.toHaveBeenCalled();
      expect(screen.getByRole('tabpanel', { name: 'Trunks' })).toBeInTheDocument();
      expect(tab).toHaveAttribute('tabindex', '0');
      expect(screen.getByRole('tab', { name: 'Queues' })).toHaveAttribute('tabindex', '-1');
      tab.focus();
      await user.keyboard('{ArrowRight}');
      expect(await screen.findByRole('tab', { name: 'Ring groups', selected: true })).toHaveFocus();
      await user.keyboard('{Home}');
      expect(await screen.findByRole('tab', { name: 'Overview', selected: true })).toHaveFocus();
    } finally {
      Element.prototype.scrollTo = old;
      intoView.mockRestore();
    }
  });
});
