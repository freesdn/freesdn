// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * LAGs, port profiles and the port actions of the switch page.
 *
 * No adapter makes or changes a LAG, and only Omada's are read, yet the page offered both for any switch. A cleared profile description was left out
 * and every edit moved the profile to the selected site. "Profile applied" named a change that is only recorded in
 * FreeSDN, the profile messages read "Save" and "Delete", and a refused port action gave no reason.
 */
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError } from 'axios';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';
import SwitchesPage from '../SwitchesPage';
import { SWITCH, apiPort, fakeSwitchApi, refused, type Routes } from './fakeSwitchApi';

// A whole page with dialogs: a busy machine needs more than the usual 5 s.
vi.setConfig({ testTimeout: 20_000 });
const oldAdapter = api.defaults.adapter;
beforeEach(() => useSiteStore.setState({ selectedSiteId: 'site-now' }));
afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
  useSiteStore.setState({ selectedSiteId: null });
});

const SW = '/switches/sw-1';
const LAG = {
  id: 'l1', device_id: 'sw-1', name: 'Uplink', lag_id: 1, mode: 'lacp', member_ports: [1, 2],
  lacp_mode: 'passive', lacp_timeout: 'short', status: 'up', active_ports: 2, aggregate_speed: 2000,
};
const PROFILE = {
  id: 'pr1', name: 'Phones', description: 'Desk phones', profile_type: 'voip', site_id: 'site-other',
  native_vlan: 5, tagged_vlans: [10], voice_vlan: null, poe_enabled: true, stp_enabled: true, ports_using: 0,
};

function open(tab: string, routes: Routes = {}) {
  const writes = fakeSwitchApi({
    [`GET ${SW}/lags`]: { data: [LAG] }, 'GET /switches/profiles': { data: [PROFILE] },
    [`POST ${SW}/apply-profile`]: { data: { success: true, ports_updated: 1 } }, ...routes,
  });
  const user = userEvent.setup();
  renderWithProviders(<SwitchesPage />, { initialPath: `${SW}/${tab}`, routePath: '/switches/:deviceId/:tab' });
  return { writes, user };
}

describe('switch page actions', { timeout: 20_000 }, () => {
  it('shows and deletes a LAG, and offers neither to make nor to change one', async () => {
    const { writes, user } = open('lags', { [`DELETE ${SW}/lags/1`]: { data: { success: true } } });
    await screen.findByText('Uplink');
    expect(screen.getByText(/created and changed on the Omada controller/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /create/i })).toBeNull();
    const card = screen.getByText('Uplink').closest('.rounded-lg, [class*="card"]') as HTMLElement;
    await user.click(within(card).getAllByRole('button').pop()!);
    expect((await screen.findAllByRole('menuitem')).map((m) => m.textContent)).toEqual(['Delete']);
    await user.click(screen.getByRole('menuitem', { name: 'Delete' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete' }));
    await screen.findByText('LAG deleted');
    expect(writes.map((w) => [w.method, w.path])).toEqual([['DELETE', `${SW}/lags/1`]]);
  });

  it.each(['mikrotik', 'ubiquiti'])('has no LAG tab for %s, whose LAGs nothing reads, and opens the overview instead', async (vendor) => {
    const asked: string[] = [];
    const seen = { ...SWITCH, vendor };
    open('lags', {
      'GET /switches': { data: { items: [seen], total: 1 } }, [`GET ${SW}`]: { data: seen },
      [`GET ${SW}/lags`]: () => { asked.push('lags'); return { data: [] }; },
    });
    expect(await screen.findByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.queryByRole('tab', { name: 'LAGs' })).toBeNull();
    expect(asked).toEqual([]);
  });

  const editProfile = async (user: ReturnType<typeof userEvent.setup>, item = 'Edit') => {
    await user.click(await screen.findByRole('button', { name: 'Phones' }));
    await user.click(await screen.findByRole('menuitem', { name: item }));
    return screen.findByRole('dialog');
  };

  it('says that a profile carries all VLANs, not that it has none', async () => {
    const { user } = open('profiles', { 'GET /switches/profiles': { data: [{ ...PROFILE, tagged_vlans: null, tagged_mode: 'all' }] } });
    expect(await screen.findByText('All VLANs')).toBeInTheDocument();
    const dialog = await editProfile(user);
    expect(within(dialog).getByPlaceholderText('All VLANs')).toHaveValue('');
  });

  it('clears a profile description and leaves the profile at its site', async () => {
    const { writes, user } = open('profiles');
    const dialog = await editProfile(user);
    await user.clear(within(dialog).getByRole('textbox', { name: 'Description' }));
    await user.click(within(dialog).getByRole('button', { name: 'Update' }));
    expect(await screen.findByText('Port profile saved')).toBeInTheDocument();
    // Only that: a value it did not touch could be another one by now.
    expect(writes.map((w) => w.body)).toEqual([{ description: null }]);
  });

  it('refuses a tagged VLAN it cannot read in a profile', async () => {
    const { user } = open('profiles');
    const dialog = await editProfile(user);
    await user.type(within(dialog).getByRole('textbox', { name: 'Tagged VLANs' }), ', x');
    expect(within(dialog).getByText(/“x” is not a VLAN/)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Update' })).toBeDisabled();
  });

  it('saves no VLAN that was only the beginning of what was typed', async () => {
    const { writes, user } = open('profiles');
    const dialog = await editProfile(user);
    const native = within(dialog).getByRole('spinbutton', { name: 'Native VLAN (PVID)' });
    await user.clear(native);
    await user.type(native, '1.5');
    await user.click(within(dialog).getByRole('textbox', { name: 'Description' }));
    expect(native).toHaveValue(5);
    expect(within(dialog).getByRole('button', { name: 'Update' })).toBeDisabled();
    await user.type(within(dialog).getByRole('spinbutton', { name: 'Voice VLAN' }), '20');
    await user.click(within(dialog).getByRole('button', { name: 'Update' }));
    expect(await screen.findByText('Port profile saved')).toBeInTheDocument();
    expect(writes.map((w) => w.body)).toEqual([{ voice_vlan: 20 }]);
  });

  it('does not turn a setting the profile leaves alone into "off"', async () => {
    const { writes, user } = open('profiles', {
      'GET /switches/profiles': { data: [{ ...PROFILE, poe_enabled: null, stp_enabled: null }] },
    });
    const dialog = await editProfile(user);
    for (const name of ['PoE enabled', 'STP'])
      expect(within(dialog).getByRole('combobox', { name })).toHaveTextContent('Leave as it is');
    expect(within(dialog).getByRole('button', { name: 'Update' })).toBeDisabled();
    await user.click(within(dialog).getByRole('combobox', { name: 'STP' }));
    await user.click(await screen.findByRole('option', { name: 'On' }));
    await user.click(within(dialog).getByRole('button', { name: 'Update' }));
    await screen.findByText('Port profile saved');
    expect(writes.map((w) => w.body)).toEqual([{ stp_enabled: true }]);
  });

  it('names a copy of a profile after the profile', async () => {
    const { user } = open('profiles');
    expect(within(await editProfile(user, 'Duplicate')).getByDisplayValue('Phones (copy)')).toBeInTheDocument();
  });

  it('asks about the profile, not a LAG, before deleting it', async () => {
    const { user } = open('profiles');
    const dialog = await editProfile(user, 'Delete');
    expect(dialog).toHaveTextContent('Delete the port profile "Phones"?');
    expect(dialog).not.toHaveTextContent(/member ports/i);
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    expect(await screen.findByText('Port profile deleted')).toBeInTheDocument();
  });

  it('says that an applied profile is only recorded in FreeSDN', async () => {
    const { user } = open('ports');
    await user.click(await screen.findByRole('checkbox', { name: 'Select Port 1' }));
    await user.click(screen.getByRole('button', { name: 'Apply profile (1)' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent(/recorded in FreeSDN only/);
    await user.click(within(dialog).getByRole('combobox', { name: 'Profile' }));
    await user.click(await screen.findByRole('option', { name: 'Phones' }));
    await user.click(within(dialog).getByRole('button', { name: 'Apply profile' }));
    expect(await screen.findByText('Profile recorded in FreeSDN for 1 port')).toBeInTheDocument();
    expect(screen.getByText('The switch itself was not changed.')).toBeInTheDocument();
  });

  /** Choose the profile for port 1 and 2 of a server that writes profiles to the switch. */
  async function applyNew(profile: object, routes: Routes = {}) {
    const { writes, user } = open('ports', {
      '/switches/sw-1/ports': { data: [apiPort(1, { uncertain: false }), apiPort(2, { uncertain: false, poe_config: null })] },
      'GET /switches/profiles': { data: [{ ...PROFILE, ...profile }] }, ...routes,
    });
    await user.click(await screen.findByRole('checkbox', { name: 'Select Port 1' }));
    await user.click(screen.getByRole('checkbox', { name: 'Select Port 2' }));
    await user.click(screen.getByRole('button', { name: 'Apply profile (2)' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent(/written to the switch/);
    expect(dialog).not.toHaveTextContent(/recorded in FreeSDN only/);
    await user.click(within(dialog).getByRole('combobox', { name: 'Profile' }));
    await user.click(await screen.findByRole('option', { name: 'Phones' }));
    await user.click(within(dialog).getByRole('button', { name: 'Apply profile' }));
    return { writes, user };
  }

  it('says how many ports got a profile that is written to the switch', async () => {
    const { writes } = await applyNew({});
    expect(await screen.findByText('Profile written to 1 port')).toBeInTheDocument();
    expect(screen.getByText(/1 port was left as it is/)).toBeInTheDocument();
    expect(screen.queryByText('The switch itself was not changed.')).toBeNull();
    expect(writes.map((w) => w.body)).toEqual([{ profile_id: 'pr1', port_ids: ['p1', 'p2'] }]);
  });

  it('asks before a profile switches PoE and spanning tree off, and shows why it was refused', async () => {
    const { writes, user } = await applyNew(
      { poe_enabled: false, stp_enabled: false },
      { [`POST ${SW}/apply-profile`]: refused(501, 'FreeSDN cannot write a port profile here') },
    );
    const ask = await screen.findByRole('alertdialog');
    expect(ask).toHaveTextContent(/Switch these off on 2 ports\?.*loses its power.*PoE.*STP/);
    expect(writes).toEqual([]);
    await user.click(within(ask).getByRole('button', { name: 'Switch off' }));
    expect(await screen.findByText('FreeSDN cannot write a port profile here')).toBeInTheDocument();
    expect(screen.getByText('The profile was not applied')).toBeInTheDocument();
    expect(writes.map((w) => w.body)).toEqual([{ profile_id: 'pr1', port_ids: ['p1', 'p2'], confirm_switch_off: true }]);
  });

  it('gives the reason a port action was refused', async () => {
    const { user } = open('ports', { [`POST ${SW}/ports/1/toggle`]: refused(403, 'Read-only mode is on') });
    await user.click(await screen.findByRole('button', { name: 'Actions for Port 1' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Disable' }));
    await waitFor(() => expect(screen.getByText('Failed to disable port')).toBeInTheDocument());
    expect(screen.getByText('Read-only mode is on')).toBeInTheDocument();
  });

  /** It was "off", a wait in the browser and "on": a page closed in between left the port off. */
  describe('Bounce port', () => {
    const PORTS = `${SW}/ports`;
    const bounce = async (answer: Routes[string], ports?: Routes[string]) => {
      const { writes, user } = open('ports', { [`POST ${PORTS}/1/bounce`]: answer, ...(ports && { [`GET ${PORTS}`]: ports }) });
      await user.click(await screen.findByRole('button', { name: 'Actions for Port 1' }));
      await user.click(await screen.findByRole('menuitem', { name: 'Bounce port' }));
      await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Bounce port' }));
      return writes;
    };

    it('is one request', async () => {
      const writes = await bounce({ data: { success: true } });
      expect(await screen.findByText('Port bounced successfully')).toBeInTheDocument();
      expect(writes).toEqual([{ method: 'POST', path: `${PORTS}/1/bounce`, body: { force: true } }]);
    });

    it('says in the words of the server that the port stayed off, and shows it so', async () => {
      let off = false;
      const said = 'Port 1 was switched off and could not be switched on again. It is switched off: switch it on.';
      const writes = await bounce(
        () => { off = true; return refused(502, said); },
        () => ({ data: [apiPort(1, { enabled: !off }), apiPort(2)] }),
      );
      expect(await screen.findByText(said)).toBeInTheDocument();
      expect(screen.getByText('Port bounce failed')).toBeInTheDocument();
      expect(writes).toHaveLength(1);
      const user = userEvent.setup();
      await user.click(screen.getByRole('button', { name: 'Actions for Port 1' }));
      expect(await screen.findByRole('menuitem', { name: 'Enable' })).toBeInTheDocument();
    });

    it('does not claim to know how the port is when there was no answer', async () => {
      await bounce(() => { throw new AxiosError('Network Error', 'ERR_NETWORK'); });
      expect(await screen.findByText(/^There was no answer\. The port may be switched off/)).toBeInTheDocument();
    });
  });
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['network:read', 'device:read', 'device:update', 'device:reboot'] }) });
  try {
    const { user } = open('ports');
    await user.click(await screen.findByRole('button', { name: 'Actions for Port 1' }));
    for (const item of await screen.findAllByRole('menuitem')) expect(item).toHaveAttribute('data-disabled');
    await user.keyboard('{Escape}');
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    cleanup();
    open('overview');
    expect(await screen.findByRole('button', { name: 'Flash LED' })).toBeDisabled();
    cleanup();
    open('profiles');
    expect(await screen.findByRole('button', { name: 'Create profile' })).toBeDisabled();
    cleanup();
    open('diagnostics');
    expect(await screen.findByRole('button', { name: 'Run cable test' })).toBeDisabled();
  } finally {
    cleanup();
    useAuthStore.setState({ user: before });
  }
}, 40_000);
