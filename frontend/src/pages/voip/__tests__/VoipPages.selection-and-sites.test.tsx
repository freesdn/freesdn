// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a bulk action takes, and what an account with another level at each site is offered.
 * "Clear selection" hid the bar and left every row ticked: the next tick brought the old rows back into Reboot and
 * Delete. A selection made in the table also stayed for the tiles, where nothing shows it. And the changes of a
 * template, a scan or a group of phones at a view-only site were offered and refused by the server.
 */
import type { ReactElement } from 'react';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { useAuthStore } from '@/stores/authStore';
import DiscoveryPage from '../DiscoveryPage';
import ExtensionsPage from '../ExtensionsPage';
import PBXPage from '../PBXPage';
import PhonesListPage from '../PhonesListPage';
import TemplatesPage from '../TemplatesPage';
import { fakeApi } from './fakeApi';
import { signInAs } from './viewOnly';

const pbx = (n: number, name: string, site_id: string) => ({ id: `pbx-${n}`, name, site_id, pbx_type: 'freepbx', ip_address: `192.0.2.${n}`, api_port: 443, sip_port: 5060, is_active: true });
const phone = (n: number, name: string, site_id: string) => ({ id: `ph-${n}`, name, site_id, vendor: 'grandstream', status: 'online', lifecycle_state: 'managed', mac_address: `02:0b:82:00:00:0${n}`, settings: {} });
const list = (...rows: unknown[]) => ({ items: rows, total: rows.length });

let phonesAnswer = true;
fakeApi(({ path }) => {
  if (path === '/voip/phones' && !phonesAnswer) return new Promise(() => {});
  if (path === '/voip/phones') return list(phone(1, 'Front desk', 'site-hq'), phone(2, 'Branch desk', 'site-branch'));
  if (path === '/voip/pbx') return list(pbx(1, 'HQ PBX', 'site-hq'), pbx(2, 'Branch PBX', 'site-branch'));
  if (path === '/voip/extensions') return list(
    { id: 'e1', pbx_id: 'pbx-1', extension_number: '101', display_name: 'Alice', is_active: true, settings: {} },
    { id: 'e2', pbx_id: 'pbx-2', extension_number: '201', display_name: 'Bob', is_active: true, settings: {} });
  if (path === '/voip/ring-groups') return list(
    { id: 'g1', pbx_id: 'pbx-1', name: 'Sales', group_number: '600', is_active: true, members: [] },
    { id: 'g2', pbx_id: 'pbx-2', name: 'Support', group_number: '700', is_active: true, members: [] });
  if (path === '/voip/templates') return list(
    { id: 't1', name: 'HQ template', site_id: 'site-hq', vendor: 'grandstream' },
    { id: 't2', name: 'Branch template', site_id: 'site-branch', vendor: 'grandstream' });
  if (path === '/voip/discovery/scans') return list(
    { id: 's1', site_id: 'site-hq', subnet: '192.0.2.0/24', status: 'completed', devices_found: 0 },
    { id: 's2', site_id: 'site-branch', subnet: '198.51.100.0/24', status: 'completed', devices_found: 0 });
  return undefined;
});

const tick = (name: RegExp) => screen.getByRole('checkbox', { name });
const clear = () => userEvent.click(screen.getByRole('button', { name: 'Clear selection' }));

describe('"Clear selection" also takes the ticks', () => {
  beforeEach(() => localStorage.clear());
  it.each<[string, ReactElement, object, RegExp, RegExp]>([
    ['phones', <PhonesListPage key="a" />, {}, /Front desk/, /Branch desk/],
    ['extensions', <ExtensionsPage key="b" />, {}, /101/, /201/],
    ['ring groups', <ExtensionsPage key="c" />, { initialPath: '/voip/extensions/ringgroups', routePath: '/voip/extensions/:tab' }, /Sales/, /Support/],
    ['PBX systems', <PBXPage key="d" />, {}, /HQ PBX/, /Branch PBX/],
  ])('%s', async (_name, page, route, first, second) => {
    renderWithProviders(page, route);
    await userEvent.click(await screen.findByRole('checkbox', { name: first }));
    await clear();
    await waitFor(() => expect(tick(first)).not.toBeChecked());
    await userEvent.click(tick(second));
    expect(await screen.findByText('1 selected', { exact: false })).toBeInTheDocument();
    expect(tick(first)).not.toBeChecked();
  });

  it('phones: the tiles show no ticks, so the selection ends with the table', async () => {
    renderWithProviders(<PhonesListPage />);
    await userEvent.click(await screen.findByRole('checkbox', { name: /Front desk/ }));
    expect(screen.getByRole('button', { name: 'Clear selection' })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Grid view' }));
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Clear selection' })).toBeNull());
  });
});

it('phones: the tiles say that they are loading', async () => {
  phonesAnswer = false;
  localStorage.clear();
  renderWithProviders(<PhonesListPage />);
  await userEvent.click(screen.getByRole('button', { name: 'Grid view' }));
  phonesAnswer = true;
  expect(screen.getByRole('status', { name: 'Loading…' })).toBeInTheDocument();
});

describe('a site admin with "write" at HQ and "read" at Branch', () => {
  beforeEach(() => {
    localStorage.clear();
    signInAs('site_admin', ['voip.view', 'voip.view_calls', 'voip.manage_phones']);
    useAuthStore.setState({ user: { ...useAuthStore.getState().user!, site_access: { 'site-hq': 'write', 'site-branch': 'read' } } });
  });
  const off = (el: HTMLElement) => el.getAttribute('aria-disabled') === 'true' || el.hasAttribute('disabled');

  it('templates: Edit, Duplicate and Delete only for the HQ one', async () => {
    renderWithProviders(<TemplatesPage />);
    await screen.findByText('Branch template');
    for (const [i, blocked] of [false, true].entries()) {
      await userEvent.click(screen.getAllByRole('button', { name: /^Actions for / })[i]);
      expect((await screen.findAllByRole('menuitem')).map(off)).toEqual([blocked, blocked, blocked]);
      await userEvent.keyboard('{Escape}');
      await waitFor(() => expect(screen.queryByRole('menuitem')).toBeNull());
    }
  });

  it('scans: only the HQ one can be deleted', async () => {
    renderWithProviders(<DiscoveryPage />);
    await screen.findAllByText('198.51.100.0/24');
    expect(screen.getByRole('button', { name: /^Delete: 192\.0\.2\.0\/24/ })).toBeEnabled();
    expect(screen.getByRole('button', { name: /^Delete: 198\.51\.100\.0\/24/ })).toBeDisabled();
  });

  it('phones: no reboot of a selection with a Branch phone (the server refuses it whole)', async () => {
    renderWithProviders(<PhonesListPage />);
    await userEvent.click(await screen.findByRole('checkbox', { name: /Front desk/ }));
    expect(screen.getByRole('button', { name: 'Reboot' })).toBeEnabled();
    await userEvent.click(tick(/Branch desk/));
    expect(screen.getByRole('button', { name: 'Reboot' })).toBeDisabled();
  });

  it('extensions: nothing to delete or switch off with one of the Branch PBX', async () => {
    renderWithProviders(<ExtensionsPage />);
    await userEvent.click(await screen.findByRole('checkbox', { name: /101/ }));
    const actions = () => ['Delete', 'Disable VM'].map((name) => off(screen.getByRole('button', { name })));
    await waitFor(() => expect(actions()).toEqual([false, false]));
    await userEvent.click(tick(/201/));
    expect(actions()).toEqual([true, true]);
  });
});
