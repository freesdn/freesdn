// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until a cluster was picked, the page showed the first one of the list, by place. The list is read again whenever a
 * controller syncs, and a cluster that somebody else added with an earlier name became the first: the page changed to
 * it, and a dialog that was open for a guest of the other cluster sent its action to the guest with the same number
 * there. The cluster shown stays now, and when it is gone, what was open for it closes.
 */
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { turns } from '@/test-utils';
import { guest, guests, installHypervisorFixture, node } from './hypervisorPageFixture';

vi.setConfig({ testTimeout: 30_000 });

const { state, mount, sent } = installHypervisorFixture();
const cluster = (id: string, name: string) => ({ id, name, controller_type: 'proxmox' });
const HOME = cluster('home', 'Home');
const OTHER = cluster('other', 'Attic');
const receipt = { request_id: 'r', change_id: 'ch-1', status: 'applied', action: 'x', vmid: 101 };

beforeEach(() => {
  state.controllers = [HOME];
  for (const c of ['home', 'other']) {
    // The names Proxmox gives by itself: the same node and the same first guest on both.
    state.answers[`GET /hypervisor/controllers/${c}/nodes`] = [node('pve1')];
    state.answers[`GET /hypervisor/controllers/${c}/vms`] = guests([guest(101, { name: `web-${c}` })]);
    state.answers[`POST /hypervisor/controllers/${c}/nodes/pve1/qemu/101/snapshots`] = receipt;
    state.answers[`POST /hypervisor/controllers/${c}/nodes/pve1/qemu/101/action`] = receipt;
  }
});

async function openMenu(item: string) {
  const user = userEvent.setup();
  const { queryClient } = mount('vms');
  const row = (await screen.findByText('web-home')).closest('tr')!;
  await user.click(within(row).getByRole('button', { name: /^Actions for/ }));
  await user.click(await screen.findByRole('menuitem', { name: item }));
  const listNow = async (controllers: Record<string, unknown>[]) => {
    state.controllers = controllers;
    // What the WebSocket does after the sync of any controller.
    await act(async () => { await queryClient.invalidateQueries({ queryKey: ['controllers'] }); });
  };
  return { user, listNow };
}

it('a snapshot goes to the cluster it was opened on, also when another one becomes the first', async () => {
  const { user, listNow } = await openMenu('Create snapshot');
  await screen.findByRole('dialog', { name: 'Create snapshot' });
  await listNow([OTHER, HOME]);
  await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: /create/i }));
  await waitFor(() => expect(sent('post', /snapshots$/)).toHaveLength(1));
  expect(sent('post', /snapshots$/)[0].url).toContain('/controllers/home/');
});

it('a confirmed shutdown goes to the cluster it was asked for', async () => {
  const { user, listNow } = await openMenu('Shutdown');
  await screen.findByRole('dialog');
  await listNow([OTHER, HOME]);
  const dialog = screen.getByRole('dialog');
  await user.type(within(dialog).getByRole('textbox'), 'web-home');
  await user.click(within(dialog).getAllByRole('button').find((b) => /shut ?down/i.test(b.textContent ?? ''))!);
  await waitFor(() => expect(sent('post', /action$/)).toHaveLength(1));
  expect(sent('post', /action$/)[0].url).toContain('/controllers/home/');
});

it('the page stays on the cluster it shows', async () => {
  const { user, listNow } = await openMenu('Create snapshot');
  await user.keyboard('{Escape}');
  await listNow([OTHER, HOME]);
  expect(await screen.findByRole('combobox', { name: 'Select cluster' })).toHaveTextContent('Home');
  expect(screen.getByText('web-home')).toBeInTheDocument();
});

it('what was open for a cluster closes when that cluster is gone', async () => {
  const { listNow } = await openMenu('Create snapshot');
  await screen.findByRole('dialog');
  await listNow([OTHER]);
  expect(await screen.findByText('web-other')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  expect(sent('post', /./)).toEqual([]);
});

it('a question from the panel of a guest is not answered for another cluster', async () => {
  const user = userEvent.setup();
  const { queryClient } = mount('vms');
  await user.click(await screen.findByText('web-home'));
  await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /^Shutdown/ }));
  const question = await screen.findByRole('alertdialog');
  expect(question).toHaveAccessibleDescription(/Cluster: Home$/);
  state.controllers = [OTHER];
  await act(async () => { await queryClient.invalidateQueries({ queryKey: ['controllers'] }); });
  await user.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: /^Shutdown/ }));
  await waitFor(() => expect(sent('post', /action$/)).toHaveLength(1));
  expect(sent('post', /action$/)[0].url).toContain('/controllers/home/');
});

it('a question from the bar for several guests is not answered for another cluster', async () => {
  for (const c of ['home', 'other']) state.answers[`POST /hypervisor/controllers/${c}/bulk-action`] = [];
  state.controllers = [HOME, OTHER];
  const user = userEvent.setup();
  const { queryClient } = mount('vms');
  // As in the app: the guests of a cluster that was shown before are still there, and are drawn at once.
  queryClient.setDefaultOptions({ queries: { gcTime: 300_000, staleTime: 30_000, retry: false } });
  const show = async (name: string, sees: string) => {
    await user.click(screen.getByRole('combobox', { name: 'Select cluster' }));
    await user.click(await screen.findByRole('option', { name }));
    await screen.findByText(sees);
  };
  await screen.findByText('web-home');
  await show('Attic', 'web-other');
  await show('Home', 'web-home');
  await user.click(within(screen.getByText('web-home').closest('tr')!).getByRole('checkbox'));
  await user.click(screen.getByRole('button', { name: /^Shutdown/ }));
  await screen.findByRole('alertdialog');
  state.controllers = [OTHER];
  await act(async () => { await queryClient.invalidateQueries({ queryKey: ['controllers'] }); });
  await screen.findByText('web-other');
  await user.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: /^Shutdown/ }));
  await waitFor(() => expect(sent('post', /bulk-action$/)).toHaveLength(1));
  expect(sent('post', /bulk-action$/)[0].url).toContain('/controllers/home/');
});

it.each([['vms', 'qemu'], ['containers', 'lxc']])('the open menu of a row on the %s tab closes with its cluster', async (tab, kind) => {
  for (const c of ['home', 'other']) {
    const own = [guest(101, { name: `web-${c}`, vm_type: kind, status: 'stopped' })];
    state.answers[`GET /hypervisor/controllers/${c}/vms`] = kind === 'lxc' ? guests([], own) : guests(own);
    state.answers[`POST /hypervisor/controllers/${c}/nodes/pve1/${kind}/101/action`] = receipt;
  }
  state.controllers = [HOME, OTHER];
  const user = userEvent.setup();
  const { queryClient } = mount(tab);
  queryClient.setDefaultOptions({ queries: { gcTime: 300_000, staleTime: 30_000, retry: false } });
  for (const [name, sees] of [['Attic', 'web-other'], ['Home', 'web-home']]) {
    await user.click(await screen.findByRole('combobox', { name: 'Select cluster' }));
    await user.click(await screen.findByRole('option', { name }));
    await screen.findByText(sees);
  }
  await user.click(within(screen.getByText('web-home').closest('tr')!).getByRole('button', { name: /^Actions for/ }));
  await screen.findByRole('menuitem', { name: 'Start' });
  state.controllers = [OTHER];
  await act(async () => { await queryClient.invalidateQueries({ queryKey: ['controllers'] }); });
  await screen.findByText('web-other');
  // "Start" asks nothing: in a menu that stayed open it started the guest with the same number on the other cluster.
  await waitFor(() => expect(screen.queryByRole('menuitem', { name: 'Start' })).not.toBeInTheDocument());
  expect(sent('post', /./)).toEqual([]);
});

it.each(['tasks', 'storage', 'monitoring'])('the %s tab stays on the node it shows when the nodes come in another order', async (tab) => {
  state.answers['GET /hypervisor/controllers/home/nodes'] = [node('pve1'), node('pve2')];
  const { queryClient } = mount(tab);
  const picker = await screen.findByRole('combobox', { name: 'Node:' });
  await waitFor(() => expect(picker).toHaveTextContent('pve1'));
  state.answers['GET /hypervisor/controllers/home/nodes'] = [node('pve2'), node('pve1')];
  await act(async () => { await queryClient.invalidateQueries({ queryKey: ['hypervisor'] }); });
  await turns(); // The page draws the new list a moment after it was read.
  expect(screen.getByRole('combobox', { name: 'Node:' })).toHaveTextContent('pve1');
});
