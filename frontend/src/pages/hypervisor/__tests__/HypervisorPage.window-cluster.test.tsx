// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Two clusters often have the same node names and guest numbers, and a window said only "VM 101 on pve1". Every window
 * of the Hypervisor page names its cluster under its description now (components/ui/window-scope.tsx).
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { guest, guests, installHypervisorFixture, node } from './hypervisorPageFixture';

vi.setConfig({ testTimeout: 30_000 });

const { state, mount } = installHypervisorFixture();
beforeEach(() => {
  state.controllers = [{ id: 'home', name: 'Home', controller_type: 'proxmox' }, { id: 'attic', name: 'Attic', controller_type: 'proxmox' }];
  state.answers['GET /hypervisor/controllers/home/nodes'] = [node('pve1'), node('pve2')];
  state.answers['GET /hypervisor/controllers/home/ha/rules'] = [];
  state.answers['GET /hypervisor/controllers/home/vms'] = guests([guest(101, { name: 'web' })]);
});

it.each(['Shutdown', 'Create snapshot', 'Snapshots', 'Clone', 'Migrate', 'Resize disk', 'Back up now', 'Edit config', 'Delete'])('"%s" names the cluster', async (item) => {
  const user = userEvent.setup();
  mount('vms');
  const row = (await screen.findByText('web')).closest('tr')!;
  await user.click(within(row).getByRole('button', { name: /^Actions for/ }));
  await user.click(await screen.findByRole('menuitem', { name: new RegExp(`^${item}`, 'i') }));
  expect(await screen.findByRole('dialog')).toHaveAccessibleDescription(/Cluster: Home$/);
});

it.each([['ha', 'Add resource'], ['ha', 'Add group'], ['ha', 'Add HA rule'], ['backup', 'Create job']])('on the %s tab "%s" names it', async (tab, button) => {
  const user = userEvent.setup();
  mount(tab);
  await user.click((await screen.findAllByRole('button', { name: new RegExp(`^${button}`) }))[0]!);
  expect(await screen.findByRole('dialog')).toHaveAccessibleDescription(/Cluster: Home$/);
});

it('the window for a new guest names it', async () => {
  const user = userEvent.setup();
  mount('vms');
  await screen.findByText('web');
  await user.click(screen.getByRole('button', { name: /^Create/ }));
  await user.click(await screen.findByRole('menuitem', { name: 'New virtual machine' }));
  expect(await screen.findByRole('dialog')).toHaveAccessibleDescription(/Cluster: Home$/);
});

it('the question before an action on several guests names it, and so does the panel of a guest', async () => {
  const user = userEvent.setup();
  mount('vms');
  const row = (await screen.findByText('web')).closest('tr')!;
  await user.click(within(row).getByRole('checkbox'));
  await user.click(screen.getByRole('button', { name: /^(Stop|Shutdown)/ }));
  expect(await screen.findByRole('alertdialog')).toHaveAccessibleDescription(/Cluster: Home/);
  await user.keyboard('{Escape}');
  await user.click(screen.getByText('web'));
  expect(await screen.findByRole('dialog')).toHaveAccessibleDescription(/Cluster: Home$/);
});

it('the window that adds a cluster names none', async () => {
  const user = userEvent.setup();
  mount('vms');
  await screen.findByText('web');
  await user.click(screen.getByRole('button', { name: /^Add/ }));
  expect(await screen.findByRole('dialog')).not.toHaveTextContent('Cluster: Home');
});

it('every window of the page has a description, which is where the cluster stands', () => {
  const files = (dir: string): string[] => readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (name === '__tests__') return [];
    return statSync(path).isDirectory() ? files(path) : path.endsWith('.tsx') ? [path] : [];
  });
  const count = (text: string, what: RegExp) => text.match(what)?.length ?? 0;
  const without = files(join(process.cwd(), 'src/pages/hypervisor')).filter((path) => {
    const text = readFileSync(path, 'utf8');
    return count(text, /<(Dialog|AlertDialog|Sheet)Title\b/g) !== count(text, /<(Dialog|AlertDialog|Sheet)Description\b/g);
  });
  expect(without).toEqual([]);
});
