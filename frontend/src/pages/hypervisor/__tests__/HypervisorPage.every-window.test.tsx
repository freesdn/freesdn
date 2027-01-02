// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Opens the windows of every tab of the Hypervisor page with two clusters and looks for the name of the one they act on.
 * The windows of the row menu of a guest and of the "Create" and "Add" buttons are in HypervisorPage.window-cluster.
 */
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { guest, guests, installHypervisorFixture, node } from './hypervisorPageFixture';

vi.setConfig({ testTimeout: 30_000 });

const { state, mount } = installHypervisorFixture();
const C = 'GET /hypervisor/controllers/home';
const BACKUP = 'nas:backup/vzdump-qemu-104-2026_12_01-02_00_00.vma.zst';
const store = (storage: string, storage_type: string, content: string) =>
  ({ node: 'pve1', storage, storage_type, content, active: true, shared: false, used: 1, total: 4, used_percent: 25 });

beforeEach(() => {
  state.controllers = [{ id: 'home', name: 'Home', controller_type: 'proxmox' }, { id: 'attic', name: 'Attic', controller_type: 'proxmox' }];
  Object.assign(state.answers, {
    [`${C}/nodes`]: [node('pve1'), node('pve2')],
    [`${C}/vms`]: guests([guest(101, { name: 'web' }), guest(900, { name: 'debian-13', template: true, status: 'stopped' })]),
    [`${C}/nodes/pve1/tasks`]: [{ upid: 'UPID:pve1:1:1:1:qmstart:101:root@pam:', node: 'pve1', type: 'qmstart', status: '', is_running: true, user: 'root@pam', started_at: null, ended_at: null }],
    [`${C}/nodes/pve1/storage`]: [store('nas', 'dir', 'backup,iso'), store('pbs1', 'pbs', 'backup')],
    [`${C}/nodes/pve1/storage/nas/content`]: [{ volid: BACKUP, content: 'backup', format: 'vma.zst', size: 10, vmid: 104 }],
    [`${C}/backup/jobs`]: [{ id: 'backup-night', schedule: '02:00', storage: 'nas', enabled: true, mode: 'snapshot', all: true }],
    [`${C}/nodes/pve1/certificates`]: [{ filename: 'pveproxy-ssl.pem', subject: '/CN=pve1.example.test' }],
    [`${C}/ha/resources`]: [{ sid: 'vm:101', state: 'started', node: 'pve1', group: '', max_relocate: 1, max_restart: 1 }],
    [`${C}/ha/groups`]: [{ group: 'both', nodes: 'pve1,pve2' }],
    [`${C}/ha/rules`]: [{ rule: 'apart', type: 'resource-affinity', resources: ['vm:101', 'vm:102'], affinity: 'negative' }],
  });
});

/** What is pressed, one after the other: the name of a button or an item of a menu, or a text. */
type Press = string | RegExp | { text: string } | { option: string; of: string } | { check: string } | { type: string; into: string };
const windows: [string, string, Press[]][] = [
  ['the log of a task', 'tasks', [/^View log:/]],
  ['stop a task', 'tasks', [/^Stop:/]],
  ['restore a backup', 'storage', [{ text: 'nas' }, /^Restore/]],
  ['delete a file of a store', 'storage', [{ text: 'nas' }, `Delete ${BACKUP}`]],
  ['upload to a store', 'storage', [/^Upload/, 'nas']],
  ['edit a backup job', 'backup', ['Edit backup-night']],
  ['delete a backup job', 'backup', ['Delete backup-night']],
  ['delete an HA resource', 'ha', ['Delete vm:101']],
  ['delete an HA group', 'ha', ['Delete both']],
  ['edit an HA rule', 'ha', ['Edit apart']],
  ['delete an HA rule', 'ha', ['Delete apart']],
  ['restart a node', 'nodes', ['Actions for pve1', /^Reboot/]],
  ['shut down a node', 'nodes', ['Actions for pve1', /^Shut ?down/]],
  ['deploy a template', 'templates', ['Deploy: debian-13']],
  ['renew a certificate', 'certificates', [/^Renew:/]],
  ['upload a certificate', 'certificates', [/^Upload:/]],
  ['a firewall rule', 'firewall', ['Review new rule']],
  ['switch the firewall on', 'firewall', ['Review firewall enable']],
  ['prune a Backup Server store', 'pbs', [/^Prune backups/]],
  ['prune by age', 'backup-age', [{ text: 'Prune backups' }, { option: 'nas', of: 'Storage (backup-capable)' }, { type: '2', into: 'Keep last' }, /^Prune now/]],
  ['migrate several guests', 'vms', [{ check: 'web' }, /^Migrate/]],
  ['delete several guests', 'vms', [{ check: 'web' }, /^Delete/]],
];

it.each(windows)('%s: the window names its cluster', async (_what, tab, presses) => {
  const user = userEvent.setup();
  mount(tab);
  for (const press of presses) {
    if (typeof press === 'object' && 'text' in press) await user.click(await screen.findByText(press.text));
    else if (typeof press === 'object' && 'check' in press) {
      await user.click(within((await screen.findByText(press.check)).closest('tr')!).getByRole('checkbox'));
    } else if (typeof press === 'object' && 'type' in press) await user.type(await screen.findByLabelText(press.into), press.type);
    else if (typeof press === 'object' && 'option' in press) {
      await user.click(await screen.findByRole('combobox', { name: press.of }));
      await user.click(await screen.findByRole('option', { name: press.option }));
    } else {
      const fits = (name: string) => (typeof press === 'string' ? name === press : press.test(name));
      const found = await screen.findAllByRole(screen.queryByRole('menu') ? 'menuitem' : 'button', { name: fits });
      await user.click(found[0]!);
    }
  }
  expect(await screen.findByRole('dialog')).toHaveAccessibleDescription(/Cluster: Home$/);
});

it('the results of an action on several guests name the cluster', async () => {
  state.answers['POST /hypervisor/controllers/home/bulk-action'] = [{ vmid: 101, success: true }];
  const user = userEvent.setup();
  mount('vms');
  await user.click(within((await screen.findByText('web')).closest('tr')!).getByRole('checkbox'));
  await user.click(screen.getByRole('button', { name: /^Shutdown/ }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: /^Shutdown/ }));
  expect(await screen.findByRole('dialog')).toHaveAccessibleDescription(/Cluster: Home$/);
});

it('the question about the cloud-init drive in the panel of a guest names the cluster', async () => {
  const user = userEvent.setup();
  mount('vms');
  await user.click(await screen.findByText('web'));
  const panel = await screen.findByRole('dialog');
  await user.click(within(panel).getByRole('tab', { name: /^Cloud-Init/ }));
  await user.click(await within(panel).findByRole('button', { name: /^Regenerate drive/ }));
  expect(await screen.findByRole('dialog', { name: /Regenerate drive/ })).toHaveAccessibleDescription(/Cluster: Home$/);
});
