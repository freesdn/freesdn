// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every row's button had the same name ("More actions" eleven times, "View log", "Edit", "Deploy", "Renew"), so a
 * screen reader's list of buttons did not say which guest, task or certificate a button belongs to.
 */
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { guest, installHypervisorFixture, node } from './hypervisorPageFixture';

vi.setConfig({ testTimeout: 30_000 });

const { state, mount } = installHypervisorFixture();
const C1 = 'GET /hypervisor/controllers/c1';

it('nodes and guests: the menu names its row', async () => {
  state.answers[`${C1}/nodes`] = [node('pve1'), node('pve2')];
  state.answers[`${C1}/vms`] = [guest(101), guest(102, { name: '' })];
  const { unmount } = mount('nodes');
  expect(await screen.findByRole('button', { name: 'Actions for pve2' })).toBeInTheDocument();
  unmount();
  mount('vms');
  expect(await screen.findByRole('button', { name: 'Actions for guest-101' })).toBeInTheDocument();
  // A guest without a name goes by its number.
  expect(screen.getByRole('button', { name: 'Actions for 102' })).toBeInTheDocument();
});

it('tasks: the log and stop buttons name the task, and the second Refresh what it reads again', async () => {
  state.answers[`${C1}/nodes`] = [node('pve1'), node('pve2')];
  state.answers[`${C1}/nodes/pve1/tasks`] = [
    { upid: 'UPID:pve1:1:1:1:qmstart:101:root@pam:', node: 'pve1', type: 'qmstart', status: '', is_running: true, user: 'root@pam', started_at: null, ended_at: null },
  ];
  mount('tasks');
  const row = within((await screen.findByText('root@pam')).closest('tr')!);
  const what = row.getAllByRole('cell')[0].textContent!;
  expect(row.getByRole('button', { name: `View log: ${what}` })).toBeInTheDocument();
  expect(row.getByRole('button', { name: `Stop: ${what}` })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Refresh: Tasks' })).toBeInTheDocument();
});

it('backup jobs: edit and delete name the job', async () => {
  state.answers[`${C1}/backup/jobs`] = [{ id: 'backup-night', schedule: '02:00', storage: 'nas', enabled: true, mode: 'snapshot', all: true }];
  mount('backup');
  expect(await screen.findByRole('button', { name: 'Edit backup-night' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Delete backup-night' })).toBeInTheDocument();
});

it('templates and certificates: the buttons name the template and the node', async () => {
  state.answers[`${C1}/vms`] = (config: { params?: { type?: string } }) => (config.params?.type === 'lxc' ? [] : [guest(900, { name: 'debian-13', template: true, status: 'stopped' })]);
  state.answers[`${C1}/nodes/pve1/certificates`] = [{ filename: 'pveproxy-ssl.pem', subject: '/CN=pve1.example.test' }];
  const { unmount } = mount('templates');
  expect(await screen.findByRole('button', { name: 'Deploy: debian-13' })).toHaveTextContent('Deploy');
  unmount();
  mount('certificates');
  expect(await screen.findByRole('button', { name: 'Renew: pveproxy-ssl.pem, pve1' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Remove custom certificate: pveproxy-ssl.pem, pve1' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Upload: pveproxy-ssl.pem, pve1' })).toBeInTheDocument();
});

it('node details: a service has its state in words, and no column of the disks is without a name', async () => {
  state.answers[`${C1}/nodes/pve1/services`] = [{ service: 'pveproxy', state: 'running', desc: 'API proxy' }];
  state.answers[`${C1}/nodes/pve1/disks`] = [{ devpath: '/dev/sda', disk_type: 'ssd', size: 1e9 }];
  const user = userEvent.setup();
  mount('nodes');
  await user.click(await screen.findByText('pve1'));
  await user.click(await screen.findByRole('button', { name: /^Services/ }));
  // Shown as the server sends it, "running" stood in English in every language.
  expect(within((await screen.findByText('pveproxy')).closest('tr')!).getByText('Running')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /^Disks/ }));
  await screen.findByText('/dev/sda');
  for (const head of screen.getAllByRole('columnheader')) expect(head).toHaveAccessibleName();
});
