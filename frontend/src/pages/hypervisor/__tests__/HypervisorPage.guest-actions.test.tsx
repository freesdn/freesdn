// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Guest actions name what they act on. The power toast showed the API's own verb ("shutdown sent"), every title said
 * "VM" for a container, and Resize offered "scsi0" whatever disks the guest has, with one sentence for "still reading",
 * "no such disk" and "the read failed".
 */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it } from 'vitest';
import { body, Fail, guest, guests, installHypervisorFixture } from './hypervisorPageFixture';

const { state, mount, sent } = installHypervisorFixture();
const API = '/hypervisor/controllers/c1';
const DIGEST = 'a'.repeat(40);
const receipt = { request_id: 'r', change_id: 'ch-1', status: 'applied', action: 'x', vmid: 101 };

beforeEach(() => {
  state.answers[`GET ${API}/vms`] = guests([guest(101, { status: 'stopped' })], [guest(202, { vm_type: 'lxc', name: 'dns' })]);
});

async function menu(tab: string, name: string, item: string) {
  const user = userEvent.setup();
  mount(tab);
  const row = (await screen.findByText(name)).closest('tr')!;
  await user.click(within(row).getByRole('button', { name: /^Actions for/ }));
  await user.click(await screen.findByRole('menuitem', { name: item }));
  return user;
}

it('a power action says in words what was sent and to which guest', async () => {
  state.answers[`POST ${API}/nodes/pve1/qemu/101/action`] = receipt;
  await menu('vms', 'guest-101', 'Start');
  expect(await screen.findByText('Start sent to VM 101')).toBeInTheDocument();
});

it('the question before stopping a container calls it a container', async () => {
  await menu('containers', 'dns', 'Shutdown');
  expect(await screen.findByRole('dialog', { name: 'Shut down CT 202' })).toBeInTheDocument();
});

it('Suspend is offered for a virtual machine and not for a container, which the server refuses', async () => {
  state.answers[`GET ${API}/vms`] = guests([guest(101)], [guest(202, { vm_type: 'lxc', name: 'dns' })]);
  const user = userEvent.setup();
  const openMenu = async (tab: string, name: string) => {
    const view = mount(tab);
    const row = (await screen.findByText(name)).closest('tr')!;
    await user.click(within(row).getByRole('button', { name: /^Actions for/ }));
    await screen.findByRole('menuitem', { name: 'Reboot' });
    const offered = screen.queryByRole('menuitem', { name: 'Suspend' }) !== null;
    view.unmount();
    return offered;
  };
  expect(await openMenu('vms', 'guest-101')).toBe(true);
  expect(await openMenu('containers', 'dns')).toBe(false);
});

it('Delete is offered for a stopped guest only: the server refuses every other state', async () => {
  state.answers[`GET ${API}/vms`] = guests([guest(101, { status: 'stopped' }), guest(102, { status: 'paused' }), guest(103, { status: 'io-error' })]);
  const user = userEvent.setup();
  mount('vms');
  const off: Record<string, boolean> = {};
  for (const name of ['guest-101', 'guest-102', 'guest-103']) {
    const row = (await screen.findByText(name)).closest('tr')!;
    await user.click(within(row).getByRole('button', { name: /^Actions for/ }));
    off[name] = (await screen.findByRole('menuitem', { name: 'Delete' })).hasAttribute('data-disabled');
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('menu')).not.toBeInTheDocument());
  }
  expect(off).toEqual({ 'guest-101': false, 'guest-102': true, 'guest-103': true });
});

it('the dialogs of a container call it a container', async () => {
  await menu('containers', 'dns', 'Migrate');
  expect(await screen.findByRole('dialog', { name: 'Migrate CT 202' })).toBeInTheDocument();
});

it('Resize lists the disks the guest has and sends the one picked', async () => {
  state.answers[`GET ${API}/nodes/pve1/qemu/101/config`] = {
    digest: DIGEST, virtio0: 'local-lvm:vm-101-disk-0,size=32G', virtio1: 'local-lvm:vm-101-disk-1,size=100G',
    ide2: 'local:iso/debian.iso,media=cdrom,size=600M', net0: 'virtio=AA:BB', scsihw: 'virtio-scsi-pci',
  };
  state.answers[`PUT ${API}/nodes/pve1/qemu/101/resize`] = receipt;
  state.answers[`POST ${API}/nodes/pve1/qemu/101/resize`] = receipt;
  const user = await menu('vms', 'guest-101', 'Resize disk');
  const dialog = await screen.findByRole('dialog', { name: 'Resize disk · VM 101' });
  const disk = await within(dialog).findByRole('combobox', { name: 'Disk' });
  expect(within(disk).getAllByRole('option').map((o) => o.textContent)).toEqual(['virtio0 · 32 GiB', 'virtio1 · 100 GiB']);
  await user.selectOptions(disk, 'virtio1');
  await user.click(within(dialog).getByRole('button', { name: 'Resize' }));
  await waitFor(() => expect(sent('put', /\/resize$/).concat(sent('post', /\/resize$/))).toHaveLength(1));
  expect(body(sent('put', /\/resize$/).concat(sent('post', /\/resize$/))[0])).toMatchObject({ disk: 'virtio1', current_size_bytes: 100 * 1024 ** 3 });
});

it('Resize says that it is still reading, then why it could not', async () => {
  let answer!: (value: unknown) => void;
  state.answers[`GET ${API}/nodes/pve1/qemu/101/config`] = () => new Promise((resolve) => { answer = resolve; });
  const user = await menu('vms', 'guest-101', 'Resize disk');
  const dialog = await screen.findByRole('dialog', { name: 'Resize disk · VM 101' });
  expect(within(dialog).getByText(/Reading the guest's disks/)).toBeInTheDocument();
  await waitFor(() => expect(answer).toBeTypeOf('function'));
  answer(new Fail(502, 'pve1 did not answer'));
  expect(await within(dialog).findByText(/pve1 did not answer/)).toBeInTheDocument();
  expect(within(dialog).getByRole('button', { name: 'Resize' })).toBeDisabled();
  state.answers[`GET ${API}/nodes/pve1/qemu/101/config`] = { digest: DIGEST, net0: 'virtio=AA:BB' };
  await user.click(within(dialog).getByRole('button', { name: 'Try again' }));
  expect(await within(dialog).findByText('This guest has no disk that can be resized here.')).toBeInTheDocument();
});

it('offers a linked clone of a template only: Proxmox makes none of another guest', async () => {
  await menu('vms', 'guest-101', 'Clone');
  const dialog = within(await screen.findByRole('dialog'));
  expect(dialog.getByText(/Only a template can have linked clones/)).toBeInTheDocument();
  expect(dialog.queryByRole('checkbox', { name: /Full clone/ })).not.toBeInTheDocument();
});
