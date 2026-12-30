// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Resize sent any text as a size and offered the EFI disk. The server refuses both, and the page then said that the
 * request may have reached Proxmox and locked its fields. The size is checked before it is sent now.
 */
import { configure, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { body, guest, guests, installHypervisorFixture } from './hypervisorPageFixture';

// It opens two dialogs of a large page: 15 s on a busy machine.
vi.setConfig({ testTimeout: 40_000 });

const { state, mount, sent } = installHypervisorFixture();
const API = '/hypervisor/controllers/c1';
// Below the test's own limit, so that a failure names what is missing.
configure({ asyncUtilTimeout: 4_000 });

it('Resize takes only a size that grows the disk, and leaves out the EFI disk', async () => {
  state.answers[`GET ${API}/vms`] = guests([guest(101)]);
  state.answers[`GET ${API}/nodes/pve1/qemu/101/config`] = {
    digest: 'a'.repeat(40), scsi0: 'local-lvm:vm-101-disk-0,size=100G', efidisk0: 'local-lvm:vm-101-disk-1,size=4M',
  };
  state.answers[`POST ${API}/nodes/pve1/qemu/101/resize`] = { request_id: 'r', change_id: 'ch-1', status: 'applied', action: 'resize', vmid: 101 };
  state.answers[`PUT ${API}/nodes/pve1/qemu/101/resize`] = state.answers[`POST ${API}/nodes/pve1/qemu/101/resize`];
  const user = userEvent.setup();
  mount('vms');
  await user.click(within((await screen.findByText('guest-101')).closest('tr')!).getByRole('button', { name: /^Actions for/ }));
  await user.click(await screen.findByRole('menuitem', { name: 'Resize disk' }));
  const dialog = await screen.findByRole('dialog');
  const disk = await within(dialog).findByRole('combobox', { name: 'Disk' });
  expect(within(disk).getAllByRole('option').map((o) => o.textContent)).toEqual(['scsi0 · 100 GiB']);
  const size = within(dialog).getByRole('textbox', { name: 'Size' });
  const submit = within(dialog).getByRole('button', { name: 'Resize' });
  const type = async (text: string) => { await user.clear(size); await user.type(size, text); };
  expect(submit).toBeEnabled();
  await type('50G');
  expect(within(dialog).getByText('A disk can only grow: enter more than 100 GiB, or + and the amount to add.')).toBeInTheDocument();
  expect(submit).toBeDisabled();
  for (const wrong of ['+10 G', '+1.5G', '10GB', 'ten']) {
    await type(wrong);
    expect(within(dialog).getByText('Enter a whole number and K, M, G or T, such as +10G or 150G.')).toBeInTheDocument();
    expect(submit).toBeDisabled();
  }
  await type('150G');
  expect(size).not.toHaveAttribute('aria-invalid', 'true');
  await user.click(submit);
  await waitFor(() => expect(sent('put', /\/resize$/).concat(sent('post', /\/resize$/))).toHaveLength(1));
  expect(body(sent('put', /\/resize$/).concat(sent('post', /\/resize$/))[0])).toMatchObject({ disk: 'scsi0', size: '150G' });
});
