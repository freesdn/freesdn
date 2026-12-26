// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The guest drawer kept the row as it was at the click: after Shutdown it said "Running" until it was closed. */
import { configure, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it } from 'vitest';
import { guest, guests, installHypervisorFixture } from './hypervisorPageFixture';

const { state, mount } = installHypervisorFixture();
const API = '/hypervisor/controllers/c1';
// Below the test's own limit, so that a failure names what is missing.
configure({ asyncUtilTimeout: 4_000 });

it('the open drawer follows the guest: state, node and buttons', async () => {
  state.answers[`GET ${API}/vms`] = guests([guest(101)]);
  state.answers[`POST ${API}/nodes/pve1/qemu/101/action`] = () => {
    state.answers[`GET ${API}/vms`] = guests([guest(101, { status: 'stopped', node: 'pve2' })]);
    return { request_id: 'r', change_id: 'ch-1', status: 'applied', action: 'shutdown', vmid: 101 };
  };
  const user = userEvent.setup();
  mount('vms');
  await user.click(await screen.findByText('guest-101'));
  await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Shutdown' }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Shutdown' }));
  expect(await screen.findByRole('button', { name: 'Start', hidden: true })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Shutdown', hidden: true })).not.toBeInTheDocument();
  expect(screen.getByText(/^Node: pve2/)).toBeInTheDocument();
});
