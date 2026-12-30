// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Upload went to the first store of the list, even one that takes no ISO images or templates, and a tab that had not
 * read its list yet carried "0" as if the cluster had none.
 */
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it } from 'vitest';
import { Fail, guest, guests, installHypervisorFixture, node, tab } from './hypervisorPageFixture';

const { state, mount } = installHypervisorFixture();
const API = '/hypervisor/controllers/c1';
const store = (name: string, content: string, over: Record<string, unknown> = {}) =>
  ({ node: 'pve1', storage: name, storage_type: 'dir', content, active: true, shared: false, used: 1, total: 4, used_percent: 25, ...over });

it('Upload offers only the stores that take the file, and only the kinds they take', async () => {
  state.answers[`GET ${API}/nodes/pve1/storage`] = [store('vmdata', 'images,rootdir'), store('isos', 'iso,backup'), store('tmpl', 'vztmpl')];
  const user = userEvent.setup();
  mount('storage');
  await screen.findByText('vmdata');
  await user.click(screen.getByRole('button', { name: 'Upload ISO/template' }));
  expect((await screen.findAllByRole('menuitem')).map((item) => item.textContent)).toEqual(['isos', 'tmpl']);
  await user.click(screen.getByRole('menuitem', { name: 'tmpl' }));
  const dialog = await screen.findByRole('dialog', { name: 'Review storage upload' });
  expect(within(dialog).getByText('pve1 · tmpl')).toBeInTheDocument();
  expect(within(within(dialog).getByRole('combobox')).getAllByRole('option')).toHaveLength(1);
  expect(within(dialog).getByRole('combobox')).toHaveValue('vztmpl');
});

it('without such a store Upload is off and says why', async () => {
  state.answers[`GET ${API}/nodes/pve1/storage`] = [store('vmdata', 'images,rootdir'), store('old', 'iso', { active: false })];
  mount('storage');
  await screen.findByText('vmdata');
  expect(screen.getByRole('button', { name: 'Upload ISO/template' })).toBeDisabled();
  expect(screen.getByText('No active storage on pve1 takes ISO images or container templates.')).toBeInTheDocument();
});

it('a tab counts only a list that was read', async () => {
  state.answers[`GET ${API}/nodes`] = [node('pve1'), node('pve2')];
  state.answers[`GET ${API}/vms`] = (config: never) => {
    const answer = guests([], [guest(202, { vm_type: 'lxc' })])(config);
    return (answer as unknown[]).length ? answer : new Fail(502, 'no answer');
  };
  mount('nodes');
  expect(await tab(/^Nodes\s*2$/)).toBeInTheDocument();
  expect(await tab(/^Containers\s*1$/)).toBeInTheDocument();
  expect(await tab(/^Virtual machines$/)).toBeInTheDocument();
  expect(await tab(/^Storage$/)).toBeInTheDocument();
  expect(await tab(/^Backup$/)).toBeInTheDocument();
});

it.each([['storage', 'No storage pools found'], ['tasks', 'No recent tasks'], ['pbs', 'No backup storage found']])('without the node list the tab "%s" says that it failed, not that there is nothing', async (value, none) => {
  state.answers[`GET ${API}/nodes`] = new Fail();
  mount(value);
  expect(await screen.findByText('Failed to load nodes')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Try again' })).toBeEnabled();
  expect(screen.queryByText(none)).not.toBeInTheDocument();
});

it('a node list that could not be read again does not take the tab away', async () => {
  state.answers[`GET ${API}/nodes/pve1/storage`] = [store('vmdata', 'images')];
  const user = userEvent.setup();
  mount('storage');
  await screen.findByText('vmdata');
  state.answers[`GET ${API}/nodes`] = new Fail();
  state.answers[`GET ${API}/nodes/pve1/storage`] = [store('vmdata-new', 'images')];
  await user.click(screen.getByRole('button', { name: 'Refresh' }));
  expect(await screen.findByText('vmdata-new')).toBeInTheDocument();
  expect(screen.queryByText('Failed to load nodes')).not.toBeInTheDocument();
});
