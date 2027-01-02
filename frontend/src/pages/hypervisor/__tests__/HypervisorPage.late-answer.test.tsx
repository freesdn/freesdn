// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The answer to a change can come when another cluster is shown. It opened the pending changes of that one, where the
 * change is not, and closed a window that had been opened for it. Its message did not say which cluster it was about.
 */
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { turns } from '@/test-utils';
import { Fail, guest, guests, installHypervisorFixture, node } from './hypervisorPageFixture';

vi.setConfig({ testTimeout: 40_000 });

const { state, mount, sent } = installHypervisorFixture();
const cluster = (id: string, name: string) => ({ id, name, controller_type: 'proxmox' });
const HOME = cluster('home', 'Home');
const OTHER = cluster('other', 'Attic');
const receipt = { request_id: 'r', change_id: 'ch-1', status: 'applied', action: 'x', vmid: 101 };
const job = { id: 'nightly', schedule: '02:00', storage: 'local', vmid: '101', mode: 'stop', compress: 'zstd', enabled: true, mailto: '', node: 'pve1' };
/** Answers the change that is open. */
let answer: (data: unknown) => void;

beforeEach(() => {
  state.controllers = [HOME, OTHER];
  const waits = () => new Promise((resolve) => { answer = resolve; });
  for (const c of ['home', 'other']) {
    state.answers[`GET /hypervisor/controllers/${c}/nodes`] = [node('pve1')];
    state.answers[`GET /hypervisor/controllers/${c}/vms`] = guests([guest(101, { name: `web-${c}` })]);
    state.answers[`GET /hypervisor/controllers/${c}/backup/jobs`] = [{ ...job, id: `job-${c}` }];
    state.answers[`POST /hypervisor/controllers/${c}/nodes/pve1/qemu/101/snapshots`] = waits;
    state.answers[`POST /hypervisor/controllers/${c}/nodes/pve1/qemu/101/action`] = waits;
    state.answers[`POST /hypervisor/controllers/${c}/backup/jobs/review`] = (config: { data?: unknown }) => {
      const { settings, ...rest } = JSON.parse(String(config.data));
      return { expected_digest: 'a'.repeat(64), warnings: [], snapshot: { ...rest, before: null, desired: { ...settings, enabled: Number(settings.enabled) } } };
    };
    state.answers[`PUT /hypervisor/controllers/${c}/backup/jobs/job-${c}`] = waits;
  }
});

const pendingPanel = () => screen.queryByRole('dialog', { name: /^Pending changes/i });
async function openMenu(tab: string, name: string, item: string) {
  const user = userEvent.setup();
  const { queryClient } = mount(tab);
  const row = (await screen.findByText(name)).closest('tr')!;
  await user.click(within(row).getByRole('button', { name: /^Actions for/ }));
  await user.click(await screen.findByRole('menuitem', { name: item }));
  return { user, queryClient };
}
/** The cluster of the change is removed from the list, so the page shows the other one. */
async function showOther(queryClient: ReturnType<typeof mount>['queryClient'], sees: string) {
  state.controllers = [OTHER];
  await act(async () => { await queryClient.invalidateQueries({ queryKey: ['controllers'] }); });
  await screen.findByText(sees);
}
const arrives = async (data: unknown) => { act(() => answer(data)); await turns(); };

async function shutdown() {
  const { user, queryClient } = await openMenu('vms', 'web-home', 'Shutdown');
  const dialog = await screen.findByRole('dialog');
  await user.type(within(dialog).getByRole('textbox'), 'web-home');
  await user.click(within(dialog).getAllByRole('button').find((b) => /shut ?down/i.test(b.textContent ?? ''))!);
  await waitFor(() => expect(sent('post', /action$/)).toHaveLength(1));
  return { user, queryClient };
}
async function snapshot() {
  const { user, queryClient } = await openMenu('vms', 'web-home', 'Create snapshot');
  await user.click(within(await screen.findByRole('dialog', { name: 'Create snapshot' })).getByRole('button', { name: /create/i }));
  await waitFor(() => expect(sent('post', /snapshots$/)).toHaveLength(1));
  return { user, queryClient };
}

describe.each([['a power action', shutdown], ['a snapshot', snapshot]])('%s', (_what, start) => {
  it('opens the pending changes of its own cluster', async () => {
    await start();
    await arrives(receipt);
    await waitFor(() => expect(pendingPanel()).toBeInTheDocument());
    expect(screen.queryByText(/This is about the cluster/)).not.toBeInTheDocument();
  });

  it.each([['taken', receipt], ['lost', new Fail()]])('leaves another cluster alone when it is %s, and names its own', async (_how, data) => {
    const { queryClient } = await start();
    await showOther(queryClient, 'web-other');
    await arrives(data);
    expect(await screen.findByText(/^This is about the cluster Home, which is not shown now\./)).toBeInTheDocument();
    expect(pendingPanel()).not.toBeInTheDocument();
  });
});

it('a window opened for the new cluster stays open', async () => {
  const { user, queryClient } = await snapshot();
  await showOther(queryClient, 'web-other');
  await user.click(within(screen.getByText('web-other').closest('tr')!).getByRole('button', { name: /^Actions for/ }));
  await user.click(await screen.findByRole('menuitem', { name: 'Create snapshot' }));
  const name = within(await screen.findByRole('dialog', { name: 'Create snapshot' })).getAllByRole('textbox')[0];
  await user.clear(name);
  await user.type(name, 'before-update');
  await arrives(receipt);
  expect(screen.getByRole('dialog', { name: 'Create snapshot' })).toBeInTheDocument();
  expect(name).toHaveValue('before-update');
});

it('a window with its own request does the same', async () => {
  const user = userEvent.setup();
  const { queryClient } = mount('backup');
  const edit = async (id: string) => {
    await user.click(within((await screen.findByText(id)).closest('tr')!).getAllByRole('button')[0]);
    return screen.findByRole('dialog');
  };
  const dialog = await edit('job-home');
  await user.click(within(dialog).getByRole('button', { name: 'Review backup schedule' }));
  await user.type(await screen.findByLabelText(/Type the exact job ID:/), 'job-home');
  await user.click(within(dialog).getByRole('button', { name: 'Submit reviewed schedule' }));
  await waitFor(() => expect(sent('put', /backup\/jobs\/job-home$/)).toHaveLength(1));
  await showOther(queryClient, 'job-other');
  await edit('job-other');
  await arrives(receipt);
  expect(within(screen.getByRole('dialog')).getByText('job-other')).toBeInTheDocument();
  expect(pendingPanel()).not.toBeInTheDocument();
});
