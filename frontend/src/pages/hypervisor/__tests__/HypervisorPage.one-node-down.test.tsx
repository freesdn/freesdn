// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Updates, Certificates and Subscriptions tabs ask every node; one that did not answer took the whole tab with it.
 * Ceph asked only the first node of the list, even an offline one, and replication without any status read "OK".
 */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it } from 'vitest';
import { Fail, installHypervisorFixture, node } from './hypervisorPageFixture';

const { state, mount, sent } = installHypervisorFixture();
const API = '/hypervisor/controllers/c1';
const down = () => new Fail(502, 'pve2 is not reachable');
const answers = (path: string, good: unknown, bad: unknown = down()) => {
  state.answers[`GET ${API}/nodes/pve1/${path}`] = good;
  state.answers[`GET ${API}/nodes/pve2/${path}`] = bad;
};

beforeEach(() => { state.answers[`GET ${API}/nodes`] = [node('pve1'), node('pve2')]; });

it('Updates lists the nodes that answered and names the one that did not', async () => {
  answers('apt/updates', [{ Package: 'pve-kernel', OldVersion: '1', Version: '2' }]);
  const user = userEvent.setup();
  mount('updates');
  expect(await screen.findByText('pve-kernel')).toBeInTheDocument();
  expect(screen.getByText(/No answer from pve2/)).toBeInTheDocument();
  answers('apt/updates', [{ Package: 'pve-kernel', OldVersion: '1', Version: '2' }], []);
  await user.click(screen.getByRole('button', { name: 'Try again' }));
  await waitFor(() => expect(screen.queryByText(/No answer from pve2/)).toBeNull());
});

it('Updates never calls a node that did not answer up to date', async () => {
  answers('apt/updates', []);
  mount('updates');
  expect(await screen.findByText(/No answer from pve2/)).toBeInTheDocument();
  expect(screen.queryByText('All nodes are up to date.')).toBeNull();
  expect(screen.getByText('The nodes that answered are up to date.')).toBeInTheDocument();
});

it('with no node answering the tab is an error', async () => {
  answers('apt/updates', down());
  mount('updates');
  expect(await screen.findByText(/pve2 is not reachable/)).toBeInTheDocument();
  expect(screen.queryByText('Update summary')).toBeNull();
});

it('a package refresh says it started, not that it is done', async () => {
  answers('apt/updates', [], []);
  state.answers[`POST ${API}/nodes/pve1/apt/refresh`] = { upid: 'UPID:pve1:1' };
  const user = userEvent.setup();
  mount('updates');
  await user.click(await screen.findByRole('button', { name: /pve1/ }));
  expect(await screen.findByText('Package refresh started')).toBeInTheDocument();
  expect(screen.queryByText('APT refreshed')).toBeNull();
});

it('Certificates shows the nodes that answered', async () => {
  answers('certificates', [{ filename: 'pve-ssl.pem', subject: 'CN=pve1.lan', notafter: 4102444800 }]);
  mount('certificates');
  expect(await screen.findByText('CN=pve1.lan')).toBeInTheDocument();
  expect(screen.getByText(/No answer from pve2/)).toBeInTheDocument();
});

it('Subscriptions counts only what a node said', async () => {
  answers('subscription', { status: 'active', level: 'c', productname: 'Community' });
  mount('subscriptions');
  expect(await screen.findByText(/No answer from pve2/)).toBeInTheDocument();
  expect(within(screen.getByText('pve2').closest('tr')!).getByText('Unknown')).toBeInTheDocument();
  const card = screen.getAllByText('No subscription')[0].parentElement!;
  expect(card).toHaveTextContent(/^0/);
});

it('Ceph asks an online node, and the next one when that one has no answer', async () => {
  state.answers[`GET ${API}/nodes`] = [node('pve0', { status: 'offline' }), node('pve1'), node('pve2')];
  answers('ceph/status', new Fail(404, 'Ceph not available on this node'),
    { health: 'HEALTH_OK', num_osds: 3, num_osds_up: 3, num_osds_in: 3, num_pgs: 128, num_pools: 1, total_bytes: 10, used_bytes: 1, avail_bytes: 9, used_percent: 10 });
  answers('ceph/detail', { osds: null, pools: null }, { osds: [], pools: [{ pool: 1, pool_name: 'rbd', size: 3, pg_num: 128, crush_rule: 0, crush_rule_name: 'replicated_rule' }], monitors: [] });
  mount('ceph');
  expect(await screen.findByText('HEALTH_OK')).toBeInTheDocument();
  expect(await screen.findByText('replicated_rule')).toBeInTheDocument();
  expect(sent('get', /\/nodes\/pve0\/ceph/)).toHaveLength(0);
});

it('a Ceph read that failed is an error, not "not configured"', async () => {
  answers('ceph/status', new Fail(502, 'pve1 refused the login'), new Fail(502, 'pve1 refused the login'));
  mount('ceph');
  expect(await screen.findByText(/pve1 refused the login/)).toBeInTheDocument();
  expect(screen.queryByText('Ceph not available')).toBeNull();
});

it('a replication job without any status is unknown, not OK', async () => {
  state.answers[`GET ${API}/cluster/replication`] = [
    { id: '101-0', type: 'local', target: 'pve2', guest: 101, schedule: '*/15' },
    { id: '102-0', type: 'local', target: 'pve2', guest: 102, schedule: '*/15', last_sync: 1700000000, fail_count: 0 },
  ];
  mount('replication');
  expect(within((await screen.findByText('101-0')).closest('tr')!).getByText('Unknown')).toBeInTheDocument();
  expect(within(screen.getByText('102-0').closest('tr')!).queryByText('Unknown')).toBeNull();
});
