// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Reads that the demo answered with an empty list or without a field the page needs. */
import { expect, it } from 'vitest';
import axios from 'axios';
import { reviewedGuestDigest } from '@/lib/api/hypervisor';
import { demoBackups, demoIds, sites } from '../fixtures';
import { demoAxiosAdapter } from '../mockApi';

const client = axios.create({ adapter: demoAxiosAdapter });
const get = async (url: string, params?: object) => (await client.get(url, { params })).data;

it('has hosts that the scan agents found, one of which FreeSDN knows', async () => {
  const all = await get('/discovery/discovered-hosts');
  expect(all).toHaveLength(4);
  expect(all.filter((h: { known_as: unknown }) => h.known_as)).toMatchObject([{ known_as: { name: 'Reception Phone 101' } }]);
  const branch = await get('/discovery/discovered-hosts', { site_id: all[3].site_id });
  expect(branch.map((h: { ip_address: string }) => h.ip_address)).toEqual(['10.30.10.77']);
});

it('lists the VPN servers of a gateway, and none for another controller', async () => {
  const servers = async (id: string) => get(`/vpn/brain/${id}/servers`);
  expect(await servers(demoIds.opnsense)).toMatchObject({ controller_name: 'OPNsense HA Pair', openvpn: [{ port: '1194' }], wireguard: [{ name: 'wg0' }], ipsec: [] });
  expect(await servers(demoIds.unifi)).toMatchObject({ openvpn: [], wireguard: [], ipsec: [] });
});

it('offers the scans that an agent has (agent/src/freesdn_agent/services/capabilities.py)', async () => {
  const agent = await get('/agents/agent-hq');
  expect(agent.capabilities.scan_types).toEqual(['quick', 'camera', 'voip', 'iot', 'port', 'windows', 'full']);
});

it.each(['/marketplace/plugins/gone', '/plugins/gone'])('answers %s with a 404', async (url) => {
  await expect(get(url)).rejects.toMatchObject({ response: { status: 404, data: { detail: 'Plugin not found' } } });
});

it('gives a guest the fingerprint that its dialogs wait for', async () => {
  const config = await get('/hypervisor/controllers/77777777-7777-4777-8777-777777777777/nodes/pve-node-01/qemu/101/config');
  expect(reviewedGuestDigest(config)).not.toBeNull();
});

it('says what a node restart or an HA change would touch, as its dialog reads it', async () => {
  const url = '/hypervisor/controllers/77777777-7777-4777-8777-777777777777';
  const guests = await get(`${url}/vms`);
  for (const [action, target] of [['node.reboot', 'pve-node-01'], ['node.shutdown', 'pve-node-02'], ['ha.group.delete', 'dc-edge'], ['ha.resource.delete', 'vm:101']]) {
    const review = await get(`${url}/cluster-operations/review`, { action, target, group: '' });
    expect(review.expected_digest, action).toMatch(/^[0-9a-f]{64}$/);
    expect(review.snapshot, action).toMatchObject({ action, target, cluster: { quorate: 1 } });
    expect(review.snapshot.nodes.map((n: { name: string }) => n.name), action).toContain('pve-node-01');
    expect(review.snapshot.guests, action).toHaveLength(guests.length);
    expect(review.snapshot.groups.length > 0, action).toBe(action.startsWith('ha.group.'));
  }
});

it('marks the vaults, and only those, as holding credentials', async () => {
  const rows = (await get('/backups', { per_page: 100 })).items ?? [];
  expect(rows.length).toBeGreaterThan(0);
  for (const b of demoBackups) expect(b.include_secrets, b.name).toBe(b.name.includes('vault'));
});

it('does not count the row of a PBX as a controller', async () => {
  const list = await get('/controllers', { per_page: 100 });
  const [first] = (await get('/organizations')).items;
  const org = await get(`/organizations/${first.id}/dashboard`);
  expect(org.controller_count).toBe(list.total - 1);
  expect(sites.reduce((sum, site) => sum + site.controller_count, 0)).toBe(list.total - 1);
  expect((await get('/analytics/sites/comparison')).summary.total_controllers).toBe(list.total - 1);
});
