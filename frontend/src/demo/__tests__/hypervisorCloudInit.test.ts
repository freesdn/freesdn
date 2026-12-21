// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo answers GET .../cloudinit with Proxmox's own keys, one value each, as the server does since 5a5e23994.
 * Until 2026-12-08 it answered `user` and `ssh_keys`, keys no server sends, so the demo guest drawer never pre-filled
 * the user, and its search domain was a `.local` name.
 */
import { expect, it } from 'vitest';
import axios from 'axios';
import { demoAxiosAdapter } from '../mockApi';

const client = axios.create({ adapter: demoAxiosAdapter });
const PVE = '/hypervisor/controllers/77777777-7777-4777-8777-777777777777';

it('serves cloud-init with the keys the drawer reads', async () => {
  const ci = (await client.get(`${PVE}/nodes/pve-node-01/qemu/100/cloudinit`)).data as Record<string, unknown>;
  expect(ci).toMatchObject({ ciuser: expect.any(String), nameserver: expect.any(String), searchdomain: 'example.test' });
  expect(ci).not.toHaveProperty('user');
  expect(ci).not.toHaveProperty('ssh_keys');
});
