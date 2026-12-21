// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo cluster runs Proxmox VE 8.3, so it answers HA reads as the API does on a VE before 9: groups, and a 502
 * for rules (VE 9 replaced groups with rules; each read answers 502 on the other generation). The HA tab shows
 * whichever the cluster has and treats the other 502 as expected, not as an empty list (2026-12-07).
 */
import { describe, expect, it } from 'vitest';
import axios from 'axios';
import { demoAxiosAdapter } from '../mockApi';

const client = axios.create({ adapter: demoAxiosAdapter });
const PVE = '/hypervisor/controllers/77777777-7777-4777-8777-777777777777';

describe('demo Proxmox HA generation', () => {
  it('serves HA groups', async () => {
    const groups = (await client.get(`${PVE}/ha/groups`)).data as Array<{ group: string }>;
    expect(groups.length).toBeGreaterThan(0);
  });

  it('answers the rules read with the 502 an older VE gets', async () => {
    const err = await client.get(`${PVE}/ha/rules`).catch((e: unknown) => e) as { response?: { status: number; data: { detail: string } } };
    expect(err.response?.status).toBe(502);
    expect(err.response?.data.detail).toMatch(/HA groups, not HA rules/);
  });
});
