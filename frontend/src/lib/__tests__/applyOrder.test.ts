// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The UI's copy of the backend's apply-order hold (7d2738acb): the older change to one object goes first. */
import { describe, expect, it } from 'vitest';
import { olderChangeFirst, type OrderedChange } from '../applyOrder';

const base: OrderedChange = {
  id: 'new', controller_id: 'gw', feature: 'firewall.rule', target_id: 'r1', omada_site_id: null, status: 'pending',
  created_at: '2026-12-07T06:00:00Z',
};
const older = { ...base, id: 'old', created_at: '2026-12-07T05:50:00Z' };

describe('olderChangeFirst', () => {
  it('names the oldest pending or applying change to the same object', () => {
    const oldest = { ...older, id: 'oldest', status: 'applying', created_at: '2026-12-07T05:40:00Z' };
    expect(olderChangeFirst(base, [base, older, oldest])?.id).toBe('oldest');
  });

  it('holds nothing for another object, a settled change, a newer one or one staged at the same time', () => {
    expect(olderChangeFirst(base, [base, { ...older, target_id: 'r2' }])).toBeNull();
    expect(olderChangeFirst(base, [base, { ...older, feature: 'nat.rule' }])).toBeNull();
    expect(olderChangeFirst(base, [base, { ...older, omada_site_id: 'site-b' }])).toBeNull();
    expect(olderChangeFirst(base, [base, { ...older, status: 'applied' }])).toBeNull();
    expect(olderChangeFirst(base, [base, { ...older, status: 'failed' }])).toBeNull();
    expect(olderChangeFirst(base, [base, { ...older, created_at: base.created_at }])).toBeNull();
    expect(olderChangeFirst(older, [base, older])).toBeNull();
  });

  it('tells the same service on two nodes and the same port number on two switches apart', () => {
    const on = (change: OrderedChange, feature: string, payload?: Record<string, unknown>) => ({ ...change, feature, payload });
    const node = 'proxmox.node.service_action';
    expect(olderChangeFirst(on(base, node, { node: 'pve1' }), [on(older, node, { node: 'pve2' })])).toBeNull();
    expect(olderChangeFirst(on(base, node, { node: 'pve1' }), [on(older, node, { node: 'pve1' })])?.id).toBe('old');
    const port = 'switch.port.poe';
    for (const feature of [port, 'switch.port.enabled', 'switch.port.bounce'])
      expect(olderChangeFirst(on(base, feature, { port_index: 3 }), [on(older, feature, { port_index: 4 })])).toBeNull();
    expect(olderChangeFirst(on(base, port, { port_index: 3 }), [on(older, port, { port_index: '3' })])?.id).toBe('old');
    // A number that is missing or not written plainly may be the same port: the newer change is held.
    for (const index of ['03', 3.5, '', null, undefined])
      expect(olderChangeFirst(on(base, port, { port_index: 4 }), [on(older, port, { port_index: index })])?.id).toBe('old');
    // A name is compared as written.
    expect(olderChangeFirst(on(base, node, { node: 'pve1' }), [on(older, node)])).toBeNull();
    // A missing key equals an empty one; other features are not told apart by their payload.
    const route = 'pbx.inbound_route.delete';
    expect(olderChangeFirst(on(base, route, { cidnum: '' }), [on(older, route)])?.id).toBe('old');
    expect(olderChangeFirst(on(base, 'firewall.rule', { node: 'a' }), [on(older, 'firewall.rule', { node: 'b' })])?.id).toBe('old');
  });

  it('never holds a create, a direct write or a change without a controller', () => {
    expect(olderChangeFirst({ ...base, target_id: null }, [older])).toBeNull();
    expect(olderChangeFirst({ ...base, feature: 'direct.x' }, [{ ...older, feature: 'direct.x' }])).toBeNull();
    expect(olderChangeFirst({ ...base, controller_id: null }, [{ ...older, controller_id: null }])).toBeNull();
  });
});
