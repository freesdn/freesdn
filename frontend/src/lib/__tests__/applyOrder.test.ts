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

  it('never holds a create, a direct write or a change without a controller', () => {
    expect(olderChangeFirst({ ...base, target_id: null }, [older])).toBeNull();
    expect(olderChangeFirst({ ...base, feature: 'direct.x' }, [{ ...older, feature: 'direct.x' }])).toBeNull();
    expect(olderChangeFirst({ ...base, controller_id: null }, [{ ...older, controller_id: null }])).toBeNull();
  });
});
