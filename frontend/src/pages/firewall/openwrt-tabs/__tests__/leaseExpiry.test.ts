// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** OpenWrt lease expiry is seconds left (luci-rpc), read as an epoch it showed January 1970. */
import { describe, expect, it } from 'vitest';
import { leaseEndsAt, leaseExpiry, leaseRowExpiry } from '../leaseExpiry';

const NOW = Date.UTC(2026, 11, 6, 12, 0, 0);

describe('leaseExpiry', () => {
  it('reads luci-rpc seconds left', () => {
    expect(leaseExpiry(38_211, NOW)).toEqual({ kind: 'in', seconds: 38_211 });
    expect(leaseExpiry('600', NOW)).toEqual({ kind: 'in', seconds: 600 });
  });

  it('names an unlimited and a run-out lease', () => {
    expect(leaseExpiry(false, NOW)).toEqual({ kind: 'unlimited' });
    expect(leaseExpiry(0, NOW)).toEqual({ kind: 'expired' });
  });

  it('still reads an epoch time from a lease file', () => {
    const at = NOW / 1000 + 3600;
    expect(leaseExpiry(at, NOW)).toEqual({ kind: 'at', date: new Date(at * 1000) });
    expect(leaseExpiry(NOW / 1000 - 60, NOW)).toEqual({ kind: 'expired' });
  });

  it('says nothing for a missing value', () => {
    expect(leaseExpiry(undefined, NOW)).toEqual({ kind: 'unknown' });
    expect(leaseExpiry('', NOW)).toEqual({ kind: 'unknown' });
  });
});

describe('leaseRowExpiry', () => {
  it('prefers the status and seconds the backend sends', () => {
    expect(leaseRowExpiry({ expires: 600, expires_in: 600, status: 'active' }, NOW)).toEqual({ kind: 'in', seconds: 600 });
    expect(leaseRowExpiry({ expires: 0, expires_in: 0, status: 'expired' }, NOW)).toEqual({ kind: 'expired' });
  });

  it('falls back to expires from an older backend, and tells unlimited by false', () => {
    expect(leaseRowExpiry({ expires: 38_211 }, NOW)).toEqual({ kind: 'in', seconds: 38_211 });
    expect(leaseRowExpiry({ expires: false, expires_in: null, status: 'active' }, NOW)).toEqual({ kind: 'unlimited' });
  });

  it('reads the end time for the tooltip', () => {
    expect(leaseEndsAt({ expires_at: '2026-12-06T22:30:00+00:00' })).toEqual(new Date('2026-12-06T22:30:00Z'));
    expect(leaseEndsAt({ expires_at: null })).toBeNull();
  });
});
