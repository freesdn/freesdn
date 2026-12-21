// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * WireGuard handshake rows carry transfer counters as integer bytes on OPNsense 26.x (0 when missing); the
 * table printed them raw ("129440871"). Numbers are now sized; anything else an older box sends shows as it is.
 */
import { describe, expect, it } from 'vitest';
import { transferBytes } from '../transferBytes';

describe('transferBytes', () => {
  it('sizes byte counts, zero included', () => {
    expect(transferBytes(0)).toBe('0 B');
    expect(transferBytes(900)).toBe('900 B');
    expect(transferBytes(48211004)).toBe('46 MiB');
    expect(transferBytes(1536)).toBe('1.5 KiB');
    expect(transferBytes(129440871)).toBe('123 MiB');
  });

  it('passes another answer through as it is', () => {
    expect(transferBytes('12.4 MiB')).toBe('12.4 MiB');
    expect(transferBytes(undefined)).toBe('-');
    expect(transferBytes(null)).toBe('-');
    expect(transferBytes('')).toBe('-');
    expect(transferBytes(Number.NaN)).toBe('-');
  });
});
