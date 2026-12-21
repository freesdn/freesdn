// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { PER_ROW, neighborPosition } from '../topologyLayout';

describe('MikroTik topology layout', () => {
  it('puts every neighbor below the router, so no link loops back', () => {
    for (const count of [1, 2, 5, 7, 12]) {
      for (let i = 0; i < count; i += 1) expect(neighborPosition(i, count).y).toBeGreaterThan(0);
    }
  });

  it('centres a row under the router', () => {
    expect(neighborPosition(0, 1).x).toBe(0);
    const xs = [0, 1].map((i) => neighborPosition(i, 2).x);
    expect(xs[0]).toBe(-xs[1]);
  });

  it('never stacks two neighbors on one spot', () => {
    const count = PER_ROW * 2 + 2;
    const spots = new Set(Array.from({ length: count }, (_, i) => JSON.stringify(neighborPosition(i, count))));
    expect(spots.size).toBe(count);
  });
});
