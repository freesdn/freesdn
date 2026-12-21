// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The shaper pipe table sorted its Bandwidth column by the shown text, so "512 Kbit/s" came above "100 Mbit/s". It
 * now sorts by bit/s and still shows the vendor's number and unit.
 */
import { expect, it } from 'vitest';
import { pipeBitsPerSecond } from '../gatewayRowForms';

it('orders pipes by real bandwidth across units', () => {
  const rows = [
    { bandwidth: 100, bandwidth_metric: 'Mbit' },
    { bandwidth: 512, bandwidth_metric: 'Kbit/s' },
    { bandwidth: 1, bandwidth_metric: 'Gbit' },
    { bandwidth: 900, bandwidth_metric: 'bit/s' },
  ];
  const sorted = [...rows].sort((a, b) => pipeBitsPerSecond(a) - pipeBitsPerSecond(b)).map((r) => r.bandwidth_metric);
  expect(sorted).toEqual(['bit/s', 'Kbit/s', 'Mbit', 'Gbit']);
});

it('puts a pipe without bandwidth or with an unknown unit at one end', () => {
  expect(pipeBitsPerSecond({ bandwidth_metric: 'Mbit' })).toBe(-1);
  expect(pipeBitsPerSecond({ bandwidth: 5, bandwidth_metric: 'furlongs' })).toBe(-1);
});
