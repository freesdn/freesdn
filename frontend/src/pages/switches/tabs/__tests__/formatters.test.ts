// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Port and LAG speeds. Everything from 10 000 Mbps up read "10 Gbps", so a LAG of two 10G ports did too. */
import { expect, it } from 'vitest';
import { formatSpeed } from '../_formatters';

it.each([
  [100, '100 Mbps'], [1000, '1 Gbps'], [2500, '2.5 Gbps'], [5000, '5 Gbps'], [10_000, '10 Gbps'], [20_000, '20 Gbps'],
  [0, '-'], [undefined, '-'],
])('%s Mbps', (mbps, text) => expect(formatSpeed(mbps)).toBe(text));
