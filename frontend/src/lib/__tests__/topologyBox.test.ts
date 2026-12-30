// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The server places the boxes of one row of the map a fixed step apart. A box may not be wider than that step: with a
 * long device name it was, and the next box covered its state dot (lab walk of 2026-12-29).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

const root = join(__dirname, '..', '..', '..', '..');

it('a device box of the topology map fits the step the server places boxes at', () => {
  const step = Number(readFileSync(join(root, 'backend/app/services/topology_layout.py'), 'utf-8').match(/NODE_SPACING_X = ([\d.]+)/)?.[1]);
  const widest = Number(readFileSync(join(root, 'frontend/src/pages/enterprise/topology/TopologyPage.tsx'), 'utf-8').match(/min-w-\[156px\] max-w-\[(\d+)px\]/)?.[1]);
  expect(step).toBeGreaterThan(0);
  expect(widest).toBeGreaterThan(0);
  expect(step - widest).toBeGreaterThanOrEqual(8);
});
