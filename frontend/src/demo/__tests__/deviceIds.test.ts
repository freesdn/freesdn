// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { expect, it } from 'vitest';
import { demoMediaIds, firewallDemoIds } from '../fixtures';
import { demoIds } from '../identity';

it('gives no two devices the same id: pending changes are asked for by it', () => {
  const { gwPfsense, gwMikrotik, gwOpenwrt } = firewallDemoIds;
  const ids = [...Object.values(demoIds), gwPfsense, gwMikrotik, gwOpenwrt, demoMediaIds.nvrDc, demoMediaIds.pbxBranch];
  expect(new Set(ids).size).toBe(ids.length);
});
