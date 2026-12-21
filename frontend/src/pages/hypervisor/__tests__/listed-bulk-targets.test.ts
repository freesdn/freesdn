// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Hypervisor bulk bar built its targets from the selected keys alone. A guest deleted from its row menu, or moved
 * to another node by HA or a migration, stayed selected: the bar counted it and a bulk action went to a guest or node
 * that no longer held it. Only guests still listed are targets now, and the bar shows only while one is left.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import { listedBulkTargets, vmKey } from '../components/types';

const web = { node: 'pve1', vm_type: 'qemu', vmid: 101, name: 'web' };
const db = { node: 'pve1', vm_type: 'lxc', vmid: 201, name: 'db' };

it('drops a selected guest that was deleted or moved to another node', () => {
  const selected = new Set([vmKey(web), vmKey(db), 'pve1:qemu:999']);
  const movedDb = { ...db, node: 'pve2' };
  expect(listedBulkTargets(selected, [web, movedDb])).toEqual([{ node: 'pve1', vm_type: 'qemu', vmid: 101, name: 'web' }]);
  expect(listedBulkTargets(selected, [web, db]).map((t) => t.name)).toEqual(['web', 'db']);
  expect(listedBulkTargets(selected, [])).toEqual([]);
});

it('the Hypervisor page builds its bulk targets and bar from the listed guests', () => {
  const page = readFileSync(join(__dirname, '..', 'HypervisorPage.tsx'), 'utf-8');
  expect(page).toContain('listedBulkTargets(selectedVMs, [...vms, ...containers])');
  expect(page).toContain('{selectedTargets.length > 0 && (');
  expect(page).not.toContain('Array.from(selectedVMs).map(');
});
