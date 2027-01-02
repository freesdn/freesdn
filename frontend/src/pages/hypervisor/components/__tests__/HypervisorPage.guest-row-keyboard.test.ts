// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Proxmox VM and container tables open a guest's detail drawer from its row. Until 2026-12-08 only a mouse
 * could: the row took no focus and ignored Enter, while the node, disk, storage and replication rows on the same
 * page already used `pressable`. The row now takes focus and opens the guest on Enter or Space, keeping
 * `role: null` because it holds a checkbox and an actions menu.
 */
import { expect, it } from 'vitest';
import page from '../../HypervisorPage.tsx?raw';

it('a guest row opens its detail from the keyboard too', () => {
  const row = page.slice(page.indexOf('key={`${vm.node}-${vm.vmid}`}'), page.indexOf('<TableCell>', page.indexOf('key={`${vm.node}-${vm.vmid}`}')));
  expect(row).toContain('{...pressable(onRowClick && (() => onRowClick(vm)), { role: null, label: vm.name })}');
  expect(row).toContain("cn('cursor-pointer', PRESSABLE_ROW_FOCUS)");
});
