// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hypervisor dialogs only enable a submit for a value Proxmox takes. Until 2026-12-08 the snapshot dialog took a name
 * starting with a digit or "-" (Proxmox's configid format refuses it), the restore dialog took any guest ID (Proxmox
 * needs 100 or more; the clone dialog already checked), and the HA group name and node list were sent untrimmed.
 */
import { describe, expect, it } from 'vitest';
import { guestIdOk, snapshotNameOk } from '../helpers';
import page from '../../HypervisorPage.tsx?raw';

describe('snapshotNameOk', () => {
  it('takes a name that starts with a letter and has 2+ characters', () => {
    expect(['before-upgrade', 'snap_1', 'ab'].map(snapshotNameOk)).toEqual([true, true, true]);
    expect(['1snap', '-snap', 'a', ''].map(snapshotNameOk)).toEqual([false, false, false, false]);
  });
});

describe('guestIdOk', () => {
  it('takes a whole number from 100 to 999999999', () => {
    expect(['100', '9001', '999999999'].map(guestIdOk)).toEqual([true, true, true]);
    expect(['99', '5', '', 'abc', '1e3', '250.7', '1000000000'].map(guestIdOk)).toEqual(Array(7).fill(false));
  });
});

it('the page gates its snapshot, restore, clone and HA group submits on these checks', () => {
  expect(page).toContain('disabled={readOnly || !snapNameOk || createSnapshotMutation.isPending}');
  expect(page).toContain('const restoreReady = guestIdOk(restoreVmid) && ');
  expect(page).toContain('disabled={!restoreReady || restoreBackupMutation.isPending}');
  // Until 2026-12-08 the clone dialog checked parseInt(cloneNewId) and sent it: "250.7" cloned to guest 250.
  expect(page).toContain('disabled={readOnly || !guestIdOk(cloneNewId) || !cloneNameOk || cloneMutation.isPending}');
  expect(page).toContain('newid: Number(cloneNewId.trim()),');
  expect(page).not.toContain('parseInt(cloneNewId)');
  expect(page).toContain('disabled={isBlank(haGrpName) || isBlank(haGrpNodes)}');
  expect(page).toContain("options: { group: haGrpName.trim(), nodes: haGrpNodes.replace(/\\s+/g, '')");
});
