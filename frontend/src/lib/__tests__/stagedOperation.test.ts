// SPDX-License-Identifier: AGPL-3.0-only
/** An action staged as "create" (the chokepoint takes create, update and delete only) reads as "run". */
import { describe, expect, it } from 'vitest';
import { payloadForDisplay, stagedOperationKind } from '../stagedOperation';

describe('stagedOperationKind', () => {
  it('reads an action staged as create as run', () => {
    expect(stagedOperationKind('storage.scrub', 'create')).toBe('run');
    expect(stagedOperationKind('proxmox.node.reboot', 'create')).toBe('run');
    expect(stagedOperationKind('mikrotik.system.backup_load', 'create')).toBe('run');
  });

  it('leaves the others as they are', () => {
    expect(stagedOperationKind('storage.pool', 'create')).toBe('create');
    expect(stagedOperationKind('storage.snapshot', 'delete')).toBe('delete');
    expect(stagedOperationKind('vpn.wireguard.peer', 'update')).toBe('update');
    expect(stagedOperationKind(undefined, 'create')).toBe('create');
  });
});

describe('payloadForDisplay', () => {
  it('leaves out the rule an edit opened and the edit format, keeps the change', () => {
    const payload = { _edit_format: 'changed_fields', comment: 'ssh admins', _opened: { '.id': '*1', comment: 'ssh' } };
    expect(payloadForDisplay(payload)).toEqual({ comment: 'ssh admins' });
    expect(payloadForDisplay(null)).toBeNull();
    expect(payloadForDisplay([1])).toEqual([1]);
  });
});
