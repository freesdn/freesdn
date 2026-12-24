// SPDX-License-Identifier: AGPL-3.0-only
/** An action staged as "create" (the chokepoint takes create, update and delete only) reads as "run". */
import { describe, expect, it } from 'vitest';
import { canResolveUnknownOutcome, payloadForDisplay, stagedOperationKind } from '../stagedOperation';

describe('stagedOperationKind', () => {
  it('reads an action staged as create as run', () => {
    expect(stagedOperationKind('storage.scrub', 'create')).toBe('run');
    expect(stagedOperationKind('proxmox.node.reboot', 'create')).toBe('run');
    expect(stagedOperationKind('mikrotik.system.backup_load', 'create')).toBe('run');
  });

  it('reads a bulk or firmware action as run, not as something new', () => {
    for (const feature of [
      'bulk.device.factory_reset', 'bulk.device.forget', 'bulk.client.kick', 'bulk.device.adopt', 'firmware.upgrade',
      'firmware.upgrade.batch', 'system.backup.restore', 'proxmox.vm.stop', 'proxmox.snapshot.rollback', 'opnsense.firewall.apply',
    ]) expect(stagedOperationKind(feature, 'create')).toBe('run');
    expect(stagedOperationKind('opnsense.system.backup_delete', 'create')).toBe('delete');
  });

  it('keeps create for what leaves something new', () => {
    for (const feature of ['proxmox.vm.clone', 'site.clone', 'proxmox.storage.upload', 'mikrotik.system.backup_create', 'unifi.wlans.create_ssid']) {
      expect(stagedOperationKind(feature, 'create')).toBe('create');
    }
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

describe('canResolveUnknownOutcome', () => {
  const change = (feature: string, status = 'applied', task = 'unknown') => ({ feature, status, provider_task: { status: task } });

  // Each of them holds its guest back until a person has marked it as resolved; only some could be before (E914).
  it.each(['proxmox.backup.run', 'proxmox.backup.restore', 'proxmox.snapshot.create', 'proxmox.vm.clone', 'proxmox.vm.start',
    'proxmox.container.migrate', 'proxmox.vm.remote_migrate',
    'direct.hypervisor.vm.remote_migrate', 'direct.hypervisor.container.remote_migrate'])('%s with an unknown end', (feature) => {
    expect(canResolveUnknownOutcome(change(feature))).toBe(true);
    expect(canResolveUnknownOutcome(change(feature, 'applied', 'pending'))).toBe(false);
    expect(canResolveUnknownOutcome(change(feature, 'discarded'))).toBe(false);
  });

  it('no change that FreeSDN does not follow', () => {
    expect(canResolveUnknownOutcome(change('storage.scrub'))).toBe(false);
    expect(canResolveUnknownOutcome({ status: 'applied', feature: 'proxmox.vm.start', provider_task: null })).toBe(false);
  });
});
