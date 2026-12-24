// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a Proxmox task did, and to which guest. The task list showed Proxmox's own word ("qmigrate") and no guest, next
 * to a button that stops the task; the guest is only in the task's id: `UPID:node:pid:pstart:start:type:id:user:`.
 */
import type { TFunction } from 'i18next';

/** The part of a guest's task type after `qm` (a virtual machine) or `vz` (a container) → its text. */
const GUEST_ACTIONS: Record<string, string> = {
  start: 'start', stop: 'stop', shutdown: 'shutdown', reboot: 'reboot', reset: 'reset', suspend: 'suspend', resume: 'resume',
  create: 'create', clone: 'clone', igrate: 'migrate', migrate: 'migrate', destroy: 'destroy', restore: 'restore', snapshot: 'snapshot',
  delsnapshot: 'deleteSnapshot', rollback: 'rollback', config: 'config', template: 'template', move: 'moveDisk',
};
const OTHER_ACTIONS: Record<string, string> = {
  vzdump: 'backup', move_volume: 'moveDisk', resize: 'resizeDisk', imgcopy: 'copyImage', imgdel: 'deleteImage', download: 'download',
  aptupdate: 'updatePackages', vncproxy: 'console', vzvncproxy: 'console', termproxy: 'console', spiceproxy: 'console', vncshell: 'shell',
  startall: 'startAll', stopall: 'stopAll', migrateall: 'migrateAll', suspendall: 'suspendAll',
  srvstart: 'serviceStart', srvstop: 'serviceStop', srvrestart: 'serviceRestart', srvreload: 'serviceReload',
  acmenewcert: 'orderCertificate', acmerenew: 'renewCertificate',
};

export function taskText(t: TFunction, task: { type: string; upid: string }): string {
  const { type } = task;
  const guest = OTHER_ACTIONS[type] ? null : /^(qm|vz)(\w+)$/.exec(type);
  const key = guest ? GUEST_ACTIONS[guest[2]] : OTHER_ACTIONS[type];
  // An action without a text keeps Proxmox's word: it can be looked up there.
  const action = key ? t(`HypervisorPage.taskTypes.${key}`) : type;
  const id = task.upid.split(':')[6] ?? '';
  if (!id) return action;
  if (guest && /^\d+$/.test(id)) return `${action} · ${guest[1] === 'qm' ? 'VM' : 'CT'} ${id}`;
  return `${action} · ${id}`;
}
