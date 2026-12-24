// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a staged change does, for its label. The staging chokepoint takes create, update and delete only, so an
 * action (a reboot, a pool scrub, a certificate renewal) is staged as "create" on a feature named for the action;
 * listed as "create" it read as if something new would be made. Such a change reads as "run".
 */
export type StagedOperationKind = 'create' | 'update' | 'delete' | 'run';

/**
 * The last segment of a feature that names an action rather than a thing. A clone, an upload or a new backup stays
 * "create": it does leave something new.
 */
const ACTION_FEATURES = new Set([
  // power, services and tasks
  'reboot', 'shutdown', 'halt', 'start', 'stop', 'restart', 'suspend', 'resume', 'service_action', 'task_stop',
  // devices and clients
  'adopt', 'forget', 'factory_reset', 'locate', 'locate_ap', 'move_site', 'set_state', 'block', 'unblock', 'kick',
  // firmware and packages
  'upgrade', 'batch', 'install', 'download', 'check', 'cancel', 'firmware_check', 'firmware_update', 'apt_refresh',
  'signatures',
  // backups, snapshots and guests
  'restore', 'backup_restore', 'backup_load', 'rollback', 'prune', 'run', 'migrate', 'remote_migrate',
  'convert_to_template', 'cloudinit_regenerate', 'exec', 'file_write', 'guest_agent_exec', 'guest_agent_file_write',
  // switches and tests
  'toggle', 'filter_toggle', 'rule_enable', 'rule_disable', 'alert_drop', 'connect', 'disconnect', 'test', 'scrub',
  'tool_bandwidth_test', 'tool_fetch', 'acme_renew', 'certificate_sign', 'certificate_revoke',
  // "activate what was saved" on a firewall
  'apply', 'kea_apply', 'vlan_apply', 'port_forward_apply', 'source_apply',
]);

export function stagedOperationKind(feature: string | null | undefined, operation: string): StagedOperationKind | string {
  if (operation !== 'create') return operation;
  const what = String(feature ?? '').split('.').pop() ?? '';
  if (ACTION_FEATURES.has(what)) return 'run';
  if (what.endsWith('_delete')) return 'delete'; // opnsense.system.backup_delete
  return operation;
}

/** Migrations to another cluster that the request itself made ("direct"), not a staged change. */
const DIRECT_MIGRATIONS = new Set(['direct.hypervisor.vm.remote_migrate', 'direct.hypervisor.container.remote_migrate']);

/**
 * Whether an applied change whose outcome is unknown may be resolved (a forced discard that only acknowledges it):
 * the same rule as the backend's `resolved_observation` in `discard_change`. Every change whose Proxmox task is
 * followed (`is_followed`) holds its guest or cluster back until a person has resolved it, a backup and a power
 * action too (E914).
 */
export function canResolveUnknownOutcome(change: {
  status: string;
  feature?: string | null;
  provider_task?: { status?: string | null } | null;
}): boolean {
  if (change.status !== 'applied' || change.provider_task?.status !== 'unknown') return false;
  const feature = change.feature ?? '';
  return feature.startsWith('proxmox.') || DIRECT_MIGRATIONS.has(feature);
}

/**
 * Keys a staged payload carries for the backend, not for the reader: `_opened` (the whole rule the edit was made
 * from, D5) and `_edit_format`. Shown, `_opened` would read as part of the change.
 */
const PAYLOAD_CONTROL_KEYS = new Set(['_opened', '_edit_format']);

/** The payload as the pending-changes views show it, without the control keys. */
export function payloadForDisplay(payload: unknown): unknown {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return payload;
  return Object.fromEntries(Object.entries(payload as Record<string, unknown>).filter(([k]) => !PAYLOAD_CONTROL_KEYS.has(k)));
}
