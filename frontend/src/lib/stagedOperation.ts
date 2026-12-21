// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a staged change does, for its label. The staging chokepoint takes create, update and delete only, so an
 * action (a reboot, a pool scrub, a certificate renewal) is staged as "create" on a feature named for the action;
 * listed as "create" it read as if something new would be made. Such a change reads as "run".
 */
export type StagedOperationKind = 'create' | 'update' | 'delete' | 'run';

/** The last segment of a feature that names an action rather than a thing. */
const ACTION_FEATURES = new Set(['reboot', 'shutdown', 'halt', 'scrub', 'acme_renew', 'task_stop', 'backup_load']);

export function stagedOperationKind(feature: string | null | undefined, operation: string): StagedOperationKind | string {
  if (operation === 'create' && ACTION_FEATURES.has(String(feature ?? '').split('.').pop() ?? '')) return 'run';
  return operation;
}

/** Payload markers of the reviewed Proxmox operations (backend `is_reviewed_*`). */
const REVIEWED_PAYLOAD_VERSIONS = [
  'guest_change_version',
  'deletion_version',
  'creation_version',
  'cluster_operation_version',
  'certificate_version',
  'storage_version',
  'backup_job_version',
  'task_stop_version',
  'firewall_operation_version',
] as const;

/** Migrations the backend tracks to a guest location (`proxmox_task_tracking.MIGRATION_FEATURES`). */
const MIGRATION_FEATURES = new Set(['proxmox.vm.migrate', 'proxmox.container.migrate']);

/**
 * Whether an applied change whose outcome is unknown may be resolved (a forced discard that only acknowledges it):
 * the same rule as the backend's `resolved_observation` in `discard_change`. A migration whose guest location
 * stayed unverified blocks reviewed changes to that guest, and the drawer offered no way to clear it.
 */
export function canResolveUnknownOutcome(change: {
  status: string;
  feature?: string | null;
  payload?: Record<string, unknown> | null;
  provider_task?: { status?: string | null } | null;
}): boolean {
  if (change.status !== 'applied' || change.provider_task?.status !== 'unknown') return false;
  const payload = change.payload ?? {};
  return REVIEWED_PAYLOAD_VERSIONS.some((key) => payload[key] === 1) || MIGRATION_FEATURES.has(change.feature ?? '');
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
