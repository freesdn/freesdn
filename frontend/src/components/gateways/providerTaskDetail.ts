// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a Proxmox provider task's `detail` code means to the operator, and how loud to say it. Each code is set by
 * the backend's observation of a reviewed write (services/hypervisor_*.py, proxmox_task_tracking.py). A verified
 * outcome still names what it does not prove; any code this file does not know keeps the cautious "review the task
 * on Proxmox" text, so a new backend code is never shown as a success.
 */
export type ProviderDetailTone = 'verified' | 'waiting' | 'warning';

const VERIFIED: Record<string, string> = {
  guest_state_verified: 'stateVerified',
  guest_deletion_verified: 'deletionVerified',
  guest_creation_verified: 'creationVerified',
  ha_configuration_verified: 'haVerified',
  backup_job_configuration_verified: 'backupJobVerified',
  firewall_configuration_verified_effective_policy_unverified: 'firewallVerified',
  storage_upload_inventory_verified: 'uploadVerified',
  storage_volume_absence_verified: 'volumeAbsenceVerified',
  task_no_longer_running_effects_unverified: 'taskStopped',
  certificate_endpoint_verified: 'certificateVerified',
  certificate_fallback_endpoint_verified: 'certificateVerified',
  // Node reboot / shutdown, watched from the cluster since 5849b2be3 (project decision [6]).
  node_back_with_new_boot_time: 'nodeRebootVerified',
  node_reported_offline_by_cluster: 'nodeShutdownVerified',
};

const WAITING: Record<string, string> = {
  backup_job_awaiting_configuration_readback: 'awaitingReadback',
  firewall_awaiting_configuration_readback: 'awaitingReadback',
  ha_configuration_awaiting_readback: 'awaitingReadback',
  certificate_awaiting_readback: 'awaitingReadback',
  task_stop_awaiting_observation: 'awaitingReadback',
  task_stop_requested_worker_still_running: 'taskStillRunning',
  migration_in_progress: 'migrationRunning',
  configuration_pending_restart: 'pendingRestart',
  // A node power receipt stays running (polled every 30 s for up to 15 minutes): it cannot be discarded meanwhile.
  node_power_awaiting_readback: 'nodePowerAwaiting',
  node_reboot_not_observed_yet: 'nodeRebootNotYet',
  node_reboot_awaiting_return: 'nodeRebootAwaitingReturn',
  node_shutdown_awaiting_report: 'nodeShutdownAwaitingReport',
};

const WARNING: Record<string, string> = {
  node_power_requires_manual_verification: 'nodePowerManual',
  single_node_shutdown_requires_manual_verification: 'nodeShutdownSingleManual',
  connected_node_shutdown_requires_manual_verification: 'nodeShutdownConnectedManual',
  certificate_endpoint_requires_manual_verification: 'certificateManual',
  storage_verified_with_warnings: 'verifiedWithWarnings',
  provider_warnings: 'verifiedWithWarnings',
};

/** The `PendingChangesDrawer.provider.*` key for a detail code, and its tone. */
export function providerTaskDetail(detail: string): { key: string; tone: ProviderDetailTone } {
  if (VERIFIED[detail]) return { key: `PendingChangesDrawer.provider.${VERIFIED[detail]}`, tone: 'verified' };
  if (WAITING[detail]) return { key: `PendingChangesDrawer.provider.${WAITING[detail]}`, tone: 'waiting' };
  if (WARNING[detail]) return { key: `PendingChangesDrawer.provider.${WARNING[detail]}`, tone: 'warning' };
  if (detail.startsWith('certificate_')) return { key: 'PendingChangesDrawer.provider.certificateVerify', tone: 'warning' };
  return { key: 'PendingChangesDrawer.provider.verify', tone: 'warning' };
}
