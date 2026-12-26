// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { AlertInstance } from '@/lib/api';

type Settling = Pick<AlertInstance, 'status' | 'still_to_settle'>;

/**
 * Whether resolving this alert does something. An alert about an OPNsense lockout that an automation, or somebody
 * without write access to the firewall, resolved still counts for the server: it goes on refusing changes until a
 * person who may change the firewall resolves it.
 */
export function canResolveAlert(alert: Settling): boolean {
  return alert.status !== 'resolved' || alert.still_to_settle === true;
}

/**
 * The state to show for an alert. A suppression lasts up to 30 days and an alert can end meanwhile: it is resolved
 * then, although the server still keeps the suppression for when the condition comes back.
 */
export function shownAlertStatus(alert: Settling & Pick<AlertInstance, 'suppressed'>): string {
  if (alert.still_to_settle) return 'still_to_settle';
  return alert.suppressed && alert.status !== 'resolved' ? 'suppressed' : alert.status;
}

/** Resolving an alert that is only to be settled does nothing without write access to the firewall. */
export function mayResolveAlert(
  alert: Settling & Pick<AlertInstance, 'site_id'>,
  mayWriteAt: (permission: string, siteId?: string | null) => boolean,
): boolean {
  return mayWriteAt('alert:update', alert.site_id) && (!alert.still_to_settle || mayWriteAt('firewall:write', alert.site_id));
}
