// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { SiteLevel } from '@/lib/siteAccess';

const FIREWALL_VENDOR = /^(mikrotik|opnsense|pfsense|netgate)\b/i;

/**
 * What a restart of this device takes: `restart_permission` in backend/app/services/managed_devices.py. A firewall
 * takes its whole site off the network, so it asks an administrator, also from the device list. The row does not name
 * the kind of its controller; where the vendor does not tell it either, the server decides.
 */
export function restartPermission(device: {
  external_id?: string | null; controller_id?: string | null; manufacturer?: string | null; vendor?: string | null;
}): { permission: string; need?: SiteLevel } {
  if (!device.controller_id && device.external_id?.startsWith('gateway:')) return { permission: 'firewall.admin', need: 'admin' };
  if (device.controller_id && FIREWALL_VENDOR.test(device.manufacturer || device.vendor || '')) return { permission: 'device:admin', need: 'admin' };
  return { permission: 'device:reboot' };
}
