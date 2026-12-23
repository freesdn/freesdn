// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

const CONTROLLER_TIER = new Set([
  'mikrotik.system.reboot',
  'mikrotik.system.shutdown',
  'mikrotik.system.backup_load',
  'mikrotik.system.file_delete',
  'mikrotik.system.tool_fetch',
  'mikrotik.system.export_config',
  'mikrotik.system.firmware.install',
  'mikrotik.system.package.uninstall',
  'mikrotik.system.backup.restore',
  'mikrotik.system.backup.upload',
  'unifi.clients.forget',
  'unifi.devices.restart',
  'unifi.devices.disable',
]);

/** Every answer `applyPermission` can give: an account with none of them can change nothing in the queue. */
export const APPLY_PERMISSIONS = [
  'controller:write',
  'vpn:write',
  'firewall:write',
  'firmware:upgrade',
  'storage.write',
  'hypervisor:write',
  'voip.manage_phones',
  'network:write',
];

/**
 * The permission the server asks to apply or discard a change of this feature: the same rules, in the same order, as
 * `_required_apply_permission` in backend/app/api/v1/endpoints/adapter_omada_vpn.py.
 */
export function applyPermission(feature: string): string {
  const is = (...prefixes: string[]) => prefixes.some((p) => feature.startsWith(p));
  if (is('system.', 'monitoring.', 'mikrotik.security.') || CONTROLLER_TIER.has(feature)) return 'controller:write';
  if (is('overlay.', 'vpn.')) return 'vpn:write';
  if (is('firewall.', 'opnsense.', 'pfsense.', 'openwrt.')) return 'firewall:write';
  if (is('firmware.') || feature === 'unifi.devices.upgrade') return 'firmware:upgrade';
  if (is('storage.', 'truenas.storage.')) return 'storage.write';
  if (is('proxmox.')) return 'hypervisor:write';
  if (is('pbx.')) return 'voip.manage_phones';
  return 'network:write';
}
