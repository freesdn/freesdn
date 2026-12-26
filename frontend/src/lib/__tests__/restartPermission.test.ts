// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What a restart asks: the same as `restart_permission` in backend/app/services/managed_devices.py. */
import { expect, it } from 'vitest';
import { restartPermission } from '@/lib/restartPermission';

it.each([
  ['a gateway without a controller', { external_id: 'gateway:7', controller_id: null, manufacturer: 'OPNsense' }, 'firewall.admin'],
  ['an OPNsense controller', { external_id: 'gateway:c1', controller_id: 'c1', manufacturer: 'opnsense' }, 'device:admin'],
  ['a MikroTik router', { external_id: 'x', controller_id: 'c2', manufacturer: 'MikroTik' }, 'device:admin'],
  ['a switch', { external_id: 'x', controller_id: 'c3', manufacturer: 'TP-Link' }, 'device:reboot'],
  ['a device nobody knows more about', {}, 'device:reboot'],
])('%s', (_name, device, permission) => {
  expect(restartPermission(device).permission).toBe(permission);
});
