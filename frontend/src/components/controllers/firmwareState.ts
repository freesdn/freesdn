// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { ControllerMetadata } from '@/lib/api';

type FirmwareRow = ControllerMetadata['firmware']['devices'][number];

/**
 * Whether a device's firmware was compared with a newer version. Only the Omada adapter reports that per device
 * (`get_firmware_overview`); for every other type an older server sends the stored version with `needs_upgrade: false`
 * and no latest version, which says nothing about being current. Since E491 it sends null for those.
 */
export function firmwareState(row: FirmwareRow, controllerType: string): 'upgrade' | 'current' | 'unknown' {
  if (row.needs_upgrade) return 'upgrade';
  if (row.needs_upgrade === false && (row.latest || controllerType === 'omada')) return 'current';
  return 'unknown';
}
