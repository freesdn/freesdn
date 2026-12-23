// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo's discovery scans, until 2026-12-21: the list said "27 devices found, 1 new" and the results dialog "No
 * devices in this scan". The real scan stores one row per device, each with the phone it recorded.
 */
import { expect, it } from 'vitest';
import { demoVoipDiscoveryScans, demoVoipPhones } from '@/demo/fixtures';

it.each(demoVoipDiscoveryScans.map((scan) => [scan.id, scan] as const))('scan %s has the devices it counts', (_id, scan) => {
  expect(scan.results).toHaveLength(scan.devices_found);
  expect(scan.results.filter((r) => r.is_new)).toHaveLength(scan.new_devices);
  const phones = new Set(demoVoipPhones.map((p) => p.id));
  expect(scan.results.every((r) => phones.has(r.phone_id))).toBe(true);
});
