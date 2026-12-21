// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo's driver list grades each driver the way the API does: read and write maturity from the project's record
 * (maturity.py, copied to adapterMaturity.json), keyed by adapter type. Hand-typed grades had drifted from it
 * (2026-12-07); a driver must never read as more, or less, mature than the record says.
 */
import { describe, expect, it } from 'vitest';
import { demoDrivers } from '../opsFixtures';
import { demoAdapterMaturity } from '../adapterMaturity';

describe('demo driver maturity', () => {
  it.each(demoDrivers.map((d) => [d.id, d] as const))('%s matches the maturity record', (_id, driver) => {
    const record = demoAdapterMaturity[driver.adapter_type];
    if (!record) return;
    expect({ read: driver.read_maturity, write: driver.write_maturity }).toEqual({ read: record.maturity, write: record.write_maturity });
  });
});
