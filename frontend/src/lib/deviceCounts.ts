// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** The device numbers of a site or an organization as the server sends them. */
export interface DeviceCounts {
  device_count: number;
  online_device_count: number;
  /** Devices nobody has asked yet, such as those only a scan found. Servers before 27.01.0-beta.3 do not send it. */
  unknown_device_count?: number;
}

/**
 * An unknown device is neither online nor offline, so it has a number of its own and does not count in the health.
 * What is left, "not online", holds the offline, degraded and adopting ones.
 */
export function deviceCounts({ device_count: total, online_device_count: online, unknown_device_count = 0 }: DeviceCounts) {
  const unknown = Math.min(Math.max(0, unknown_device_count), Math.max(0, total - online));
  const known = total - unknown;
  return {
    unknown,
    known,
    notOnline: total - online - unknown,
    /** 0 to 1, or null when nothing is known. */
    health: known > 0 && Number.isFinite(online) ? online / known : null,
  };
}
