// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Uptime, CPU and memory of a device, or null while it is offline. The server keeps the last values it read, and a
 * hypervisor node that was switched off hours ago read "Offline" with an uptime of 1h 54m next to it.
 */
export function runningFigure<T>(device: { status?: string | null }, value: T): T | null {
  return device.status === 'offline' ? null : value;
}
