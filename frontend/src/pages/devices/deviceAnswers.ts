// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** Whether a device answers, so that it can be told to restart. The server stores one that answers with a warning as
 * "degraded", never as offline. */
export const deviceAnswers = (status: string) => status === 'online' || status === 'degraded';

/** Why this device cannot be told to restart, if so, as the end of a text's name. The server sends a restart through
 * the device's controller and refuses it without one (devices.py, reboot_device). */
export function restartOff(device: { status: string; controller_id?: string | null }) {
  if (!device.controller_id) return 'restartNeedsController';
  return deviceAnswers(device.status) ? null : 'restartNeedsAnswer';
}
