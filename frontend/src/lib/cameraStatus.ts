// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the pages say about a camera's state. An ONVIF recorder lists its cameras and never says whether they are
 * online; FreeSDN keeps them as `online`, so that they stay on the wall, in the counts and in the filters (E1563).
 * Only "online" is in doubt: "offline" is real there, since the recorder no longer lists that camera.
 * A field that is null or missing (an older server) changes nothing.
 */
export const NOT_REPORTED = 'not_reported';

/** `reported`: whether FreeSDN reads this state from the recorder. */
export function shownStatus<S extends string>(status: S, reported: boolean | null | undefined): S | typeof NOT_REPORTED {
  return status === 'online' && reported === false ? NOT_REPORTED : status;
}

export function shownCameraStatus<S extends string>(
  camera: { status: S; nvr?: { reports_camera_status?: boolean | null } | null },
): S | typeof NOT_REPORTED {
  return shownStatus(camera.status, camera.nvr?.reports_camera_status);
}
