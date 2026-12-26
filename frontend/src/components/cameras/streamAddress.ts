// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What the server puts in place of a login, and of an address that holds another credential (cameras/schemas.py). */
const MASKED_LOGIN = /^([a-z]+:\/\/)\*+(?::\*+)?@/i;
const HIDDEN = /^\(hidden/;

/** A stored stream address as it can be typed on: without the masked login, empty where the whole one is hidden. */
export const shownAddress = (address?: string | null): string =>
  !address || HIDDEN.test(address) ? '' : address.replace(MASKED_LOGIN, '$1');

/** Whether the server left something out of the stored address. */
export const hasHiddenPart = (address?: string | null): boolean =>
  !!address && (HIDDEN.test(address) || MASKED_LOGIN.test(address));

/** Whether a stored stream address names this host, and this port if one is given. A hidden address does not say. */
export function leadsTo(address: string | null | undefined, host: string, port?: number | null): boolean {
  if (!address) return false;
  try {
    const url = new URL(address.replace(/^rtsps?:/i, 'http:'));
    return url.hostname.replace(/^\[|\]$/g, '') === host.toLowerCase() && (!port || Number(url.port || 554) === port);
  } catch {
    return false;
  }
}

interface StreamCamera {
  nvr_id?: string | null;
  vendor?: string | null;
  device_type?: string | null;
  rtsp_main_stream?: string | null;
}

/**
 * Whether the server refuses the live picture for want of an address (409 in _stream_with_login, cameras/api.py): it
 * knows the usual one of Hikvision cameras and of a recorder's channels only. The picture's own request cannot say so.
 * A record without the field says nothing about it.
 */
export const lacksStreamAddress = (camera: StreamCamera): boolean =>
  camera.rtsp_main_stream !== undefined &&
  !camera.rtsp_main_stream &&
  !camera.nvr_id &&
  !!(camera.vendor || camera.device_type) &&
  camera.device_type?.toLowerCase() !== 'hikvision' &&
  !camera.vendor?.toLowerCase().includes('hikvision');
