// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { ImageSettingsResponse } from '@/lib/api/cameras';

/** The five image levels the API can change; PUT /cameras/{id}/image changes only the ones sent. */
export const IMAGE_LEVELS = ['brightness', 'contrast', 'saturation', 'sharpness', 'hue'] as const;
export type ImageLevel = (typeof IMAGE_LEVELS)[number];

/**
 * The levels the user moved, and nothing else: the API leaves every level it is not sent as the camera has it, so
 * moving one slider no longer resets the others (2e1d8ad75). A level the camera does not report (null) is never sent.
 */
export function changedImageLevels(
  local: ImageSettingsResponse,
  server: ImageSettingsResponse | undefined,
): Partial<Record<ImageLevel, number>> {
  const changed: Partial<Record<ImageLevel, number>> = {};
  for (const key of IMAGE_LEVELS) {
    const value = local[key];
    if (value != null && value !== server?.[key]) changed[key] = value;
  }
  return changed;
}

/** The camera's WDR modes as the API names them (ffef2d6a2): on, off, or left to the camera. */
export const WDR_MODES = ['open', 'close', 'auto'] as const;
export type WdrMode = (typeof WDR_MODES)[number];

/**
 * What a save sends: the moved levels, and the WDR mode when the user changed it. A camera that reports no mode
 * (null) is never sent one.
 */
export function changedImageSettings(
  local: ImageSettingsResponse,
  server: ImageSettingsResponse | undefined,
): Partial<Record<ImageLevel, number>> & { wdr_mode?: WdrMode } {
  const changed: Partial<Record<ImageLevel, number>> & { wdr_mode?: WdrMode } = changedImageLevels(local, server);
  if (local.wdr_mode != null && local.wdr_mode !== server?.wdr_mode) changed.wdr_mode = local.wdr_mode;
  return changed;
}
