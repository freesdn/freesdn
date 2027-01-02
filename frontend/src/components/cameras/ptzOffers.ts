// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { components } from '@/lib/api/generated/openapi';

/** What the camera says it can do: Hikvision answers it, for every other camera it is null (not known). */
export type PtzControlsReport = components['schemas']['PTZControls'] | null;

export interface PtzOffers {
  panTilt: boolean;
  zoom: boolean;
  presets: boolean;
  /** The camera answered that it has none of them. */
  none: boolean;
}

/** The PTZ controls to show. A camera that did not say what it can do gets all of them. */
export function ptzOffers(camera?: { ptz_controls?: PtzControlsReport } | null): PtzOffers {
  const said = camera?.ptz_controls;
  const panTilt = said?.pan_tilt ?? true;
  const zoom = said?.zoom ?? true;
  const presets = said?.presets ?? true;
  return { panTilt, zoom, presets, none: !panTilt && !zoom && !presets };
}
