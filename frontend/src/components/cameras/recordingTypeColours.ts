// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * One colour per kind of recording, from the theme's chart tokens, for the recording timeline and the recording and
 * holiday schedule panels. Until 2026-12-08 the schedule panels painted continuous blue, motion amber and alarm red
 * while the timeline under them painted continuous green, motion blue and alarm amber, so the same camera page used
 * blue for two different kinds. A type FreeSDN does not know is neutral, not passed off as continuous.
 */

export type RecordingKind = 'continuous' | 'motion' | 'alarm' | 'manual';

/** Our names and the NVR codes (Hikvision ISAPI: CMR, VMD, timing) for each kind. */
const ALIASES: Record<string, RecordingKind> = {
  continuous: 'continuous',
  schedule: 'continuous',
  timing: 'continuous',
  cmr: 'continuous',
  motion: 'motion',
  vmd: 'motion',
  alarm: 'alarm',
  event: 'alarm',
  manual: 'manual',
};

export function recordingKind(type?: string | null): RecordingKind | undefined {
  return type ? ALIASES[type.toLowerCase()] : undefined;
}

export interface RecordingKindStyle {
  /** A bar or block on a timeline. */
  bar: string;
  border: string;
  /** A legend swatch. */
  swatch: string;
}

export const RECORDING_KIND_STYLE: Record<RecordingKind, RecordingKindStyle> = {
  continuous: { bar: 'bg-chart-2/70', border: 'border-chart-2', swatch: 'bg-chart-2/80' },
  motion: { bar: 'bg-chart-3/70', border: 'border-chart-3', swatch: 'bg-chart-3/80' },
  alarm: { bar: 'bg-chart-5/70', border: 'border-chart-5', swatch: 'bg-chart-5/80' },
  manual: { bar: 'bg-chart-4/70', border: 'border-chart-4', swatch: 'bg-chart-4/80' },
};

export const UNKNOWN_RECORDING_STYLE: RecordingKindStyle = {
  bar: 'bg-muted-foreground/40',
  border: 'border-muted-foreground',
  swatch: 'bg-muted-foreground/50',
};

export function recordingKindStyle(type?: string | null): RecordingKindStyle {
  const kind = recordingKind(type);
  return kind ? RECORDING_KIND_STYLE[kind] : UNKNOWN_RECORDING_STYLE;
}
