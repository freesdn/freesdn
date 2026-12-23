// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The camera event types and their words, once for every page.
 *
 * The server stores the types of backend/app/modules/cameras/event_types.py, and an unknown type as the camera sent
 * it, in lower case. The aliases are that file's own, for events stored before it had them (a test compares the two).
 */
import type { TFunction } from 'i18next';

const ALIASES: Record<string, string> = {
  vmd: 'motion',
  motiondetection: 'motion',
  linedetection: 'line_cross',
  linecrossing: 'line_cross',
  crosslinedetection: 'line_cross',
  crossline: 'line_cross',
  fielddetection: 'intrusion',
  regionentrance: 'intrusion',
  regionexiting: 'intrusion',
  regionexit: 'intrusion',
  perimeter: 'intrusion',
  facedetection: 'face',
  shelteralarm: 'tamper',
  tamperdetection: 'tamper',
  videotampering: 'tamper',
  scenechangedetection: 'tamper',
  videoloss: 'video_loss',
  videomismatch: 'video_loss',
};

/** Type to the last part of its key under common:cameraEventTypes. */
export const cameraEventKeys: Record<string, string> = {
  motion: 'motion',
  line_cross: 'lineCross',
  intrusion: 'intrusion',
  face: 'face',
  tamper: 'tamper',
  video_loss: 'videoLoss',
  license_plate: 'licensePlate',
  diskerror: 'diskError',
  diskfull: 'diskFull',
  illaccess: 'illegalAccess',
  io: 'alarmInput',
};

/** The types a filter can ask the server for. */
export const CAMERA_EVENT_FILTERS = ['motion', 'line_cross', 'intrusion', 'face', 'tamper', 'video_loss', 'license_plate'];

export function cameraEventKind(type: string | null | undefined): string {
  const raw = (type ?? '').trim().toLowerCase();
  return ALIASES[raw] ?? raw;
}

/** The words for a type; a type without words is shown as it is. */
export function cameraEventLabel(t: TFunction, type: string | null | undefined): string {
  const kind = cameraEventKind(type);
  const key = cameraEventKeys[kind];
  return key ? t(`common:cameraEventTypes.${key}`) : kind;
}
