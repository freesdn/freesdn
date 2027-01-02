// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Camera control permissions, as the backend enforces them.
 *
 * `cameras.ptz` (operators and up) moves a camera, goes to a preset and runs
 * or stops a patrol tour. `cameras.manage_ptz` (site admins and up, through
 * `cameras.*`) changes what every later viewer gets: saving, overwriting and
 * deleting presets and tours, auto-tracking, and two-way audio. A control the
 * user cannot use is shown disabled with the reason, rather than left to fail
 * with a 403 (the shared DisabledReason wrapper carries the reason).
 *
 * Read-only mode (decided 2026-12-12, S6) refuses live camera control too: a PTZ move, going to a preset, starting a
 * patrol and two-way audio answer 403 adapter_read_only. Stopping a move or a patrol still goes through (decided
 * 2026-12-17/18), so a camera is never left turning. `liveBlocked` is that state; Stop and Stop tour ignore it.
 */
import { useMayRead, useMayWriteAt, useSiteAllows } from '@/components/auth/writeAccess';
import { useAuthStore } from '@/stores/authStore';
import { useUIStore } from '@/stores';

export function useCameraControlPermissions() {
  // A user with a "read" level at the camera's site may not move it either.
  const siteAllows = useSiteAllows('write');
  const canPtz = useAuthStore((s) => s.hasPermission('cameras.ptz')) && siteAllows;
  const canManagePtz = useAuthStore((s) => s.hasPermission('cameras.manage_ptz')) && siteAllows;
  const liveBlocked = useUIStore((s) => s.readOnlyMode);
  return { canPtz, canManagePtz, liveBlocked };
}

/**
 * Whether the account may keep footage (a clip, a hold and its download): the server asks for the role site
 * admin next to cameras.manage. The download is a plain link, so without the right it would open the refusal as a page.
 */
export function useMayKeepEvidence(): boolean {
  return useAuthStore((s) => !s.user || ((s.user.is_superuser || s.user.is_org_admin || s.user.role === 'site_admin') && s.hasPermission('cameras.manage')));
}

/**
 * Whether the account may hold footage of a camera at this site ("write") or release a hold there ("admin"). A clip and
 * the download of a hold change nothing and take no level (backend: modules/cameras/api.py).
 */
export function useMayChangeEvidence(): (need: 'write' | 'admin', siteId?: string | null) => boolean {
  const mayKeep = useMayKeepEvidence();
  const mayWriteAt = useMayWriteAt();
  return (need, siteId) => mayKeep && mayWriteAt('cameras.manage', siteId, need);
}

/**
 * Whether the account may read the evidence holds: a hold names what was recorded, when, and why it was kept, so the
 * server gives the list only with the right to play back or to export. A guest may only watch live, and is not asked.
 */
export function useMayReadEvidence(): boolean {
  const mayPlayBack = useMayRead('cameras.playback');
  const mayExport = useMayRead('cameras.export');
  return mayPlayBack || mayExport;
}
