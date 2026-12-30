// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Whether a controller row only ties the pending changes of a PBX to it (backend `Controller.is_pbx_pair`): it has the
 * PBX's name and address and no login, so the server refuses to sync or test it (409). The PBX is managed under VoIP.
 */
export function isPbxPair(controller: { config?: Record<string, unknown> | null }): boolean {
  return controller.config?.paired_from === 'voip.pbx';
}

/**
 * Whether the server refuses to sync a controller row or to discover on it (409), because what it names is managed under
 * VoIP: the row of a PBX, and a Grandstream entry from before phones were refused as controllers.
 */
export function isManagedUnderVoip(controller: { controller_type?: string; config?: Record<string, unknown> | null }): boolean {
  return isPbxPair(controller) || controller.controller_type === 'grandstream';
}
