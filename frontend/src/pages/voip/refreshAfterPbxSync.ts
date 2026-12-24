// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { QueryClient } from '@tanstack/react-query';

/** The reads over all PBXs together. */
const PBX_LIST_QUERY_KEYS = [
  'voip-pbx',
  'voip-all-extensions',
  'voip-ring-groups',
  'voip-voicemails',
  'voip-voicemail-stats',
  'voip-call-logs',
  'voip-fleet-dashboard',
] as const;

/**
 * Every read a PBX sync can change, by the key prefix its query uses. Until 2026-12-08 a finished sync refreshed
 * `voip-extensions` and `voip-trunks`, keys no query reads (the lists read `voip-all-extensions` and
 * `voip-all-trunks`), and left out the queues, IVRs, inbound routes, voicemail boxes and full config: the Extensions
 * and VoIP pages kept the pre-sync lists for up to five minutes.
 */
export const PBX_SYNC_QUERY_KEYS = [
  ...PBX_LIST_QUERY_KEYS,
  'pbx',
  'pbx-dashboard',
  'pbx-extensions',
  'pbx-extension-detail',
  'pbx-trunks',
  'pbx-trunk-detail',
  'pbx-ring-groups',
  'pbx-queues',
  'pbx-ivrs',
  'pbx-dids',
  'pbx-voicemail-boxes',
  'pbx-full-config',
] as const;

/** After a PBX sync finishes (or fails part-way), refresh everything it may have changed. */
export function refreshAfterPbxSync(queryClient: QueryClient) {
  return Promise.all(PBX_SYNC_QUERY_KEYS.map((key) => queryClient.invalidateQueries({ queryKey: [key] })));
}

/** After a PBX was added or removed. The other lists kept the extensions and calls of a removed one for 5 minutes. */
export function refreshPbxLists(queryClient: QueryClient) {
  return Promise.all(PBX_LIST_QUERY_KEYS.map((key) => queryClient.invalidateQueries({ queryKey: [key] })));
}
