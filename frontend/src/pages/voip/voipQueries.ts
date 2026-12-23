// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Shared React Query options for the VoIP lists that more than one page loads.
 *
 * React Query caches by key alone, so two pages that use one key must make the
 * same fetch. Until 2026-12-08 they did not: the Extensions page loaded every
 * site's PBX systems under the key the PBX and VoIP pages use for one site
 * (so after it, those pages could show other sites' PBXs until a refetch), and
 * the VoIP overview capped ring groups at 200 where the Extensions page asks
 * for 500. Each list now has one definition here, at the backend's maximum.
 */
import { voipApi } from '@/lib/api';
import { wholeList } from '@/lib/api/readAllPages';
import type { Extension, PBXSystem, RingGroup } from './types';

const site = (siteId: string | null | undefined) => (siteId ? { site_id: siteId } : {});

/** The most rows the server sends at once (voip/api.py). */
const MOST = 500;

/** Every PBX system of the selected site (the server sends at most 100 at once). */
export const pbxListQuery = (siteId: string | null | undefined) => ({
  queryKey: ['voip-pbx', { siteId }] as const,
  queryFn: () => wholeList<PBXSystem>(100, (offset) => voipApi.getPBXSystems({ limit: 100, offset, ...site(siteId) })),
});

/** Every extension of the selected site. */
export const allExtensionsQuery = (siteId: string | null | undefined) => ({
  queryKey: ['voip-all-extensions', { siteId }] as const,
  queryFn: () => wholeList<Extension>(MOST, (offset) => voipApi.getAllExtensions({ limit: MOST, offset, ...site(siteId) })),
});

/** Every ring group of the selected site. */
export const ringGroupsQuery = (siteId: string | null | undefined) => ({
  queryKey: ['voip-ring-groups', { siteId }] as const,
  queryFn: () => wholeList<RingGroup>(MOST, (offset) => voipApi.getRingGroups({ limit: MOST, offset, ...site(siteId) })),
});

/** Every phone template; those of a site, or of every site. */
export const everyPhoneTemplate = (siteId?: string | null) =>
  wholeList<any>(MOST, (offset) => voipApi.getTemplates({ limit: MOST, offset, ...site(siteId) }));
