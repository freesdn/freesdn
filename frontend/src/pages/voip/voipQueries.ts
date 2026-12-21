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

const site = (siteId: string | null | undefined) => (siteId ? { site_id: siteId } : {});

/** PBX systems of the selected site (the backend caps a page at 100). */
export const pbxListQuery = (siteId: string | null | undefined) => ({
  queryKey: ['voip-pbx', { siteId }] as const,
  queryFn: () => voipApi.getPBXSystems({ limit: 100, ...site(siteId) }),
});

/** Every extension of the selected site (backend maximum 500). */
export const allExtensionsQuery = (siteId: string | null | undefined) => ({
  queryKey: ['voip-all-extensions', { siteId }] as const,
  queryFn: () => voipApi.getAllExtensions({ limit: 500, ...site(siteId) }),
});

/** Every ring group of the selected site (backend maximum 500). */
export const ringGroupsQuery = (siteId: string | null | undefined) => ({
  queryKey: ['voip-ring-groups', { siteId }] as const,
  queryFn: () => voipApi.getRingGroups({ limit: 500, ...site(siteId) }),
});
