// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState } from 'react';
import { useSiteStore } from '@/stores/siteStore';

/**
 * The site of the header, for a form that creates something there and has no field for it. The header goes to all sites
 * by itself when somebody removes that site. Read at the moment of sending, the new entry went out without a site, and
 * the server put a phone, a PBX system or a template at the oldest one. An open form keeps the removed site, which the
 * server refuses; a site the user chooses meanwhile counts.
 */
export function useSiteAtOpening(open: boolean): string | null {
  const shown = useSiteStore((s) => s.selectedSiteId);
  const [last, setLast] = useState(shown);
  const removed = useSiteStore((s) => !!last && !s.sites.some((site) => site.id === last));
  const keep = open && !shown && removed;
  if (!keep && last !== shown) setLast(shown);
  return keep ? last : shown;
}
