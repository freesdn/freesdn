// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { camerasApi } from '@/lib/api';

/** The backend caps one `/cameras` page at 100. */
const PAGE = 100;
/** A runaway guard: 50 pages is 5,000 cameras, far past any site the pickers are built for. */
const MAX_PAGES = 50;

/**
 * Every camera of a site, read page by page. The camera wall, its pop-out, multi-playback, the display wall and the
 * events filter used to read one page of 100, so a site with more cameras could not pick the rest and never said so.
 * Returns the list reply's shape with every item in it.
 */
export async function readAllCameras(params: { site_id?: string }): Promise<{ items: unknown[]; total: number }> {
  const items: unknown[] = [];
  let total = 0;
  for (let page = 0; page < MAX_PAGES; page++) {
    const { data } = await camerasApi.getAll({ ...params, limit: PAGE, offset: page * PAGE });
    const batch: unknown[] = Array.isArray(data) ? data : data?.items ?? [];
    total = Array.isArray(data) ? batch.length : data?.total ?? batch.length;
    items.push(...batch);
    if (Array.isArray(data) || batch.length < PAGE || items.length >= total) break;
  }
  return { items, total: Math.max(total, items.length) };
}
