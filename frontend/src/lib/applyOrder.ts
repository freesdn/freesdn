// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The backend applies queued changes to one object in the order they were made (7d2738acb): applying a change is
 * refused (409) while an older change to the same object is still pending or being applied. The object is the
 * controller's feature and target (and vendor site). Not held: a change with no target (a create), a direct write
 * (`direct.*`, never queued), a controllerless overlay change, and rows staged together (one `created_at`).
 *
 * This mirrors that rule over the rows a page already has, so it can say so before the click. The backend stays
 * the judge: a row this list does not hold can still refuse the apply, and its message is shown as sent.
 */
export interface OrderedChange {
  id: string;
  controller_id: string | null;
  feature: string;
  target_id: string | null;
  omada_site_id?: string | null;
  status: string;
  created_at: string;
}

/** The oldest pending or applying change that must go before `change`, or null when none in `all` does. */
export function olderChangeFirst<T extends OrderedChange>(change: T, all: readonly T[]): T | null {
  if (!change.controller_id || !change.target_id || change.feature.startsWith('direct.')) return null;
  const at = Date.parse(change.created_at);
  if (!Number.isFinite(at)) return null;
  let first: T | null = null;
  for (const c of all) {
    if (c.id === change.id || (c.status !== 'pending' && c.status !== 'applying')) continue;
    if (c.controller_id !== change.controller_id || c.feature !== change.feature || c.target_id !== change.target_id) continue;
    if ((c.omada_site_id ?? null) !== (change.omada_site_id ?? null)) continue;
    const t = Date.parse(c.created_at);
    if (!(t < at)) continue;
    if (!first || t < Date.parse(first.created_at)) first = c;
  }
  return first;
}
