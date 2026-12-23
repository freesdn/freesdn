// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What an account may do at a site, next to its role (backend: core/site_access.py). A user can be limited to some
 * sites, each with a level: "read" changes nothing, "write" changes devices but removes no record and does not touch
 * the site's own settings, "admin" does all the role allows. `/auth/me` sends the levels as `site_access`, null for
 * somebody who is not limited.
 */
export type SiteLevel = 'read' | 'write' | 'admin';
export type SiteAccess = Record<string, SiteLevel> | null | undefined;

const RANK: Record<SiteLevel, number> = { read: 0, write: 1, admin: 2 };

/** Without a site: whether any site of the account allows it, since then the page may be about any of them. */
export function siteAllows(access: SiteAccess, need: SiteLevel, siteId?: string | null): boolean {
  if (!access) return true;
  const enough = (level?: SiteLevel) => level !== undefined && RANK[level] >= RANK[need];
  return siteId ? enough(access[siteId]) : Object.values(access).some(enough);
}

/** Records of the organization, not of a site: the server asks only the role, unless the record names a site. */
const ORGANIZATION_WIDE = new Set([
  'settings', 'config', 'alert', 'event', 'user', 'role', 'organization', 'plugins', 'ai', 'collector', 'audit', 'analytics', 'tasks',
]);
/** Deleting one of these removes a record, which takes an "admin" level at its site. */
const REMOVES_A_RECORD = new Set(['device:delete', 'controller:delete']);

/** The level that a permission of the role needs at the site, and whether it is about the site on screen. */
export function siteRule(permission: string): { need: SiteLevel; bound: 'site' | 'any-site' | 'organization' } {
  const [area, action] = permission.split(/[:.]/);
  const need = /^(read|view|list)/.test(action ?? '') ? 'read' : REMOVES_A_RECORD.has(permission) ? 'admin' : 'write';
  // Pushing a configuration goes to devices, whatever its name says.
  if (ORGANIZATION_WIDE.has(area) && permission !== 'config:push') return { need, bound: 'organization' };
  // The appliance's own VPN belongs to no site, a scan goes to an address of the user's choosing, and the dialog that
  // adds something has its own list of sites: these take any site where the account may write.
  return { need, bound: area === 'vpn' || action === 'create' || permission === 'discovery:run' ? 'any-site' : 'site' };
}
