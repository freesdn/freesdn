// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Pages that anyone with the read permission opens, while the server takes changes only with another one. Their
 * buttons looked usable and every press ended in "403". Now they are disabled and one line says why.
 *
 * Next to the role's permission the server asks for the account's level at the site (lib/siteAccess.ts). Which site:
 * the one a check names, else the one of the object the page shows (`usePageSite`), else the one chosen in the top bar.
 */
import { useCallback, useEffect, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { create } from 'zustand';
import { siteAllows, siteRule, type SiteLevel } from '@/lib/siteAccess';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';

// The last one named wins; a page that closes takes away only its own.
const usePageSiteStore = create<{ named: { siteId: string }[] }>(() => ({ named: [] }));
const pageSiteId = (s: { named: { siteId: string }[] }) => s.named[s.named.length - 1]?.siteId ?? null;

/** Tells every check on this page that it is about an object of this site. */
export function usePageSite(siteId: string | null | undefined): void {
  useEffect(() => {
    if (!siteId) return undefined;
    const own = { siteId };
    usePageSiteStore.setState((s) => ({ named: [...s.named, own] }));
    return () => usePageSiteStore.setState((s) => ({ named: s.named.filter((n) => n !== own) }));
  }, [siteId]);
}

/** Whether the account is limited to some sites. The server refuses it whatever reaches the whole organization. */
export function useSiteLimited(): boolean {
  return useAuthStore((s) => !!s.user?.site_access);
}

/** The same question as `useMayWrite`, for the rows of a list that shows more than one site. */
export function useMayWriteAt(): (permission: string, siteId?: string | null, need?: SiteLevel) => boolean {
  const user = useAuthStore((s) => s.user);
  const hasPermission = useAuthStore((s) => s.hasPermission);
  const pageSite = usePageSiteStore(pageSiteId);
  const chosenSite = useSiteStore((s) => s.selectedSiteId);
  return useCallback((permission, siteId, need) => {
    if (!user) return true;
    if (!hasPermission(permission)) return false;
    const rule = siteRule(permission);
    const level = need ?? rule.need;
    if (level === 'read') return true;
    if (siteId) return siteAllows(user.site_access, level, siteId);
    if (rule.bound === 'organization') return true;
    return siteAllows(user.site_access, level, rule.bound === 'site' ? pageSite ?? chosenSite : null);
  }, [user, hasPermission, pageSite, chosenSite]);
}

/**
 * Whether the signed-in account holds `permission` and its site allows it. While no account is loaded: true, and the
 * server decides. `need` is "admin" where a record of the site is removed or the site itself is changed.
 */
export function useMayWrite(permission: string, siteId?: string | null, need?: SiteLevel): boolean {
  return useMayWriteAt()(permission, siteId, need);
}

/**
 * Whether the account may read what the server gives only with `permission`; an account that may only look at its
 * sites holds it too. A read that would be refused is not asked, and is not shown as a failure.
 */
export function useMayRead(permission: string): boolean {
  return useMayWrite(permission, null, 'read');
}

/** For pages whose server part asks the role itself instead of a permission: only the level at the site. */
export function useSiteAllows(need: SiteLevel, siteId?: string | null): boolean {
  const access = useAuthStore((s) => s.user?.site_access);
  const pageSite = usePageSiteStore(pageSiteId);
  const chosenSite = useSiteStore((s) => s.selectedSiteId);
  return siteAllows(access, need, siteId ?? pageSite ?? chosenSite);
}

/** The sites a dialog offers for something new: for a user limited to sites, those with at least "write". */
export function useWritableSites<T extends { id: string }>(sites: T[]): T[] {
  const access = useAuthStore((s) => s.user?.site_access);
  return useMemo(() => (access ? sites.filter((site) => siteAllows(access, 'write', site.id)) : sites), [sites, access]);
}

/** Under the page header when the account may only look. */
export function ViewOnlyNote({ show }: { show: boolean }) {
  const { t } = useTranslation('common');
  return show ? <p className="text-sm text-muted-foreground">{t('viewOnlyNote')}</p> : null;
}

/** Whether the AI providers in Settings open for the account: organization admins and who holds ai.admin (modules/ai/api.py). */
export function useMaySetUpAi(): boolean {
  return useAuthStore((s) => !s.user || s.user.is_superuser || s.user.is_org_admin || s.hasPermission('ai.admin'));
}

/**
 * Whether the account may read a gateway's configuration as a file, or what changed in it: every secret of the gateway
 * is in it, so the server gives it to super admins only (gateway_api.py, adapter_mikrotik_system.py).
 */
export function useMayExportConfig(): boolean {
  return useAuthStore((s) => s.user?.role === 'super_admin' && s.hasPermission('controller:write'));
}
