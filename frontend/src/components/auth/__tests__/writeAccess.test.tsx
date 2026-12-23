// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { useMayWrite, useMayWriteAt, usePageSite, useSiteAllows, useWritableSites } from '@/components/auth/writeAccess';
import { useCameraControlPermissions } from '@/components/cameras/cameraPermissions';
import type { SiteAccess } from '@/lib/siteAccess';
import { useMayOperate } from '@/pages/hypervisor/useMayOperate';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { makeUser } from '@/test-utils/factories';

const READ = 'site-read';
const WRITE = 'site-write';
const ADMIN = 'site-admin';
const signIn = (site_access: SiteAccess, permissions = ['*']) =>
  useAuthStore.setState({ user: { ...makeUser({ role: 'site_admin', is_org_admin: false, permissions }), site_access } });
const choose = (selectedSiteId: string | null) => useSiteStore.setState({ selectedSiteId });
const may = (permission: string, siteId?: string | null, need?: 'admin') =>
  renderHook(() => useMayWrite(permission, siteId, need)).result.current;

let before: ReturnType<typeof useAuthStore.getState>['user'];
beforeEach(() => { before = useAuthStore.getState().user; choose(null); });
afterEach(() => act(() => { useAuthStore.setState({ user: before }); choose(null); }));

it('asks only the role of an account that is not limited to sites', () => {
  for (const access of [null, undefined]) {
    signIn(access, ['device:*']);
    expect(may('device:delete', 'any-site')).toBe(true);
    expect(may('network:write', 'any-site')).toBe(false);
  }
});

it('needs the role and the level of the named site', () => {
  signIn({ [READ]: 'read', [WRITE]: 'write', [ADMIN]: 'admin' });
  expect([READ, WRITE, ADMIN, 'somebody-elses'].map((s) => may('device:update', s))).toEqual([false, true, true, false]);
  expect([READ, WRITE, ADMIN].map((s) => may('device:delete', s))).toEqual([false, false, true]);
  expect([READ, WRITE, ADMIN].map((s) => may('cameras.nvr', s, 'admin'))).toEqual([false, false, true]);
  signIn({ [ADMIN]: 'admin' }, ['device:read']);
  expect(may('device:update', ADMIN)).toBe(false);
});

it('goes by the object on the page first, then by the chosen site, then by any site', () => {
  signIn({ [READ]: 'read', [WRITE]: 'write' });
  expect(may('network:write')).toBe(true);
  choose(READ);
  expect(may('network:write')).toBe(false);
  const page = renderHook(({ site }) => { usePageSite(site); return useMayWrite('network:write'); }, { initialProps: { site: WRITE } });
  expect(page.result.current).toBe(true);
  page.rerender({ site: READ });
  expect(page.result.current).toBe(false);
  page.unmount();
  choose(WRITE);
  expect(may('network:write')).toBe(true);
});

it('keeps the site of a page that is still open when another one closes', () => {
  signIn({ [READ]: 'read', [WRITE]: 'write' });
  const closing = renderHook(() => usePageSite(READ));
  const open = renderHook(() => { usePageSite(WRITE); return useMayWrite('network:write'); });
  closing.unmount();
  choose(READ);
  open.rerender();
  expect(open.result.current).toBe(true);
});

it('leaves records of the organization to the role, unless they name a site', () => {
  signIn({ [READ]: 'read' });
  choose(READ);
  expect(may('settings:write')).toBe(true);
  expect(may('alert:update')).toBe(true);
  expect(may('alert:update', READ)).toBe(false);
});

it('lets any site with "write" do what belongs to no site or asks for the site itself', () => {
  signIn({ [READ]: 'read', [WRITE]: 'write' });
  choose(READ);
  for (const permission of ['vpn:write', 'controller:create', 'discovery:run']) expect(may(permission)).toBe(true);
  expect(may('vpn:write', READ)).toBe(false);
  signIn({ [READ]: 'read' });
  for (const permission of ['vpn:write', 'controller:create', 'discovery:run']) expect(may(permission)).toBe(false);
});

it('never takes a read away', () => {
  signIn({ [READ]: 'read' });
  choose(READ);
  expect(may('settings:read')).toBe(true);
  expect(may('device:read')).toBe(true);
});

it('answers row by row, and for pages that ask the role alone', () => {
  signIn({ [READ]: 'read', [WRITE]: 'write', [ADMIN]: 'admin' });
  const { result } = renderHook(() => useMayWriteAt());
  expect([READ, WRITE, ADMIN].map((s) => result.current('controller:delete', s))).toEqual([false, false, true]);
  expect([READ, WRITE, ADMIN].map((s) => renderHook(() => useSiteAllows('write', s)).result.current)).toEqual([false, true, true]);
});

it('stops the hypervisor and camera controls at a site with "read"', () => {
  signIn({ [READ]: 'read', [WRITE]: 'write' });
  const at = (site: string) => {
    choose(site);
    const camera = renderHook(() => useCameraControlPermissions()).result.current;
    return [renderHook(() => useMayOperate()).result.current, camera.canPtz, camera.canManagePtz];
  };
  expect(at(READ)).toEqual([false, false, false]);
  expect(at(WRITE)).toEqual([true, true, true]);
});

it('offers for something new only the sites with at least "write"', () => {
  const sites = [READ, WRITE, ADMIN, 'somebody-elses'].map((id) => ({ id }));
  const offered = () => renderHook(() => useWritableSites(sites)).result.current.map((s) => s.id);
  signIn({ [READ]: 'read', [WRITE]: 'write', [ADMIN]: 'admin' });
  expect(offered()).toEqual([WRITE, ADMIN]);
  signIn(null);
  expect(offered()).toHaveLength(4);
});
