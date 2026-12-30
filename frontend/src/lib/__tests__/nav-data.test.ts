// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, it, expect } from 'vitest';
import { buildSections, flattenItems, navPath } from '../nav-data';
import appSource from '@/App.tsx?raw';
import { moduleManifests } from '@/modules';

describe('buildSections', () => {
  it('returns at least the 8 known sections', () => {
    const sections = buildSections();
    const ids = sections.map((s) => s.id);
    // Sidebar store declares these 8 SectionIds · every one must have a section
    expect(ids).toContain('overview');
    expect(ids).toContain('network');
    expect(ids).toContain('cameras');
    expect(ids).toContain('voip');
    expect(ids).toContain('infrastructure');
    expect(ids).toContain('operations');
    expect(ids).toContain('automation');
    expect(ids).toContain('administration');
  });

  it('every section has an icon, title, and at least 1 item', () => {
    buildSections().forEach((section) => {
      expect(section.title).toBeTruthy();
      expect(section.icon).toBeTruthy();
      expect(section.items.length).toBeGreaterThan(0);
    });
  });

  it('every nav item has a name, href, and icon', () => {
    const sections = buildSections();
    for (const section of sections) {
      for (const item of section.items) {
        expect(item.name).toBeTruthy();
        expect(item.href).toBeTruthy();
        expect(item.href.startsWith('/')).toBe(true);
        expect(item.icon).toBeTruthy();
      }
    }
  });

  it('all hrefs are unique across the entire nav', () => {
    const allItems = flattenItems(buildSections());
    const hrefs = allItems.map((i) => i.href);
    const unique = new Set(hrefs);
    expect(unique.size).toBe(hrefs.length);
  });

  it('keeps Pending Changes in the menu with the Firewall module off: changes of every vendor wait there', () => {
    const pending = flattenItems(buildSections()).find((i) => i.href === '/gateway/pending');
    expect(pending).toBeTruthy();
    expect(pending?.moduleId).toBeUndefined();
  });

  it('passing an alertCount surfaces it on the alerts item', () => {
    const sections = buildSections(7);
    const allItems = flattenItems(sections);
    const alertsItem = allItems.find((i) => i.href === '/alerts');
    expect(alertsItem).toBeTruthy();
    expect(alertsItem?.badge).toBe(7);
  });

  it('zero alertCount means no badge on alerts item', () => {
    const sections = buildSections(0);
    const allItems = flattenItems(sections);
    const alertsItem = allItems.find((i) => i.href === '/alerts');
    expect(alertsItem?.badge).toBeFalsy();
  });
});

describe('flattenItems', () => {
  it('returns a flat list with sectionId and sectionTitle attached to each item', () => {
    const sections = buildSections();
    const flat = flattenItems(sections);

    // Sample check: dashboard should be in overview section
    const dashboard = flat.find((i) => i.href === '/');
    expect(dashboard).toBeTruthy();
    expect(dashboard?.sectionId).toBe('overview');
    expect(dashboard?.sectionTitle).toBe('Overview');
  });

  it('preserves item count exactly (no duplicates, no drops)', () => {
    const sections = buildSections();
    const totalFromSections = sections.reduce((sum, s) => sum + s.items.length, 0);
    const flatCount = flattenItems(sections).length;
    expect(flatCount).toBe(totalFromSections);
  });

  it('every flattened item has its sectionId set', () => {
    flattenItems(buildSections()).forEach((item) => {
      expect(item.sectionId).toBeTruthy();
      expect(item.sectionTitle).toBeTruthy();
    });
  });
});

it('marks as admin-only exactly the pages whose route asks for an organization admin', () => {
  const guarded = [...appSource.matchAll(/path="(\/[a-z-]+)"\s+element=\{\s*<ProtectedRoute requireOrgAdmin>/g)].map((m) => m[1]);
  expect(guarded.length).toBeGreaterThan(5);
  const marked = flattenItems(buildSections()).filter((i) => i.orgAdminOnly).map((i) => i.href);
  expect(marked.sort()).toEqual(guarded.sort());
});

it('names for each entry the permission its route asks for', () => {
  const guarded = [...appSource.matchAll(/path="(\/[a-z/-]+)"\s+element=\{\s*(?:\/\/[^\n]*\n\s*)*<ProtectedRoute requiredPermissions=\{\['([a-z:]+)'\]\}>/g)]
    .map((m) => [m[1], m[2]]).filter(([path]) => path !== '/settings');
  // A module names it in its manifest; ModuleRoutes hands it to the guard.
  const hrefs = new Set(flattenItems(buildSections()).map((i) => i.href));
  for (const { path, permission } of moduleManifests.flatMap((mod) => mod.routes)) if (permission && hrefs.has(path)) guarded.push([path, permission]);
  expect(guarded.length).toBeGreaterThan(5);
  const marked = flattenItems(buildSections()).filter((i) => i.permission).map((i) => [i.href, i.permission]);
  expect(marked.sort()).toEqual(guarded.sort());
});

it('the pages below such an entry ask for the same', () => {
  for (const [path, right] of [['/discovery/:tab', 'discovery:run'], ['/agents/:id/:tab?', 'agent:read'], ['/firmware/:tab', 'firmware:read']]) {
    const after = appSource.slice(appSource.indexOf(`path="${path}"`));
    expect(after.match(/<ProtectedRoute[^>]*>/)?.[0], path).toBe(`<ProtectedRoute requiredPermissions={['${right}']}>`);
  }
});

it('knows VLANs and WiFi under both of their addresses', () => {
  expect(['/network/vlans', '/network/wifi', '/network/clients', '/network', '/vlans', '/network/vlans-old'].map(navPath))
    .toEqual(['/vlans', '/wifi', '/network/clients', '/network', '/vlans', '/network/vlans-old']);
});
