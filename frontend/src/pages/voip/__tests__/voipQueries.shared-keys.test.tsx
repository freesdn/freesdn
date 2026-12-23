// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * React Query caches by key alone, so pages that share a key must make the same fetch. Until 2026-12-08 the
 * Extensions page loaded every site's PBX systems under the key the PBX page uses for the selected site, and the
 * gateway, import wizard, agents and VPN pages fetched the bare ['sites'] key at 20 or 100 sites, so whichever page
 * loaded first decided the list for all of them. The PBX lists now come from voipQueries.ts and the site lists from
 * sitePickerQuery.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import PBXPage from '../PBXPage';
import ExtensionsPage from '../ExtensionsPage';

const SITE = 'c0000001-0000-4000-8000-000000000009';
const pbxParams: unknown[] = [];
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  pbxParams.length = 0;
  useSiteStore.setState({ selectedSiteId: SITE } as never);
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const path = (config.url ?? '').replace(/\/$/, '');
    if (path === '/voip/pbx') pbxParams.push(config.params);
    return { config, data: { items: [], total: 0 }, status: 200, statusText: 'OK', headers: {} };
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useSiteStore.setState({ selectedSiteId: null } as never);
});

it('the PBX and Extensions pages make the same site-scoped PBX fetch', async () => {
  renderWithProviders(<ExtensionsPage />);
  await waitFor(() => expect(pbxParams).toHaveLength(1));
  renderWithProviders(<PBXPage />);
  await waitFor(() => expect(pbxParams).toHaveLength(2));
  expect(pbxParams[0]).toEqual({ limit: 100, offset: 0, site_id: SITE });
  expect(pbxParams[1]).toEqual(pbxParams[0]);
});

it('no page fetches the bare sites key with its own page size', () => {
  const root = resolve(process.cwd(), 'src');
  const offenders: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) {
        if (name !== '__tests__') walk(p);
      } else if (/\.tsx?$/.test(name) && /useQuery\(\{\s*queryKey:\s*\['sites'\]/.test(readFileSync(p, 'utf-8'))) {
        offenders.push(p.slice(root.length + 1));
      }
    }
  };
  walk(root);
  expect(offenders).toEqual([]);
});
