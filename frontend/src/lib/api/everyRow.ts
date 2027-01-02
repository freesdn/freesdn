// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Whole lists for choosers and counts. The server answers page by page (25 controllers, 20 sites, 50 tunnels unless
 * asked for more): a chooser that reads one page hides the rest as if they did not exist.
 */
import { controllersApi, integrationsApi, sitesApiV2, vpnApi, type Integration } from '@/lib/api';
import { readAllPages, wholeList } from './readAllPages';
import type { Site, SiteToSiteTunnel, VPNTunnelTemplate } from './types';

const PAGE = 100;

/** Every controller of a site (or of all sites), of one type or of any. */
export async function everyController<T extends { id: string } = { id: string; name: string }>(siteId?: string, type?: string) {
  const items = await readAllPages<T>(PAGE, (page) => controllersApi.getAll(siteId, PAGE, type, page));
  return { items, total: items.length };
}

/** Every site the account can see. */
export async function everySite() {
  const items = await readAllPages<Site>(PAGE, (page) => sitesApiV2.list({ page, per_page: PAGE }));
  return { items, total: items.length };
}

/** Every integration. */
export const everyIntegration = async () =>
  (await wholeList<Integration>(PAGE, (_offset, page) => integrationsApi.list({ page, per_page: PAGE }))).data;

const TUNNELS = 200;

/** Every site-to-site tunnel. */
export async function everyTunnel() {
  const tunnels = await readAllPages<SiteToSiteTunnel>(TUNNELS, async (page) => {
    const { data } = await vpnApi.orchestration.listTunnels(undefined, TUNNELS, (page - 1) * TUNNELS);
    return { data: { items: data.tunnels, total: data.total } };
  });
  return { tunnels, total: tunnels.length };
}

/** Every template for such tunnels. */
export async function everyTunnelTemplate() {
  const templates = await readAllPages<VPNTunnelTemplate>(TUNNELS, async (page) => {
    const { data } = await vpnApi.orchestration.listTemplates(TUNNELS, (page - 1) * TUNNELS);
    return { data: { items: data.templates, total: data.total } };
  });
  return { templates, total: templates.length };
}
