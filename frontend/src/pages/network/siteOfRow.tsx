// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useSiteStore } from '@/stores/siteStore';

/**
 * With all sites on screen two sites often have the same VLAN or WiFi network, and nothing told their rows apart.
 * Gives the site's name of a row then, and nothing while one site is chosen or there is only one.
 */
export function useSiteOfRow(): (row: { site_id?: string | null } | undefined) => string | undefined {
  const chosen = useSiteStore((s) => s.selectedSiteId);
  const sites = useSiteStore((s) => s.sites);
  return (row) => (chosen || sites.length < 2 ? undefined : sites.find((s) => s.id === row?.site_id)?.name);
}

/** The site as a line of its own in a question about one row. */
export function SiteLine({ name }: { name: string | undefined }): ReactNode {
  const { t } = useTranslation('network');
  return name ? <span className="mt-2 block">{t('SiteField.label')}: {name}</span> : null;
}
