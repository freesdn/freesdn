// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Shared controller + site picker for the gateway-* pages. Renders two
 * dropdowns side-by-side; both must be selected before the page loads
 * live data. Falls back gracefully when the org has no Omada
 * controllers configured.
 */

import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';

import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { usePageSite } from '@/components/auth/writeAccess';
import { useSiteStore } from '@/stores/siteStore';
import { ErrorState, FailedRead } from '@/components/ui/empty-state';
import { getApiErrorMessage } from '@/lib/api/errors';
import { everySite } from '@/lib/api/everyRow';

interface ControllerLite {
  id: string;
  name: string;
  site_id?: string;
}

interface Props {
  controllers: ControllerLite[];
  controllerId: string | null;
  onControllerChange: (id: string | null) => void;
  siteId: string | null;
  onSiteChange: (id: string | null) => void;
  /** The controller list is still loading: say so rather than "No controllers configured". */
  loading?: boolean;
  /** The controller list failed to load (the thrown value). */
  error?: unknown;
  onRetry?: () => void;
  /** False for a device whose changes are listed whole: no site to choose. */
  showSite?: boolean;
}

export function GatewayControllerSitePicker({
  controllers,
  controllerId,
  onControllerChange,
  siteId,
  onSiteChange,
  loading = false,
  error,
  onRetry,
  showSite = true,
}: Props) {
  const { t } = useTranslation('gateway');
  const sites = useSiteStore((s) => s.sites);
  // The header reads the sites for the whole app (SiteSelector). This only watches how that read went: "none" is not
  // true while it runs or after it failed.
  const sitesRead = useQuery({ queryKey: ['sites', 'selector'], queryFn: everySite, enabled: false });
  const sitesLoading = sites.length === 0 && sitesRead.isFetching;

  // Every page with this picker changes the chosen controller.
  usePageSite(controllers.find((c) => c.id === controllerId)?.site_id);

  const failed = !!error && controllers.length === 0;

  return (
    <div className="space-y-3">
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
      <div>
        <label className="mb-1 block text-xs font-medium text-muted-foreground">
          {t('GatewayControllerSitePicker.controller.label')}
        </label>
        <Select
          value={controllerId ?? ''}
          onValueChange={(v) => onControllerChange(v || null)}
          disabled={failed || (loading && controllers.length === 0)}
        >
          <SelectTrigger aria-label={t('GatewayControllerSitePicker.controller.label')}>
            <SelectValue
              placeholder={
                loading && controllers.length === 0
                  ? t('GatewayControllerSitePicker.controller.loading')
                  : t('GatewayControllerSitePicker.controller.placeholder')
              }
            />
          </SelectTrigger>
          <SelectContent>
            {controllers.length === 0 ? (
              <div className="p-3 text-xs text-muted-foreground">
                {t('GatewayControllerSitePicker.controller.empty')}
              </div>
            ) : (
              controllers.map((c) => (
                <SelectItem key={c.id} value={c.id}>
                  {c.name}
                </SelectItem>
              ))
            )}
          </SelectContent>
        </Select>
      </div>

      {showSite && <div>
        <label className="mb-1 block text-xs font-medium text-muted-foreground">
          {t('GatewayControllerSitePicker.site.label')}
        </label>
        <Select
          value={siteId ?? ''}
          onValueChange={(v) => onSiteChange(v || null)}
        >
          <SelectTrigger aria-label={t('GatewayControllerSitePicker.site.label')}>
            <SelectValue
              placeholder={sitesLoading ? t('common:loading') : t('GatewayControllerSitePicker.site.placeholder')}
            />
          </SelectTrigger>
          <SelectContent>
            {sites.length === 0 ? (
              <div className="p-3 text-xs text-muted-foreground">
                {sitesLoading ? t('common:loading') : sitesRead.isError ? getApiErrorMessage(sitesRead.error) : t('GatewayControllerSitePicker.site.empty')}
              </div>
            ) : (
              sites.map((s) => (
                <SelectItem key={s.id} value={s.id}>
                  {s.name}
                </SelectItem>
              ))
            )}
          </SelectContent>
        </Select>
      </div>}
    </div>
    {showSite && sites.length === 0 && <FailedRead read={sitesRead} />}
    {failed && (
      <ErrorState
        variant="compact"
        message={getApiErrorMessage(error, t('GatewayControllerSitePicker.controller.loadFailed'))}
        onRetry={onRetry}
      />
    )}
    </div>
  );
}
