// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Global Site Selector
 *
 * Dropdown in the TopBar that lets users switch between "All Sites" (global)
 * and a specific site. Persists selection via siteStore (localStorage).
 * All pages react to site changes via useSiteFilteredQuery.
 */
import { useState, useMemo, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import {
  ChevronDown,
  Plus,
  Globe,
  Check,
} from 'lucide-react';
import { Popover, PopoverContent, PopoverTrigger } from '../ui/popover';
import { Command, CommandInput, CommandItem, CommandList } from '../ui/command';
import { ErrorState } from '../ui/empty-state';
import { cn } from '../../lib/utils';
import { deviceCounts } from '../../lib/deviceCounts';
import { useSiteStore } from '../../stores/siteStore';
import { everySite } from '../../lib/api/everyRow';
import { useAuthStore } from '../../stores/authStore';
import { useNavigate } from 'react-router-dom';
import type { Site } from '../../lib/api/types';

/** Map API health status to dot color class */
function healthDotColor(
  totalDevices: number,
  onlineDevices: number,
  criticalAlerts: number
): string {
  // Theme status tokens, so the dots follow the palette in both themes.
  if (totalDevices === 0) return 'bg-muted-foreground';
  if (criticalAlerts > 0 || onlineDevices < totalDevices * 0.5) return 'bg-destructive';
  if (onlineDevices < totalDevices) return 'bg-warning';
  return 'bg-success';
}

export function SiteSelector() {
  const { t } = useTranslation('common');
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');
  const navigate = useNavigate();
  const { isAuthenticated } = useAuthStore();

  const { selectedSiteId, selectSite, setSites } = useSiteStore();

  // Fetch sites list
  const { data: sitesData, isError, error, refetch } = useQuery({
    queryKey: ['sites', 'selector'],
    queryFn: everySite,
    enabled: isAuthenticated,
    staleTime: 30_000,
    refetchInterval: 60_000,
  });

  // Sync API response into siteStore
  useEffect(() => {
    const items: Site[] = sitesData?.items ?? [];
    if (items.length > 0 || sitesData) {
      setSites(
        items.map((s) => ({
          id: s.id,
          name: s.name,
          site_type: s.site_type,
          is_active: true,
        }))
      );
    }
  }, [sitesData, setSites]);

  const apiSites: Site[] = useMemo(() => sitesData?.items ?? [], [sitesData]);

  // Filter sites by search
  const filteredSites = useMemo(() => {
    if (!search.trim()) return apiSites;
    const q = search.toLowerCase();
    return apiSites.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.city?.toLowerCase().includes(q) ||
        s.country?.toLowerCase().includes(q)
    );
  }, [apiSites, search]);

  // Current site from API data (richer than siteStore's SiteInfo)
  const currentSite = apiSites.find((s) => s.id === selectedSiteId);

  // Every opening starts with an empty search; the popover puts the focus there.
  useEffect(() => {
    if (open) setSearch('');
  }, [open]);

  const handleSelect = useCallback(
    (siteId: string | null) => {
      selectSite(siteId);
      setOpen(false);
    },
    [selectSite]
  );

  // Keyboard shortcut: Ctrl+Shift+S
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key === 'S') {
        e.preventDefault();
        setOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, []);

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          className={cn(
            'flex min-w-0 items-center gap-2 px-2 sm:px-3 py-1.5 rounded-lg border transition-colors',
            'bg-secondary/50 border-border hover:bg-secondary hover:border-border/80',
            'focus:outline-none focus:ring-2 focus:ring-primary/30',
            // Tighter cap on phones so the TopBar gutter has room for icons
            'max-w-[160px] sm:max-w-[240px]'
          )}
          aria-label={t('SiteSelector.ariaLabel.selector')}
        >
          {selectedSiteId && currentSite ? (
            <>
              <span
                className={cn(
                  'w-2 h-2 rounded-full flex-shrink-0',
                  healthDotColor(
                    deviceCounts(currentSite).known,
                    currentSite.online_device_count,
                    0
                  )
                )}
              />
              <span title={currentSite.name} className="text-sm font-medium truncate">
                {currentSite.name}
              </span>
            </>
          ) : (
            <>
              <Globe className="h-3.5 w-3.5 text-muted-foreground flex-shrink-0" />
              <span className="text-sm font-medium truncate">
                {/* The list can still be loading or have failed: the filter is on all the same. */}
                {selectedSiteId ? t('SiteSelector.oneSite') : t('SiteSelector.allSites')}
              </span>
            </>
          )}
          <ChevronDown className="h-3.5 w-3.5 text-muted-foreground flex-shrink-0" />
        </button>
      </PopoverTrigger>

      <PopoverContent align="start" className="w-[min(92vw,18rem)] p-0" aria-label={t('SiteSelector.ariaLabel.selector')}>
        {/* The filter below also knows city and country, so cmdk's own one is off. */}
        <Command shouldFilter={false} label={t('SiteSelector.ariaLabel.search')}>
          <CommandInput
            placeholder={t('SiteSelector.searchPlaceholder')}
            value={search}
            onValueChange={setSearch}
          />
          <CommandList className="max-h-80">
            {/* Not a search result, so Enter after typing takes the first site. */}
            {!search.trim() && (
              <CommandItem
                value="all-sites"
                onSelect={() => handleSelect(null)}
                className={cn('gap-3 rounded-none border-b border-border px-3 py-2.5', selectedSiteId === null && 'bg-primary/5')}
              >
                <Globe className="h-4 w-4 text-muted-foreground flex-shrink-0" />
                <div className="flex-1 min-w-0">
                  <div className="text-sm font-medium">{t('SiteSelector.allSites')}</div>
                  {sitesData && (
                    <div className="text-[11px] text-muted-foreground">
                      {t('SiteSelector.allSitesSummary', {
                        sites: t('Counted.sites', { count: apiSites.length }),
                        devices: t('Counted.devices', {
                          count: apiSites.reduce((sum, s) => sum + s.device_count, 0),
                        }),
                      })}
                    </div>
                  )}
                </div>
                {selectedSiteId === null && (
                  <Check className="h-4 w-4 text-primary flex-shrink-0" />
                )}
              </CommandItem>
            )}

            {/* Sites list */}
            {filteredSites.length === 0 && sitesData && (
              <div className="py-6 text-center text-sm text-muted-foreground">
                {search
                  ? t('SiteSelector.empty.noMatch')
                  : t('SiteSelector.empty.none')}
              </div>
            )}
            {!sitesData && !isError && (
              <div className="py-6 text-center text-sm text-muted-foreground" role="status">{t('SiteSelector.loading')}</div>
            )}
            {filteredSites.map((site) => (
              <CommandItem
                key={site.id}
                value={site.id}
                onSelect={() => handleSelect(site.id)}
                className={cn('gap-3 rounded-none px-3 py-2.5', selectedSiteId === site.id && 'bg-primary/5')}
              >
                <span
                  className={cn(
                    'w-2 h-2 rounded-full flex-shrink-0',
                    healthDotColor(
                      deviceCounts(site).known,
                      site.online_device_count,
                      0
                    )
                  )}
                />
                <div className="flex-1 min-w-0">
                  <div title={site.name} className="text-sm font-medium truncate">
                    {site.name}
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    {t(
                      site.device_count !== 1
                        ? 'SiteSelector.deviceCount'
                        : 'SiteSelector.deviceCount_one',
                      { count: site.device_count }
                    )}
                    {deviceCounts(site).notOnline > 0 && (
                      <span className="text-warning">
                        {' '}
                        &middot;{' '}
                        {t('SiteSelector.notOnline', { count: deviceCounts(site).notOnline })}
                      </span>
                    )}
                    {deviceCounts(site).unknown > 0 && (
                      <span> &middot; {t('SiteSelector.unknown', { count: deviceCounts(site).unknown })}</span>
                    )}
                  </div>
                </div>
                {selectedSiteId === site.id && (
                  <Check className="h-4 w-4 text-primary flex-shrink-0" />
                )}
              </CommandItem>
            ))}
          </CommandList>
        </Command>
        {!sitesData && isError && (
          <ErrorState variant="compact" error={error} onRetry={() => void refetch()} />
        )}

        {/* Add Site footer. Outside the list above, which takes Enter for its marked row. */}
        <div className="border-t border-border">
          <button
            onClick={() => {
              setOpen(false);
              navigate('/sites');
            }}
            className="w-full flex items-center gap-2 px-3 py-2 text-sm text-muted-foreground hover:text-foreground hover:bg-muted/50 transition-colors"
          >
            <Plus className="h-3.5 w-3.5" />
            {t('SiteSelector.manageSites')}
          </button>
        </div>
      </PopoverContent>
    </Popover>
  );
}
