// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Plugin Marketplace Page
 *
 * Browse, search, and install third-party plugins from the FreeSDN marketplace.
 */

import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  CircleOff,
  Star,
  Download,
  CheckCircle,
  ShieldCheck,
  Loader2,
  Package,
  AlertCircle,
  RefreshCw,
  ArrowUpCircle,
} from 'lucide-react';

import { api, getApiErrorMessage } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { PageHeader } from '@/components/layout';
import { CapabilityMaturityBadge } from '@/components/ui/capability-maturity-badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { SearchBar } from '@/components/ui/search-bar';
import { Badge } from '@/components/ui/badge';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { pluginUpdateOffer } from '@/lib/plugin-version';
import { SignedCatalogNote } from './SignedCatalogNote';
import { EmptyState, FailedRead } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
// Gate marketplace installs behind an explicit AlertDialog confirmation,
// the /install endpoint downloads third-party code and runs it with full
// backend privileges. Both the card and the detail page must enforce this
// supply-chain acknowledgement.
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from '@/components/ui/alert-dialog';
import { formatLocale } from '@/lib/formatLocale';
import { formatDecimal } from '@/lib/number';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useStepBack } from '@/hooks/useStepBack';
import { usePageTurn } from '@/hooks/usePageTurn';
import { keepWhilePaging, WAITING_ROWS } from '@/lib/paging';
import { cn } from '@/lib/utils';


// ─────────────────────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────────────────────

interface MarketplacePlugin {
  plugin_id: string;
  slug: string;
  name: string;
  short_description: string;
  author_name: string;
  category: string;
  tags: string[];
  latest_version: string;
  icon_url: string | null;
  download_count: number;
  rating: number;
  rating_count: number;
  is_verified: boolean;
  /** The entry comes from a catalogue whose signature was checked. Not a review, and nothing about an installed copy. */
  signed_catalog?: boolean;
  is_featured: boolean;
  status: string;
}

interface BrowseResponse {
  plugins: MarketplacePlugin[];
  total: number;
  page: number;
  per_page: number;
  pages: number;
}

interface InstalledPlugin {
  plugin_id: string;
  status: string;
  version: string;
}

// NOTE: Radix Select forbids empty-string SelectItem values, so we use
// 'all' as a sentinel and translate to undefined at the API boundary.
const ALL_CATEGORIES = 'all';

// The category list comes from the catalogue, not from here.
//
// It used to be this hard-coded array, and it had drifted badly: it offered
// automation, analytics, device and reporting -- which NO published plugin uses,
// so each was a filter guaranteed to return nothing -- while omitting compliance
// and utility, which shipped plugins do use, making those plugins unfilterable.
// /marketplace/plugins/categories has always returned the real ones with counts
// and had no caller.
interface CategoryCount {
  category: string;
  count: number;
}


// ─────────────────────────────────────────────────────────────────────────────
// Star rating display
// ─────────────────────────────────────────────────────────────────────────────

function StarRating({ rating, count }: { rating: number; count: number }) {
  return (
    <div className="flex items-center gap-1">
      <Star className="h-3.5 w-3.5 fill-yellow-400 text-yellow-400" />
      <span className="text-xs font-medium">{formatDecimal(rating, 1)}</span>
      <span className="text-xs text-muted-foreground">({count})</span>
    </div>
  );
}


// ─────────────────────────────────────────────────────────────────────────────
// Plugin card
// ─────────────────────────────────────────────────────────────────────────────

function PluginCard({
  plugin,
  installedVersion,
  installedStatus,
  onInstall,
  onUpgrade,
  installing,
  canInstall,
}: {
  plugin: MarketplacePlugin;
  // The version this instance has, or null when it is not installed. A boolean
  // could only say "installed", which is why a plugin with a newer version in
  // the catalogue sat here reading "Installed" for ever with no way to update.
  installedVersion: string | null;
  // "disabled" or "error": it is installed and does not run. A disabled one stays off after an update; one in "error"
  // is repaired by it.
  installedStatus: string | null;
  onInstall: () => void;
  onUpgrade: () => void;
  installing: boolean;
  // Install hard-gates on is_superuser server-side (403 otherwise); only
  // render the control for superusers. Browse stays visible to everyone.
  canInstall: boolean;
}) {
  const { t } = useTranslation('marketplace');
  const isInstalled = installedVersion !== null;
  const runs = installedStatus === null || installedStatus === 'installed';
  const offer = pluginUpdateOffer(installedStatus, installedVersion, plugin.latest_version);
  return (
    <Card className="flex flex-col transition-shadow hover:shadow-md">
      <CardContent noOffset className="flex flex-1 flex-col p-4">
        <div className="flex items-start gap-3">
          {plugin.icon_url ? (
            <img src={plugin.icon_url} alt="" className="h-10 w-10 rounded-md" />
          ) : (
            <div className="flex h-10 w-10 items-center justify-center rounded-md bg-muted">
              <Package className="h-5 w-5 text-muted-foreground" />
            </div>
          )}
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-1.5 flex-wrap">
              <Link
                to={`/marketplace/${plugin.slug}`}
                className="min-w-0 font-semibold wrap-break-word hover:underline"
              >
                {plugin.name}
              </Link>
              {plugin.is_verified && (
                <span title={t('MarketplacePage.card.verifiedTooltip')}><ShieldCheck className="h-3.5 w-3.5 flex-shrink-0 text-info" /></span>
              )}
            </div>
            <p className="mt-0.5 text-xs text-muted-foreground">
              {t('MarketplacePage.card.byAuthor', { author: plugin.author_name })}
            </p>
          </div>
        </div>

        {/* The clamp is on its own element: stretched by the row's height, it showed half of a third line. */}
        <div className="mt-3 flex-1">
          <p title={plugin.short_description} className="line-clamp-2 text-sm text-muted-foreground">{plugin.short_description}</p>
        </div>

        <div className="mt-3 flex flex-wrap gap-1">
          <Badge variant="secondary" className="text-xs">{t(`MarketplacePage.categories.${plugin.category}`, { defaultValue: plugin.category })}</Badge>
          {plugin.tags.slice(0, 2).map((t) => (
            <Badge key={t} variant="outline" className="text-xs">{t}</Badge>
          ))}
          {plugin.tags.length > 2 && (
            <Badge variant="outline" className="text-xs" title={plugin.tags.slice(2).join(', ')}>+{plugin.tags.length - 2}</Badge>
          )}
        </div>

        {plugin.signed_catalog && (!isInstalled || offer) && (
          <div className="mt-3">
            <SignedCatalogNote />
          </div>
        )}
        {installedStatus === 'error' && offer && (
          <p className="mt-3 text-xs text-destructive">{t('MarketplacePage.card.notRunning')}</p>
        )}
        {installedStatus === 'disabled' && offer && (
          <p className="mt-3 text-xs text-muted-foreground">{t('MarketplacePage.card.staysOff')}</p>
        )}
        <div className="mt-3 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            {/* Both are counted by this server: a zero says that nobody here did it yet, not that the plugin is bad. */}
            {plugin.rating_count > 0 && <StarRating rating={plugin.rating} count={plugin.rating_count} />}
            {plugin.download_count > 0 && (
              <div className="flex items-center gap-1 text-xs text-muted-foreground" title={t('MarketplacePage.card.installCount', { count: plugin.download_count })}>
                <Download className="h-3 w-3" />
                {plugin.download_count.toLocaleString(formatLocale())}
              </div>
            )}
          </div>

          {isInstalled && !offer ? (
            <Button size="sm" variant="outline" disabled>
              {runs ? <CheckCircle className="mr-1.5 h-3.5 w-3.5 text-success" /> : <CircleOff className="mr-1.5 h-3.5 w-3.5" />}
              {t(runs ? 'MarketplacePage.card.installed' : installedStatus === 'disabled' ? 'MarketplacePage.card.disabled' : 'MarketplacePage.card.notRunning')}
            </Button>
          ) : !canInstall ? null : offer ? (
            <AlertDialog>
              <AlertDialogTrigger asChild>
                <Button size="sm" disabled={installing} aria-label={t('MarketplacePage.card.actionNamed', { action: t(offer === 'repair' ? 'MarketplacePage.card.reinstall' : 'MarketplacePage.card.updateTo', { version: plugin.latest_version }), name: plugin.name })}>
                  {installing ? (
                    <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <ArrowUpCircle className="mr-1.5 h-3.5 w-3.5" />
                  )}
                  {t(offer === 'repair' ? 'MarketplacePage.card.reinstall' : 'MarketplacePage.card.updateTo', { version: plugin.latest_version })}
                </Button>
              </AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>
                    {t(offer === 'repair' ? 'MarketplacePage.updateDialog.repairTitle' : 'MarketplacePage.updateDialog.title')}
                  </AlertDialogTitle>
                  <AlertDialogDescription>
                    {t(offer === 'repair' ? 'MarketplacePage.updateDialog.repairBody' : 'MarketplacePage.updateDialog.body', {
                      name: plugin.name,
                      from: installedVersion,
                      to: plugin.latest_version,
                    })}
                    <br />
                    <br />
                    {t(offer === 'repair' ? 'MarketplacePage.updateDialog.repairWarning' : installedStatus === 'disabled' ? 'MarketplacePage.updateDialog.disabledWarning' : 'MarketplacePage.updateDialog.warning')}
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>
                    {t('PluginDetailPage.installDialog.cancel')}
                  </AlertDialogCancel>
                  <AlertDialogAction onClick={onUpgrade}>
                    {t(offer === 'repair' ? 'MarketplacePage.updateDialog.repairConfirm' : 'MarketplacePage.updateDialog.confirm')}
                  </AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          ) : (
            <AlertDialog>
              <AlertDialogTrigger asChild>
                <Button size="sm" disabled={installing} aria-label={t('MarketplacePage.card.actionNamed', { action: t('MarketplacePage.card.install'), name: plugin.name })}>
                  {installing ? (
                    <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Download className="mr-1.5 h-3.5 w-3.5" />
                  )}
                  {t('MarketplacePage.card.install')}
                </Button>
              </AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>
                    {t('PluginDetailPage.installDialog.title')}
                  </AlertDialogTitle>
                  <AlertDialogDescription>
                    {t('PluginDetailPage.installDialog.warning')}
                    <br />
                    <br />
                    {t('PluginDetailPage.installDialog.pluginLabel')}{' '}
                    <strong>{plugin.name}</strong> v{plugin.latest_version} {t('PluginDetailPage.by')} {plugin.author_name}
                    {plugin.signed_catalog && (
                      <span className="mt-3 block">
                        <SignedCatalogNote />
                      </span>
                    )}
                    {plugin.is_verified ? null : (
                      <>
                        <br />
                        <br />
                        <span className="text-destructive font-medium">
                          {t('PluginDetailPage.installDialog.notVerified')}
                        </span>
                      </>
                    )}
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>{t('PluginDetailPage.installDialog.cancel')}</AlertDialogCancel>
                  <AlertDialogAction onClick={onInstall}>
                    {t('PluginDetailPage.installDialog.confirm')}
                  </AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          )}
        </div>
      </CardContent>
    </Card>
  );
}


// ─────────────────────────────────────────────────────────────────────────────
// Main Page
// ─────────────────────────────────────────────────────────────────────────────

export default function MarketplacePage() {
  const { t } = useTranslation('marketplace');
  const queryClient = useQueryClient();
  // Install + Sync Registry hard-gate on is_superuser server-side (403 for
  // everyone else). Hide the controls for non-superusers; browse stays open.
  const isSuperuser = useAuthStore((s) => s.user?.is_superuser ?? false);
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<string>(ALL_CATEGORIES);
  const [sort, setSort] = useState('name');
  const [page, setPage] = useRememberedState<number>('page', 1);
  // Every one that runs: a second install can be started while the first is still busy.
  const [installingSlugs, setInstallingSlugs] = useState<string[]>([]);
  const started = (slug: string) => setInstallingSlugs((prev) => [...prev, slug]);
  const ended = (slug: string) => setInstallingSlugs((prev) => prev.filter((s) => s !== slug));
  const [restartNote, setRestartNote] = useState<string | null>(null);

  const pluginsKey = ['marketplace-plugins', search, category, sort, page];
  const { data, isLoading, isError, isPlaceholderData: waiting } = useQuery<BrowseResponse>({
    queryKey: pluginsKey,
    placeholderData: keepWhilePaging(pluginsKey, 4),
    queryFn: () =>
      api
        .get('/marketplace/plugins', {
          params: {
            q: search || undefined,
            // Translate sentinel to "no filter" at API boundary
            category: category && category !== ALL_CATEGORIES ? category : undefined,
            sort,
            page,
          },
        })
        .then((r) => r.data),
  });

  const [shownPage, list] = usePageTurn(page, waiting);
  useStepBack(page, data?.pages, setPage);
  const filtered = search !== '' || category !== ALL_CATEGORIES;

  const { data: categoryData } = useQuery<{ categories: CategoryCount[] }>({
    queryKey: ['marketplace-categories'],
    queryFn: () => api.get('/marketplace/plugins/categories').then((r) => r.data),
    staleTime: 60_000,
  });

  const installedQuery = useQuery<InstalledPlugin[]>({
    queryKey: ['plugins'],
    queryFn: () => api.get('/plugins').then((r) => r.data),
  });
  const installed = installedQuery.data ?? [];

  // plugin_id -> what is installed. A Set could only answer "is it installed",
  // which is exactly why an outdated plugin read "Installed" for ever.
  const installedById = new Map(installed.map((p) => [p.plugin_id, p]));

  const installMutation = useMutation({
    mutationFn: (slug: string) =>
      api.post(`/marketplace/plugins/${slug}/install`).then((r) => r.data),
    // Also after a failure: the server may have installed or replaced it, and only its start failed.
    onSettled: (_data, _error, slug) => {
      ended(slug);
      void queryClient.invalidateQueries({ queryKey: ['plugins'] });
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['marketplace-plugins'] });
      // An install that landed but left the plugin's endpoints on the previous
      // version is a success the operator still needs to act on. Reported, not
      // swallowed into the green path.
      setRestartNote(data?.restart_required ? (data.note ?? null) : null);
    },
    // No onError: the shared one shows a toast, which is seen wherever the card is; the box is at the top of the page.
  });

  const handleInstall = (slug: string) => {
    started(slug);
    setRestartNote(null);
    upgradeMutation.reset();
    installMutation.mutate(slug);
  };

  const upgradeMutation = useMutation({
    mutationFn: (slug: string) =>
      api.post(`/marketplace/plugins/${slug}/upgrade`).then((r) => r.data),
    // Also after a failure: the server may have installed or replaced it, and only its start failed.
    onSettled: (_data, _error, slug) => {
      ended(slug);
      void queryClient.invalidateQueries({ queryKey: ['plugins'] });
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['marketplace-plugins'] });
      setRestartNote(data?.restart_required ? (data.note ?? null) : null);
    },
  });

  const handleUpgrade = (slug: string) => {
    started(slug);
    setRestartNote(null);
    installMutation.reset();
    upgradeMutation.mutate(slug);
  };

  const syncMutation = useMutation({
    mutationFn: () => api.post<{ message: string }>('/marketplace/plugins/sync'),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['marketplace-plugins'] });
      void queryClient.invalidateQueries({ queryKey: ['marketplace-categories'] });
    },
  });

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Package}
        title={t('MarketplacePage.header.title')}
        titleBadge={<CapabilityMaturityBadge capabilityId="plugins" />}
        subtitle={t('MarketplacePage.header.subtitle')}
        actions={
          isSuperuser ? (
            <Button
              variant="outline"
              size="sm"
              onClick={() => syncMutation.mutate()}
              disabled={syncMutation.isPending}
            >
              {syncMutation.isPending ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <RefreshCw className="mr-2 h-4 w-4" />
              )}
              {t('MarketplacePage.actions.syncRegistry')}
            </Button>
          ) : undefined
        }
      />

      <FailedRead read={installedQuery} />

      {/* Search + Filters */}
      <div className="flex flex-col gap-3 sm:flex-row">
        <SearchBar
          className="flex-1"
          value={search}
          onChange={(v) => { setSearch(v); setPage(1); }}
          placeholder={t('MarketplacePage.filters.searchPlaceholder')}
          resultCount={data?.total ?? 0}
          resultsPending={isLoading || isError}
        />
        <Select value={category} onValueChange={(v) => { setCategory(v); setPage(1); }}>
          <SelectTrigger aria-label={t('common:filterLabels.category')} className="w-full sm:w-auto sm:min-w-[192px] sm:max-w-[280px]">
            <SelectValue placeholder={t('MarketplacePage.categories.all')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL_CATEGORIES}>
              {t('MarketplacePage.categories.all')}
            </SelectItem>
            {(categoryData?.categories ?? []).map((c) => (
              <SelectItem key={c.category} value={c.category}>
                {/* Keep a translation when we have one and fall back to the
                    catalogue's own name otherwise, so a category a registry
                    invents next week is still selectable rather than missing. */}
                {t(`MarketplacePage.categories.${c.category}`, { defaultValue: c.category })}
                {' '}({c.count})
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={sort} onValueChange={(v) => { setSort(v); setPage(1); }}>
          {/* w-40 clipped the default label to "Most..." in EN and ES alike.
              Match the category select's width so every option fits. */}
          <SelectTrigger aria-label={t('common:filterLabels.sort')} className="w-full sm:w-auto sm:min-w-[192px] sm:max-w-[280px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="downloads">{t('MarketplacePage.sort.downloads')}</SelectItem>
            <SelectItem value="rating">{t('MarketplacePage.sort.rating')}</SelectItem>
            <SelectItem value="newest">{t('MarketplacePage.sort.newest')}</SelectItem>
            <SelectItem value="name">{t('MarketplacePage.sort.name')}</SelectItem>
          </SelectContent>
        </Select>
      </div>

      {isError && (
        <Alert variant="destructive">
          <AlertCircle className="h-4 w-4" />
          <AlertDescription>{t('MarketplacePage.errors.loadFailed')}</AlertDescription>
        </Alert>
      )}

      {syncMutation.isSuccess && (
        <Alert>
          <AlertDescription>{syncMutation.data.data.message}</AlertDescription>
        </Alert>
      )}

      {syncMutation.isError && (
        <Alert variant="destructive">
          <AlertCircle className="h-4 w-4" />
          <AlertDescription>            {getApiErrorMessage(syncMutation.error, t('MarketplacePage.errors.loadFailed'))}
          </AlertDescription>
        </Alert>
      )}

      {restartNote !== null && (
        <Alert>
          <AlertTitle>{t('MarketplacePage.restartRequired.title')}</AlertTitle>
          <AlertDescription>
            {restartNote || t('MarketplacePage.restartRequired.body')}
          </AlertDescription>
        </Alert>
      )}

      {(installMutation.isError || upgradeMutation.isError) && (
        <Alert variant="destructive">
          <AlertCircle className="h-4 w-4" />
          <AlertDescription>            {getApiErrorMessage(upgradeMutation.isError ? upgradeMutation.error : installMutation.error, t('MarketplacePage.errors.installFailed'))}
          </AlertDescription>
        </Alert>
      )}

      {isLoading ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {Array.from({ length: 8 }).map((_, i) => (
            <Skeleton key={i} className="h-48 rounded-xl" />
          ))}
        </div>
      ) : (
        <>
          {data && data.total > 0 && (
            <p className="text-sm text-muted-foreground">
              {data.total === 1
                ? t('MarketplacePage.results.countOne', { count: data.total })
                : t('MarketplacePage.results.countOther', { count: data.total })}
            </p>
          )}

          <div ref={list} className={cn('grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4', waiting && WAITING_ROWS)} aria-busy={waiting || undefined}>
            {data?.plugins.map((plugin) => (
              <PluginCard
                key={plugin.slug}
                plugin={plugin}
                installedVersion={installedById.get(plugin.plugin_id)?.version ?? null}
                installedStatus={installedById.get(plugin.plugin_id)?.status ?? null}
                onInstall={() => handleInstall(plugin.slug)}
                onUpgrade={() => handleUpgrade(plugin.slug)}
                installing={installingSlugs.includes(plugin.slug)}
                // Without the list of installed plugins, one that runs here would be offered as new.
                canInstall={isSuperuser && installedQuery.data !== undefined}
              />
            ))}
          </div>

          {data && data.pages > 1 && (
            <div className="flex items-center justify-center gap-2 pt-4">
              <Button turnsPage
                variant="outline"
                size="sm"
                disabled={shownPage === 1}
                busy={waiting}
                onClick={() => setPage((p) => p - 1)}
              >
                {t('MarketplacePage.pagination.previous')}
              </Button>
              <span className="whitespace-nowrap text-sm text-muted-foreground">
                {t('MarketplacePage.pagination.pageOf', { page: shownPage, total: data.pages })}
              </span>
              <Button turnsPage
                variant="outline"
                size="sm"
                disabled={shownPage === data.pages}
                busy={waiting}
                onClick={() => setPage((p) => p + 1)}
              >
                {t('MarketplacePage.pagination.next')}
              </Button>
            </div>
          )}

          {data?.plugins.length === 0 && (
            <EmptyState
              icon={Package}
              title={t(filtered ? 'MarketplacePage.empty.title' : 'MarketplacePage.empty.catalogTitle')}
              description={t(filtered ? 'MarketplacePage.empty.description'
                : isSuperuser ? 'MarketplacePage.empty.catalogSync' : 'MarketplacePage.empty.catalogAsk')}
            />
          )}
        </>
      )}
    </div>
  );
}
