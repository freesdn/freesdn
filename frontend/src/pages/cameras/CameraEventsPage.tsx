// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * CameraEventsPage, Review feed of NVR/camera events (motion, smart detections,
 * tamper, video-loss…). Events are ingested from the NVRs' alert stream into
 * camera_events; this page lists/filters them and lets operators acknowledge
 * ("review") them. Events appear here as the NVRs detect activity.
 */
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { BellRing, BellOff, Bell, Check, CheckCheck, ShieldAlert, Activity, Loader2, PlayCircle } from 'lucide-react';
import { camerasApi } from '@/lib/api';
import { useMayWrite, useMayWriteAt, ViewOnlyNote } from '@/components/auth/writeAccess';
import { SearchBar } from '@/components/ui/search-bar';
import { enablePush, disablePush, getPushStatus, type PushStatus } from '@/lib/push';
import { useSiteStore } from '@/stores/siteStore';
import { useToast } from '@/hooks/use-toast';
import { PageHeader } from '@/components/layout';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { EmptyState, SearchEmptyState, ErrorState, NoResultsState } from '@/components/ui/empty-state';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import { cn } from '@/lib/utils';
import { formatDateTime } from '@/lib/formatLocale';
import { getApiErrorMessage } from '@/lib/api/errors';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useAllCameras } from './useAllCameras';
import { cameraEventKind, cameraEventLabel } from '@/components/cameras/cameraEventTypes';

import { pollUntilFinal } from '@/lib/api/liveRead';
interface CameraEvent {
  id: string;
  camera_id: string;
  event_type: string;
  timestamp: string;
  description?: string | null;
  snapshot_url?: string | null;
  is_acknowledged: boolean;
  metadata_json?: Record<string, unknown> | null;
}

// Detection categories (the timeline/tab filter). person/vehicle are derived from
// the NVR's object classification (metadata_json.target_type) when it sends one,
// they stay empty on NVRs that don't classify, rather than being faked.
const CATEGORIES = [
  'all', 'person', 'vehicle', 'motion', 'line', 'intrusion', 'face', 'tamper',
] as const;
type EventCategory = (typeof CATEGORIES)[number];

function eventCategory(ev: CameraEvent): Exclude<EventCategory, 'all'> | 'other' {
  const target = String((ev.metadata_json?.target_type as string) ?? '').toLowerCase();
  if (/human|person|pedestrian/.test(target)) return 'person';
  if (/vehicle|car|truck|motor|bike/.test(target)) return 'vehicle';
  return KIND_CATEGORY[cameraEventKind(ev.event_type)] ?? 'other';
}

const KIND_CATEGORY: Record<string, Exclude<EventCategory, 'all' | 'person' | 'vehicle'>> = {
  motion: 'motion', line_cross: 'line', intrusion: 'intrusion', face: 'face', tamper: 'tamper',
};

const ALERT_TYPES = new Set(['line_cross', 'intrusion', 'face', 'tamper']);

function rangeStart(hours: number): string {
  return new Date(Date.now() - hours * 3600_000).toISOString();
}

// Hard ceiling on the events query, must equal the backend service clamp
// (CameraEventService._MAX_LIST_LIMIT) and the endpoint's Query le bound.
// "Load More" grows `limit` toward this max and then stops, so it never
// silently requests rows the backend won't return.
const MAX_EVENT_LIMIT = 500;

export default function CameraEventsPage() {
  const { t } = useTranslation('cameras');
  // The server's own rule for a change here (modules/cameras/api.py).
  const mayManage = useMayWrite('cameras.manage');
  const mayWriteAt = useMayWriteAt();
  const { toast } = useToast();
  const qc = useQueryClient();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  const [cameraId, setCameraId] = useRememberedState<string>('cameraId', 'all');
  const [savedCategory, setCategory] = useRememberedState<EventCategory>('category', 'all');
  // A tab remembered from an older version may be gone.
  const category = CATEGORIES.includes(savedCategory) ? savedCategory : 'all';
  const [search, setSearch] = useState<string>('');
  const [ackFilter, setAckFilter] = useRememberedState<'all' | 'unack' | 'ack'>('ackFilter', 'unack');
  const [hours, setHours] = useRememberedState<number>('hours', 24);
  const [limit, setLimit] = useState<number>(100);

  const all = useAllCameras();
  const cameras = useMemo(
    () => (selectedSiteId ? all.cameras.filter((c) => c.site_id === selectedSiteId) : all.cameras),
    [all.cameras, selectedSiteId],
  );
  const findCamera = all.find;
  const cameraName = (id: string) => findCamera(id)?.name ?? (all.isLoading ? '…' : t('CameraEventsPage.unknownCamera'));

  // Category + free-text are applied client-side over the fetched page (so the
  // tabs/search react instantly); camera/ack/time/limit stay server-side.
  // Key on the STABLE filter inputs only and compute the concrete start_time
  // inside queryFn, embedding rangeStart() (ms-precision, new on every render)
  // in the key made every render a brand-new query that refetched + thrashed the
  // cache, and defeated staleTime.
  const { data, isLoading, isError, error: failure, refetch, isFetching } = useQuery({
    queryKey: ['camera-events', { cameraId, ackFilter, hours, limit }],
    queryFn: () =>
      camerasApi
        .getEvents({
          camera_id: cameraId !== 'all' ? cameraId : undefined,
          acknowledged: ackFilter === 'all' ? undefined : ackFilter === 'ack',
          start_time: rangeStart(hours),
          limit,
        })
        .then((r) => r.data),
    refetchInterval: pollUntilFinal(30_000),
  });
  const read: CameraEvent[] = useMemo(() => data?.items ?? [], [data]);
  const total: number = data?.total ?? read.length;
  // The events route knows no site, so with a site chosen its events are picked here. An event whose camera is not in
  // the list stays: it may be of this site.
  const events = useMemo(
    () => (selectedSiteId ? read.filter((ev) => (findCamera(ev.camera_id)?.site_id ?? selectedSiteId) === selectedSiteId) : read),
    [read, findCamera, selectedSiteId],
  );

  const { data: unackData } = useQuery({
    queryKey: ['camera-events-unack-count'],
    queryFn: () => camerasApi.getUnacknowledgedCount().then((r) => r.data),
    refetchInterval: pollUntilFinal(30_000),
  });

  const ackMut = useMutation({
    mutationFn: (id: string) => camerasApi.acknowledgeEvent(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['camera-events'] });
      qc.invalidateQueries({ queryKey: ['camera-events-unack-count'] });
    },
    onError: (err: unknown) =>
      toast({ title: t('CameraEventsPage.toasts.ackFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const bulkAckMut = useMutation({
    mutationFn: (ids: string[]) => camerasApi.bulkAcknowledgeEvents(ids),
    onSuccess: (res, ids) => {
      qc.invalidateQueries({ queryKey: ['camera-events'] });
      qc.invalidateQueries({ queryKey: ['camera-events-unack-count'] });
      const leftOut = res.data?.left_out ?? 0;
      toast({
        title: t('CameraEventsPage.toasts.bulkAcked', { count: res.data?.acknowledged_count ?? ids.length }),
        description: leftOut > 0 ? t('common:CameraEventAlerts.feed.leftOut', { count: leftOut }) : undefined,
      });
    },
    onError: (err: unknown) =>
      toast({ title: t('CameraEventsPage.toasts.ackFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  // Client-side category + free-text filter over the fetched page.
  const filteredEvents = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter((ev) => {
      if (category !== 'all' && eventCategory(ev) !== category) return false;
      if (q) {
        const name = findCamera(ev.camera_id)?.name ?? '';
        const hay = `${cameraEventLabel(t, ev.event_type)} ${ev.event_type} ${ev.description ?? ''} ${name}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [events, category, search, findCamera, t]);

  const categoryCounts = useMemo(() => {
    const m: Record<string, number> = { all: events.length };
    for (const ev of events) {
      const c = eventCategory(ev);
      m[c] = (m[c] ?? 0) + 1;
    }
    return m;
  }, [events]);

  // An account may have another level at each site: the server leaves out the events of a view-only one.
  const mayReview = (ev: CameraEvent) => mayWriteAt('cameras.manage', findCamera(ev.camera_id)?.site_id);
  const unackIds = filteredEvents.filter((e) => !e.is_acknowledged && mayReview(e)).map((e) => e.id);

  // ── Browser push notifications (PWA) ──
  const [pushStatus, setPushStatus] = useState<PushStatus>('unsupported');
  const [pushBusy, setPushBusy] = useState(false);
  useEffect(() => {
    let active = true;
    getPushStatus().then((s) => active && setPushStatus(s));
    return () => { active = false; };
  }, []);

  const togglePush = async () => {
    setPushBusy(true);
    try {
      if (pushStatus === 'subscribed') {
        await disablePush();
        toast({ title: t('CameraEventsPage.push.disabledToast') });
      } else {
        await enablePush();
        toast({ title: t('CameraEventsPage.push.enabledToast') });
      }
      setPushStatus(await getPushStatus());
    } catch (err) {
      toast({
        title: t('CameraEventsPage.push.failed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setPushBusy(false);
    }
  };

  // The tabs and their counts, the search and the site look only through the events read so far: say how many that are
  // beside the counts, not under a hundred rows, and offer the next ones at the end.
  const isCut = total > read.length;
  const cutNote = isCut && (
    <p role="note" className="text-xs text-muted-foreground">
      {limit >= MAX_EVENT_LIMIT
        ? t('CameraEventsPage.maxEventsReached', { max: MAX_EVENT_LIMIT })
        : t('CameraEventsPage.newestOnly', { count: total, n: read.length, total })}
    </p>
  );
  const more = isCut && limit < MAX_EVENT_LIMIT && (
    <div className="flex justify-center pt-2">
      <Button variant="outline" size="sm" busy={isFetching} onClick={() => setLimit((l) => Math.min(l + 100, MAX_EVENT_LIMIT))}>
        {t('CameraEventsPage.loadMore')}
      </Button>
    </div>
  );

  // Only offer the toggle when push is actually usable (SW present + browser
  // support). 'unsupported'/'unconfigured' → hide; 'denied' → show disabled.
  const showPushToggle = pushStatus !== 'unsupported' && pushStatus !== 'unconfigured';

  return (
    <div className="space-y-4">
      <PageHeader
        title={t('CameraEventsPage.title')}
        description={t('CameraEventsPage.description')}
        icon={BellRing}
        actions={
          <div className="flex items-center gap-2">
            {(unackData?.count ?? 0) > 0 && (
              <Badge variant="destructive" className="gap-1">
                <BellRing className="h-3 w-3" />
                {t(selectedSiteId ? 'CameraEventsPage.unreviewedAllSites' : 'CameraEventsPage.unreviewed', { count: unackData?.count ?? 0 })}
              </Badge>
            )}
            {showPushToggle && (
              <Button
                variant={pushStatus === 'subscribed' ? 'default' : 'outline'}
                size="sm"
                disabled={pushBusy || pushStatus === 'denied'}
                onClick={togglePush}
                title={pushStatus === 'denied' ? t('CameraEventsPage.push.denied') : undefined}
              >
                {pushBusy ? (
                  <Loader2 className="h-4 w-4 mr-1 animate-spin" />
                ) : pushStatus === 'subscribed' ? (
                  <Bell className="h-4 w-4 mr-1" />
                ) : (
                  <BellOff className="h-4 w-4 mr-1" />
                )}
                {pushStatus === 'subscribed'
                  ? t('CameraEventsPage.push.enabled')
                  : t('CameraEventsPage.push.enable')}
              </Button>
            )}
            <Button
              variant="outline"
              size="sm"
              disabled={!mayManage || unackIds.length === 0 || bulkAckMut.isPending}
              onClick={() => bulkAckMut.mutate(unackIds)}
            >
              {bulkAckMut.isPending ? <Loader2 className="h-4 w-4 mr-1 animate-spin" /> : <CheckCheck className="h-4 w-4 mr-1" />}
              {t('CameraEventsPage.reviewAllShown')}
            </Button>
          </div>
        }
      />

      <ViewOnlyNote show={!mayManage} />

      {/* Free-text search + camera / status / range filters */}
      <div className="flex flex-wrap items-center gap-2">
        <SearchBar
          className="w-full sm:w-60 sm:flex-none"
          value={search}
          onChange={setSearch}
          placeholder={t('CameraEventsPage.searchPlaceholder')}
          resultCount={filteredEvents.length}
        />
        <Select value={cameraId} onValueChange={setCameraId}>
          <SelectTrigger aria-label={t('common:filterLabels.camera')} className="w-auto min-w-[192px] max-w-[280px] h-9"><SelectValue placeholder={t('CameraEventsPage.filters.camera')} /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('CameraEventsPage.filters.allCameras')}</SelectItem>
            {cameras.map((c) => (
              <SelectItem key={String(c.id)} value={String(c.id)}>{c.name}</SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={ackFilter} onValueChange={(v) => setAckFilter(v as typeof ackFilter)}>
          <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-auto min-w-[160px] max-w-[280px] h-9"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="unack">{t('CameraEventsPage.filters.unreviewed')}</SelectItem>
            <SelectItem value="ack">{t('CameraEventsPage.filters.reviewed')}</SelectItem>
            <SelectItem value="all">{t('CameraEventsPage.filters.allStatus')}</SelectItem>
          </SelectContent>
        </Select>
        <Select value={String(hours)} onValueChange={(v) => setHours(Number(v))}>
          <SelectTrigger aria-label={t('common:filterLabels.timeRange')} className="w-auto min-w-[144px] max-w-[280px] h-9"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="1">{t('CameraEventsPage.range.h1')}</SelectItem>
            <SelectItem value="24">{t('CameraEventsPage.range.h24')}</SelectItem>
            <SelectItem value="168">{t('CameraEventsPage.range.d7')}</SelectItem>
            <SelectItem value="720">{t('CameraEventsPage.range.d30')}</SelectItem>
          </SelectContent>
        </Select>
        {isFetching && <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />}
      </div>

      {/* Detection category tabs (All / Person / Vehicle / Motion / …) */}
      <div className="flex flex-wrap items-center gap-1">
        {CATEGORIES.map((c) => {
          const count = categoryCounts[c] ?? 0;
          const active = category === c;
          return (
            <button
              aria-pressed={active}
              key={c}
              type="button"
              onClick={() => setCategory(c)}
              className={cn(
                'rounded-full px-3 py-1 text-xs transition-colors',
                active ? 'bg-primary text-primary-foreground' : 'bg-muted/60 text-muted-foreground hover:bg-muted',
              )}
            >
              {t(`CameraEventsPage.categories.${c}`)}
              {c !== 'all' && count > 0 && <span className="ml-1 tabular-nums">{count}</span>}
            </button>
          );
        })}
      </div>
      {cutNote}

      {all.isError && <ErrorState variant="compact" error={all.error} message={t('CameraEventsPage.namesFailed')} onRetry={() => all.refetch()} />}

      {/* Content */}
      {isError ? (
        <ErrorState error={failure} message={t('CameraEventsPage.error')} onRetry={() => refetch()} />
      ) : isLoading || (selectedSiteId && all.isLoading) ? (
        <div className="flex items-center justify-center py-16 text-muted-foreground">
          <Loader2 className="h-5 w-5 animate-spin mr-2" /> {t('CameraEventsPage.loading')}
        </div>
      ) : filteredEvents.length === 0 ? (
        <div className="space-y-2">
        <Card>
          {search.trim() ? (
            <SearchEmptyState query={search} onClear={() => setSearch('')} />
          ) : cameraId !== 'all' || category !== 'all' || ackFilter !== 'all' ? (
            // The page opens on unreviewed events: none left is not "no events".
            <NoResultsState
              onClear={() => { setCameraId('all'); setCategory('all'); setAckFilter('all'); }}
            />
          ) : (
            <EmptyState
              icon={Activity}
              title={t('CameraEventsPage.empty.title')}
              description={t('CameraEventsPage.empty.description')}
            />
          )}
        </Card>
        {more}
        </div>
      ) : (
        <div className="space-y-2">
          {filteredEvents.map((ev) => {
            const isAlert = ALERT_TYPES.has(cameraEventKind(ev.event_type));
            const typeLabel = cameraEventLabel(t, ev.event_type);
            const name = cameraName(ev.camera_id);
            const row = `${typeLabel}, ${name}, ${formatDateTime(new Date(ev.timestamp))}`;
            return (
              <Card key={ev.id} className={cn(!ev.is_acknowledged && 'border-l-2 border-l-primary')}>
                <CardContent noOffset className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3">
                  <div className={cn(
                    'flex h-10 w-10 shrink-0 items-center justify-center rounded-md',
                    isAlert ? 'bg-destructive/10 text-destructive' : 'bg-primary/10 text-primary',
                  )}>
                    {isAlert ? <ShieldAlert className="h-5 w-5" /> : <Activity className="h-5 w-5" />}
                  </div>
                  {/* On a phone the buttons go under the text: beside it they left no room for the camera's name. */}
                  <div className="min-w-0 flex-1 basis-52">
                    <div className="flex items-center gap-2">
                      <Badge variant={isAlert ? 'destructive' : 'secondary'} className="shrink-0 text-xs">{typeLabel}</Badge>
                      <span title={name} className="text-sm font-medium truncate">{name}</span>
                      {!ev.is_acknowledged && (
                        <Badge variant="outline" className="shrink-0 text-[10px] h-5 px-1.5">{t('CameraEventsPage.new')}</Badge>
                      )}
                    </div>
                    <p className="text-xs text-muted-foreground truncate" title={[formatDateTime(new Date(ev.timestamp)), ev.description].filter(Boolean).join(' · ')}>
                      {formatDateTime(new Date(ev.timestamp))}
                      {ev.description ? ` · ${ev.description}` : ''}
                    </p>
                  </div>
                  <div className="ml-auto flex items-center gap-1 shrink-0">
                    {/* Jump to the recorded playback at this event's instant. */}
                    <Button asChild
                      size="sm"
                      variant="ghost"
                      title={t('CameraEventsPage.playAtTime')}

                    ><Link aria-label={t('rowAction', { action: t('CameraEventsPage.play'), row })} to={`/cameras/playback?cameras=${encodeURIComponent(ev.camera_id)}&time=${encodeURIComponent(ev.timestamp)}`}>
                      <PlayCircle className="h-4 w-4 mr-1" /> {t('CameraEventsPage.play')}
                    </Link></Button>
                    {ev.is_acknowledged ? (
                      <span className="flex items-center gap-1 text-xs text-success">
                        <Check className="h-3.5 w-3.5" /> {t('CameraEventsPage.reviewed')}
                      </span>
                    ) : (
                      <Button size="sm" variant="ghost" aria-label={t('rowAction', { action: t('CameraEventsPage.review'), row })} disabled={!mayReview(ev) || ackMut.isPending} onClick={() => ackMut.mutate(ev.id)}>
                        {ackMut.isPending && ackMut.variables === ev.id ? <Loader2 className="h-4 w-4 mr-1 animate-spin" /> : <Check className="h-4 w-4 mr-1" />} {t('CameraEventsPage.review')}
                      </Button>
                    )}
                  </div>
                </CardContent>
              </Card>
            );
          })}
          {more}
        </div>
      )}
    </div>
  );
}
