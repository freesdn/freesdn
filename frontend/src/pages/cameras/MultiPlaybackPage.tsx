// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * MultiPlaybackPage · Synchronized multi-camera recording playback
 *
 * Enterprise-grade incident investigation tool:
 *  - Select 2-4 cameras for side-by-side recording playback
 *  - Synchronized timeline scrubber across all cameras
 *  - Shared playback controls (play/pause, speed, seek)
 *  - Per-camera recording segment visualization
 *  - Deep-linkable: /cameras/playback?cameras=id1,id2&time=2024-03-15T10:30:00Z&range=4h
 *  - Video clip export for evidence preservation
 *
 * Inspired by Hikvision iVMS-4200, Milestone XProtect, and Genetec Security Center.
 */

import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { useSearchParams, Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Camera,
  ArrowLeft,
  AlertCircle,
  Loader2,
  Play,
  Pause,
  SkipBack,
  SkipForward,
  FastForward,
  Rewind,
  X,
  Clock,
  ChevronDown,
  Film,
  Image as ImageIcon,
} from 'lucide-react';
import { PageHeader } from '@/components/layout';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import { Card, CardContent } from '@/components/ui/card';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { EmptyState } from '@/components/ui/empty-state';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { ScrollArea } from '@/components/ui/scroll-area';
import { SearchBar } from '@/components/ui/search-bar';
import { cn } from '@/lib/utils';
import { camerasApi } from '@/lib/api';
import { API_URL } from '@/lib/api/client';
import { isDemoMode } from '@/demo/mode';
import { getDemoCameraSnapshotPath } from '@/demo/cameraSnapshots';
import { useSiteStore } from '@/stores/siteStore';
import { mapToWallCameras } from '@/components/cameras/wall/mapToWallCamera';
import type { WallCamera } from '@/components/cameras/wall/types';
import { VendorCapabilityNote } from '@/components/cameras/VendorCapabilityNote';
import { RecordingCalendar } from '@/components/cameras/RecordingCalendar';
import { isNativeVendor } from '@/lib/cameraVendors';
import {
  useCameraSegments,
  segmentAt,
  nextSegmentStart,
  nearestInstant,
  type Seg,
} from '@/lib/recordingSegments';
import { RecordingTimeline, type TimeRangePreset } from '@/components/cameras/RecordingTimeline';
import { EvidenceExportPanel } from '@/components/cameras/EvidenceExportPanel';
import { RecordedHlsPlayer } from '@/components/cameras/RecordedHlsPlayer';
import { NOT_REPORTED, shownCameraStatus } from '@/lib/cameraStatus';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { readAllCameras } from './readAllCameras';

/** The backend's reason on a refused frame ({detail} or the error envelope's message), or '' when it gave none. */
async function refusalDetail(res: Response): Promise<string> {
  try {
    const body = await res.json();
    const detail = body?.detail ?? body?.error?.message;
    return typeof detail === 'string' ? detail : '';
  } catch {
    return '';
  }
}

// ---------------------------------------------------------------------------
// Types & constants
// ---------------------------------------------------------------------------

type PlaybackSpeed = 0.25 | 0.5 | 1 | 2 | 4 | 8 | 16;
/** How each cell renders the recording: smooth HLS video vs per-second JPEG stepping. */
type PlaybackMode = 'smooth' | 'frames';

const RANGE_PRESETS: Record<TimeRangePreset, { labelKey: string; hours: number }> = {
  '1h': { labelKey: 'ranges.1h', hours: 1 },
  '4h': { labelKey: 'ranges.4h', hours: 4 },
  '12h': { labelKey: 'ranges.12h', hours: 12 },
  '24h': { labelKey: 'ranges.24h', hours: 24 },
  '3d': { labelKey: 'ranges.3d', hours: 72 },
  '7d': { labelKey: 'ranges.7d', hours: 168 },
};

const SPEED_OPTIONS: PlaybackSpeed[] = [0.25, 0.5, 1, 2, 4, 8, 16];
const MAX_CAMERAS = 4;

// ---------------------------------------------------------------------------
// PlaybackCell · single camera playback tile
// ---------------------------------------------------------------------------

export function PlaybackCell({
  camera,
  range,
  playbackTime,
  mode,
  playFromIso,
  fellBack,
  isPlaying,
  onSeek,
  onRemove,
  onUnavailable,
  onPlayheadTime,
}: {
  camera: WallCamera;
  /** The page's time range, for the tile's own timeline */
  range?: TimeRangePreset;
  playbackTime: Date;
  /** Global render mode. In 'smooth' the cell renders HLS video unless it has fallen back. */
  mode: PlaybackMode;
  /** Explicit play-from instant for the HLS player; changes only on user play/seek/skip, NOT per tick. */
  playFromIso: string;
  /** True once this camera's recorded HLS proved unavailable, render frames for the rest of the session. */
  fellBack: boolean;
  isPlaying: boolean;
  onSeek: (time: Date) => void;
  onRemove: () => void;
  /** Report that smooth playback is unavailable for this camera so the parent degrades it to frames. */
  onUnavailable: (cameraId: string) => void;
  /** Frame-exact playhead report (wall-clock ms), set only on the representative cell. */
  onPlayheadTime?: (wallClockMs: number) => void;
}) {
  const { t } = useTranslation('cameras');
  const { t: tc } = useTranslation('common');
  const [frameUrl, setFrameUrl] = useState('');
  const [error, setError] = useState(false);
  // The frame on screen (an object URL of the fetched JPEG) and why the last frame was refused, when the backend said.
  const [frameSrc, setFrameSrc] = useState('');
  const [clockRefusal, setClockRefusal] = useState<string | null>(null);
  const shownRef = useRef('');
  const isOnline = camera.status === 'online' || camera.status === 'recording';
  const notReported = shownCameraStatus(camera) === NOT_REPORTED;
  // Smooth HLS video when the global mode is 'smooth' AND this camera hasn't degraded to frames.
  const useSmooth = mode === 'smooth' && !fellBack;

  // Cache one stream-token per camera and reuse it for ~50s. Stream tokens are
  // short-lived but valid for several minutes; re-minting one per frame (1/s)
  // hammered the NVR with a POST every second per camera. We only POST when the
  // cache is empty/expired or after an <img> error (likely an expired token).
  const tokenRef = useRef<{ value: string; fetchedAt: number } | null>(null);
  const TOKEN_TTL_MS = 50_000;

  const getToken = useCallback(async (forceRefresh = false): Promise<string> => {
    const cached = tokenRef.current;
    if (!forceRefresh && cached && Date.now() - cached.fetchedAt < TOKEN_TTL_MS) {
      return cached.value;
    }
    const value = await camerasApi.getStreamToken(camera.id);
    tokenRef.current = { value, fetchedAt: Date.now() };
    return value;
  }, [camera.id]);

  // Reset the cached token if the camera identity changes
  useEffect(() => {
    tokenRef.current = null;
  }, [camera.id]);

  // Quantize the playhead to whole seconds, the playback timer advances
  // every 100ms, but we only need a new recorded frame once per second.
  // This also keeps the NVR's recording-seek load bounded.
  const playbackSecond = Math.floor(playbackTime.getTime() / 1000);

  // Gap-awareness: know where this camera actually has footage so we never (a)
  // show a stale frame in dead air or (b) fire a frame request for a timestamp
  // with no recording, which makes the NVR block until ffmpeg times out. When
  // the timeline is loaded and the playhead is NOT inside a segment, we render an
  // honest "no recording" state and skip the fetch entirely.
  const { segments, loaded: segmentsLoaded, supported: searchSupported } = useCameraSegments(camera.id, playbackTime, 4);
  // A camera that is offline now still has what the recorder kept: once its timeline was read, it plays.
  const playable = isOnline || segmentsLoaded;
  const inGap = !useSmooth && segmentsLoaded && segmentAt(playbackSecond * 1000, segments) === null;

  // Build the RECORDED-frame URL at the playhead (GET /cameras/{id}/playback-frame
  // ?time=&token=). We only swap the &time= query param each second and reuse the
  // cached token, this is the actual recording, not live.
  const safeId = encodeURIComponent(camera.id);
  useEffect(() => {
    if (!playable) return;
    // In smooth mode the HLS player owns playback, don't fetch per-second JPEG frames.
    if (useSmooth) return;
    // No recording at this instant → don't fetch (avoids the NVR-side timeout hang)
    // and clear any stale frame so the gap overlay shows instead.
    if (inGap) { setFrameUrl(''); setError(false); return; }
    // Demo build: this <img src> would otherwise emit a real same-origin
    // /api/v1/cameras/.../playback-frame GET, bypassing the demo axios adapter.
    // Serve the static demo snapshot asset and skip the stream-token POST,
    // same flag/asset the cameras API helper uses for getPlaybackFrameUrlAsync.
    if (isDemoMode) {
      // decodeURIComponent(safeId) === camera.id; use safeId so the effect's
      // dependency set stays unchanged (safeId already tracks the camera id).
      setFrameUrl(getDemoCameraSnapshotPath(decodeURIComponent(safeId)));
      setError(false);
      return;
    }
    const iso = new Date(playbackSecond * 1000).toISOString();

    let cancelled = false;
    getToken().then((token) => {
      if (cancelled) return;
      setFrameUrl(
        `${API_URL}/api/v1/cameras/${safeId}/playback-frame?time=${encodeURIComponent(iso)}&token=${encodeURIComponent(token)}`,
      );
      setError(false);
    }).catch(() => {
      if (!cancelled) setError(true);
    });
    return () => { cancelled = true; };
  }, [safeId, playable, playbackSecond, getToken, useSmooth, inGap]);

  // The frame is fetched, not set as an <img src>: an <img> cannot read why a frame failed, and the backend refuses a
  // time the recorder's own clock has not reached yet with a 409 that says what that clock reads. The tile showed
  // that as "no recording". A 401/403 re-mints the token once (expiry), as the <img> retry did.
  useEffect(() => {
    if (!frameUrl) { setFrameSrc(''); return; }
    if (isDemoMode) { setFrameSrc(frameUrl); return; }
    const ctrl = new AbortController();
    const load = async () => {
      let res = await fetch(frameUrl, { signal: ctrl.signal });
      if (res.status === 401 || res.status === 403) {
        const url = new URL(frameUrl, window.location.href);
        url.searchParams.set('token', await getToken(true));
        res = await fetch(url.toString(), { signal: ctrl.signal });
      }
      if (res.status === 409) {
        setClockRefusal(await refusalDetail(res));
        setError(true);
        return;
      }
      if (!res.ok) { setError(true); return; }
      const next = URL.createObjectURL(await res.blob());
      if (ctrl.signal.aborted) { URL.revokeObjectURL(next); return; }
      // The previous frame stays up until this one is ready (no flash between seconds).
      if (shownRef.current) URL.revokeObjectURL(shownRef.current);
      shownRef.current = next;
      setFrameSrc(next);
      setClockRefusal(null);
    };
    load().catch(() => { if (!ctrl.signal.aborted) setError(true); });
    return () => ctrl.abort();
  }, [frameUrl, getToken]);
  useEffect(() => () => { if (shownRef.current) URL.revokeObjectURL(shownRef.current); }, []);

  return (
    // Black in both themes, so its timeline takes the dark colours too.
    <div className="relative dark on-dark text-foreground bg-black rounded-lg overflow-hidden flex flex-col">
      {/* Camera header */}
      <div className="absolute top-0 left-0 right-0 z-10 flex items-center justify-between px-3 py-1.5 bg-gradient-to-b from-black/70 to-transparent">
        <div className="flex items-center gap-2">
          <Camera className="h-3.5 w-3.5 text-white/70" />
          <span className="text-white text-xs font-medium">{camera.name}</span>
          <Badge
            variant="outline"
            title={notReported ? tc('NotReportedBadge.why') : undefined}
            className={cn(
              'text-[10px] border-white/30',
              notReported ? 'text-white/70' : isOnline ? 'text-success' : 'text-destructive',
            )}
          >
            {notReported ? tc('statusValues.not_reported') : isOnline ? t('MultiPlaybackPage.status.online') : t('MultiPlaybackPage.status.offline')}
          </Badge>
          {/* Honesty marker: badge REC when smooth HLS is active, or when a recorded frame loaded */}
          {playable && !inGap && (useSmooth || (frameSrc && !error)) && (
            <Badge variant="outline" className="text-[10px] border-white/30 text-destructive gap-1">
              <span className="h-1.5 w-1.5 rounded-full bg-destructive inline-block" />
              {tc('CameraLiveViewModal.rec')}
            </Badge>
          )}
        </div>
        <Button aria-label={t('common:remove')} title={t('common:remove')}
          variant="ghost"
          size="icon"
          className="h-6 w-6 text-white/60 hover:text-white hover:bg-white/10"
          onClick={onRemove}
        >
          <X className="h-3.5 w-3.5" />
        </Button>
      </div>

      {/* Video area */}
      <div className="relative flex-1 min-h-0 flex items-center justify-center">
        {!playable ? (
          <div className="text-white/60 text-sm flex flex-col items-center gap-2">
            <Camera className="h-8 w-8" />
            <span>{t('MultiPlaybackPage.cell.cameraOffline')}</span>
          </div>
        ) : useSmooth ? (
          // Smooth recorded HLS video. Keyed on playFromIso so it only re-mounts on an
          // explicit user play/seek/skip, the video advances itself between those.
          // On the device returning 501 (classic NVR / non-Hikvision) this cell falls back
          // to per-second frame stepping for the rest of the session.
          <RecordedHlsPlayer
            key={playFromIso}
            cameraId={camera.id}
            label={camera.name}
            startTime={playFromIso}
            quality="low"
            durationS={600}
            paused={!isPlaying}
            className="w-full h-full"
            onUnavailable={() => onUnavailable(camera.id)}
            onPlayheadTime={onPlayheadTime}
          />
        ) : inGap ? (
          // No footage at this instant (timeline gap), honest, instant, no NVR hit.
          <div className="text-white/60 text-sm flex flex-col items-center gap-2">
            <Clock className="h-8 w-8" />
            {/* A camera whose recordings cannot be searched is not one without recordings */}
            <span className="px-4 text-center">{searchSupported ? t('MultiPlaybackPage.cell.noRecording') : t('MultiPlaybackPage.cell.notSearchable')}</span>
          </div>
        ) : error && clockRefusal !== null ? (
          // The recorder's own clock has not reached this time: say so, with the backend's reading of that clock.
          <div className="text-white/60 text-sm flex flex-col items-center gap-2 px-4 text-center">
            <Clock className="h-8 w-8 text-white/40" />
            <span className="whitespace-pre-line">{[t('RecordedHlsPlayer.recorderBehind'), clockRefusal].filter(Boolean).join('\n')}</span>
          </div>
        ) : error ? (
          // Honest "no recording at this time", distinct from live snapshot
          <div className="text-white/60 text-sm flex flex-col items-center gap-2">
            <Clock className="h-8 w-8" />
            <span>{tc('WallCell.replay.unavailable')}</span>
          </div>
        ) : frameSrc ? (
          <img
            src={frameSrc}
            alt={camera.name}
            className="w-full h-full object-contain"
            onError={() => setError(true)}
            draggable={false}
          />
        ) : (
          <Loader2 className="h-6 w-6 animate-spin text-white/30" />
        )}

        {/* Timestamp overlay, on the picture and not under the tile's timeline */}
        <div className="pointer-events-none absolute bottom-0 left-0 right-0 bg-gradient-to-t from-black/70 to-transparent px-3 py-1.5">
          <span className="text-white/80 text-[11px] font-mono">
            {formatDateTime(playbackTime)}
          </span>
        </div>
      </div>

      {/* Per-camera timeline */}
      <div className="bg-muted/20 px-2 py-1">
        <RecordingTimeline
          cameraId={camera.id}
          playbackTime={playbackTime}
          onSeek={onSeek}
          height={28}
          showControls={false}
          range={range}
        />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Camera Picker Sidebar
// ---------------------------------------------------------------------------

function CameraPicker({
  cameras,
  selectedIds,
  onToggle,
  maxReached,
}: {
  cameras: WallCamera[];
  selectedIds: Set<string>;
  onToggle: (id: string) => void;
  maxReached: boolean;
}) {
  const { t } = useTranslation('cameras');
  const [search, setSearch] = useState('');

  const filtered = useMemo(
    () =>
      cameras.filter((c) => {
        const q = search.trim().toLowerCase();
        return c.name.toLowerCase().includes(q) || !!c.ip_address?.toLowerCase().includes(q);
      }),
    [cameras, search],
  );

  return (
    <Card className="w-full shrink-0 md:w-64">
      <CardContent noOffset className="p-3 space-y-2">
        <div className="flex items-center justify-between">
          <span className="text-sm font-medium">{t('MultiPlaybackPage.picker.title')}</span>
          <Badge variant="secondary" className="text-[10px]">
            {selectedIds.size}/{MAX_CAMERAS}
          </Badge>
        </div>
        <SearchBar
          size="sm"
          value={search}
          onChange={setSearch}
          placeholder={t('MultiPlaybackPage.picker.searchPlaceholder')}
          resultCount={filtered.length}
        />
        <ScrollArea className="h-[200px] md:h-[calc(100vh-400px)] md:min-h-[200px]">
          <div className="space-y-1 pr-2">
            {filtered.map((cam) => {
              const isSelected = selectedIds.has(cam.id);
              const isOnline = cam.status === 'online' || cam.status === 'recording';
              const notReported = shownCameraStatus(cam) === NOT_REPORTED;
              const state = t(notReported ? 'NotReportedBadge.why' : isOnline ? 'statusValues.online' : 'statusValues.offline', { ns: 'common' });
              return (
                <button
                  aria-pressed={isSelected}
                  key={cam.id}
                  onClick={() => onToggle(cam.id)}
                  disabled={!isSelected && maxReached}
                  className={cn(
                    'w-full flex items-center gap-2 px-2 py-1.5 rounded text-left text-xs transition-colors',
                    isSelected
                      ? 'bg-primary/10 text-primary border border-primary/30'
                      : 'hover:bg-muted/50',
                    !isSelected && maxReached && 'opacity-40 cursor-not-allowed',
                  )}
                >
                  <div
                    className={cn(
                      'h-2 w-2 rounded-full shrink-0',
                      notReported ? 'border border-muted-foreground' : isOnline ? 'bg-success' : 'bg-destructive',
                    )}
                    title={state}
                  />
                  <span title={cam.name} className="truncate flex-1">{cam.name}</span>
                  <span className="sr-only">{state}</span>
                  {isSelected && (
                    <Badge variant="secondary" className="text-[9px] px-1">
                      {t('MultiPlaybackPage.picker.active')}
                    </Badge>
                  )}
                </button>
              );
            })}
            {filtered.length === 0 && (
              <p className="text-xs text-muted-foreground text-center py-4">{t('MultiPlaybackPage.picker.noCamerasFound')}</p>
            )}
          </div>
        </ScrollArea>
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Shared playback controls
// ---------------------------------------------------------------------------

function PlaybackControls({
  playbackTime,
  cameraId,
  isPlaying,
  speed,
  speedReason,
  rangePreset,
  onPlayPause,
  onSpeedChange,
  onSeek,
  onSkip,
  onRangeChange,
}: {
  playbackTime: Date;
  cameraId?: string;
  isPlaying: boolean;
  speed: PlaybackSpeed;
  /** Why the speed cannot be chosen now, or undefined when it can */
  speedReason?: string;
  rangePreset: TimeRangePreset;
  onPlayPause: () => void;
  onSpeedChange: (speed: PlaybackSpeed) => void;
  onSeek: (time: Date) => void;
  onSkip: (seconds: number) => void;
  onRangeChange: (preset: TimeRangePreset) => void;
}) {
  const { t } = useTranslation('cameras');
  return (
    <Card>
      <CardContent noOffset className="p-3">
        <div className="flex items-center gap-3 flex-wrap">
          {/* Transport controls, one cohesive segmented cluster */}
          <div className="flex items-center gap-0.5 rounded-lg border bg-muted/40 p-1">
            <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => onSkip(-60)} aria-label={t('MultiPlaybackPage.controls.back1Minute')} title={t('MultiPlaybackPage.controls.back1Minute')}>
              <Rewind className="h-3.5 w-3.5" />
            </Button>
            <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => onSkip(-10)} aria-label={t('MultiPlaybackPage.controls.back10Seconds')} title={t('MultiPlaybackPage.controls.back10Seconds')}>
              <SkipBack className="h-3.5 w-3.5" />
            </Button>
            <Button aria-label={isPlaying ? t('common:pause') : t('common:play')} aria-pressed={isPlaying}
              variant={isPlaying ? 'default' : 'secondary'}
              size="icon"
              className="h-9 w-9 rounded-md"
              onClick={onPlayPause}
            >
              {isPlaying ? <Pause className="h-4 w-4" /> : <Play className="h-4 w-4" />}
            </Button>
            <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => onSkip(10)} aria-label={t('MultiPlaybackPage.controls.forward10Seconds')} title={t('MultiPlaybackPage.controls.forward10Seconds')}>
              <SkipForward className="h-3.5 w-3.5" />
            </Button>
            <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => onSkip(60)} aria-label={t('MultiPlaybackPage.controls.forward1Minute')} title={t('MultiPlaybackPage.controls.forward1Minute')}>
              <FastForward className="h-3.5 w-3.5" />
            </Button>
          </div>

          {/* Current time display */}
          <div className="flex items-center gap-1.5 px-2 py-1 bg-muted rounded text-xs font-mono">
            <Clock className="h-3 w-3 text-muted-foreground" />
            {playbackTime.toLocaleString(formatLocale(), {
              year: 'numeric',
              month: '2-digit',
              day: '2-digit',
              hour: '2-digit',
              minute: '2-digit',
              second: '2-digit',
              timeZoneName: 'short',
            })}
          </div>

          {/* Calendar day-picker (footage days dotted) */}
          <RecordingCalendar cameraId={cameraId} value={playbackTime} onPick={onSeek} />

          {/* Speed selector */}
          <DropdownMenu>
            <DisabledReason reason={speedReason}>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="sm" className="h-8 text-xs gap-1" disabled={!!speedReason} aria-label={t('MultiPlaybackPage.controls.speed', { speed: speedReason ? 1 : speed })}>
                  <FastForward className="h-3 w-3" />
                  {speedReason ? 1 : speed}x
                  <ChevronDown className="h-3 w-3" />
                </Button>
              </DropdownMenuTrigger>
            </DisabledReason>
            <DropdownMenuContent align="start">
              {SPEED_OPTIONS.map((s) => (
                <DropdownMenuItem key={s} onClick={() => onSpeedChange(s)}>
                  <span className={cn(s === speed && 'font-bold')}>{s}x</span>
                </DropdownMenuItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>

          <div className="flex-1" />

          {/* Time range selector */}
          <Select value={rangePreset} onValueChange={(v) => onRangeChange(v as TimeRangePreset)}>
            <SelectTrigger aria-label={t('common:filterLabels.timeRange')} className="h-8 w-auto min-w-[120px] max-w-[280px] text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {Object.entries(RANGE_PRESETS).map(([key, { labelKey }]) => (
                <SelectItem key={key} value={key}>{t(`MultiPlaybackPage.${labelKey}`)}</SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Shared Timeline Ruler
// ---------------------------------------------------------------------------

function SharedTimeline({
  cameraIds,
  playbackTime,
  rangePreset,
  onSeek,
}: {
  cameraIds: string[];
  playbackTime: Date;
  rangePreset: TimeRangePreset;
  onSeek: (time: Date) => void;
}) {
  const { t } = useTranslation('cameras');
  if (cameraIds.length === 0) return null;

  return (
    <Card>
      <CardContent noOffset className="p-3 space-y-2">
        <div className="flex items-center gap-2">
          <Clock className="h-3.5 w-3.5 text-muted-foreground" />
          <span className="text-xs font-medium">{t('MultiPlaybackPage.timeline.shared')}</span>
          <Badge variant="outline" className="text-[10px]">
            {t(`MultiPlaybackPage.${RANGE_PRESETS[rangePreset].labelKey}`)}
          </Badge>
        </div>
        {/* Stacked timelines · one per camera */}
        <div className="space-y-1">
          {cameraIds.map((cameraId) => (
            <RecordingTimeline
              key={cameraId}
              cameraId={cameraId}
              playbackTime={playbackTime}
              onSeek={onSeek}
              height={24}
              showControls={false}
              range={rangePreset}
            />
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Main Page
// ---------------------------------------------------------------------------

export default function MultiPlaybackPage() {
  const { t } = useTranslation('cameras');
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // Deep-link: parse initial state from URL
  const [selectedCameraIds, setSelectedCameraIdsState] = useState<string[]>(() => {
    const c = searchParams.get('cameras');
    return c ? c.split(',').filter(Boolean).slice(0, MAX_CAMERAS) : [];
  });

  const [rangePreset, setRangePresetState] = useState<TimeRangePreset>(() => {
    const r = searchParams.get('range') as TimeRangePreset;
    return r && r in RANGE_PRESETS ? r : '4h';
  });

  const [playbackTime, setPlaybackTime] = useState<Date>(() => {
    const t = searchParams.get('time');
    if (t) {
      const d = new Date(t);
      if (!isNaN(d.getTime())) return d;
    }
    // Default: 1 hour ago
    return new Date(Date.now() - 60 * 60 * 1000);
  });

  // Render mode: 'frames' (per-second JPEG stepping, works on every NVR) is the default;
  // 'smooth' is the HLS-video path. Deep-linkable via ?mode=smooth.
  const [mode, setModeState] = useState<PlaybackMode>(() =>
    searchParams.get('mode') === 'smooth' ? 'smooth' : 'frames',
  );

  // The instant smooth-HLS playback starts from. It tracks the playhead ONLY on explicit
  // user actions (play / seek / skip), never on the per-tick auto-advance, otherwise the
  // RecordedHlsPlayer (keyed on this) would re-mount every second and restart playback.
  const [playFrom, setPlayFrom] = useState<Date>(playbackTime);

  // Cameras whose recorded HLS proved unavailable (501 / start failure): degrade to frames
  // for the rest of the session. Cleared when the camera selection changes.
  const [fellBackIds, setFellBackIds] = useState<Set<string>>(() => new Set());

  const [isPlaying, setIsPlaying] = useState(false);
  const [speed, setSpeed] = useState<PlaybackSpeed>(1);
  const playIntervalRef = useRef<ReturnType<typeof setInterval>>(undefined);

  // Deep-link: sync state → URL
  const setSelectedCameraIds = useCallback((ids: string[]) => {
    setSelectedCameraIdsState(ids);
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      if (ids.length === 0) next.delete('cameras'); else next.set('cameras', ids.join(','));
      return next;
    }, { replace: true });
  }, [setSearchParams]);

  const setRangePreset = useCallback((preset: TimeRangePreset) => {
    setRangePresetState(preset);
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      if (preset === '4h') next.delete('range'); else next.set('range', preset);
      return next;
    }, { replace: true });
  }, [setSearchParams]);

  // Sync playback time to URL periodically (not on every tick)
  // Use ref to avoid recreating interval when playbackTime changes
  const playbackTimeRef = useRef(playbackTime);
  playbackTimeRef.current = playbackTime;

  // Representative recording segments (first selected camera) drive gap-skip on
  // play and snap-to-footage on seek, so the shared playhead never crawls through
  // dead air or strands the whole grid on a no-recording instant.
  const { segments: sharedSegments, from: segsFrom, to: segsTo } = useCameraSegments(
    selectedCameraIds[0],
    playbackTime,
    RANGE_PRESETS[rangePreset].hours,
  );
  const sharedSegmentsRef = useRef<Seg[]>([]);
  sharedSegmentsRef.current = sharedSegments;
  // The times those segments were read for. Outside them "no segment" is not "no footage".
  const segsWindowRef = useRef<{ from: number; to: number } | null>(null);
  segsWindowRef.current = segsFrom !== null && segsTo !== null ? { from: segsFrom, to: segsTo } : null;
  const modeRef = useRef(mode);
  modeRef.current = mode;

  // Switching mode re-anchors smooth playback at the current playhead and clears any
  // per-camera fallbacks (re-attempt smooth on the cameras that previously degraded).
  const setMode = useCallback((next: PlaybackMode) => {
    setModeState(next);
    setFellBackIds(new Set());
    setPlayFrom(playbackTimeRef.current);
    setSearchParams((prev) => {
      const p = new URLSearchParams(prev);
      if (next === 'frames') p.delete('mode'); else p.set('mode', next);
      return p;
    }, { replace: true });
  }, [setSearchParams]);

  useEffect(() => {
    const timer = setInterval(() => {
      setSearchParams((prev) => {
        const next = new URLSearchParams(prev);
        next.set('time', playbackTimeRef.current.toISOString());
        return next;
      }, { replace: true });
    }, 5000);
    return () => clearInterval(timer);
  }, [setSearchParams]);

  // Playback timer · advances playbackTime when playing
  useEffect(() => {
    if (!isPlaying) {
      clearInterval(playIntervalRef.current);
      return;
    }

    const interval = 100; // 10 ticks per second
    playIntervalRef.current = setInterval(() => {
      setPlaybackTime((prev) => {
        // In smooth mode the representative cell's video drives the playhead
        // (frame-exact via onPlayheadTime); the timer only advances frames mode.
        if (modeRef.current !== 'frames') return prev;
        let next = prev.getTime() + interval * speed;
        const now = Date.now();
        // Clamp at the live edge, you can't play recordings into the future.
        if (next >= now) {
          setIsPlaying(false);
          return new Date(now);
        }
        // Frames mode: the playhead drives the displayed frame, so skip dead air,
        // jump to the next recording, or stop at the live edge if footage ran out.
        // (Smooth mode lets the HLS video own continuity; we don't jump its clock.)
        const segs = sharedSegmentsRef.current;
        const read = segsWindowRef.current;
        if (modeRef.current === 'frames' && speed > 0 && segs.length > 0 && read && next < read.to && segmentAt(next, segs) === null) {
          const ns = nextSegmentStart(next, segs);
          if (ns !== null && ns < now) {
            next = ns;
          } else if (read.to < now - 60_000) {
            // Nothing more in what was read, but there is later footage to look at: go on from there.
            next = read.to;
          } else {
            setIsPlaying(false);
            return new Date(now);
          }
        }
        return new Date(next);
      });
    }, interval);

    return () => clearInterval(playIntervalRef.current);
  }, [isPlaying, speed]);

  // Fetch cameras
  const { data: camerasData, isLoading, isError } = useQuery({
    queryKey: ['cameras', 'multi-playback', selectedSiteId],
    queryFn: async () => {
      return readAllCameras({ site_id: selectedSiteId || undefined });
    },
  });

  const cameras = useMemo(() => mapToWallCameras(camerasData), [camerasData]);

  const selectedCameraIdsRef = useRef(selectedCameraIds);
  selectedCameraIdsRef.current = selectedCameraIds;

  const handleToggleCamera = useCallback((cameraId: string) => {
    const ids = selectedCameraIdsRef.current;
    setSelectedCameraIds(
      ids.includes(cameraId)
        ? ids.filter((id) => id !== cameraId)
        : ids.length >= MAX_CAMERAS
          ? ids
          : [...ids, cameraId],
    );
  }, [setSelectedCameraIds]);

  const handleRemoveCamera = useCallback((cameraId: string) => {
    setSelectedCameraIds(selectedCameraIdsRef.current.filter((id) => id !== cameraId));
  }, [setSelectedCameraIds]);

  const selectedCameras = useMemo(
    () => selectedCameraIds.map((id) => cameras.find((c) => c.id === id)).filter(Boolean) as WallCamera[],
    [selectedCameraIds, cameras],
  );

  const selectedSet = useMemo(() => new Set(selectedCameraIds), [selectedCameraIds]);

  // Prune the fallback set to currently-selected cameras: a removed-then-re-added camera
  // gets a fresh smooth attempt rather than being stuck on frames.
  useEffect(() => {
    setFellBackIds((prev) => {
      if (prev.size === 0) return prev;
      const next = new Set([...prev].filter((id) => selectedSet.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [selectedSet]);

  const handlePlayPause = useCallback(() => {
    setIsPlaying((p) => {
      // Pressing Play (frames mode timer OR re-anchoring the smooth video) is an explicit
      // user action: re-anchor smooth playback at the current playhead.
      if (!p) setPlayFrom(playbackTimeRef.current);
      return !p;
    });
  }, []);

  // Recordings only exist in the past, never let the playhead pass the present.
  // Seek is an explicit user action → re-anchor smooth playback at the sought instant.
  const handleSeek = useCallback((time: Date) => {
    const segs = sharedSegmentsRef.current;
    const read = segsWindowRef.current;
    let target = Math.min(time.getTime(), Date.now());
    // Snap a click that lands in a gap to the nearest real footage (no-op when the
    // click is already inside a recorded segment), so a seek always shows video.
    // Only within the times that were read: a day picked in the calendar was
    // snapped to the footage around the old position.
    if (segs.length > 0 && read && target >= read.from && target <= read.to) {
      const snapped = nearestInstant(target, segs);
      if (snapped !== null) target = Math.min(snapped, Date.now());
    }
    const clamped = new Date(target);
    setPlaybackTime(clamped);
    setPlayFrom(clamped);
  }, []);

  // Skip is an explicit user action → re-anchor smooth playback at the new instant.
  const handleSkip = useCallback((seconds: number) => {
    const next = new Date(Math.min(playbackTimeRef.current.getTime() + seconds * 1000, Date.now()));
    setPlaybackTime(next);
    setPlayFrom(next);
  }, []);

  // Frame-exact shared playhead: the representative (first) camera's smooth video
  // reports its true position; we track it while playing in smooth mode so the
  // timeline reflects the actual frame, not a wall-clock timer.
  const handleRepPlayheadTime = useCallback((wallMs: number) => {
    if (modeRef.current !== 'smooth') return;
    const clamped = Math.min(wallMs, Date.now());
    if (Math.abs(clamped - playbackTimeRef.current.getTime()) > 250) setPlaybackTime(new Date(clamped));
  }, []);

  // A cell whose recorded HLS proved unavailable degrades to frames for the rest of the session.
  const handleCellUnavailable = useCallback((cameraId: string) => {
    setFellBackIds((prev) => {
      if (prev.has(cameraId)) return prev;
      const next = new Set(prev);
      next.add(cameraId);
      return next;
    });
  }, []);

  // Grid layout: 1 = full, 2 = side-by-side, 3-4 = 2x2
  const gridClass = selectedCameras.length <= 1
    ? 'grid-cols-1'
    : selectedCameras.length <= 2
      ? 'grid-cols-1 sm:grid-cols-2'
      : 'grid-cols-1 sm:grid-cols-2 sm:grid-rows-2';

  return (
    <div className="space-y-4">
      {selectedCameras.some((c) => !isNativeVendor(c.vendor)) && (
        <VendorCapabilityNote vendor="onvif" feature="playback" />
      )}
      <PageHeader
        title={t('MultiPlaybackPage.header.title')}
        description={t('MultiPlaybackPage.header.description')}
        icon={Film}
        actions={
          <div className="flex items-center gap-2">
            {/* Playback-mode toggle: Frames (per-second JPEG, works on every NVR) vs Smooth (HLS video). */}
            <div
              className="inline-flex items-center rounded-md border bg-muted/40 p-0.5"
              role="group"
              aria-label={t('MultiPlaybackPage.mode.label')}
              title={t('MultiPlaybackPage.mode.smoothHint')}
            >
              <Button
                variant={mode === 'frames' ? 'default' : 'ghost'}
                size="sm"
                className="h-7 gap-1.5 text-xs"
                aria-pressed={mode === 'frames'}
                onClick={() => setMode('frames')}
              >
                <ImageIcon className="h-3.5 w-3.5" />
                {t('MultiPlaybackPage.mode.frames')}
              </Button>
              <Button
                variant={mode === 'smooth' ? 'default' : 'ghost'}
                size="sm"
                className="h-7 gap-1.5 text-xs"
                aria-pressed={mode === 'smooth'}
                onClick={() => setMode('smooth')}
              >
                <Film className="h-3.5 w-3.5" />
                {t('MultiPlaybackPage.mode.smooth')}
              </Button>
            </div>
            <Button asChild variant="outline" size="sm"><Link to="/cameras">
              <ArrowLeft className="h-4 w-4 mr-1.5" />
              {t('MultiPlaybackPage.actions.backToCameras')}
            </Link></Button>
          </div>
        }
      />

      {isLoading && (
        <div className="flex flex-col gap-4 md:flex-row">
          <Skeleton className="h-[200px] w-full rounded-md md:h-[480px] md:w-64" />
          <div className="flex-1 grid grid-cols-2 gap-3">
            {Array.from({ length: 4 }).map((_, i) => (
              <Skeleton key={i} className="aspect-video rounded-md" />
            ))}
          </div>
        </div>
      )}

      {isError && !camerasData && (
        <div role="alert" className="rounded-md bg-destructive/10 border border-destructive/20 px-4 py-3 flex items-center gap-2">
          <AlertCircle className="h-4 w-4 text-destructive" />
          <span className="text-sm text-destructive">{t('MultiPlaybackPage.error.loadFailed')}</span>
        </div>
      )}

      {/* A failed refresh keeps the picker and the running playback, as on the walls. */}
      {camerasData && (
        <div className="flex flex-col gap-4 md:flex-row">
          {/* Camera Picker Sidebar, above the video on a phone */}
          <CameraPicker
            cameras={cameras}
            selectedIds={selectedSet}
            onToggle={handleToggleCamera}
            maxReached={selectedCameraIds.length >= MAX_CAMERAS}
          />

          {/* Main Content */}
          <div className="flex-1 min-w-0 space-y-3">
            {selectedCameras.length === 0 ? (
              <EmptyState
                icon={Camera}
                title={t('MultiPlaybackPage.empty.title')}
                description={t('MultiPlaybackPage.empty.description')}
              />
            ) : (
              <>
                {/* Playback Grid */}
                <div
                  className={cn('grid gap-2 auto-rows-[240px] sm:auto-rows-auto sm:h-[calc(100vh-460px)] sm:min-h-[300px]', gridClass)}
                >
                  {selectedCameras.map((cam, i) => (
                    <PlaybackCell
                      key={cam.id}
                      camera={cam}
                      range={rangePreset}
                      playbackTime={playbackTime}
                      mode={mode}
                      playFromIso={playFrom.toISOString()}
                      fellBack={fellBackIds.has(cam.id)}
                      isPlaying={isPlaying}
                      onSeek={handleSeek}
                      onRemove={() => handleRemoveCamera(cam.id)}
                      onUnavailable={handleCellUnavailable}
                      onPlayheadTime={i === 0 ? handleRepPlayheadTime : undefined}
                    />
                  ))}
                </div>

                {/* Shared Timeline */}
                <SharedTimeline
                  cameraIds={selectedCameraIds}
                  playbackTime={playbackTime}
                  rangePreset={rangePreset}
                  onSeek={handleSeek}
                />

                {/* Playback Controls */}
                <PlaybackControls
                  playbackTime={playbackTime}
                  cameraId={selectedCameraIds[0]}
                  isPlaying={isPlaying}
                  speed={speed}
                  speedReason={mode === 'smooth' ? t('MultiPlaybackPage.controls.speedSmooth') : undefined}
                  rangePreset={rangePreset}
                  onPlayPause={handlePlayPause}
                  onSpeedChange={setSpeed}
                  onSeek={handleSeek}
                  onSkip={handleSkip}
                  onRangeChange={setRangePreset}
                />

                {/* Evidence export, batch legal-hold of the whole grid over a window */}
                <EvidenceExportPanel
                  cameraIds={selectedCameraIds}
                  playheadMs={playbackTime.getTime()}
                  siteOf={(cid) => (camerasData?.items as { id: string; site_id?: string }[] | undefined)?.find((c) => c.id === cid)?.site_id}
                />
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
