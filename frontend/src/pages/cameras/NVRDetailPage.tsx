// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * NVR Detail / Status Page  ·  Deep NVR Integration
 *
 * Tabs:
 *  1. Overview   · device info, CPU/memory, firmware, timestamps
 *  2. Channels   · thumbnail grid + table with live status & capabilities
 *  3. Storage    · real-time HDD utilisation with per-disk breakdown
 *  4. Network    · NIC configuration, DNS, NTP/time settings
 *  5. Playback   · recording search + timeline by channel & date range
 *  6. Settings   · edit name / port / credentials, reboot, delete
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { hostPort } from '@/lib/hostUrl';
import { distinctLabel } from '@/lib/distinctLabel';
import { useState, useMemo, useRef, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { asClause, statusText } from '@/lib/statusText';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft,
  Camera,
  Clock,
  Cpu,
  Database,
  Globe,
  HardDrive,
  Hash,
  Info,
  Key,
  Layers,
  Loader2,
  MoreHorizontal,
  Network,
  Play,
  Power,
  RefreshCw,
  Search,
  Server,
  Settings,
  Shield,
  Trash2,
  Video,
  VideoOff,
  Wifi,
  WifiOff,
  Zap,
  AlertTriangle,
  Activity,
  Calendar,
  Eye,
  EyeOff,
  FileVideo,
  MonitorSmartphone,
  Thermometer,
  CheckCircle2,
  XCircle,
  Timer,
  CalendarDays,
  Save,
  Download,
  X,
  Link2,
  ExternalLink,
  Pause,
  SkipBack,
  SkipForward,
  Rewind,
  FastForward,
  ChevronDown,
} from 'lucide-react';
import { useMayWrite, usePageSite, useSiteAllows, ViewOnlyNote } from '@/components/auth/writeAccess';
import { PageHeader } from '@/components/layout';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { EmptyState, ErrorState, InlineErrorBanner, StaleReadBanner, ReadProblem } from '@/components/ui/empty-state';
import { isNotFoundError } from '@/lib/api/errors';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { Label } from '@/components/ui/label';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { Skeleton } from '@/components/ui/skeleton';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Tabs, TabsContent, TabsList, TabsTrigger, TabCount } from '@/components/ui/tabs';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from '@/components/ui/dialog';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { camerasApi, nvrApi, getApiErrorMessage } from '@/lib/api';
import type { HolidayEntry } from '@/lib/api/types';
import { cn } from '@/lib/utils';
import { relativeTimeOrNever } from '@/lib/relativeTime';
import { useAuthStore } from '@/stores/authStore';
import { useToast } from '@/hooks/use-toast';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { useConfirm } from '@/hooks';
import { RecordedHlsPlayer } from '@/components/cameras/RecordedHlsPlayer';
import { RecordingTimeline } from '@/components/cameras/RecordingTimeline';
import { RecordingCalendar } from '@/components/cameras/RecordingCalendar';
import { VendorCapabilityNote } from '@/components/cameras/VendorCapabilityNote';
import { toCsv, downloadCsv } from '@/lib/csv';
import { formatUnit } from '@/lib/duration';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { formatDecimal, formatMeasure, formatPercent } from '@/lib/number';
import { vendorLabel } from '@/components/ui/type-badge';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { opensPage } from '@/lib/pressable';
import { toLocalInput } from '@/lib/localInput';
import { clockOffset, timeModeLabel } from './recorderClock';
import { NvrDeleteText } from './NvrDeleteText';
import { forgetAfterSync, takenOver } from './nvrSync';
import { diskHealth, diskState, type DiskState } from './diskHealth';
import { Checkbox } from '@/components/ui/checkbox';

import { CameraNotOffered } from '@/components/cameras/CameraNotOffered';
import { isNotSupportedError, pollUntilFinal } from '@/lib/api/liveRead';
import type { TFunction } from 'i18next';
const VALID_NVR_TABS = new Set(['overview', 'channels', 'storage', 'network', 'playback', 'ch-status', 'holidays']);

// ═══════════════════════════════════════════════════════════════════════════════
// Types
// ═══════════════════════════════════════════════════════════════════════════════

interface NVRData {
  id: string;
  site_id?: string;
  name: string;
  description?: string;
  ip_address: string;
  port: number;
  mac_address?: string;
  vendor?: string;
  model?: string;
  firmware_version?: string;
  serial_number?: string;
  device_type: string;
  channel_count: number;
  storage_total_gb?: number;
  storage_used_gb?: number;
  status: string;
  last_seen?: string;
  last_synced_at?: string;
  external_device_id?: string;
  created_at?: string;
  updated_at?: string;
  // Backend returns a boolean 'configured' flag here, never the key string.
  stream_encryption_key?: boolean;
  settings?: Record<string, any>;
}

interface ChannelData {
  id: string;
  name: string;
  channel_id?: number;
  ip_address: string;
  status: string;
  camera_type?: string;
  has_ptz?: boolean;
  has_audio?: boolean;
  model?: string;
  vendor?: string;
  is_recording?: boolean;
}

/** The storage bar's colour: the state tokens, at the thresholds the page always used. */
function storageBarClass(pct: number): string {
  if (pct > 90) return '[&>div]:bg-destructive';
  if (pct > 75) return '[&>div]:bg-warning';
  return '[&>div]:bg-success';
}

/**
 * An NVR that overwrites its oldest recordings keeps its disks full: the office NVR reports 0 free on every disk.
 * The API does not say whether overwriting is on, so the page keeps the colour and explains what a full disk means.
 */
function storageLooksFull(pct: number | null | undefined): boolean {
  return typeof pct === 'number' && pct >= 99;
}

interface StorageData {
  total_gb: number;
  used_gb: number;
  free_gb: number;
  percent_used: number;
  disk_count: number;
  healthy_count: number;
  unhealthy_count: number;
  disks: DiskData[];
}

interface SMARTAttribute {
  id: number;
  name: string;
  current: number;
  worst: number;
  threshold: number;
  raw_value: string;
  status: string;
}

interface DiskData {
  /** null (or 0, from an older server) when the recorder gives the disk no number. */
  id?: number | null;
  name?: string;
  capacity_mb?: number;
  free_mb?: number;
  status?: string;
  hdd_type?: string;
  property?: string;
  // Extended info
  model?: string;
  serial_number?: string;
  firmware?: string;
  capacity_bytes?: number;
  // SMART health
  smart_status?: string;
  temperature_c?: number;
  power_on_hours?: number;
  smart_self_test_percent?: number;
  smart_attributes?: SMARTAttribute[];
}

interface SystemInfo {
  device: Record<string, string>;
  system_status: Record<string, any>;
  time: Record<string, any>;
  network_interfaces: NetworkInterface[];
  storage: StorageData;
  recording_tracks: RecordingTrack[];
}

interface NetworkInterface {
  id?: string;
  ip_address?: string;
  subnet_mask?: string;
  gateway?: string;
  primary_dns?: string;
  secondary_dns?: string;
  mac_address?: string;
  mtu?: number;
  speed?: string;
  duplex?: string;
  addressing_type?: string;
  auto_negotiate?: boolean;
  ipv6_address?: string;
}

/**
 * One NVR recording track (GET /cameras/nvrs/{id}/recording-status, a list of dicts). Hikvision gives one per channel
 * and stream (101 = channel 1 main). `enabled` comes from the schedule switch; `loop_enable` is null when the device
 * does not report it; `description` is the device's raw text, kept for the row tooltip.
 */
interface RecordingTrack {
  id?: string;
  channel?: number;
  track_type?: string | null;
  enabled?: boolean | null;
  description?: string | null;
  codec?: string | null;
  loop_enable?: boolean | null;
  stream?: 'main' | 'sub' | 'third' | null;
  resolution?: string | null;
  recording_mode?: string | null;
  src_url?: string;
}

/** The channel as the Channels tab numbers it: Hikvision gives a track's own ID here (201 is channel 2, main stream). */
function trackChannel(track: RecordingTrack): number | string {
  const channel = Number(track.channel ?? NaN);
  return channel >= 100 && String(channel) === String(track.id) ? Math.floor(channel / 100) : track.channel ?? '-';
}

/** What an ONVIF recorder lists instead: its recordings, each with its tracks. */
interface OnvifRecording {
  recording_token: string;
  source_id?: string;
  name?: string;
  tracks?: { token?: string; track_type?: string; description?: string }[];
}
/** Video, audio or metadata when the recorder says; an older server leaves the kind out, then the track's own name. */
function onvifTrackLabel(track: { token?: string; track_type?: string }, t: TFunction<'cameras'>): string | undefined {
  const kind = track.track_type?.toLowerCase();
  if (kind === 'video') return t('NVRDetailPage.tracks.kindVideo');
  if (kind === 'audio') return t('NVRDetailPage.tracks.kindAudio');
  if (kind === 'metadata') return t('NVRDetailPage.tracks.kindMetadata');
  return track.track_type || track.token;
}
const isOnvifRecording = (row: RecordingTrack | OnvifRecording): row is OnvifRecording => 'recording_token' in row;

interface RecordingSegment {
  source_id?: string;
  track_id?: string;
  start_time?: string;
  end_time?: string;
  playback_uri?: string;
  content_type?: string;
  codec?: string;
  recording_type?: string;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════════════════

function fmtStorage(gb: number): string {
  if (gb >= 1024) return `${formatDecimal((gb / 1024), 1)} TB`;
  if (gb >= 1) return `${Math.round(gb)} GB`;
  return `${Math.round(gb * 1024)} MB`;
}

function fmtStorageMB(mb: number): string {
  if (mb >= 1024 * 1024) return `${formatDecimal((mb / (1024 * 1024)), 1)} TB`;
  if (mb >= 1024) return `${formatDecimal((mb / 1024), 1)} GB`;
  return `${Math.round(mb)} MB`;
}

function fmtPowerOnHours(hours: number): string {
  const total = formatUnit(hours, 'hour');
  if (hours >= 8760) return `${formatUnit(hours / 8760, 'year', 1)} (${total})`;
  if (hours >= 720) return `~${formatUnit(Math.round(hours / 720), 'month')} (${total})`;
  if (hours >= 24) return `${formatUnit(Math.round(hours / 24), 'day')} (${total})`;
  return total;
}

function smartStatusBadge(status?: string | null): { variant: 'outline'; className: string; kind: 'unknown' | 'healthy' | 'warning' | 'critical' } {
  if (!status) return { variant: 'outline', className: 'bg-muted/50 text-muted-foreground border-muted', kind: 'unknown' };
  const s = status.toLowerCase();
  if (diskState(s) === 'unknown')
    return { variant: 'outline', className: 'bg-muted/50 text-muted-foreground border-muted', kind: 'unknown' };
  if (diskState(s) === 'ok')
    return { variant: 'outline', className: 'bg-success/10 text-success border-success/20', kind: 'healthy' };
  if (['warning', 'marginal'].includes(s))
    return { variant: 'outline', className: 'bg-warning/10 text-warning border-warning/20', kind: 'warning' };
  return { variant: 'outline', className: 'bg-destructive/10 text-destructive border-destructive/20', kind: 'critical' };
}

/** The most parts one recording search returns. */
const SEARCH_LIMIT = 200;

const DISK_BADGE: Record<DiskState, string> = {
  ok: 'bg-success/10 text-success border-success/20',
  bad: 'bg-warning/10 text-warning border-warning/20',
  unknown: 'bg-muted/50 text-muted-foreground border-muted',
};

function tempColor(c: number | null | undefined): string {
  if (c == null) return 'text-muted-foreground';
  if (c <= 40) return 'text-success';
  if (c <= 50) return 'text-warning';
  return 'text-destructive';
}

function fmtDate(iso?: string): string {
  if (!iso) return '-';
  try {
    return formatDateTime(new Date(iso));
  } catch {
    return iso;
  }
}

// Slug for CSV filenames: lowercase, ASCII-ish, dashed.
function slugify(s: string): string {
  return (s || 'nvr')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'nvr';
}

function StatusBadge({ status }: { status: string }) {
  const { t } = useTranslation('cameras');
  const map: Record<string, { label: string; cls: string }> = {
    online: { label: t('NVRDetailPage.status.online'), cls: 'bg-success/10 text-success border-success/20' },
    offline: { label: t('NVRDetailPage.status.offline'), cls: 'bg-destructive/10 text-destructive border-destructive/20' },
    recording: { label: t('NVRDetailPage.status.recording'), cls: 'bg-info/10 text-info border-info/20' },
    rebooting: { label: t('NVRDetailPage.status.rebooting'), cls: 'bg-warning/10 text-warning border-warning/20' },
    error: { label: t('NVRDetailPage.status.error'), cls: 'bg-destructive/10 text-destructive border-destructive/20' },
    maintenance: { label: t('common:statusValues.maintenance'), cls: 'bg-warning/10 text-warning border-warning/20' },
    unknown: { label: t('NVRDetailPage.status.unknown'), cls: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20' },
  };
  const c = map[status] ?? map.unknown;
  return <Badge variant="outline" className={cn('text-[11px]', c.cls)}>{c.label}</Badge>;
}

/** The recorder's clock against FreeSDN's; nothing when the backend could not tell. */
function ClockOffsetRow({ offset }: { offset: unknown }) {
  const { t } = useTranslation('cameras');
  const shown = clockOffset(offset, t);
  if (!shown) return null;
  return (
    <div className="py-2">
      <div className="flex items-center gap-3">
        <Timer className="h-4 w-4 text-muted-foreground shrink-0" />
        <span className="text-sm text-muted-foreground w-36 shrink-0">{t('NVRDetailPage.time.offset.label')}</span>
        <span className={cn('text-sm font-medium', shown.warn && 'text-warning')}>{shown.text}</span>
      </div>
      {shown.warn && <p className="mt-1 pl-7 text-xs text-muted-foreground">{t('NVRDetailPage.time.offset.warnHint')}</p>}
    </div>
  );
}

function InfoRow({ icon: Icon, label, value, mono }: {
  icon: typeof Info; label: string; value: React.ReactNode; mono?: boolean;
}) {
  return (
    <div className="flex items-center gap-3 py-2">
      <Icon className="h-4 w-4 text-muted-foreground shrink-0" />
      <span className="text-sm text-muted-foreground w-36 shrink-0">{label}</span>
      {/* min-w-0 + wrap: "Dec 7, 2026, 8:57 AM (1m ago)" ran 37 px past a 390 px screen. */}
      <span className={cn('min-w-0 text-sm font-medium break-words', mono && 'font-mono text-xs break-all')}>
        {value || '-'}
      </span>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// Channel Thumbnail (lazy-loaded snapshot)
// ═══════════════════════════════════════════════════════════════════════════════

function ChannelThumb({ cameraId, name, status }: { cameraId: string; name: string; status: string }) {
  const imgRef = useRef<HTMLImageElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const [loaded, setLoaded] = useState(false);
  const isOnline = status === 'online' || status === 'recording';

  // Helper: fetch a short-lived snapshot URL and assign it to the <img>
  const loadSnapshot = useCallback(async () => {
    if (!imgRef.current) return;
    try {
      const url = `${await camerasApi.getSnapshotUrlAsync(cameraId)}&_t=${Date.now()}`;
      if (imgRef.current) imgRef.current.src = url;
    } catch {
      // Stream token fetch failed · clear image (error state)
      if (imgRef.current) imgRef.current.src = '';
    }
  }, [cameraId]);

  useEffect(() => {
    if (!isOnline || !containerRef.current) return;
    const observer = new IntersectionObserver(([entry]) => {
      if (entry.isIntersecting) loadSnapshot();
    }, { threshold: 0.1 });
    observer.observe(containerRef.current);

    const iv = setInterval(() => {
      if (imgRef.current && containerRef.current) {
        const r = containerRef.current.getBoundingClientRect();
        if (r.top < window.innerHeight && r.bottom > 0) loadSnapshot();
      }
    }, 20_000);
    return () => { observer.disconnect(); clearInterval(iv); };
  }, [cameraId, isOnline, loadSnapshot]);

  if (!isOnline) {
    return (
      <div ref={containerRef} className="aspect-video bg-muted/50 rounded flex items-center justify-center">
        <VideoOff className="h-6 w-6 text-muted-foreground/30" />
      </div>
    );
  }
  return (
    <div ref={containerRef} className="aspect-video on-dark bg-black rounded overflow-hidden relative">
      <img ref={imgRef} alt={name} className="w-full h-full object-contain" onLoad={() => setLoaded(true)} onError={() => setLoaded(false)} />
      {!loaded && (
        <div className="absolute inset-0 flex items-center justify-center bg-muted/50">
          <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
        </div>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// Main Page Component
// ═══════════════════════════════════════════════════════════════════════════════

export default function NVRDetailPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('cameras');
  // For a reboot the server also asks the role: site admin or above (modules/cameras/api.py).
  const rebootRole = useAuthStore((s) => !s.user || s.user.is_superuser || s.user.is_org_admin || s.user.role === 'site_admin');
  const mayManage = useMayWrite('cameras.manage');
  const mayReboot = rebootRole && mayManage;
  // Sync, settings, the stream key and deleting; deleting also takes an "admin" level at the site.
  const mayWrite = useMayWrite('cameras.nvr');
  const mayDelete = useSiteAllows('admin') && mayWrite;
  const confirm = useConfirm();
  const { id, tab } = useParams<{ id: string; tab?: string }>();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { toast } = useToast();
  const { copy: copyToClipboard } = useCopyToClipboard();

  // ── Path-based tab state ──
  const activeTab = tab && VALID_NVR_TABS.has(tab) ? tab : 'overview';
  const setActiveTab = useCallback((value: string) => {
    navigate(value === 'overview' ? `/cameras/nvrs/${id}` : `/cameras/nvrs/${id}/${value}`, { replace: true });
  }, [id, navigate]);

  const [showSettings, setShowSettings] = useState(false);
  const [confirmReboot, setConfirmReboot] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [showAllTracks, setShowAllTracks] = useState(false);
  // Channel preselected from the Channels tab's "Open playback" action.
  const [playbackChannelId, setPlaybackChannelId] = useState<string | null>(null);
  // Selected channel rows (for bulk CSV export).
  const [selectedChannelIds, setSelectedChannelIds] = useState<Set<string>>(new Set());

  // Switch to the Playback tab with a given channel preselected.
  const openPlaybackForChannel = useCallback((cameraId: string) => {
    setPlaybackChannelId(cameraId);
    setActiveTab('playback');
  }, [setActiveTab]);

  const toggleChannelSelection = useCallback((chId: string) => {
    setSelectedChannelIds(prev => {
      const next = new Set(prev);
      if (next.has(chId)) next.delete(chId); else next.add(chId);
      return next;
    });
  }, []);

  // Copy a short-lived snapshot URL for a channel to the clipboard.
  const copySnapshotUrl = useCallback(async (cameraId: string) => {
    let url: string;
    try {
      url = await camerasApi.getSnapshotUrlAsync(cameraId);
    } catch (err: unknown) {
      toast({ title: getApiErrorMessage(err, t('NVRDetailPage.channels.snapshotUrlFailed')), variant: 'destructive' });
      return;
    }
    if (await copyToClipboard(url)) {
      toast({ title: t('NVRDetailPage.channels.snapshotUrlCopied') });
    } else {
      toast({
        title: t('NVRDetailPage.channels.snapshotUrlFailed'),
        description: t('CopyButton.failedHint', { ns: 'common' }),
        variant: 'destructive',
      });
    }
  }, [copyToClipboard, t, toast]);

  // ── Core Data ──

  const { data: nvrRes, isLoading, isError, error: nvrLoadError, refetch: refetchNvr, dataUpdatedAt: nvrUpdatedAt } = useQuery({
    queryKey: ['nvr-detail', id],
    queryFn: () => nvrApi.getById(id!),
    enabled: !!id,
    refetchInterval: pollUntilFinal(30_000),
  });

  const nvr: NVRData | null = nvrRes?.data ?? null;
  usePageSite(nvr?.site_id);
  const isOnline = nvr?.status === 'online';

  const {
    data: channelsRes,
    isLoading: channelsLoading,
    isError: channelsError,
    error: channelsFailure,
    refetch: refetchChannels,
  } = useQuery({
    queryKey: ['nvr-channels', id],
    queryFn: () => nvrApi.getChannels(id!),
    enabled: !!id,
    refetchInterval: pollUntilFinal(30_000),
  });
  const channels: ChannelData[] = useMemo(() => channelsRes?.data?.items ?? [], [channelsRes?.data?.items]);
  // A finished fetch with zero items is a genuine empty state; an error must not
  // be masked as "No channels".
  const channelsFetched = !!channelsRes && !channelsError;

  const { data: storageRes, refetch: refetchStorage, isLoading: storageLoading, isFetching: storageFetching, isError: storageError, error: storageFailure } = useQuery({
    queryKey: ['nvr-storage', id],
    queryFn: () => nvrApi.getStorage(id!),
    enabled: !!id && isOnline,
    staleTime: 60_000,
  });
  const storage: StorageData | null = storageRes?.data ?? null;
  // The recorder's answer, not a failure: ONVIF has no storage read. Asking again cannot change it.
  const storageNotOffered = !storage && isNotSupportedError(storageFailure);
  const diskSummary = diskHealth(storage ?? {});

  const { data: sysInfoRes, isLoading: _sysInfoLoading, isError: sysInfoError, refetch: refetchSysInfo } = useQuery({
    queryKey: ['nvr-sysinfo', id],
    queryFn: () => nvrApi.getSystemInfo(id!),
    enabled: !!id && isOnline,
    staleTime: 120_000,
  });
  const sysInfo: SystemInfo | null = sysInfoRes?.data?.data ?? null;

  const { data: networkRes, isLoading: networkLoading, isError: networkError, error: networkFailure, refetch: refetchNetwork } = useQuery({
    queryKey: ['nvr-network', id],
    queryFn: () => nvrApi.getNetwork(id!),
    enabled: !!id && isOnline && activeTab === 'network',
    staleTime: 120_000,
  });
  const netData = networkRes?.data?.data ?? null;

  const { data: recStatusRes, isError: recStatusError, error: recStatusLoadError, refetch: refetchRecStatus } = useQuery({
    queryKey: ['nvr-rec-status', id],
    queryFn: () => nvrApi.getRecordingStatus(id!),
    enabled: !!id && isOnline && activeTab === 'overview',
    staleTime: 60_000,
  });
  const recRows: (RecordingTrack | OnvifRecording)[] = recStatusRes?.data?.data ?? [];
  const onvifRecordings = recRows.filter(isOnvifRecording);
  const recTracks = recRows.filter((row): row is RecordingTrack => !isOnvifRecording(row));

  // ── Live Channel Status (ISAPI) ──
  const { data: chStatusRes, isError: chStatusError, error: chStatusLoadError, refetch: refetchChStatus } = useQuery({
    queryKey: ['nvr', id, 'channel-status'],
    queryFn: () => nvrApi.getChannelStatus(id!).then(r => r.data),
    enabled: !!id && isOnline,
    refetchInterval: pollUntilFinal(15_000),
  });
  // Merge live status into DB channels. The live `ip_address` is the NVR-side
  // channel descriptor, not the camera's own IP, so it never matches a DB
  // channel, match purely on channel_id.
  const enrichedChannels = useMemo(() => {
    const liveChStatus: { id: number; name: string; online: boolean; ip_address?: string }[] = chStatusRes?.channels ?? [];
    if (liveChStatus.length === 0) return channels;
    const statusByCh = new Map(liveChStatus.map(c => [c.id, c.online]));
    return channels.map(ch => {
      const liveOnline = ch.channel_id != null ? statusByCh.get(ch.channel_id) : undefined;
      if (liveOnline === undefined) return ch;
      return { ...ch, status: liveOnline ? 'online' : 'offline' };
    });
  }, [channels, chStatusRes?.channels]);

  // ── Mutations ──

  const syncMut = useMutation({
    mutationFn: () => nvrApi.sync(id!),
    onSuccess: (res) => {
      forgetAfterSync(qc);
      toast({ title: t('NVRDetailPage.toasts.syncSuccess'), description: takenOver(res.data, t) });
    },
    onError: (err) => { toast({ title: t('NVRDetailPage.toasts.syncFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }); },
  });

  const deleteMut = useMutation({
    mutationFn: () => nvrApi.delete(id!),
    onSuccess: () => {
      // The list it returns to is cached for 5 minutes; without this it still showed the deleted NVR.
      qc.invalidateQueries({ queryKey: ['nvrs'] });
      qc.invalidateQueries({ queryKey: ['nvr-stats'] });
      navigate('/cameras/nvrs');
    },
    onError: (err) => { toast({ title: t('NVRDetailPage.toasts.deleteFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }); },
  });

  const rebootMut = useMutation({
    mutationFn: () => nvrApi.reboot(id!),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['nvr-detail', id] });
      toast({ title: t('NVRDetailPage.toasts.rebootSent') });
    },
    onError: (err) => { toast({ title: t('NVRDetailPage.toasts.rebootFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }); },
  });

  // ── Stream Encryption Key ──
  // stream_encryption_key on the NVR is a boolean 'configured' flag, never the key
  // string. The editable input is always independent and starts blank.
  const [encryptionKey, setEncryptionKey] = useState('');
  const [showEncKey, setShowEncKey] = useState(false);

  const encKeyMut = useMutation({
    mutationFn: (key: string) => nvrApi.update(id!, { stream_encryption_key: key } as any),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['nvr-detail', id] });
      toast({ title: t('NVRDetailPage.toasts.encKeySaved') });
    },
    onError: (err) => { toast({ title: t('NVRDetailPage.toasts.encKeySaveFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }); },
  });

  const encKeyChanged = encryptionKey !== '';
  const encKeyConfigured = !!nvr?.stream_encryption_key;

  // ── Stats ──

  const chStats = useMemo(() => ({
    total: enrichedChannels.length,
    online: enrichedChannels.filter(c => c.status === 'online').length,
    offline: enrichedChannels.filter(c => c.status === 'offline').length,
  }), [enrichedChannels]);

  const storagePct = nvr?.storage_total_gb && nvr.storage_total_gb > 0
    ? Math.round(((nvr.storage_used_gb ?? 0) / nvr.storage_total_gb) * 100)
    : null;

  // ── CSV export (channels) ──
  const exportChannelsCsv = useCallback((rows: ChannelData[]) => {
    if (rows.length === 0) return;
    downloadCsv(
      `${slugify(nvr?.name ?? 'nvr')}-channels`,
      toCsv(rows, [
        { key: 'name', header: t('NVRDetailPage.csv.name'), value: (r) => r.name },
        { key: 'channel_id', header: t('NVRDetailPage.csv.channelId'), value: (r) => r.channel_id ?? '' },
        { key: 'status', header: t('NVRDetailPage.csv.status'), value: (r) => r.status },
        { key: 'ip_address', header: t('NVRDetailPage.csv.ipAddress'), value: (r) => r.ip_address ?? '' },
        { key: 'model', header: t('NVRDetailPage.csv.model'), value: (r) => r.model ?? r.camera_type ?? '' },
        { key: 'vendor', header: t('NVRDetailPage.csv.vendor'), value: (r) => r.vendor ?? '' },
      ]),
    );
  }, [nvr?.name, t]);

  // ── CSV export (per-disk SMART attributes) ──
  const exportSmartCsv = useCallback((disk: DiskData, idx: number) => {
    const attrs = disk.smart_attributes ?? [];
    if (attrs.length === 0) return;
    const diskLabel = disk.name || disk.model || (disk.id ? `disk-${disk.id}` : `disk-row-${idx + 1}`);
    downloadCsv(
      `${slugify(nvr?.name ?? 'nvr')}-smart-${slugify(diskLabel)}`,
      toCsv(attrs, [
        { key: 'id', header: t('NVRDetailPage.csv.smartId'), value: (r) => r.id ?? '' },
        { key: 'name', header: t('NVRDetailPage.csv.smartName'), value: (r) => r.name ?? '' },
        { key: 'current', header: t('NVRDetailPage.csv.smartCurrent'), value: (r) => r.current ?? '' },
        { key: 'worst', header: t('NVRDetailPage.csv.smartWorst'), value: (r) => r.worst ?? '' },
        { key: 'threshold', header: t('NVRDetailPage.csv.smartThreshold'), value: (r) => r.threshold ?? '' },
        { key: 'raw_value', header: t('NVRDetailPage.csv.smartRaw'), value: (r) => r.raw_value ?? '' },
        { key: 'status', header: t('NVRDetailPage.csv.smartStatus'), value: (r) => r.status ?? '' },
      ]),
    );
  }, [nvr?.name, t]);

  // ── Loading / Error ──

  if (isLoading) {
    return (
      <div className="space-y-6">
        <div className="flex items-center gap-4">
          <Skeleton className="h-9 w-9" />
          <div className="space-y-2"><Skeleton className="h-6 w-48" /><Skeleton className="h-4 w-32" /></div>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-4">{[...Array(5)].map((_, i) => <Skeleton key={i} className="h-20" />)}</div>
        <Skeleton className="h-[500px]" />
      </div>
    );
  }

  // Only a 404 means it does not exist; any other failure is a load error with a retry.
  if (isError && !nvr && !isNotFoundError(nvrLoadError)) {
    return <ErrorState error={nvrLoadError} onRetry={() => void refetchNvr()} />;
  }

  // A refresh that failed keeps the page, with a note; only a 404 says that it is gone.
  if (!nvr || isNotFoundError(nvrLoadError)) {
    return (
      <Card className="border-destructive">
        <EmptyState
          icon={AlertTriangle}
          title={t('NVRDetailPage.notFound.title')}
          description={t('NVRDetailPage.notFound.description')}
          action={{
            label: t('NVRDetailPage.notFound.back'),
            icon: ArrowLeft,
            onClick: () => navigate('/cameras/nvrs'),
          }}
        />
      </Card>
    );
  }

  const cpuUsage = sysInfo?.system_status?.cpu_usage;
  const memUsage = sysInfo?.system_status?.memory_usage;

  return (
    <div className="space-y-6">
      {/* ── HEADER ── */}
      <PageHeader
        icon={Server}
        title={nvr.name}
        description={[vendorLabel(nvr.vendor), nvr.model, hostPort(nvr.ip_address, nvr.port), nvr.firmware_version ? `fw ${nvr.firmware_version}` : null].filter(Boolean).join(' · ')}
        breadcrumbs={
          <Link to="/cameras/nvrs" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
            <ArrowLeft className="h-3.5 w-3.5" />{t('NVRDetailPage.aria.back')}
          </Link>
        }
        actions={
          <>
            <StatusBadge status={nvr.status} />
            <Button variant="outline" size="sm" onClick={() => syncMut.mutate()} disabled={!mayWrite || syncMut.isPending}>
              <RefreshCw className={cn('h-4 w-4 mr-2', syncMut.isPending && 'animate-spin')} />
              {syncMut.isPending ? t('NVRDetailPage.actions.syncing') : t('NVRDetailPage.actions.sync')}
            </Button>
            <Button disabled={!mayWrite} variant="outline" size="sm" onClick={() => setShowSettings(true)}>
              <Settings className="h-4 w-4 mr-2" /> {t('NVRDetailPage.actions.settings')}
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="ghost" size="icon" aria-label={t('NVRDetailPage.aria.moreActions')} title={t('NVRDetailPage.aria.moreActions')}><MoreHorizontal className="h-4 w-4" /></Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem onClick={() => refetchStorage()}>
                  <Database className="h-4 w-4 mr-2" /> {t('NVRDetailPage.menu.refreshStorage')}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => refetchSysInfo()}>
                  <Cpu className="h-4 w-4 mr-2" /> {t('NVRDetailPage.menu.refreshSystemInfo')}
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  disabled={!mayReboot}
                  className="text-warning"
                  onClick={() => setConfirmReboot(true)}
                >
                  <Power className="h-4 w-4 mr-2" /> {t('NVRDetailPage.menu.rebootNvr')}
                </DropdownMenuItem>
                <DropdownMenuItem
                  disabled={!mayDelete}
                  className="text-destructive"
                  onClick={() => setConfirmDelete(true)}
                >
                  <Trash2 className="h-4 w-4 mr-2" /> {t('NVRDetailPage.menu.deleteNvr')}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </>
        }
      />
      <ViewOnlyNote show={!mayWrite && !mayManage} />
      <StaleReadBanner show={isError} updatedAt={nvrUpdatedAt} onRetry={() => void refetchNvr()} />

      {/* ── QUICK STATS ── */}
      <StatsGrid
        columns={4}
        stats={[
          // No channel list yet (loading, or the read failed): "-", not 0 channels.
          { title: t('NVRDetailPage.stats.channels'), value: channelsFetched ? chStats.total : '-', icon: Camera, variant: 'primary' },
          { title: t('NVRDetailPage.stats.online'), value: channelsFetched ? chStats.online : '-', icon: Wifi, variant: 'success' },
          { title: t('NVRDetailPage.stats.offline'), value: channelsFetched ? chStats.offline : '-', icon: WifiOff, variant: 'destructive' },
          { title: t('NVRDetailPage.stats.recording'), value: '-', icon: Video, variant: 'info', description: t('NVRDetailPage.stats.recordingNotTracked') },
          { title: t('NVRDetailPage.stats.cpu'), value: cpuUsage != null ? `${formatPercent(cpuUsage)}` : '-', icon: Cpu, variant: 'primary' },
          { title: t('NVRDetailPage.stats.storage'), value: storagePct != null ? `${formatPercent(storagePct)}` : '-', icon: Database, variant: 'warning' },
        ]}
      />

      {/* ── TABS ── */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="overview">{t('NVRDetailPage.tabs.overview')}</TabsTrigger>
          <TabsTrigger value="channels">{t('NVRDetailPage.tabs.channels')}{channelsFetched && <TabCount>{chStats.total}</TabCount>}</TabsTrigger>
          <TabsTrigger value="storage">{t('NVRDetailPage.tabs.storage')}</TabsTrigger>
          <TabsTrigger value="network">{t('NVRDetailPage.tabs.network')}</TabsTrigger>
          <TabsTrigger value="playback">{t('NVRDetailPage.tabs.playback')}</TabsTrigger>
          <TabsTrigger value="ch-status">{t('NVRDetailPage.tabs.channelStatus')}</TabsTrigger>
          <TabsTrigger value="holidays">{t('NVRDetailPage.tabs.holidays')}</TabsTrigger>
        </TabsList>

        {/* ════════════ OVERVIEW TAB ════════════ */}
        <TabsContent value="overview" className="space-y-6 mt-4">
          {/* Live system-info fetch failed, explains the missing CPU/Mem/clock cards */}
          {isOnline && sysInfoError && (
            <InlineErrorBanner onRetry={() => refetchSysInfo()}>
              {t('NVRDetailPage.overview.sysInfoError')}
            </InlineErrorBanner>
          )}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Device Information */}
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base flex items-center gap-2"><Info className="h-4 w-4" /> {t('NVRDetailPage.deviceInfo.title')}</CardTitle>
              </CardHeader>
              <CardContent className="divide-y">
                <InfoRow icon={Server} label={t('NVRDetailPage.deviceInfo.name')} value={nvr.name} />
                <InfoRow icon={Globe} label={t('NVRDetailPage.deviceInfo.ipAddress')} value={hostPort(nvr.ip_address, nvr.port)} mono />
                <InfoRow icon={Cpu} label={t('NVRDetailPage.deviceInfo.model')} value={nvr.model} />
                <InfoRow icon={Shield} label={t('NVRDetailPage.deviceInfo.vendor')} value={vendorLabel(nvr.vendor)} />
                <InfoRow icon={Zap} label={t('NVRDetailPage.deviceInfo.firmware')} value={nvr.firmware_version} />
                <InfoRow icon={Hash} label={t('NVRDetailPage.deviceInfo.serialNumber')} value={nvr.serial_number} mono />
                <InfoRow icon={Layers} label={t('NVRDetailPage.deviceInfo.macAddress')} value={nvr.mac_address} mono />
                <InfoRow icon={Camera} label={t('NVRDetailPage.deviceInfo.channelCapacity')} value={nvr.channel_count} />
                <InfoRow icon={Activity} label={t('NVRDetailPage.deviceInfo.deviceType')} value={nvr.device_type} />
                {nvr.external_device_id && <InfoRow icon={Key} label={t('NVRDetailPage.deviceInfo.deviceId')} value={nvr.external_device_id} mono />}
              </CardContent>
            </Card>

            {/* Status & System Health */}
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base flex items-center gap-2"><Activity className="h-4 w-4" /> {t('NVRDetailPage.health.title')}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="divide-y">
                  <InfoRow icon={Wifi} label={t('NVRDetailPage.health.status')} value={<StatusBadge status={nvr.status} />} />
                  <InfoRow icon={Clock} label={t('NVRDetailPage.health.lastSeen')} value={
                    <span>{fmtDate(nvr.last_seen)} <span className="text-muted-foreground text-xs">({relativeTimeOrNever(nvr.last_seen)})</span></span>
                  } />
                  <InfoRow icon={RefreshCw} label={t('NVRDetailPage.health.lastSynced')} value={fmtDate(nvr.last_synced_at)} />
                  <InfoRow icon={Clock} label={t('NVRDetailPage.health.created')} value={fmtDate(nvr.created_at)} />
                </div>

                {/* CPU & Memory gauges */}
                {(cpuUsage != null || memUsage != null) && (
                  <>
                    <Separator />
                    <div className="grid grid-cols-2 gap-4">
                      {cpuUsage != null && (
                        <div className="space-y-1.5">
                          <div className="flex items-center justify-between text-sm">
                            <span className="text-muted-foreground">{t('NVRDetailPage.health.cpu')}</span>
                            <span className="font-medium">{formatPercent(cpuUsage)}</span>
                          </div>
                          <Progress value={cpuUsage} className={cn('h-2',
                            cpuUsage > 90 ? '[&>div]:bg-destructive' : cpuUsage > 70 ? '[&>div]:bg-warning' : '[&>div]:bg-success')} />
                        </div>
                      )}
                      {memUsage != null && (
                        <div className="space-y-1.5">
                          <div className="flex items-center justify-between text-sm">
                            <span className="text-muted-foreground">{t('NVRDetailPage.health.memory')}</span>
                            <span className="font-medium">{formatPercent(memUsage)}</span>
                          </div>
                          <Progress value={memUsage} className={cn('h-2',
                            memUsage > 90 ? '[&>div]:bg-destructive' : memUsage > 70 ? '[&>div]:bg-warning' : '[&>div]:bg-success')} />
                        </div>
                      )}
                    </div>
                  </>
                )}

                {/* Storage summary */}
                <Separator />
                <div className="space-y-2">
                  <p className="text-sm font-medium">{t('NVRDetailPage.health.storage')}</p>
                  {storagePct != null ? (
                    <div className="space-y-2">
                      <div className="flex justify-between text-xs">
                        <span>{t('NVRDetailPage.storage.usedValue', { value: fmtStorage(nvr.storage_used_gb ?? 0) })}</span>
                        <span className="text-muted-foreground">{t('NVRDetailPage.storage.freeValue', { value: fmtStorage((nvr.storage_total_gb ?? 0) - (nvr.storage_used_gb ?? 0)) })}</span>
                      </div>
                      <Progress value={storagePct} className={cn('h-2.5', storageBarClass(storagePct))} />
                      <p className="text-[11px] text-muted-foreground text-center">
                        {t('NVRDetailPage.storage.pctOfTotal', { pct: storagePct, total: fmtStorage(nvr.storage_total_gb ?? 0) })}
                      </p>
                      {storageLooksFull(storagePct) && <p className="text-xs text-muted-foreground">{t('NVRDetailPage.storage.fullIsNormal')}</p>}
                    </div>
                  ) : (
                    <p className="text-xs text-muted-foreground">{t('NVRDetailPage.storage.notAvailable')}</p>
                  )}
                </div>

                {/* NVR Time */}
                {sysInfo?.time?.device_time && (
                  <>
                    <Separator />
                    <div className="space-y-1">
                      <InfoRow icon={Clock} label={t('NVRDetailPage.time.nvrClock')} value={fmtDate(sysInfo.time.device_time)} />
                      <ClockOffsetRow offset={sysInfo.time.clock_offset_s} />
                      <InfoRow icon={Timer} label={t('NVRDetailPage.time.timeMode')} value={timeModeLabel(sysInfo.time.time_mode, t)} />
                      {sysInfo.time.ntp_server && <InfoRow icon={Globe} label={t('NVRDetailPage.time.ntpServer')} value={sysInfo.time.ntp_server} mono />}
                    </div>
                  </>
                )}

                {/* Extended device info from ISAPI */}
                {sysInfo?.device && (
                  <>
                    <Separator />
                    <div className="space-y-1">
                      {sysInfo.device.hardwareVersion && <InfoRow icon={Cpu} label={t('NVRDetailPage.deviceInfo.hardwareVer')} value={sysInfo.device.hardwareVersion} />}
                      {sysInfo.device.encoderVersion && <InfoRow icon={MonitorSmartphone} label={t('NVRDetailPage.deviceInfo.encoderVer')} value={sysInfo.device.encoderVersion} />}
                      {sysInfo.device.firmwareDate && <InfoRow icon={Calendar} label={t('NVRDetailPage.deviceInfo.firmwareDate')} value={sysInfo.device.firmwareDate} />}
                    </div>
                  </>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Recording Tracks Summary (a failed read says so, instead of leaving the card out) */}
          {recStatusError && (
            <InlineErrorBanner onRetry={() => void refetchRecStatus()}>
              {t('NVRDetailPage.readFailed.tracks')} {getApiErrorMessage(recStatusLoadError)}
            </InlineErrorBanner>
          )}
          {recTracks.length > 0 && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base flex items-center gap-2">
                  <FileVideo className="h-4 w-4" /> {t('NVRDetailPage.tracks.title', { n: recTracks.length })}
                </CardTitle>
              </CardHeader>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('NVRDetailPage.tracks.trackId')}</TableHead>
                    <TableHead>{t('NVRDetailPage.tracks.channel')}</TableHead>
                    <TableHead>{t('NVRDetailPage.tracks.stream')}</TableHead>
                    <TableHead>{t('NVRDetailPage.tracks.codec')}</TableHead>
                    <TableHead>{t('NVRDetailPage.tracks.resolution')}</TableHead>
                    <TableHead>{t('NVRDetailPage.tracks.mode')}</TableHead>
                    <TableHead title={t('NVRDetailPage.tracks.enabledHint')}>{t('NVRDetailPage.tracks.enabled')}</TableHead>
                    <TableHead>{t('NVRDetailPage.tracks.loop')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(showAllTracks ? recTracks : recTracks.slice(0, 20)).map((tr, i) => (
                    <TableRow key={tr.id ?? i} title={tr.description ?? undefined}>
                      <TableCell className="font-mono text-xs">{tr.id ?? '-'}</TableCell>
                      <TableCell>{trackChannel(tr)}</TableCell>
                      <TableCell className="text-xs">{tr.stream ? t(`NVRDetailPage.tracks.streams.${tr.stream}`, tr.stream) : '-'}</TableCell>
                      <TableCell className="font-mono text-xs">{tr.codec ?? '-'}</TableCell>
                      <TableCell className="font-mono text-xs">{tr.resolution ?? '-'}</TableCell>
                      <TableCell className="text-xs">{tr.recording_mode ? t(`NVRDetailPage.tracks.modes.${tr.recording_mode}`, tr.recording_mode) : '-'}</TableCell>
                      <TableCell>
                        {tr.enabled == null ? <span className="text-xs text-muted-foreground">-</span> : tr.enabled ? (
                          <Badge variant="outline" className="text-[10px] bg-success/10 text-success border-success/20">{t('NVRDetailPage.common.yes')}</Badge>
                        ) : (
                          <Badge variant="outline" className="text-[10px] bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20">{t('NVRDetailPage.common.no')}</Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-xs">{tr.loop_enable == null ? '-' : tr.loop_enable ? t('NVRDetailPage.common.yes') : t('NVRDetailPage.common.no')}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {recTracks.length > 20 && (
                <div className="flex items-center justify-between px-4 py-3 border-t">
                  <p className="text-xs text-muted-foreground">
                    {t('NVRDetailPage.tracks.showingCount', { shown: showAllTracks ? recTracks.length : 20, total: recTracks.length })}
                  </p>
                  <Button variant="ghost" size="sm" onClick={() => setShowAllTracks(v => !v)}>
                    {showAllTracks ? t('NVRDetailPage.tracks.showLess') : t('NVRDetailPage.tracks.showAll')}
                  </Button>
                </div>
              )}
            </Card>
          )}

          {/* An ONVIF recorder lists its recordings: it says nothing of channels, streams or what is switched on. */}
          {onvifRecordings.length > 0 && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base flex items-center gap-2">
                  <FileVideo className="h-4 w-4" /> {t('NVRDetailPage.tracks.recordingsTitle', { n: onvifRecordings.length })}
                </CardTitle>
              </CardHeader>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('NVRDetailPage.tracks.recording')}</TableHead>
                    <TableHead>{t('NVRDetailPage.tracks.name')}</TableHead>
                    <TableHead>{t('NVRDetailPage.tracks.source')}</TableHead>
                    <TableHead>{t('NVRDetailPage.tracks.tracks')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(showAllTracks ? onvifRecordings : onvifRecordings.slice(0, 20)).map((rec, i) => (
                    <TableRow key={rec.recording_token || i}>
                      <TableCell className="font-mono text-xs break-all">{rec.recording_token || '-'}</TableCell>
                      <TableCell>{rec.name || '-'}</TableCell>
                      <TableCell className="font-mono text-xs break-all">{rec.source_id || '-'}</TableCell>
                      <TableCell className="text-xs">
                        {(rec.tracks ?? []).map((tr) => onvifTrackLabel(tr, t)).filter(Boolean).join(', ') || '-'}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {onvifRecordings.length > 20 && (
                <div className="flex items-center justify-between px-4 py-3 border-t">
                  <p className="text-xs text-muted-foreground">
                    {t('NVRDetailPage.tracks.showingCount', { shown: showAllTracks ? onvifRecordings.length : 20, total: onvifRecordings.length })}
                  </p>
                  <Button variant="ghost" size="sm" onClick={() => setShowAllTracks(v => !v)}>
                    {showAllTracks ? t('NVRDetailPage.tracks.showLess') : t('NVRDetailPage.tracks.showAll')}
                  </Button>
                </div>
              )}
            </Card>
          )}

          {/* Stream Encryption Key (Hikvision NVRs) */}
          {nvr.device_type?.toLowerCase().includes('hikvision') || nvr.vendor?.toLowerCase().includes('hikvision') ? (
            <Card>
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-base flex items-center gap-2">
                    <Shield className="h-4 w-4" /> {t('NVRDetailPage.encryption.title')}
                    {encKeyConfigured && (
                      <Badge variant="outline" className="text-[10px] bg-success/10 text-success border-success/20 ml-2">{t('NVRDetailPage.encryption.configured')}</Badge>
                    )}
                  </CardTitle>
                </div>
                <CardDescription>
                  {t('NVRDetailPage.encryption.description')}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <form onSubmit={e => e.preventDefault()}>
                  <div className="flex gap-2">
                    <div className="relative flex-1">
                      <Input aria-label={t('NVRDetailPage.encryption.title')}
                        type={showEncKey ? 'text' : 'password'}
                        value={encryptionKey}
                        onChange={e => setEncryptionKey(e.target.value)}
                        placeholder={t('NVRDetailPage.encryption.placeholder')}
                        className="pr-10 font-mono text-sm"
                        maxLength={64}
                        autoComplete="new-password"
                      />
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        aria-label={showEncKey ? t('NVRDetailPage.aria.hideKey') : t('NVRDetailPage.aria.showKey')}
                        className="absolute right-1 top-1/2 -translate-y-1/2 h-7 w-7 p-0"
                        onClick={() => setShowEncKey(!showEncKey)}
                      >
                        {showEncKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                      </Button>
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      disabled={!mayWrite || !encKeyChanged || encKeyMut.isPending}
                      onClick={() => encKeyMut.mutate(encryptionKey)}
                    >
                      {encKeyMut.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : t('NVRDetailPage.encryption.saveKey')}
                    </Button>
                    {encKeyConfigured && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={!mayWrite || encKeyMut.isPending}
                        onClick={async () => {
                          const ok = await confirm({
                            title: t('NVRDetailPage.encryption.removeConfirm.title'),
                            description: t('NVRDetailPage.encryption.removeConfirm.description'),
                            confirmLabel: t('NVRDetailPage.encryption.removeConfirm.action'),
                            destructive: true,
                          });
                          if (!ok) return;
                          setEncryptionKey('');
                          encKeyMut.mutate('');
                        }}
                      >
                        {encKeyMut.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}{t('NVRDetailPage.encryption.remove')}
                      </Button>
                    )}
                  </div>
                </form>
                {encKeyMut.isError && !encKeyMut.isPending && (
                  <p className="text-xs text-destructive">{t('NVRDetailPage.encryption.saveError')}</p>
                )}
              </CardContent>
            </Card>
          ) : null}
        </TabsContent>
        <TabsContent value="channels" className="space-y-4 mt-4">
          {/* Live status failed: the cards show the last synced status, and say so. */}
          {!channelsLoading && !channelsError && channels.length > 0 && isNotSupportedError(chStatusLoadError) && (
            <p role="status" className="text-sm text-muted-foreground">{t('NVRDetailPage.channels.lastSynced')}</p>
          )}
          {!channelsLoading && !channelsError && chStatusError && !isNotSupportedError(chStatusLoadError) && (
            <InlineErrorBanner onRetry={() => void refetchChStatus()}>
              {t('NVRDetailPage.readFailed.channelStatus')} {getApiErrorMessage(chStatusLoadError)}
            </InlineErrorBanner>
          )}
          {channelsLoading ? (
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-3">
              {Array.from({ length: 8 }).map((_, i) => (
                <Card key={i}>
                  <Skeleton className="aspect-video rounded-none" />
                  <CardContent noOffset className="p-2.5 space-y-2">
                    <Skeleton className="h-4 w-3/4" />
                    <Skeleton className="h-3 w-1/2" />
                  </CardContent>
                </Card>
              ))}
            </div>
          ) : channelsError ? (
            <Card>
              <ErrorState error={channelsFailure} message={t('NVRDetailPage.channels.loadError')} onRetry={() => refetchChannels()} />
            </Card>
          ) : enrichedChannels.length === 0 ? (
            <Card>
              <EmptyState
                variant="card"
                icon={Camera}
                title={t('NVRDetailPage.channels.emptyTitle')}
                description={t('NVRDetailPage.channels.empty')}
                action={channelsFetched ? {
                  label: t('NVRDetailPage.channels.syncNow'),
                  icon: RefreshCw,
                  onClick: () => syncMut.mutate(),
                } : undefined}
              />
            </Card>
          ) : (
            <>
              {/* Toolbar: bulk-selection bar + CSV export */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-h-[2rem] flex items-center">
                  {selectedChannelIds.size > 0 ? (
                    <div className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-1.5">
                      <span className="text-sm font-medium">
                        {t('NVRDetailPage.channels.selectedCount', { n: selectedChannelIds.size })}
                      </span>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-7"
                        onClick={() => exportChannelsCsv(enrichedChannels.filter(c => selectedChannelIds.has(c.id)))}
                      >
                        <Download className="h-3.5 w-3.5 mr-1.5" /> {t('NVRDetailPage.channels.exportSelected')}
                      </Button>
                      <Button variant="ghost" size="sm" className="h-7" onClick={() => setSelectedChannelIds(new Set())}>
                        <X className="h-3.5 w-3.5 mr-1.5" /> {t('NVRDetailPage.channels.clearSelection')}
                      </Button>
                    </div>
                  ) : (
                    <span className="text-xs text-muted-foreground">{t('NVRDetailPage.channels.selectHint')}</span>
                  )}
                </div>
                <Button variant="outline" size="sm" onClick={() => exportChannelsCsv(enrichedChannels)}>
                  <Download className="h-4 w-4 mr-2" /> {t('NVRDetailPage.channels.exportCsv')}
                </Button>
              </div>

              {/* Thumbnail Grid */}
              <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-3">
                {enrichedChannels.map(ch => (
                  <Card key={ch.id} className="cursor-pointer hover:border-primary/40 transition-colors overflow-hidden focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    aria-label={t('NVRDetailPage.aria.openChannel', { name: ch.name })}
                    {...opensPage(`/cameras/${ch.id}`, navigate)}>
                    <ChannelThumb cameraId={ch.id} name={ch.name} status={ch.status} />
                    <CardContent noOffset className="p-2.5">
                      <div className="flex items-center justify-between gap-2 mb-1 min-w-0">
                        <span className="text-sm font-medium truncate min-w-0" title={ch.name}>{ch.name}</span>
                        <span className="shrink-0"><StatusBadge status={ch.status} /></span>
                      </div>
                      {/* Wraps rather than clips: the card hides overflow. */}
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0 text-[11px] text-muted-foreground" data-testid="nvr-channel-meta">
                        {ch.channel_id != null && <span className="whitespace-nowrap">{t('NVRDetailPage.channels.chShort', { n: ch.channel_id })}</span>}
                        {ch.ip_address && <span className="font-mono truncate max-w-full" title={ch.ip_address}>{ch.ip_address}</span>}
                        {ch.has_ptz && <Badge variant="secondary" className="text-[9px] px-1 py-0">PTZ</Badge>}
                        {ch.has_audio && <Badge variant="secondary" className="text-[9px] px-1 py-0">{t('NVRDetailPage.channels.audio')}</Badge>}
                        {ch.is_recording && (
                          <Badge variant="outline" className="text-[9px] px-1 py-0 bg-destructive/10 text-destructive border-destructive/20 gap-0.5">
                            <span className="h-1.5 w-1.5 rounded-full bg-destructive animate-pulse" /> {t('NVRDetailPage.channels.rec')}
                          </Badge>
                        )}
                      </div>
                    </CardContent>
                  </Card>
                ))}
              </div>

              {/* Detailed Table */}
              <Card>
                <CardHeader className="pb-2 flex-row items-center justify-between space-y-0">
                  <CardTitle className="text-base">{t('NVRDetailPage.channels.detailsTitle')}</CardTitle>
                  <Button variant="outline" size="sm" onClick={() => exportChannelsCsv(enrichedChannels)}>
                    <Download className="h-4 w-4 mr-2" /> {t('NVRDetailPage.channels.exportCsv')}
                  </Button>
                </CardHeader>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-10">
                        <Checkbox
                          className="align-middle"
                          aria-label={t('NVRDetailPage.channels.selectAllAria')}
                          checked={enrichedChannels.length > 0 && selectedChannelIds.size === enrichedChannels.length
                            ? true
                            : selectedChannelIds.size > 0 ? 'indeterminate' : false}
                          onClick={e => e.stopPropagation()}
                          onCheckedChange={v => setSelectedChannelIds(v === true ? new Set(enrichedChannels.map(c => c.id)) : new Set())}
                        />
                      </TableHead>
                      <TableHead className="w-16">{t('NVRDetailPage.channels.chHeader')}</TableHead>
                      <TableHead>{t('NVRDetailPage.channels.name')}</TableHead>
                      <TableHead>{t('NVRDetailPage.channels.status')}</TableHead>
                      <TableHead>{t('NVRDetailPage.channels.ipAddress')}</TableHead>
                      <TableHead>{t('NVRDetailPage.channels.model')}</TableHead>
                      <TableHead>{t('NVRDetailPage.channels.capabilities')}</TableHead>
                      <TableHead>{t('NVRDetailPage.channels.recording')}</TableHead>
                      <TableHead className="w-10 text-right">{t('NVRDetailPage.channels.actions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {enrichedChannels.map(ch => (
                      <TableRow key={ch.id} className="cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset"
                        {...opensPage(`/cameras/${ch.id}`, navigate, { role: null })}>
                        <TableCell onClick={e => e.stopPropagation()}>
                          <Checkbox
                            aria-label={t('NVRDetailPage.channels.selectRowAria', { name: ch.name })}
                            checked={selectedChannelIds.has(ch.id)}
                            onCheckedChange={() => toggleChannelSelection(ch.id)}
                          />
                        </TableCell>
                        <TableCell className="font-mono text-sm">{ch.channel_id ?? '-'}</TableCell>
                        <TableCell className="font-medium">{ch.name}</TableCell>
                        <TableCell><StatusBadge status={ch.status} /></TableCell>
                        <TableCell className="font-mono text-xs">{ch.ip_address}</TableCell>
                        <TableCell className="text-xs text-muted-foreground">{ch.model || ch.camera_type || '-'}</TableCell>
                        <TableCell>
                          <div className="flex gap-1">
                            {ch.has_ptz && <Badge variant="secondary" className="text-[10px] px-1 py-0">PTZ</Badge>}
                            {ch.has_audio && <Badge variant="secondary" className="text-[10px] px-1 py-0">{t('NVRDetailPage.channels.audio')}</Badge>}
                            {!ch.has_ptz && !ch.has_audio && <span className="text-xs text-muted-foreground">-</span>}
                          </div>
                        </TableCell>
                        <TableCell>
                          {ch.is_recording ? (
                            <Badge variant="outline" className="text-[10px] bg-destructive/10 text-destructive border-destructive/20 gap-1">
                              <span className="h-1.5 w-1.5 rounded-full bg-destructive animate-pulse" /> {t('NVRDetailPage.channels.rec')}
                            </Badge>
                          ) : <span className="text-xs text-muted-foreground">{t('NVRDetailPage.stats.recordingNotTracked')}</span>}
                        </TableCell>
                        <TableCell className="text-right" onClick={e => e.stopPropagation()}>
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7"
                                aria-label={t('NVRDetailPage.channels.rowActionsAria', { name: ch.name })} title={t('NVRDetailPage.channels.rowActionsAria', { name: ch.name })}
                                onClick={e => e.stopPropagation()}
                              >
                                <MoreHorizontal className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem onClick={() => navigate(`/cameras/${ch.id}/stream`)}>
                                <Video className="h-4 w-4 mr-2" /> {t('NVRDetailPage.channels.actionViewLive')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => openPlaybackForChannel(ch.id)}>
                                <Play className="h-4 w-4 mr-2" /> {t('NVRDetailPage.channels.actionOpenPlayback')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => copySnapshotUrl(ch.id)}>
                                <Link2 className="h-4 w-4 mr-2" /> {t('NVRDetailPage.channels.actionCopySnapshot')}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem onClick={() => navigate(`/cameras/${ch.id}`)}>
                                <ExternalLink className="h-4 w-4 mr-2" /> {t('NVRDetailPage.channels.actionOpenDetail')}
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Card>
            </>
          )}
        </TabsContent>

        {/* ════════════ STORAGE TAB ════════════ */}
        <TabsContent value="storage" className="space-y-4 mt-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold">{t('NVRDetailPage.storage.realtimeTitle')}</h2>
              {storage && (
                <p className="text-xs text-muted-foreground mt-0.5">
                  {t('NVRDetailPage.storage.disksDetected', { count: storage.disk_count || storage.disks?.length || 0 })}
                  {diskSummary.bad > 0 && (
                    <span className="text-destructive font-medium ml-2">
                      {t('NVRDetailPage.storage.disksNeedAttention', { count: diskSummary.bad })}
                    </span>
                  )}
                </p>
              )}
            </div>
            {!storageNotOffered && (
              <Button variant="outline" size="sm" onClick={() => refetchStorage()} disabled={storageFetching}>
                <RefreshCw className={cn('h-4 w-4 mr-2', storageFetching && 'animate-spin')} /> {t('NVRDetailPage.storage.refresh')}
              </Button>
            )}
          </div>

          {/* Live storage fetch failed, explain why the cached numbers below may be stale */}
          {isOnline && storageError && !storageNotOffered && (
            <InlineErrorBanner onRetry={() => refetchStorage()}>
              {t('NVRDetailPage.storage.liveError')}
            </InlineErrorBanner>
          )}

          {/* Overall utilisation + health summary cards */}
          {storage ? (
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              {/* Total capacity */}
              <Card>
                <CardContent noOffset className="p-4">
                  <div className="flex items-center gap-2 text-muted-foreground mb-1">
                    <Database className="h-4 w-4" />
                    <span className="text-xs font-medium uppercase tracking-wide">{t('NVRDetailPage.storage.totalCapacity')}</span>
                  </div>
                  <p className="text-2xl font-bold">{fmtStorage(storage.total_gb)}</p>
                </CardContent>
              </Card>
              {/* Used */}
              <Card>
                <CardContent noOffset className="p-4">
                  <div className="flex items-center gap-2 text-muted-foreground mb-1">
                    <HardDrive className="h-4 w-4" />
                    <span className="text-xs font-medium uppercase tracking-wide">{t('NVRDetailPage.storage.used')}</span>
                  </div>
                  <p className="text-2xl font-bold">{fmtStorage(storage.used_gb)}</p>
                  <p className="text-xs text-muted-foreground">{t('NVRDetailPage.storage.pctUtilised', { pct: storage.percent_used })}</p>
                </CardContent>
              </Card>
              {/* Free */}
              <Card>
                <CardContent noOffset className="p-4">
                  <div className="flex items-center gap-2 text-muted-foreground mb-1">
                    <Database className="h-4 w-4" />
                    <span className="text-xs font-medium uppercase tracking-wide">{t('NVRDetailPage.storage.free')}</span>
                  </div>
                  <p className="text-2xl font-bold">{fmtStorage(storage.free_gb)}</p>
                  <p className="text-xs text-muted-foreground">{t('NVRDetailPage.storage.pctAvailable', { pct: formatDecimal((100 - storage.percent_used), 1) })}</p>
                </CardContent>
              </Card>
              {/* Health */}
              <Card>
                <CardContent noOffset className="p-4">
                  <div className="flex items-center gap-2 text-muted-foreground mb-1">
                    <Shield className="h-4 w-4" />
                    <span className="text-xs font-medium uppercase tracking-wide">{t('NVRDetailPage.storage.diskHealth')}</span>
                  </div>
                  {diskSummary.state === 'unknown' ? (
                    <>
                      <p className="text-2xl font-bold text-muted-foreground">{t('NVRDetailPage.storage.notKnown')}</p>
                      <p className="text-xs text-muted-foreground">
                        {diskSummary.unknown ? t('NVRDetailPage.storage.noStatusFor', { count: diskSummary.unknown }) : t('NVRDetailPage.storage.noDisks')}
                      </p>
                    </>
                  ) : diskSummary.state === 'bad' ? (
                    <>
                      <p className="text-2xl font-bold text-destructive">{t('NVRDetailPage.storage.issues', { count: diskSummary.bad })}</p>
                      <p className="text-xs text-destructive">{t('NVRDetailPage.storage.attentionRequired')}</p>
                    </>
                  ) : (
                    <>
                      <p className="text-2xl font-bold text-success">{t('NVRDetailPage.storage.allGood')}</p>
                      <p className="text-xs text-muted-foreground">{t('NVRDetailPage.storage.disksHealthy', { count: diskSummary.ok })}</p>
                    </>
                  )}
                </CardContent>
              </Card>
            </div>
          ) : null}

          {/* Overall progress bar */}
          <Card>
            <CardContent noOffset className="p-6">
              {storage ? (
                <div className="space-y-4">
                  <div className="flex justify-between text-sm">
                    <span className="font-medium">{t('NVRDetailPage.storage.usedValue', { value: fmtStorage(storage.used_gb) })}</span>
                    <span className="text-muted-foreground">{t('NVRDetailPage.storage.freeOfTotal', { free: fmtStorage(storage.free_gb), total: fmtStorage(storage.total_gb) })}</span>
                  </div>
                  <Progress value={storage.percent_used} className={cn('h-4', storageBarClass(storage.percent_used))} />
                  <p className="text-sm text-muted-foreground text-center">
                    {t('NVRDetailPage.storage.utilisationRemaining', { pct: storage.percent_used, remaining: fmtStorage(storage.free_gb) })}
                  </p>
                  {storageLooksFull(storage.percent_used) && <p className="text-xs text-muted-foreground text-center">{t('NVRDetailPage.storage.fullIsNormal')}</p>}
                </div>
              ) : storagePct != null ? (
                <div className="space-y-3">
                  <div className="flex justify-between text-sm">
                    <span>{t('NVRDetailPage.storage.usedCached', { value: fmtStorage(nvr.storage_used_gb ?? 0) })}</span>
                    <span className="text-muted-foreground">{t('NVRDetailPage.storage.totalValue', { value: fmtStorage(nvr.storage_total_gb ?? 0) })}</span>
                  </div>
                  <Progress value={storagePct} className="h-4" />
                  <p className="text-xs text-muted-foreground text-center">{t('NVRDetailPage.storage.cachedNote')}</p>
                </div>
              ) : isOnline && storageLoading ? (
                <div role="status" className="flex items-center justify-center gap-2 py-6 text-sm text-muted-foreground">
                  <Loader2 className="h-4 w-4 animate-spin" /> {t('NVRDetailPage.storage.reading')}
                </div>
              ) : (
                <div className="text-center py-6">
                  <Database className="h-10 w-10 text-muted-foreground/30 mx-auto mb-3" />
                  <p className="text-sm text-muted-foreground">{t(storageNotOffered ? 'NVRDetailPage.storage.notOffered' : 'NVRDetailPage.storage.unavailableOffline')}</p>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Storage Forecast (estimate) */}
          {storage && storage.total_gb > 0 && (
            <Card>
              <CardContent noOffset className="p-6">
                <div className="flex items-center gap-2 mb-1">
                  <Activity className="h-4 w-4 text-muted-foreground" />
                  <h3 className="text-sm font-semibold">{t('NVRDetailPage.forecast.title')}</h3>
                  <Badge variant="outline" className="text-[10px] bg-muted/50 text-muted-foreground border-muted ml-1">
                    {t('NVRDetailPage.forecast.estimateBadge')}
                  </Badge>
                </div>
                {!storageLooksFull(storage.percent_used) && <p className="text-[11px] text-muted-foreground mb-3">{t('NVRDetailPage.forecast.estimateDisclaimer')}</p>}
                {storageLooksFull(storage.percent_used) ? (
                  // A full NVR is usually overwriting: a days-left estimate from one snapshot reads "~0 days, critically
                  // low" there, which says the opposite of what is happening.
                  <p className="text-xs text-muted-foreground">{t('NVRDetailPage.forecast.fullNoEstimate')}</p>
                ) : (() => {
                  const freeGb = storage.free_gb;
                  const usedGb = storage.used_gb;
                  const totalGb = storage.total_gb;
                  // Use utilization-based estimate: if storage is X% full, estimate
                  // daily rate from used percentage vs total capacity.
                  // Falls back to capacity/30 when usage is very low (<5%).
                  const usePct = totalGb > 0 ? usedGb / totalGb : 0;
                  const dailyRateGb = usePct > 0.05
                    ? usedGb / Math.max(1, Math.round(usePct * 30))
                    : totalGb > 0 ? totalGb / 30 : 0;
                  const daysRemaining = dailyRateGb > 0 ? Math.floor(freeGb / dailyRateGb) : Infinity;
                  // This figure is a single-snapshot extrapolation, not a measured
                  // trend, so one noisy reading must NOT trip a hard red CRITICAL on
                  // its own. Only escalate to critical styling when the volume is
                  // ALSO genuinely near-full (corroborating signal), otherwise a low
                  // estimate is shown as a soft amber "watch" note.
                  const lowEstimate = daysRemaining < 7;
                  const nearFull = storage.percent_used >= 90;
                  const isCritical = lowEstimate && nearFull;
                  const isWatch = (lowEstimate && !nearFull) || (daysRemaining >= 7 && daysRemaining <= 30);

                  return (
                    <div className="space-y-3">
                      <div className="grid grid-cols-2 gap-4">
                        <div>
                          <p className="text-xs text-muted-foreground">{t('NVRDetailPage.forecast.dailyRateLabel')}</p>
                          <p className="text-lg font-bold">{t('NVRDetailPage.forecast.dailyRateValue', { value: formatDecimal(dailyRateGb, 1) })}</p>
                        </div>
                        <div>
                          <p className="text-xs text-muted-foreground">{t('NVRDetailPage.forecast.daysRemainingLabel')}</p>
                          <p className={cn(
                            'text-lg font-bold',
                            isCritical && 'text-destructive',
                            !isCritical && isWatch && 'text-warning',
                            !isCritical && !isWatch && 'text-success',
                          )}>
                            {daysRemaining === Infinity ? '-' : t('NVRDetailPage.forecast.daysRemainingValueEstimate', { count: daysRemaining, n: daysRemaining })}
                          </p>
                        </div>
                      </div>
                      {isCritical && (
                        <div className="flex items-start gap-2 rounded-md bg-destructive/10 border border-destructive/20 px-3 py-2">
                          <AlertTriangle className="h-4 w-4 text-destructive mt-0.5 flex-shrink-0" />
                          <div className="text-xs">
                            <p className="font-medium text-destructive">{t('NVRDetailPage.forecast.criticalTitle')}</p>
                            <p className="text-muted-foreground">{t('NVRDetailPage.forecast.criticalBody', { pct: storage.percent_used })}</p>
                          </div>
                        </div>
                      )}
                      {!isCritical && isWatch && (
                        <div className="flex items-start gap-2 rounded-md bg-warning/10 border border-warning/20 px-3 py-2">
                          <AlertTriangle className="h-4 w-4 text-warning mt-0.5 flex-shrink-0" />
                          <p className="text-xs text-warning">{t('NVRDetailPage.forecast.watchBody')}</p>
                        </div>
                      )}
                    </div>
                  );
                })()}
              </CardContent>
            </Card>
          )}

          {/* Per-disk detail cards */}
          {storage && storage.disks?.length > 0 && (
            <div className="space-y-4">
              <h3 className="text-sm font-semibold flex items-center gap-2">
                <HardDrive className="h-4 w-4" /> {t('NVRDetailPage.disks.title', { n: storage.disks.length })}
              </h3>

              {storage.disks.map((disk, i) => {
                const totalMB = disk.capacity_mb ?? 0;
                const freeMB = disk.free_mb ?? 0;
                const usedMB = totalMB - freeMB;
                const pct = totalMB > 0 ? Math.round((usedMB / totalMB) * 100) : null;
                const smartBadge = smartStatusBadge(disk.smart_status);
                // Never a number the recorder did not give: another disk can have it.
                const diskNumber = disk.id ? t('NVRDetailPage.disks.diskN', { n: disk.id }) : t('NVRDetailPage.disks.noNumber');
                const hasExtended = disk.model || disk.serial_number || disk.firmware;
                const hasSmart = disk.smart_status || disk.temperature_c != null || disk.power_on_hours != null;

                return (
                  // Its place in the list: a disk can come without a number, or two with the same one.
                  <Card key={i} className="overflow-hidden">
                    {/* Disk header */}
                    <CardHeader className="pb-3">
                      <div className="flex items-start justify-between">
                        <div className="flex items-center gap-3">
                          <div className={cn('p-2 rounded-lg', DISK_BADGE[diskState(disk.status)])}>
                            <HardDrive className="h-5 w-5" />
                          </div>
                          <div>
                            <CardTitle className="text-base">
                              {disk.name || diskNumber}
                              {distinctLabel(disk.name, disk.model) && <span className="text-sm font-normal text-muted-foreground ml-2">({disk.model})</span>}
                            </CardTitle>
                            <CardDescription className="text-xs mt-0.5">
                              {[
                                disk.hdd_type && t('NVRDetailPage.disks.typePrefix', { value: disk.hdd_type }),
                                disk.property && t('NVRDetailPage.disks.propertyPrefix', { value: disk.property }),
                                disk.serial_number && t('NVRDetailPage.disks.snPrefix', { value: disk.serial_number }),
                              ].filter(Boolean).join(' · ') || (disk.id ? t('NVRDetailPage.disks.hddN', { n: disk.id }) : null)}
                            </CardDescription>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          {/* HDD status badge */}
                          <Badge variant="outline" className={cn('text-[10px]', DISK_BADGE[diskState(disk.status)])}>
                            {!disk.status || disk.status.toLowerCase() === 'unknown' ? t('NVRDetailPage.disks.statusUnknown') : disk.status}
                          </Badge>
                          {/* SMART badge */}
                          {hasSmart && (
                            <Badge variant={smartBadge.variant} className={cn('text-[10px] gap-1', smartBadge.className)}>
                              {smartBadge.kind === 'healthy'
                                ? <CheckCircle2 className="h-3 w-3" />
                                : smartBadge.kind === 'critical'
                                  ? <XCircle className="h-3 w-3" />
                                  : <AlertTriangle className="h-3 w-3" />}
                              {t('NVRDetailPage.disks.smartLabel', { status: t(`NVRDetailPage.smart.${smartBadge.kind}`) })}
                            </Badge>
                          )}
                        </div>
                      </div>
                    </CardHeader>

                    <CardContent className="pb-4 space-y-4">
                      {/* Capacity bar */}
                      {pct != null && (
                        <div className="space-y-2">
                          <div className="flex justify-between text-sm">
                            <span>{t('NVRDetailPage.storage.usedValue', { value: fmtStorageMB(usedMB) })}</span>
                            <span className="text-muted-foreground">{t('NVRDetailPage.storage.freeOfTotal', { free: fmtStorageMB(freeMB), total: fmtStorageMB(totalMB) })}</span>
                          </div>
                          <Progress value={pct} className={cn('h-3',
                            pct > 90 ? '[&>div]:bg-destructive' : pct > 75 ? '[&>div]:bg-warning' : '[&>div]:bg-success')} />
                          <p className="text-xs text-muted-foreground text-center">{t('NVRDetailPage.storage.pctUtilised', { pct })}</p>
                        </div>
                      )}

                      {/* Info grid · Extended + SMART metrics */}
                      {(hasExtended || hasSmart) && (
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 pt-2">
                          {/* Temperature */}
                          {disk.temperature_c != null && (
                            <div className="flex items-center gap-2 rounded-md border p-2.5">
                              <Thermometer className={cn('h-4 w-4', tempColor(disk.temperature_c))} />
                              <div>
                                <p className="text-[10px] uppercase tracking-wide text-muted-foreground">{t('NVRDetailPage.disks.temperature')}</p>
                                <p className={cn('text-sm font-semibold', tempColor(disk.temperature_c))}>
                                  {formatMeasure(disk.temperature_c, '°C')}
                                </p>
                              </div>
                            </div>
                          )}

                          {/* Power-on hours */}
                          {disk.power_on_hours != null && (
                            <div className="flex items-center gap-2 rounded-md border p-2.5">
                              <Clock className="h-4 w-4 text-muted-foreground" />
                              <div>
                                <p className="text-[10px] uppercase tracking-wide text-muted-foreground">{t('NVRDetailPage.disks.powerOnTime')}</p>
                                <p className="text-sm font-semibold">{fmtPowerOnHours(disk.power_on_hours)}</p>
                              </div>
                            </div>
                          )}

                          {/* Model */}
                          {disk.model && (
                            <div className="flex items-center gap-2 rounded-md border p-2.5">
                              <HardDrive className="h-4 w-4 text-muted-foreground" />
                              <div>
                                <p className="text-[10px] uppercase tracking-wide text-muted-foreground">{t('NVRDetailPage.disks.model')}</p>
                                <p className="text-sm font-medium truncate max-w-[160px]" title={disk.model}>{disk.model}</p>
                              </div>
                            </div>
                          )}

                          {/* Serial */}
                          {disk.serial_number && (
                            <div className="flex items-center gap-2 rounded-md border p-2.5">
                              <Hash className="h-4 w-4 text-muted-foreground" />
                              <div>
                                <p className="text-[10px] uppercase tracking-wide text-muted-foreground">{t('NVRDetailPage.disks.serialNumber')}</p>
                                <p className="text-sm font-mono truncate max-w-[160px]" title={disk.serial_number}>{disk.serial_number}</p>
                              </div>
                            </div>
                          )}

                          {/* Firmware */}
                          {disk.firmware && (
                            <div className="flex items-center gap-2 rounded-md border p-2.5">
                              <Zap className="h-4 w-4 text-muted-foreground" />
                              <div>
                                <p className="text-[10px] uppercase tracking-wide text-muted-foreground">{t('NVRDetailPage.disks.firmware')}</p>
                                <p className="text-sm font-mono">{disk.firmware}</p>
                              </div>
                            </div>
                          )}

                          {/* HDD Type */}
                          {disk.hdd_type && (
                            <div className="flex items-center gap-2 rounded-md border p-2.5">
                              <Layers className="h-4 w-4 text-muted-foreground" />
                              <div>
                                <p className="text-[10px] uppercase tracking-wide text-muted-foreground">{t('NVRDetailPage.disks.diskType')}</p>
                                <p className="text-sm font-medium">{disk.hdd_type}</p>
                              </div>
                            </div>
                          )}

                          {/* Property (R/W, Redundant, etc.) */}
                          {disk.property && (
                            <div className="flex items-center gap-2 rounded-md border p-2.5">
                              <Settings className="h-4 w-4 text-muted-foreground" />
                              <div>
                                <p className="text-[10px] uppercase tracking-wide text-muted-foreground">{t('NVRDetailPage.disks.property')}</p>
                                <p className="text-sm font-medium">{disk.property}</p>
                              </div>
                            </div>
                          )}

                          {/* SMART self-test progress */}
                          {disk.smart_self_test_percent != null && disk.smart_self_test_percent > 0 && disk.smart_self_test_percent < 100 && (
                            <div className="flex items-center gap-2 rounded-md border p-2.5">
                              <Activity className="h-4 w-4 text-info" />
                              <div>
                                <p className="text-[10px] uppercase tracking-wide text-muted-foreground">{t('NVRDetailPage.disks.smartTest')}</p>
                                <p className="text-sm font-semibold text-info">{t('NVRDetailPage.disks.smartTestProgress', { pct: disk.smart_self_test_percent })}</p>
                              </div>
                            </div>
                          )}
                        </div>
                      )}

                      {/* S.M.A.R.T. Attributes table */}
                      {disk.smart_attributes && disk.smart_attributes.length > 0 && (
                        <div className="pt-2">
                          <div className="flex items-center justify-between mb-2">
                            <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wide">
                              {t('NVRDetailPage.smartTable.title', { n: disk.smart_attributes.length })}
                            </p>
                            <Button variant="outline" size="sm" className="h-7 text-xs" onClick={() => exportSmartCsv(disk, i)}>
                              <Download className="h-3.5 w-3.5 mr-1.5" /> {t('NVRDetailPage.smartTable.exportCsv')}
                            </Button>
                          </div>
                          <div className="rounded-md border overflow-hidden">
                            <Table>
                              <TableHeader>
                                <TableRow className="bg-muted/50">
                                  <TableHead className="text-[10px] py-1.5">{t('NVRDetailPage.smartTable.id')}</TableHead>
                                  <TableHead className="text-[10px] py-1.5">{t('NVRDetailPage.smartTable.attribute')}</TableHead>
                                  <TableHead className="text-[10px] py-1.5 text-right">{t('NVRDetailPage.smartTable.current')}</TableHead>
                                  <TableHead className="text-[10px] py-1.5 text-right">{t('NVRDetailPage.smartTable.worst')}</TableHead>
                                  <TableHead className="text-[10px] py-1.5 text-right">{t('NVRDetailPage.smartTable.threshold')}</TableHead>
                                  <TableHead className="text-[10px] py-1.5 text-right">{t('NVRDetailPage.smartTable.raw')}</TableHead>
                                  <TableHead className="text-[10px] py-1.5">{t('NVRDetailPage.smartTable.status')}</TableHead>
                                </TableRow>
                              </TableHeader>
                              <TableBody>
                                {disk.smart_attributes.map((attr, ai) => {
                                  const failing = attr.threshold > 0 && attr.current > 0 && attr.current <= attr.threshold;
                                  return (
                                    <TableRow key={attr.id || ai} className={cn(failing && 'bg-destructive/5')}>
                                      <TableCell className="font-mono text-[10px] py-1">{attr.id || '-'}</TableCell>
                                      <TableCell className="text-[11px] py-1 font-medium">{attr.name || '-'}</TableCell>
                                      <TableCell className={cn('font-mono text-[10px] py-1 text-right', failing && 'text-destructive font-bold')}>
                                        {attr.current || '-'}
                                      </TableCell>
                                      <TableCell className="font-mono text-[10px] py-1 text-right">{attr.worst || '-'}</TableCell>
                                      <TableCell className="font-mono text-[10px] py-1 text-right">{attr.threshold || '-'}</TableCell>
                                      <TableCell className="font-mono text-[10px] py-1 text-right">{attr.raw_value || '-'}</TableCell>
                                      <TableCell className="py-1">
                                        {attr.status ? (
                                          // Color strictly by the computed failing flag (current <= threshold).
                                          // 'pre-fail' / 'old-age' are SMART attribute TYPES, not failures, so
                                          // they render neutral unless the value actually breaches threshold.
                                          <Badge variant="outline" className={cn('text-[9px] px-1 py-0',
                                            failing
                                              ? 'bg-destructive/10 text-destructive border-destructive/20'
                                              : 'bg-muted text-muted-foreground border-muted'
                                          )}>{statusText(t, attr.status)}</Badge>
                                        ) : '-'}
                                      </TableCell>
                                    </TableRow>
                                  );
                                })}
                              </TableBody>
                            </Table>
                          </div>
                        </div>
                      )}
                    </CardContent>
                  </Card>
                );
              })}
            </div>
          )}
        </TabsContent>

        {/* ════════════ NETWORK TAB ════════════ */}
        <TabsContent value="network" className="space-y-4 mt-4">
          {!isOnline ? (
            <Card>
              <CardContent noOffset className="p-8 text-center">
                <Network className="h-10 w-10 text-muted-foreground/30 mx-auto mb-3" />
                <p className="text-sm text-muted-foreground">{t('NVRDetailPage.network.offline')}</p>
              </CardContent>
            </Card>
          ) : networkLoading ? (
            <Card>
              <CardContent noOffset className="p-8 text-center">
                <Loader2 className="h-8 w-8 animate-spin text-muted-foreground mx-auto mb-3" />
                <p className="text-sm text-muted-foreground">{t('NVRDetailPage.network.loading')}</p>
              </CardContent>
            </Card>
          ) : networkError ? (
            <Card>
              <ErrorState error={networkFailure} message={t('NVRDetailPage.network.loadError')} onRetry={() => refetchNetwork()} />
            </Card>
          ) : !netData ? (
            <Card>
              <CardContent noOffset className="p-8 text-center">
                <Network className="h-10 w-10 text-muted-foreground/30 mx-auto mb-3" />
                <p className="text-sm text-muted-foreground">{t('NVRDetailPage.network.empty')}</p>
              </CardContent>
            </Card>
          ) : (
            <>
              {/* Time / NTP */}
              {netData.time && (
                <Card>
                  <CardHeader className="pb-2">
                    <CardTitle className="text-base flex items-center gap-2"><Clock className="h-4 w-4" /> {t('NVRDetailPage.network.timeNtpTitle')}</CardTitle>
                  </CardHeader>
                  <CardContent className="divide-y">
                    <InfoRow icon={Clock} label={t('NVRDetailPage.network.deviceTime')} value={fmtDate(netData.time.device_time)} />
                    <ClockOffsetRow offset={netData.time.clock_offset_s} />
                    <InfoRow icon={Timer} label={t('NVRDetailPage.network.timeMode')} value={timeModeLabel(netData.time.time_mode, t)} />
                    <InfoRow icon={Globe} label={t('NVRDetailPage.network.timeZone')} value={netData.time.time_zone} />
                    {netData.time.ntp_server && <InfoRow icon={Globe} label={t('NVRDetailPage.network.ntpServer')} value={netData.time.ntp_server} mono />}
                    {netData.time.ntp_port && <InfoRow icon={Hash} label={t('NVRDetailPage.network.ntpPort')} value={netData.time.ntp_port} />}
                  </CardContent>
                </Card>
              )}

              {/* Network Interfaces */}
              {netData.interfaces?.length > 0 && (
                <Card>
                  <CardHeader className="pb-2">
                    <CardTitle className="text-base flex items-center gap-2">
                      <Network className="h-4 w-4" /> {t('NVRDetailPage.network.interfacesTitle', { n: netData.interfaces.length })}
                    </CardTitle>
                  </CardHeader>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('NVRDetailPage.network.interface')}</TableHead>
                        <TableHead>{t('NVRDetailPage.network.ipAddress')}</TableHead>
                        <TableHead>{t('NVRDetailPage.network.subnet')}</TableHead>
                        <TableHead>{t('NVRDetailPage.network.gateway')}</TableHead>
                        <TableHead>DNS</TableHead>
                        <TableHead>MAC</TableHead>
                        <TableHead>MTU</TableHead>
                        <TableHead>{t('NVRDetailPage.network.speed')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {netData.interfaces.map((iface: NetworkInterface, idx: number) => (
                        <TableRow key={iface.id ?? idx}>
                          <TableCell className="font-medium">eth{iface.id ?? idx}</TableCell>
                          <TableCell className="font-mono text-xs">{iface.ip_address || '-'}</TableCell>
                          <TableCell className="font-mono text-xs">{iface.subnet_mask || '-'}</TableCell>
                          <TableCell className="font-mono text-xs">{iface.gateway || '-'}</TableCell>
                          <TableCell className="font-mono text-xs">
                            {iface.primary_dns || '-'}
                            {iface.secondary_dns && <>, {iface.secondary_dns}</>}
                          </TableCell>
                          <TableCell className="font-mono text-xs">{iface.mac_address || '-'}</TableCell>
                          <TableCell className="text-xs">{iface.mtu || '-'}</TableCell>
                          <TableCell className="text-xs">
                            {iface.speed ? `${iface.speed} ${iface.duplex ?? ''}` : iface.auto_negotiate ? t('NVRDetailPage.network.auto') : '-'}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </Card>
              )}
            </>
          )}
        </TabsContent>

        {/* ════════════ PLAYBACK TAB ════════════ */}
        <TabsContent value="playback" className="mt-4">
          <PlaybackPanel
            nvrId={id!}
            nvrName={nvr.name}
            nvrVendor={nvr.vendor}
            channels={channels}
            isOnline={isOnline}
            preselectChannelId={playbackChannelId}
            onPreselectConsumed={() => setPlaybackChannelId(null)}
          />
        </TabsContent>

        {/* ════════════ CHANNEL STATUS TAB ════════════ */}
        <TabsContent value="ch-status" className="mt-4">
          <ChannelStatusPanel nvrId={id!} />
        </TabsContent>

        {/* ════════════ HOLIDAYS TAB ════════════ */}
        <TabsContent value="holidays" className="mt-4">
          <HolidaysPanel nvrId={id!} isOnline={isOnline} active={activeTab === 'holidays'} />
        </TabsContent>
      </Tabs>

      {/* Settings Dialog */}
      <SettingsDialog open={showSettings} onOpenChange={setShowSettings} nvr={nvr} nvrId={id!} />

      {/* Reboot confirmation */}
      <AlertDialog open={confirmReboot} onOpenChange={(o) => { if (!rebootMut.isPending) setConfirmReboot(o); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('NVRDetailPage.confirmReboot.title')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('NVRDetailPage.confirmReboot.description', { name: nvr.name })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('NVRDetailPage.confirmReboot.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-warning text-warning-foreground hover:bg-warning/90"
              onClick={() => rebootMut.mutate()}
            >
              {t('NVRDetailPage.confirmReboot.confirm')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete confirmation */}
      <AlertDialog open={confirmDelete} onOpenChange={(o) => { if (!deleteMut.isPending) setConfirmDelete(o); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('NVRDetailPage.confirmDelete.title')}</AlertDialogTitle>
            <AlertDialogDescription><NvrDeleteText nvrs={confirmDelete ? [{ id: id!, name: nvr.name }] : []} /></AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('NVRDetailPage.confirmDelete.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => deleteMut.mutate()}
            >
              {t('NVRDetailPage.confirmDelete.confirm')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// Playback Panel
// ═══════════════════════════════════════════════════════════════════════════════

function PlaybackPanel({ nvrId, nvrName, nvrVendor, channels, isOnline, preselectChannelId, onPreselectConsumed }: {
  nvrId: string;
  nvrName: string;
  nvrVendor?: string;
  channels: ChannelData[];
  isOnline: boolean;
  preselectChannelId?: string | null;
  onPreselectConsumed?: () => void;
}) {
  const { t } = useTranslation('cameras');
  const { toast } = useToast();
  const { copy: copyToClipboard } = useCopyToClipboard();
  // Playback URLs carry the NVR login; only the redacted form is copied.
  const copyRedactedUrl = async (uri: string, successTitle: string) => {
    if (await copyToClipboard(uri.replace(/\/\/([^:]+):([^@]+)@/, '//***:***@'))) {
      toast({ title: successTitle });
    } else {
      toast({
        title: t('CopyButton.failed', { ns: 'common' }),
        description: t('CopyButton.failedHint', { ns: 'common' }),
        variant: 'destructive',
      });
    }
  };
  const [selectedChannel, setSelectedChannel] = useState<string>('');
  const [selectedChannelNum, setSelectedChannelNum] = useState<number>(1);
  const [startDate, setStartDate] = useState(() => {
    const d = new Date(); d.setHours(0, 0, 0, 0); return toLocalInput(d);
  });
  const [endDate, setEndDate] = useState(() => toLocalInput(Date.now()));
  const [hasSearched, setHasSearched] = useState(false);
  // Inline recorded player: the camera UUID + the ISO instant to play from.
  const [playerStartIso, setPlayerStartIso] = useState<string | null>(null);
  // Recorded HLS unavailable (classic NVR / non-Hikvision returns 501), fall
  // back to the copy-RTSP-URL affordance.
  const [playerUnavailable, setPlayerUnavailable] = useState<string | null>(null);

  // Set initial channel from available channels
  useEffect(() => {
    if (channels.length > 0 && !selectedChannel) {
      setSelectedChannel(channels[0].id);
      setSelectedChannelNum(channels[0].channel_id ?? 1);
    }
  }, [channels, selectedChannel]);

  // Preselect the channel requested from the Channels tab's "Open playback".
  useEffect(() => {
    if (!preselectChannelId) return;
    const ch = channels.find(c => c.id === preselectChannelId);
    if (ch) {
      setSelectedChannel(ch.id);
      setSelectedChannelNum(ch.channel_id ?? 1);
      setHasSearched(false);
      anchorPlayer();
    }
    onPreselectConsumed?.();
  }, [preselectChannelId, channels, onPreselectConsumed]);

  // The server's own rule: a search changes nothing, but takes the permission to manage recorders (modules/cameras/api.py).
  const maySearch = useMayWrite('cameras.nvr', undefined, 'read');
  const searchMut = useMutation({
    mutationFn: () => nvrApi.searchRecordings(nvrId, {
      channel: selectedChannelNum,
      start_time: new Date(startDate).toISOString(),
      end_time: new Date(endDate).toISOString(),
      max_results: SEARCH_LIMIT,
    }),
    onSuccess: () => setHasSearched(true),
    onError: (err) => {
      // 501: the recorder has no such search. That is its answer, said under the form, not a failure to try again.
      if (isNotSupportedError(err)) return;
      toast({ title: t('NVRDetailPage.toasts.searchFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any });
    },
  });

  // A cleared field or an end at or before the start is not sent (an empty field threw on toISOString()).
  const startMs = startDate ? new Date(startDate).getTime() : NaN;
  const endMs = endDate ? new Date(endDate).getTime() : NaN;
  const rangeOrderBad = Number.isFinite(startMs) && Number.isFinite(endMs) && endMs <= startMs;
  const rangeBad = !Number.isFinite(startMs) || !Number.isFinite(endMs) || rangeOrderBad;

  const recordings: RecordingSegment[] = searchMut.data?.data?.data?.recordings ?? [];
  const playbackUrl: string = searchMut.data?.data?.data?.playback_url ?? '';

  const handleChannelChange = (cameraId: string) => {
    setSelectedChannel(cameraId);
    const ch = channels.find(c => c.id === cameraId);
    setSelectedChannelNum(ch?.channel_id ?? 1);
    setHasSearched(false);
    anchorPlayer();
  };

  // ── Scrubber-driven player engine (single camera) ───────────────────────
  // playhead = the timeline position; playerStartIso = the instant the smooth
  // HLS player is anchored to (re-set on play/seek/skip so it doesn't re-mount
  // on the per-second advance).
  const [playhead, setPlayhead] = useState<Date>(() => new Date(Date.now() - 60 * 60 * 1000));
  const [isPlaying, setIsPlaying] = useState(false);
  // Another channel goes on from where this one was. Without a fixed start the player takes it from the moving playhead
  // and opens a new recorder session at every step.
  function anchorPlayer() {
    setPlayerStartIso(isPlayingRef.current ? playheadRef.current.toISOString() : null);
    setPlayerUnavailable(null);
  }
  const [showAdvanced, setShowAdvanced] = useState(false);
  const playheadRef = useRef(playhead);
  playheadRef.current = playhead;
  const isPlayingRef = useRef(isPlaying);
  isPlayingRef.current = isPlaying;

  // Frame-exact playhead: the player reports its real position (startTime +
  // video.currentTime) on each timeupdate; we track it while playing. No
  // wall-clock timer, the playhead is the actual frame being shown.
  const onPlayheadTime = (wallMs: number) => {
    if (!isPlayingRef.current) return;
    const clamped = Math.min(wallMs, Date.now());
    if (Math.abs(clamped - playheadRef.current.getTime()) > 250) setPlayhead(new Date(clamped));
  };

  const seekTo = (d: Date) => {
    const clamped = new Date(Math.min(d.getTime(), Date.now()));
    setPlayhead(clamped);
    setPlayerStartIso(clamped.toISOString());
    setPlayerUnavailable(null);
  };
  const skip = (seconds: number) => seekTo(new Date(playheadRef.current.getTime() + seconds * 1000));
  const togglePlay = () => {
    setIsPlaying((p) => {
      if (!p) { setPlayerStartIso(playheadRef.current.toISOString()); setPlayerUnavailable(null); }
      return !p;
    });
  };

  // Segment "Play" buttons (advanced list) seek the main player + start playing.
  const playFrom = (iso: string) => {
    seekTo(new Date(iso));
    setIsPlaying(true);
  };

  const exportRecordingsCsv = () => {
    if (recordings.length === 0) return;
    const chLabel = channels.find(c => c.id === selectedChannel)?.name ?? String(selectedChannelNum);
    downloadCsv(
      `${slugify(nvrName)}-recordings-${slugify(chLabel)}`,
      toCsv(recordings, [
        { key: 'start_time', header: t('NVRDetailPage.csv.startTime'), value: (r) => r.start_time ?? '' },
        { key: 'end_time', header: t('NVRDetailPage.csv.endTime'), value: (r) => r.end_time ?? '' },
        {
          key: 'duration', header: t('NVRDetailPage.csv.durationSeconds'), value: (r) => {
            if (!r.start_time || !r.end_time) return '';
            return Math.max(0, Math.round((new Date(r.end_time).getTime() - new Date(r.start_time).getTime()) / 1000));
          },
        },
        { key: 'recording_type', header: t('NVRDetailPage.csv.type'), value: (r) => r.recording_type ?? '' },
        { key: 'codec', header: t('NVRDetailPage.csv.codec'), value: (r) => r.codec ?? '' },
      ]),
    );
  };

  if (!isOnline) {
    return (
      <Card>
        <CardContent noOffset className="p-8 text-center">
          <Play className="h-10 w-10 text-muted-foreground/30 mx-auto mb-3" />
          <p className="text-sm text-muted-foreground">{t('NVRDetailPage.playback.offline')}</p>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-4">
      <VendorCapabilityNote vendor={nvrVendor} feature="playback" />

      {/* ── Player: channel · video · scrubber · transport ── */}
      <Card>
        <CardContent className="p-0 sm:p-0">
          {/* Header */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b p-3">
            <Select value={selectedChannel} onValueChange={handleChannelChange}>
              <SelectTrigger aria-label={t('NVRDetailPage.playback.selectChannel')} className="h-8 w-auto min-w-[224px] max-w-[280px] text-xs">
                <SelectValue placeholder={t('NVRDetailPage.playback.selectChannel')} />
              </SelectTrigger>
              <SelectContent>
                {channels.map((ch) => (
                  <SelectItem key={ch.id} value={ch.id}>
                    {ch.channel_id != null ? t('NVRDetailPage.playback.chPrefix', { n: ch.channel_id }) : ''}{ch.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <div className="flex items-center gap-2">
              <RecordingCalendar cameraId={selectedChannel || undefined} value={playhead} onPick={seekTo} />
              <Button variant="outline" size="sm" className="h-8 text-xs" onClick={() => seekTo(new Date())}>
                {t('NVRDetailPage.playback.jumpNow')}
              </Button>
            </div>
          </div>

          {/* Video */}
          <div className="relative on-dark bg-black">
            {selectedChannel ? (
              <RecordedHlsPlayer
                key={`${selectedChannel}-${playerStartIso ?? 'init'}`}
                cameraId={selectedChannel}
                label={channels.find((c) => c.id === selectedChannel)?.name}
                startTime={playerStartIso ?? playhead.toISOString()}
                quality="low"
                durationS={600}
                paused={!isPlaying}
                className="aspect-video w-full"
                onUnavailable={(reason) => setPlayerUnavailable(reason)}
                onPlayheadTime={onPlayheadTime}
              />
            ) : (
              <div className="flex aspect-video items-center justify-center text-sm text-white/60">
                {t('NVRDetailPage.playback.selectChannelPrompt')}
              </div>
            )}
            {playerUnavailable && (
              <div className="absolute inset-x-0 bottom-0 bg-black/70 px-3 py-1.5 text-center text-xs text-white/70">
                {t('NVRDetailPage.playback.inlinePlayerUnavailable', { reason: asClause(playerUnavailable) })}
              </div>
            )}
          </div>

          {/* Timeline scrubber */}
          {selectedChannel && (
            <div className="border-t p-3">
              <RecordingTimeline cameraId={selectedChannel} playbackTime={playhead} onSeek={seekTo} height={64} showControls />
            </div>
          )}

          {/* Transport, cohesive segmented cluster + live time readout */}
          <div className="flex flex-wrap items-center gap-2 border-t p-3">
            <div className="flex items-center gap-0.5 rounded-lg border bg-muted/40 p-1">
              <Button variant="ghost" size="icon" className="h-8 w-8" disabled={!selectedChannel} onClick={() => skip(-60)} aria-label={t('NVRDetailPage.playback.back1m')} title={t('NVRDetailPage.playback.back1m')}><Rewind className="h-3.5 w-3.5" /></Button>
              <Button variant="ghost" size="icon" className="h-8 w-8" disabled={!selectedChannel} onClick={() => skip(-10)} aria-label={t('NVRDetailPage.playback.back10s')} title={t('NVRDetailPage.playback.back10s')}><SkipBack className="h-3.5 w-3.5" /></Button>
              <Button aria-label={isPlaying ? t('common:pause') : t('common:play')} aria-pressed={isPlaying} variant={isPlaying ? 'default' : 'secondary'} size="icon" className="h-9 w-9 rounded-md" disabled={!selectedChannel} onClick={togglePlay}>{isPlaying ? <Pause className="h-4 w-4" /> : <Play className="h-4 w-4" />}</Button>
              <Button variant="ghost" size="icon" className="h-8 w-8" disabled={!selectedChannel} onClick={() => skip(10)} aria-label={t('NVRDetailPage.playback.fwd10s')} title={t('NVRDetailPage.playback.fwd10s')}><SkipForward className="h-3.5 w-3.5" /></Button>
              <Button variant="ghost" size="icon" className="h-8 w-8" disabled={!selectedChannel} onClick={() => skip(60)} aria-label={t('NVRDetailPage.playback.fwd1m')} title={t('NVRDetailPage.playback.fwd1m')}><FastForward className="h-3.5 w-3.5" /></Button>
            </div>
            <div className="flex items-center gap-1.5 rounded bg-muted px-2 py-1 font-mono text-xs">
              <Clock className="h-3 w-3 text-muted-foreground" />{playhead.toLocaleString(formatLocale())}
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Advanced: recording search · segments · RTSP */}
      <button
        aria-expanded={showAdvanced}
        type="button"
        onClick={() => setShowAdvanced((s) => !s)}
        className="flex w-full items-center justify-between rounded-md border px-3 py-2 text-sm font-medium hover:bg-muted/50"
      >
        <span className="flex items-center gap-2"><Search className="h-4 w-4" /> {t('NVRDetailPage.playback.advancedTitle')}</span>
        <ChevronDown className={cn('h-4 w-4 transition-transform', showAdvanced && 'rotate-180')} />
      </button>
      {showAdvanced && (
      <div className="space-y-4">
      {/* Search Controls */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2"><Search className="h-4 w-4" /> {t('NVRDetailPage.playback.searchTitle')}</CardTitle>
          <CardDescription>{t('NVRDetailPage.playback.searchDescription')}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 items-end">
            <div className="space-y-2">
              <Label className="text-xs">{t('NVRDetailPage.playback.channel')}</Label>
              <Select value={selectedChannel} onValueChange={handleChannelChange}>
                <SelectTrigger aria-label={t('NVRDetailPage.playback.channel')}>
                  <SelectValue placeholder={t('NVRDetailPage.playback.selectChannel')} />
                </SelectTrigger>
                <SelectContent>
                  {channels.map(ch => (
                    <SelectItem key={ch.id} value={ch.id}>
                      {ch.channel_id != null ? t('NVRDetailPage.playback.chPrefix', { n: ch.channel_id }) : ''}{ch.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label className="text-xs">{t('NVRDetailPage.playback.start')}</Label>
              <Input aria-label={t('NVRDetailPage.playback.start')} type="datetime-local" value={startDate} onChange={e => setStartDate(e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label className="text-xs">{t('NVRDetailPage.playback.end')}</Label>
              <Input aria-label={t('NVRDetailPage.playback.end')} type="datetime-local" value={endDate} onChange={e => setEndDate(e.target.value)} aria-invalid={rangeOrderBad || undefined} />
            </div>
            <Button onClick={() => searchMut.mutate()} disabled={!maySearch || searchMut.isPending || !selectedChannel || rangeBad}>
              {searchMut.isPending ? (
                <><Loader2 className="h-4 w-4 mr-2 animate-spin" /> {t('NVRDetailPage.playback.searching')}</>
              ) : (
                <><Search className="h-4 w-4 mr-2" /> {t('NVRDetailPage.playback.search')}</>
              )}
            </Button>
          </div>
          {rangeOrderBad && (
            <p role="alert" className="mt-2 text-xs text-destructive">{t('CameraDetailPage.recordings.errors.endAfterStart')}</p>
          )}
          {/* Inline-player quick start: play recorded video from the chosen start time. */}
          {selectedChannel && (
            <div className="mt-3 flex items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                disabled={!Number.isFinite(startMs)}
                onClick={() => playFrom(new Date(startMs).toISOString())}
              >
                <Play className="h-4 w-4 mr-2" /> {t('NVRDetailPage.playback.playFromStart')}
              </Button>
              {playerStartIso && (
                <Button variant="ghost" size="sm" onClick={() => { setIsPlaying(false); setPlayerStartIso(null); setPlayerUnavailable(null); }}>
                  <X className="h-4 w-4 mr-2" /> {t('NVRDetailPage.playback.closePlayer')}
                </Button>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Playback URL */}
      {playbackUrl && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base flex items-center gap-2"><Play className="h-4 w-4" /> {t('NVRDetailPage.playback.streamTitle')}</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="bg-muted/50 rounded-lg p-4 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">{t('NVRDetailPage.playback.rtspUrl')}</span>
                <Button variant="outline" size="sm" onClick={() => {
                  void copyRedactedUrl(playbackUrl, t('NVRDetailPage.toasts.redactedUrlCopied'));
                }}>
                  {t('NVRDetailPage.playback.copyUrl')}
                </Button>
              </div>
              <code className="block text-xs font-mono bg-background p-3 rounded border break-all select-all">
                {playbackUrl.replace(/\/\/([^:]+):([^@]+)@/, '//***:***@')}
              </code>
              <p className="text-[11px] text-muted-foreground">
                {t('NVRDetailPage.playback.vlcHint')}
              </p>
            </div>
          </CardContent>
        </Card>
      )}

      {searchMut.isError && isNotSupportedError(searchMut.error) && (
        <p role="status" className="flex items-start gap-2 rounded-md border bg-muted/40 px-4 py-3 text-sm text-muted-foreground">
          <Info className="h-4 w-4 mt-0.5 shrink-0" aria-hidden="true" />
          {t('NVRDetailPage.playback.searchNotOffered')}
        </p>
      )}

      {/* Results: only of a search that was answered. A failed or running one after it read "No recordings found". */}
      {hasSearched && searchMut.isSuccess && (
        <Card>
          <CardHeader className="pb-2 flex-row items-center justify-between space-y-0">
            <CardTitle className="text-base flex items-center gap-2">
              <FileVideo className="h-4 w-4" /> {t('NVRDetailPage.playback.segmentsTitle', { n: recordings.length })}
            </CardTitle>
            {recordings.length > 0 && (
              <Button variant="outline" size="sm" onClick={exportRecordingsCsv}>
                <Download className="h-4 w-4 mr-2" /> {t('NVRDetailPage.playback.exportCsv')}
              </Button>
            )}
          </CardHeader>
          {recordings.length >= SEARCH_LIMIT && (
            <p className="px-6 pb-3 text-xs text-muted-foreground">{t('NVRDetailPage.playback.searchFull', { count: SEARCH_LIMIT })}</p>
          )}
          {recordings.length === 0 ? (
            <CardContent noOffset className="p-6 text-center">
              <FileVideo className="h-8 w-8 text-muted-foreground/30 mx-auto mb-2" />
              <p className="text-sm text-muted-foreground">{t('NVRDetailPage.playback.noRecordings')}</p>
            </CardContent>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>#</TableHead>
                  <TableHead>{t('NVRDetailPage.playback.startTime')}</TableHead>
                  <TableHead>{t('NVRDetailPage.playback.endTime')}</TableHead>
                  <TableHead>{t('NVRDetailPage.playback.duration')}</TableHead>
                  <TableHead>{t('NVRDetailPage.playback.type')}</TableHead>
                  <TableHead>{t('NVRDetailPage.playback.codec')}</TableHead>
                  <TableHead>{t('NVRDetailPage.playback.actions')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {recordings.map((rec, idx) => {
                  const start = rec.start_time ? new Date(rec.start_time) : null;
                  const end = rec.end_time ? new Date(rec.end_time) : null;
                  const durationMs = start && end ? end.getTime() - start.getTime() : 0;
                  const durationMin = Math.floor(durationMs / 60_000);
                  const durationSec = Math.floor((durationMs % 60_000) / 1_000);
                  return (
                    <TableRow key={idx}>
                      <TableCell className="text-muted-foreground">{idx + 1}</TableCell>
                      <TableCell className="text-xs font-mono">{start ? start.toLocaleString(formatLocale()) : '-'}</TableCell>
                      <TableCell className="text-xs font-mono">{end ? end.toLocaleString(formatLocale()) : '-'}</TableCell>
                      <TableCell className="text-sm">
                        {durationMs > 0 ? t('NVRDetailPage.playback.durationValue', { m: durationMin, s: durationSec }) : '-'}
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary" className="text-[10px]">
                          {rec.recording_type?.includes('CMR') ? t('NVRDetailPage.playback.recTypeContinuous') :
                           rec.recording_type?.includes('VMD') ? t('NVRDetailPage.playback.recTypeMotion') :
                           rec.recording_type?.includes('ALARM') ? t('NVRDetailPage.playback.recTypeAlarm') : t('NVRDetailPage.playback.recTypeRecording')}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">{rec.codec || '-'}</TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1">
                          {rec.start_time && (
                            <Button
                              variant="ghost"
                              size="sm"
                              className="h-7 text-xs"
                              onClick={() => playFrom(new Date(rec.start_time!).toISOString())}
                            >
                              <Play className="h-3 w-3 mr-1" /> {t('NVRDetailPage.playback.play')}
                            </Button>
                          )}
                          {rec.playback_uri && (
                            <Button variant="ghost" size="sm" className="h-7 text-xs text-muted-foreground" onClick={() => {
                              void copyRedactedUrl(rec.playback_uri!, t('NVRDetailPage.toasts.redactedUrlCopiedShort'));
                            }}>
                              <Link2 className="h-3 w-3 mr-1" /> {t('NVRDetailPage.playback.copyUrl')}
                            </Button>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </Card>
      )}
      </div>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// Channel Status Panel
// ═══════════════════════════════════════════════════════════════════════════════

function ChannelStatusPanel({ nvrId }: { nvrId: string }) {
  const { t } = useTranslation('cameras');
  const read = useQuery({
    queryKey: ['nvr', nvrId, 'channel-status'],
    queryFn: () => nvrApi.getChannelStatus(nvrId).then(r => r.data),
    refetchInterval: pollUntilFinal(15_000),
  });
  const { data, isLoading } = read;

  if (isLoading) {
    return (
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {Array.from({ length: 16 }).map((_, i) => (
          <Card key={i} className="animate-pulse">
            <CardContent noOffset className="p-4 h-16" />
          </Card>
        ))}
      </div>
    );
  }

  if (!data && isNotSupportedError(read.error)) return <CameraNotOffered recorder error={read.error} />;

  const problem = <ReadProblem read={read} message={t('NVRDetailPage.channelStatus.error')} />;
  if (read.isError && !data) return problem;

  const channels = data?.channels ?? [];

  return (
    <div className="space-y-4">
      {problem}
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-medium">{t('NVRDetailPage.channelStatus.title', { count: channels.length, n: channels.length })}</h2>
        <div className="flex items-center gap-4 text-xs text-muted-foreground">
          <span className="flex items-center gap-1.5"><div className="h-2 w-2 rounded-full bg-success" /> {t('NVRDetailPage.channelStatus.online')}</span>
          <span className="flex items-center gap-1.5"><div className="h-2 w-2 rounded-full bg-destructive" /> {t('NVRDetailPage.channelStatus.offline')}</span>
        </div>
      </div>
      <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-3">
        {channels.map((ch) => (
          <Card key={ch.id} className={cn(
            "transition-colors",
            ch.online ? "border-success/30 bg-success/5" : "border-dashed border-destructive/30 bg-destructive/5"
          )}>
            <CardContent noOffset className="p-3">
              <div className="flex items-center justify-between mb-1">
                <span className="text-xs font-mono font-medium">{t('NVRDetailPage.channels.chShort', { n: ch.id })}</span>
                <span
                  role="img"
                  aria-label={t(ch.online ? 'common:statusValues.online' : 'common:statusValues.offline')}
                  title={t(ch.online ? 'common:statusValues.online' : 'common:statusValues.offline')}
                  className={cn('h-2 w-2 rounded-full', ch.online ? 'bg-success' : 'bg-destructive')}
                />
              </div>
              <p className="text-[11px] text-muted-foreground truncate" title={ch.name || t('NVRDetailPage.channelStatus.channelN', { n: ch.id })}>{ch.name || t('NVRDetailPage.channelStatus.channelN', { n: ch.id })}</p>
              {ch.ip_address && <p className="text-[10px] text-muted-foreground font-mono">{ch.ip_address}</p>}
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// Holidays Panel
// ═══════════════════════════════════════════════════════════════════════════════

// Valid Hikvision holiday modes; a holiday by week or month has no dates of its own.
const HOLIDAY_MODES = ['date', 'week', 'month'] as const;

// The backend writes the name, the dates and on or off of the holidays the recorder already lists, and nothing
// else: it cannot add or delete one or change its mode. So this list offers only that.
function HolidaysPanel({ nvrId, isOnline, active }: { nvrId: string; isOnline: boolean; active: boolean }) {
  const { t } = useTranslation('cameras');
  // The server's own rule for a change here (modules/cameras/api.py).
  const mayManage = useMayWrite('cameras.manage');
  const { toast } = useToast();
  const qc = useQueryClient();

  const { data, isLoading, isLoadingError, isRefetchError, error: readFailure, refetch, dataUpdatedAt } = useQuery({
    queryKey: ['nvr-holidays', nvrId],
    queryFn: () => nvrApi.getHolidays(nvrId).then(r => r.data),
    enabled: !!nvrId && isOnline && active,
    staleTime: 120_000,
  });

  // Local editable copy of the holiday list, plus a dirty flag so Save only
  // sends when the operator has actually changed something.
  const [draft, setDraft] = useState<HolidayEntry[]>([]);
  const [dirty, setDirty] = useState(false);
  useEffect(() => {
    if (data?.holidays) { setDraft(data.holidays); setDirty(false); }
  }, [data?.holidays]);

  const saveMut = useMutation({
    mutationFn: (holidays: HolidayEntry[]) =>
      nvrApi.setHolidays(nvrId, { holidays }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['nvr-holidays', nvrId] });
      setDirty(false);
      toast({ title: t('NVRDetailPage.holidays.saveSuccess') });
    },
    onError: (err: unknown) => {
      toast({ title: getApiErrorMessage(err, t('NVRDetailPage.holidays.saveError')), variant: 'destructive' as any });
    },
  });

  // ── Draft mutators ──
  const patchHoliday = (id: number, patch: Partial<HolidayEntry>) => {
    setDraft(prev => prev.map(h => (h.id === id ? { ...h, ...patch } : h)));
    setDirty(true);
  };

  const toggleEnabled = (id: number) => {
    setDraft(prev => prev.map(h => (h.id === id ? { ...h, enabled: !h.enabled } : h)));
    setDirty(true);
  };

  if (!isOnline) {
    return (
      <Card>
        <CardContent noOffset className="p-8 text-center">
          <CalendarDays className="h-10 w-10 text-muted-foreground/30 mx-auto mb-3" />
          <p className="text-sm text-muted-foreground">{t('NVRDetailPage.holidays.offline')}</p>
        </CardContent>
      </Card>
    );
  }

  if (isLoading) {
    return (
      <Card>
        <CardContent noOffset className="p-8 text-center">
          <Loader2 className="h-8 w-8 animate-spin text-muted-foreground mx-auto mb-3" />
          <p className="text-sm text-muted-foreground">{t('NVRDetailPage.holidays.loading')}</p>
        </CardContent>
      </Card>
    );
  }

  if (isLoadingError && isNotSupportedError(readFailure)) return <CameraNotOffered recorder error={readFailure} />;

  if (isLoadingError) {
    return (
      <Card>
        <ErrorState error={readFailure} message={t('NVRDetailPage.holidays.loadError')} onRetry={() => refetch()} />
      </Card>
    );
  }


  return (
    <Card>
      <CardHeader className="pb-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0 max-w-prose">
            <CardTitle className="text-base flex items-center gap-2">
              <CalendarDays className="h-4 w-4 shrink-0" /> {t('NVRDetailPage.holidays.title', { n: draft.length })}
            </CardTitle>
            <CardDescription>{t('NVRDetailPage.holidays.descriptionEditable')}</CardDescription>
          </div>
          {draft.length > 0 && (
            <Button
              size="sm"
              disabled={!mayManage || saveMut.isPending || !dirty}
              onClick={() => saveMut.mutate(draft)}
            >
              {saveMut.isPending
                ? <><Loader2 className="h-4 w-4 mr-2 animate-spin" /> {t('NVRDetailPage.holidays.saving')}</>
                : <><Save className="h-4 w-4 mr-2" /> {t('NVRDetailPage.holidays.save')}</>}
            </Button>
          )}
        </div>
      </CardHeader>
      <StaleReadBanner show={isRefetchError} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} className="mx-4 mb-3" />
      {!data?.holidays?.length ? (
        <CardContent>
          <EmptyState
            variant="compact"
            icon={CalendarDays}
            title={t('NVRDetailPage.holidays.emptyTitle')}
            description={t('NVRDetailPage.holidays.emptyEditable')}
          />
        </CardContent>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-12">{t('NVRDetailPage.holidays.colId')}</TableHead>
              <TableHead className="min-w-[10rem]">{t('NVRDetailPage.holidays.colName')}</TableHead>
              <TableHead className="w-28">{t('NVRDetailPage.holidays.colMode')}</TableHead>
              <TableHead>{t('NVRDetailPage.holidays.colStart')}</TableHead>
              <TableHead>{t('NVRDetailPage.holidays.colEnd')}</TableHead>
              <TableHead className="w-24">{t('NVRDetailPage.holidays.colEnabled')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {draft.map((h, i) => (
              <TableRow key={h.id ?? i} data-holiday={h.id}>
                <TableCell className="font-mono text-xs">{h.id ?? '-'}</TableCell>
                <TableCell>
                  <Input
                    value={h.name ?? ''}
                    onChange={e => patchHoliday(h.id, { name: e.target.value })}
                    placeholder={t('NVRDetailPage.holidays.namePlaceholder')}
                    className="h-8"
                    maxLength={32}
                    aria-label={t('NVRDetailPage.holidays.nameAria', { n: h.id })}
                  />
                </TableCell>
                <TableCell>
                  <span className="text-sm">
                    {(HOLIDAY_MODES as readonly string[]).includes(h.mode || 'date') ? t(`NVRDetailPage.holidays.mode.${h.mode || 'date'}`) : h.mode}
                  </span>
                </TableCell>
                <TableCell>
                  {(h.mode || 'date') !== 'date' ? '-' : <div className="flex items-center gap-1.5">
                    <IntegerInput min={1} max={12}
                      value={h.start_month ?? 1}
                      onValueChange={(n) => patchHoliday(h.id, { start_month: n })}
                      className="h-8 w-16"
                      aria-label={t('NVRDetailPage.holidays.startMonthAria', { n: h.id })}
                    />
                    <span className="text-muted-foreground text-xs">/</span>
                    <IntegerInput min={1} max={31}
                      value={h.start_day ?? 1}
                      onValueChange={(n) => patchHoliday(h.id, { start_day: n })}
                      className="h-8 w-16"
                      aria-label={t('NVRDetailPage.holidays.startDayAria', { n: h.id })}
                    />
                  </div>}
                </TableCell>
                <TableCell>
                  {(h.mode || 'date') !== 'date' ? '-' : <div className="flex items-center gap-1.5">
                    <IntegerInput min={1} max={12}
                      value={h.end_month ?? 1}
                      onValueChange={(n) => patchHoliday(h.id, { end_month: n })}
                      className="h-8 w-16"
                      aria-label={t('NVRDetailPage.holidays.endMonthAria', { n: h.id })}
                    />
                    <span className="text-muted-foreground text-xs">/</span>
                    <IntegerInput min={1} max={31}
                      value={h.end_day ?? 1}
                      onValueChange={(n) => patchHoliday(h.id, { end_day: n })}
                      className="h-8 w-16"
                      aria-label={t('NVRDetailPage.holidays.endDayAria', { n: h.id })}
                    />
                  </div>}
                </TableCell>
                <TableCell>
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <Checkbox
                      disabled={!mayManage}
                      checked={!!h.enabled}
                      onCheckedChange={() => toggleEnabled(h.id)}
                      aria-label={t('NVRDetailPage.holidays.toggleAria', { name: h.name || String(h.id) })}
                    />
                    <span className="text-xs text-muted-foreground">
                      {h.enabled ? t('NVRDetailPage.common.yes') : t('NVRDetailPage.common.no')}
                    </span>
                  </label>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {dirty && (
        <CardContent className="pt-3 sm:pt-3">
          <p className="text-[11px] text-warning">{t('NVRDetailPage.holidays.unsavedNote')}</p>
        </CardContent>
      )}
    </Card>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// Settings Dialog
// ═══════════════════════════════════════════════════════════════════════════════

function SettingsDialog({ open, onOpenChange, nvr, nvrId }: {
  open: boolean; onOpenChange: (o: boolean) => void; nvr: NVRData; nvrId: string;
}) {
  const { t } = useTranslation('cameras');
  const { toast } = useToast();
  const qc = useQueryClient();
  const [name, setName] = useState(nvr.name);
  const [port, setPort] = useState(String(nvr.port));
  const [description, setDescription] = useState(nvr.description ?? '');
  // The server does not send a stored password to a new port: a change of it needs the password in the same request.
  const [password, setPassword] = useState('');
  const portChanged = Number(port) !== nvr.port;

  // Filled in when the dialog opens, not on every read: the NVR is read again every 30 seconds, and each new answer
  // put the saved values back over what was being typed.
  const [wasOpen, setWasOpen] = useState(open);
  if (open !== wasOpen) {
    setWasOpen(open);
    if (open) {
      setName(nvr.name);
      setPort(String(nvr.port));
      setDescription(nvr.description ?? '');
      setPassword('');
    }
  }

  const saveMut = useMutation({
    mutationFn: () => {
      const portNum = Number(port);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return Promise.reject(new Error('Port must be 1-65535'));
      }
      // An emptied description is sent empty, which the server stores as cleared; leaving it out kept the old one.
      return nvrApi.update(nvrId, { name, port: portNum, description: description.trim(), ...(portChanged ? { password } : {}) });
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['nvr-detail', nvrId] });
      // The NVR list is cached for 5 minutes; without this it kept the old name on the way back.
      qc.invalidateQueries({ queryKey: ['nvrs'] });
      onOpenChange(false);
    },
    onError: (err) => {
      toast({ title: t('NVRDetailPage.toasts.saveSettingsFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any });
    },
  });

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!saveMut.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{t('NVRDetailPage.settings.title')}</DialogTitle>
          <DialogDescription>{t('NVRDetailPage.settings.description')}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); saveMut.mutate(); }}>
        <div className="space-y-4 py-2">
          <div className="space-y-2">
            <Label>{t('NVRDetailPage.settings.name')}</Label>
            <Input aria-label={t('NVRDetailPage.settings.name')} value={name} onChange={e => setName(e.target.value)} />
          </div>
          <div className="space-y-2">
            <Label>{t('NVRDetailPage.settings.descriptionLabel')}</Label>
            <Input aria-label={t('NVRDetailPage.settings.descriptionLabel')} value={description} onChange={e => setDescription(e.target.value)} placeholder={t('NVRDetailPage.settings.descriptionPlaceholder')} />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label>{t('NVRDetailPage.settings.port')}</Label>
              <IntegerInput aria-label={t('NVRDetailPage.settings.port')} min={1} max={65535} value={Number(port)} onValueChange={(n) => setPort(String(n))} />
              {/* The recorder's web (ISAPI) port, the one Add device connected on; streams use RTSP 554. */}
              <p className="text-xs text-muted-foreground">{t('NVRDetailPage.settings.portHint')}</p>
            </div>
            <div className="space-y-2">
              <Label>{t('NVRDetailPage.settings.ipAddress')}</Label>
              <Input aria-label={t('NVRDetailPage.settings.ipAddress')} value={nvr.ip_address} disabled className="text-muted-foreground" />
            </div>
          </div>
          {portChanged && (
            <div className="space-y-2">
              <Label htmlFor="nvr-port-password">{t('NVRDetailPage.settings.password')}</Label>
              <Input id="nvr-port-password" type="password" autoComplete="new-password" maxLength={200} value={password}
                onChange={e => setPassword(e.target.value)} aria-describedby="nvr-port-password-hint" />
              <p id="nvr-port-password-hint" className="text-xs text-muted-foreground">{t('NVRDetailPage.settings.passwordHint')}</p>
            </div>
          )}
          <div className="space-y-2">
            <Label>{t('NVRDetailPage.settings.serialNumber')}</Label>
            <Input aria-label={t('NVRDetailPage.settings.serialNumber')} value={nvr.serial_number ?? '-'} disabled className="text-muted-foreground font-mono text-xs" />
          </div>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('NVRDetailPage.settings.cancel')}</Button>
          <Button type="submit" disabled={!name.trim() || (portChanged && !password) || saveMut.isPending}>
            {saveMut.isPending ? t('NVRDetailPage.settings.saving') : t('NVRDetailPage.settings.save')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
