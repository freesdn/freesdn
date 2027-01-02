// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Enterprise Cameras Management Page
 *
 * UniFi Protect / Hikvision / Blue Iris-inspired surveillance dashboard:
 *  - Enterprise camera wall supporting up to 64 simultaneous feeds
 *  - Adaptive snapshot refresh (fewer cameras → faster refresh)
 *  - Staggered request scheduling (prevents burst loading)
 *  - Grid / List / Live Wall view modes
 *  - Advanced sidebar filters (status, vendor, PTZ, audio)
 *  - Camera groups with CRUD + saved views
 *  - Focus mode with MJPEG live stream
 *  - Fullscreen, auto-cycle, keyboard shortcuts
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useState, useEffect, useLayoutEffect, useCallback, useMemo, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { NotReportedBadge } from '@/components/cameras/NotReportedBadge';
import { NOT_REPORTED, shownCameraStatus } from '@/lib/cameraStatus';
import { statusText } from '@/lib/statusText';
import { usePageTurn } from '@/hooks/usePageTurn';
import { clampOffset, clampPage, keepWhilePaging, WAITING_ROWS } from '@/lib/paging';
import { useAllCameras } from './useAllCameras';
import { describeSchedule, leavesDaysAlone, NEW_TEMPLATE_SCHEDULE, templateToRecordingSchedule } from './recordingTemplates';
import { useLocation, useNavigate, useSearchParams, Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import {
  Video,
  VideoOff,
  Camera,
  Play,
  Settings,
  MoreHorizontal,
  CheckCircle,
  XCircle,
  AlertCircle,
  Activity,
  Grid3X3,
  List,
  Plus,
  Eye,
  Move,
  Filter,
  Folder,
  FolderPlus,
  Trash2,
  Monitor,
  X,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  LayoutGrid,
  Grip,
  Layers,
  Bookmark,
  Bell,
  HeartPulse,
  CheckCheck,
  Wifi,
  WifiOff,
  Gauge,
  RefreshCw,
  AlertTriangle,
  Loader2,
  Wrench,
  Pencil,
} from 'lucide-react';
import { useMayWrite, useMayWriteAt, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';
import { SearchBar } from '@/components/ui/search-bar';
import { Input } from '@/components/ui/input';
import { DataTable, DataTableColumn } from '@/components/ui/data-table';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { Badge } from '@/components/ui/badge';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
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
import { Checkbox } from '@/components/ui/checkbox';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Switch } from '@/components/ui/switch';
import { Label } from '@/components/ui/label';
import { useConfirm } from '@/components/ui/confirm-dialog';
import { CameraLiveViewModal, AddDeviceDialog } from '@/components/cameras';
import { CAMERA_EVENT_FILTERS, cameraEventKind, cameraEventLabel } from '@/components/cameras/cameraEventTypes';
import { CameraWall, putWallLayout, wallLayoutFrom, type WallLayout } from '@/components/cameras/wall';
import { camerasApi } from '@/lib/api';
import { cn } from '@/lib/utils';
import { Sheet, SheetContent, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { EmptyState, ErrorState, SearchEmptyState, FailedRead } from '@/components/ui/empty-state';
import { PageHeader } from '@/components/layout';
import { StatsGrid } from '@/components/ui/stats-grid';
import { SectionBoundary } from '@/components/SectionBoundary';
import { useToast } from '@/hooks/use-toast';
import { formatDateTime } from '@/lib/formatLocale';
import { pressable, PRESSABLE_FOCUS, opensPage } from '@/lib/pressable';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatMeasure } from '@/lib/number';
import { vendorLabel } from '@/components/ui/type-badge';
import { useRememberedState } from '@/hooks/useRememberedState';

import { isAccessGone, pollUntilFinal } from '@/lib/api/liveRead';
import type { PtzControlsReport } from '@/components/cameras/ptzOffers';
// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

interface CameraDevice {
  id: string | number;
  site_id?: string;
  name: string;
  ip_address?: string;
  location?: string;
  floor?: string;
  model?: string;
  vendor?: string;
  camera_type?: string;
  status: 'online' | 'offline' | 'recording' | 'error' | 'unknown';
  is_recording?: boolean;
  has_ptz?: boolean;
  ptz_controls?: PtzControlsReport;
  has_audio?: boolean;
  resolution_width?: number;
  resolution_height?: number;
  nvr_id?: string;
  device_type?: string;
  rtsp_main_stream?: string | null;
  nvr_channel?: number;
  nvr?: { id: string; name: string; reports_camera_status?: boolean | null } | null;
}

interface CameraGroup {
  id: string;
  name: string;
  description?: string;
  color: string;
  icon: string;
  camera_count: number;
  is_default?: boolean;
}

interface CameraView {
  id: string;
  name: string;
  description?: string;
  layout: string;
  camera_ids: string[];
  filters: Record<string, unknown>;
  is_default?: boolean;
  is_shared?: boolean;
  is_owner?: boolean;
}

type ViewMode = 'grid' | 'list' | 'live' | 'events' | 'health';

interface Filters {
  status: string;
  vendor: string;
  hasPtz: boolean | null;
  hasAudio: boolean | null;
  search: string;
  groupId: string | null;
  floor: string;
}

const DEFAULT_FILTERS: Filters = {
  status: 'all',
  vendor: 'all',
  hasPtz: null,
  hasAudio: null,
  search: '',
  groupId: null,
  floor: 'all',
};

// ---------------------------------------------------------------------------
// Status Badge
// ---------------------------------------------------------------------------

/** onMedia: over a snapshot or the dark scrim the badge's tint has nothing light behind it, so it sits on the card. */
function StatusBadge({ camera, onMedia = false }: { camera: CameraDevice; onMedia?: boolean }) {
  const { t } = useTranslation('cameras');
  const status = shownCameraStatus(camera);
  const config: Record<string, { icon: typeof CheckCircle; label: string; className: string }> = {
    online: { icon: CheckCircle, label: t('CamerasPage.status.online'), className: 'bg-success/10 text-success border-success/20' },
    offline: { icon: XCircle, label: t('CamerasPage.status.offline'), className: 'bg-destructive/10 text-destructive border-destructive/20' },
    recording: { icon: Activity, label: t('CamerasPage.status.recording'), className: 'bg-info/10 text-info border-info/20 animate-pulse' },
    error: { icon: AlertCircle, label: t('CamerasPage.status.error'), className: 'bg-warning/10 text-warning border-warning/20' },
    maintenance: { icon: Wrench, label: t('common:statusValues.maintenance'), className: 'bg-warning/10 text-warning border-warning/20' },
    unknown: { icon: AlertCircle, label: t('CamerasPage.status.unknown'), className: 'bg-muted text-muted-foreground border-muted' },
  };
  if (status === NOT_REPORTED) return <NotReportedBadge className={cn(onMedia && 'bg-card [&>svg]:hidden')} />;
  const { icon: Icon, label, className } = config[status] || config.unknown;
  return (
    <Badge variant="outline" className={cn('gap-1 shrink-0 whitespace-nowrap', className, onMedia && 'bg-card')}>
      <Icon className="h-3 w-3" />
      {label}
    </Badge>
  );
}

// ---------------------------------------------------------------------------
// Snapshot Thumbnail · auto-refreshes only when visible (IntersectionObserver)
// Uses staggered intervals so 16+ cameras don't burst request simultaneously.
// ---------------------------------------------------------------------------

let _staggerCounter = 0;

function SnapshotThumbnail({ cameraId, status, paused = false }: { cameraId: string; status: string; paused?: boolean }) {
  const { t } = useTranslation('cameras');
  const [src, setSrc] = useState<string | null>(null);
  const [error, setError] = useState(false);
  const timerRef = useRef<ReturnType<typeof setInterval>>(undefined);
  const containerRef = useRef<HTMLDivElement>(null);
  const isVisibleRef = useRef(false);
  const isOnline = status === 'online' || status === 'recording';

  const pausedRef = useRef(paused);
  pausedRef.current = paused;

  const refresh = useCallback(() => {
    if (!isOnline || !isVisibleRef.current || pausedRef.current) return;
    setError(false);
    // Use short-lived stream token for snapshot URL
    camerasApi.getSnapshotUrlAsync(cameraId).then((url) => {
      setSrc(`${url}&_t=${Date.now()}`);
    }).catch(() => {
      // Stream token fetch failed · show error state
      setError(true);
    });
  }, [cameraId, isOnline]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const observer = new IntersectionObserver(
      ([entry]) => {
        isVisibleRef.current = entry.isIntersecting;
        if (entry.isIntersecting && !src && isOnline) {
          refresh();
        }
      },
      { threshold: 0.1 },
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, [refresh, src, isOnline]);

  useEffect(() => {
    if (!isOnline || paused) return;
    // Stagger: each camera gets a slight offset (0-2s) to avoid burst
    const stagger = ((_staggerCounter++) % 10) * 200;
    const startTimer = setTimeout(() => {
      refresh();
      timerRef.current = setInterval(refresh, 15_000);
    }, stagger);
    return () => {
      clearTimeout(startTimer);
      clearInterval(timerRef.current);
    };
  }, [refresh, isOnline, paused]);

  if (!isOnline || error) {
    return (
      <div ref={containerRef} className="absolute inset-0 bg-muted flex items-center justify-center">
        <VideoOff className="h-10 w-10 text-muted-foreground/40" />
      </div>
    );
  }

  return (
    <div ref={containerRef} className="absolute inset-0">
      {src && (
        <img
          src={src}
          alt={t('CamerasPage.snapshot.alt')}
          className="absolute inset-0 w-full h-full object-cover"
          onError={() => setError(true)}
          loading="lazy"
        />
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Camera Card for Grid View · with live snapshot thumbnail
// ---------------------------------------------------------------------------

function CameraCard({
  camera,
  onViewStream,
  onOpenDetail,
  selected,
  onSelect,
  selectionMode,
  snapshotPaused,
  healthData,
}: {
  camera: CameraDevice;
  onViewStream: (c: CameraDevice) => void;
  onOpenDetail: (c: CameraDevice) => void;
  selected?: boolean;
  onSelect?: (id: string, checked: boolean) => void;
  selectionMode?: boolean;
  snapshotPaused?: boolean;
  healthData?: { is_online: boolean; frame_rate?: number; bitrate_kbps?: number };
}) {
  const { t } = useTranslation('cameras');
  const isOnline = camera.status === 'online' || camera.status === 'recording';

  // Health dot: green (online), amber (fewer than 10 frames a second), grey (offline), hollow (its recorder does not
  // say). No reading is not a fault.
  const notReported = shownCameraStatus(camera) === NOT_REPORTED;
  const healthColor = !isOnline
    ? 'bg-muted-foreground'
    : healthData?.frame_rate != null && healthData.frame_rate < 10 ? 'bg-warning'
      : notReported ? 'border border-muted-foreground' : 'bg-success';

  return (
    <Card
      className={cn(
        'overflow-hidden group cursor-pointer transition-all',
        PRESSABLE_FOCUS,
        selected && 'ring-2 ring-primary',
      )}
      {...(selectionMode
        ? {
            onClick: () => onSelect?.(String(camera.id), !selected),
            ...pressable(() => onSelect?.(String(camera.id), !selected), { role: 'group', label: camera.name }),
          }
        : opensPage(`/cameras/${camera.id}`, () => onOpenDetail(camera), { role: 'group', label: camera.name }))}
    >
      <div className="relative aspect-video bg-muted">
        <SnapshotThumbnail cameraId={String(camera.id)} status={camera.status} paused={snapshotPaused} />
        <div className="absolute inset-0 bg-gradient-to-t from-black/70 via-transparent to-transparent" />

        {selectionMode && (
          <div className="absolute top-2 left-2 z-10">
            <Checkbox aria-label={t('common:DataTable.selectRowNamed', { name: camera.name })}
              checked={selected}
              onCheckedChange={(v) => onSelect?.(String(camera.id), !!v)}
              onClick={(e) => e.stopPropagation()}
              className="bg-background/80"
            />
          </div>
        )}

        {camera.is_recording && (
          <div className="absolute top-2 right-2 z-10 flex items-center gap-1 bg-destructive/90 text-white text-[10px] font-bold px-1.5 py-0.5 rounded">
            <span className="h-1.5 w-1.5 rounded-full bg-white animate-pulse" />
            REC
          </div>
        )}

        {/* A scrim behind the name and status: white text sat straight on the snapshot, and on the light placeholder of
            a camera with no snapshot it was unreadable (1.2:1). */}
        <div className="absolute bottom-0 left-0 right-0 p-2 pt-6 flex items-center justify-between bg-gradient-to-t from-black/75 via-black/45 to-transparent">
          <span title={camera.name} className="text-white text-sm font-medium truncate max-w-[60%]">{camera.name}</span>
          <StatusBadge camera={camera} onMedia />
        </div>

        {isOnline && !selectionMode && (
          <div className="absolute inset-0 flex items-center justify-center opacity-0 group-hover:opacity-100 focus-within:opacity-100 transition-opacity bg-black/40 z-10">
            <Button
              variant="secondary"
              size="sm"
              onClick={(e) => { e.stopPropagation(); onViewStream(camera); }}
              className="gap-2"
              aria-label={t('rowAction', { action: t('CamerasPage.actions.liveView'), row: camera.name })}
            >
              <Play className="h-4 w-4" />
              {t('CamerasPage.actions.liveView')}
            </Button>
          </div>
        )}
      </div>

      <CardContent noOffset className="p-2.5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-1.5 min-w-0">
            <span className={cn('h-2 w-2 rounded-full shrink-0', healthColor)} title={
              !isOnline ? statusText(t, camera.status) : healthData?.frame_rate != null ? t('CamerasPage.card.healthTitle', { fps: healthData.frame_rate, kbps: healthData.bitrate_kbps ?? '?' }) : notReported ? t('common:NotReportedBadge.why') : t('CamerasPage.status.online')
            } />
            <span title={camera.location || camera.ip_address || '-'} className="text-xs text-muted-foreground truncate">
              {camera.location || camera.ip_address || '-'}
            </span>
          </div>
          <div className="flex gap-1">
            {camera.has_ptz && <Badge variant="secondary" className="text-[10px] px-1 py-0">PTZ</Badge>}
            {camera.has_audio && <Badge variant="secondary" className="text-[10px] px-1 py-0">{t('CamerasPage.features.audio')}</Badge>}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Create / Edit Group Dialog
// ---------------------------------------------------------------------------

interface GroupMember { camera_id: string; name: string; status: CameraDevice['status'] }
const NO_MEMBERS: GroupMember[] = [];
const GROUP_COLORS = ['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#ec4899', '#06b6d4', '#84cc16'];

function GroupDialog({
  open,
  onOpenChange,
  existingGroup,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  existingGroup?: CameraGroup | null;
}) {
  const { t } = useTranslation('cameras');
  const qc = useQueryClient();
  const { toast } = useToast();
  const [name, setName] = useState(existingGroup?.name || '');
  const [description, setDescription] = useState(existingGroup?.description || '');
  const [color, setColor] = useState(existingGroup?.color || '#3b82f6');
  /** What was ticked (true) or unticked here. The group's own cameras are not in it, so a new read of them keeps it. */
  const [changes, setChanges] = useState<ReadonlyMap<string, boolean>>(new Map());
  const [search, setSearch] = useState('');
  const [filterNvr, setFilterNvr] = useState<string>('all');
  const [filterStatus, setFilterStatus] = useState<string>('all');

  const membersRead = useQuery({
    queryKey: ['camera-group-detail', existingGroup?.id],
    queryFn: () => existingGroup ? camerasApi.getGroup(existingGroup.id) : null,
    enabled: open && !!existingGroup,
    staleTime: 0,
  });
  const members: GroupMember[] | undefined = existingGroup ? membersRead.data?.data?.cameras : NO_MEMBERS;
  const selectedIds = useMemo(() => {
    const ids = new Set((members ?? NO_MEMBERS).map((m) => m.camera_id));
    changes.forEach((on, id) => { if (on) ids.add(id); else ids.delete(id); });
    return ids;
  }, [members, changes]);
  const change = (ids: Iterable<string>, on: boolean) =>
    setChanges((prev) => new Map([...prev, ...[...ids].map((id) => [id, on] as const)]));

  // The page's own list is one page of 100, narrowed by its search. Here are all cameras of the chosen site, and those
  // of the group that are at another one.
  const allCameras = useAllCameras(open);
  const siteId = useSiteStore((s) => s.selectedSiteId);
  // Who only reads a site puts none of its cameras in and takes none out (modules/cameras/api.py). Those already in
  // the group are shown, but stay as they are.
  const mayWriteAt = useMayWriteAt();
  const mayPut = useCallback((c: CameraDevice) => mayWriteAt('cameras.manage', c.site_id), [mayWriteAt]);
  const cameras = useMemo(() => {
    const listed = (allCameras.cameras as unknown as CameraDevice[]).filter((c) => (!siteId || c.site_id === siteId) && mayPut(c));
    const ids = new Set(listed.map((c) => String(c.id)));
    const others = (members ?? NO_MEMBERS).filter((m) => !ids.has(m.camera_id))
      .map((m) => (allCameras.find(m.camera_id) as CameraDevice | undefined) ?? { id: m.camera_id, name: m.name, status: m.status });
    return [...listed, ...others];
  }, [allCameras, siteId, members, mayPut]);
  const isRead = allCameras.isRead && members !== undefined;
  const failedRead = allCameras.isError && !allCameras.isRead ? allCameras : membersRead.isError && !members ? membersRead : null;

  useEffect(() => {
    if (open) {
      setName(existingGroup?.name || '');
      setDescription(existingGroup?.description || '');
      setColor(existingGroup?.color || '#3b82f6');
      setSearch('');
      setFilterNvr('all');
      setFilterStatus('all');
      setChanges(new Map());
    }
  }, [open, existingGroup]);

  // Derive unique NVR list from cameras for filter dropdown
  const nvrOptions = useMemo(() => {
    const map = new Map<string, string>();
    cameras.forEach((cam) => {
      if (cam.nvr?.id && cam.nvr?.name) {
        map.set(cam.nvr.id, cam.nvr.name);
      }
    });
    return Array.from(map, ([id, label]) => ({ id, label }));
  }, [cameras]);


  // Filter cameras for the checklist
  const filteredCameras = useMemo(() => {
    let list = cameras;
    const q = search.trim().toLowerCase();
    if (q) {
      list = list.filter((c) =>
        c.name.toLowerCase().includes(q) ||
        c.ip_address?.toLowerCase().includes(q) ||
        c.location?.toLowerCase().includes(q)
      );
    }
    if (filterNvr !== 'all') {
      if (filterNvr === 'standalone') {
        list = list.filter((c) => !c.nvr_id);
      } else {
        list = list.filter((c) => c.nvr_id === filterNvr || c.nvr?.id === filterNvr);
      }
    }
    if (filterStatus !== 'all') {
      list = list.filter((c) => c.status === filterStatus);
    }
    return list;
  }, [cameras, search, filterNvr, filterStatus]);

  const changeable = filteredCameras.filter(mayPut);
  const allFilteredSelected = changeable.length > 0 && changeable.every((c) => selectedIds.has(String(c.id)));
  const someFilteredSelected = changeable.some((c) => selectedIds.has(String(c.id)));

  const toggleSelectAll = () => change(changeable.map((c) => String(c.id)), !allFilteredSelected);
  // Clearing takes out what the boxes can: the server refuses a save that takes out a camera of a view-only site
  // (E1590). Which site a camera is at is known once the cameras are read.
  const clearable = isRead ? cameras.filter((c) => mayPut(c) && selectedIds.has(String(c.id))) : [];
  const someStay = isRead && cameras.some((c) => !mayPut(c));

  const createMut = useMutation({
    // Awaited rather than returned: the two branches produce AxiosResponse
    // types whose request-body parameter differs (`name: string` on create vs
    // `name?: string` on update), and react-query's MutationFunction cannot
    // accept that union. The response was never used -- onSuccess only
    // invalidates queries -- so both branches resolving to void is both the
    // smaller change and the more honest signature.
    mutationFn: async () => {
      // On an edit an emptied description is sent empty, which the server stores as cleared; leaving it out kept the
      // old description while the dialog closed as saved.
      if (existingGroup) {
        // Only what changed: a whole list would undo what somebody else changed meanwhile.
        const before = new Set((members ?? NO_MEMBERS).map((m) => m.camera_id));
        const added = [...selectedIds].filter((id) => !before.has(id));
        const removed = [...before].filter((id) => !selectedIds.has(id));
        await camerasApi.updateGroup(existingGroup.id, {
          name, description: description.trim(), color,
          ...(added.length > 0 && { add_camera_ids: added }),
          ...(removed.length > 0 && { remove_camera_ids: removed }),
        });
      } else {
        await camerasApi.createGroup({ name, description: description.trim() || undefined, color, camera_ids: [...selectedIds] });
      }
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['camera-groups'] });
      if (existingGroup) qc.invalidateQueries({ queryKey: ['camera-group-detail', existingGroup.id] });
      onOpenChange(false);
    },
    onError: (err) => {
      toast({ title: existingGroup ? t('CamerasPage.toasts.updateGroupFailed') : t('CamerasPage.toasts.createGroupFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any });
    },
  });

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!createMut.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{existingGroup ? t('CamerasPage.groupDialog.editTitle') : t('CamerasPage.groupDialog.createTitle')}</DialogTitle>
          <DialogDescription>{t('CamerasPage.groupDialog.description')}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); createMut.mutate(); }}>
        <div className="min-w-0 space-y-4 py-2">
          {/* Name */}
          <div className="space-y-2">
            <Label>{t('CamerasPage.groupDialog.nameLabel')}</Label>
            <Input aria-label={t('CamerasPage.groupDialog.nameLabel')} value={name} onChange={(e) => setName(e.target.value)} placeholder={t('CamerasPage.groupDialog.namePlaceholder')} />
          </div>

          {/* Description */}
          <div className="space-y-2">
            <Label>{t('CamerasPage.groupDialog.descriptionLabel')} <span className="text-muted-foreground text-xs">{t('CamerasPage.groupDialog.optional')}</span></Label>
            <Input aria-label={t('CamerasPage.groupDialog.descriptionLabel')} value={description} onChange={(e) => setDescription(e.target.value)} placeholder={t('CamerasPage.groupDialog.descriptionPlaceholder')} />
          </div>

          {/* Color picker */}
          <div className="space-y-2">
            <Label>{t('CamerasPage.groupDialog.colorLabel')}</Label>
            <div className="flex gap-2">
              {(existingGroup && !GROUP_COLORS.includes(existingGroup.color) ? [existingGroup.color, ...GROUP_COLORS] : GROUP_COLORS).map((c) => (
                <button
                  key={c}
                  type="button"
                  aria-label={t('CamerasPage.groupDialog.selectColor', { color: c })}
                  aria-pressed={color === c}
                  className={cn('h-7 w-7 rounded-full border-2 transition-transform', color === c ? 'border-foreground scale-110' : 'border-transparent')}
                  style={{ backgroundColor: c }}
                  onClick={() => setColor(c)}
                />
              ))}
            </div>
          </div>

          {/* Camera Selection */}
          <div className="min-w-0 space-y-2">
            <div className="flex items-center justify-between">
              <Label>{t('CamerasPage.groupDialog.selectCameras')}</Label>
              <Badge variant="secondary" className="text-xs">{t('CamerasPage.groupDialog.selectedCount', { count: selectedIds.size })}</Badge>
            </div>

            {/* Search + Filters */}
            <div className="flex flex-wrap gap-2">
              <SearchBar
                size="sm"
                className="min-w-[180px] flex-1"
                value={search}
                onChange={setSearch}
                placeholder={t('CamerasPage.searchPlaceholder')}
                resultCount={filteredCameras.length}
              />
              {nvrOptions.length > 0 && (
                <Select value={filterNvr} onValueChange={setFilterNvr}>
                  <SelectTrigger aria-label={t('common:filterLabels.nvr')} className="w-auto min-w-[140px] max-w-[280px] h-8 text-xs">
                    <SelectValue placeholder={t('CamerasPage.filters.allNvrs')} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t('CamerasPage.filters.allNvrs')}</SelectItem>
                    {nvrOptions.map((n) => (
                      <SelectItem key={n.id} value={n.id}>{n.label}</SelectItem>
                    ))}
                    <SelectItem value="standalone">{t('CamerasPage.filters.standalone')}</SelectItem>
                  </SelectContent>
                </Select>
              )}
              <Select value={filterStatus} onValueChange={setFilterStatus}>
                <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-auto min-w-[110px] h-8 text-xs">
                  <SelectValue placeholder={t('CamerasPage.filters.all')} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t('CamerasPage.filters.allStatus')}</SelectItem>
                  <SelectItem value="online">{t('CamerasPage.status.online')}</SelectItem>
                  <SelectItem value="offline">{t('CamerasPage.status.offline')}</SelectItem>
                  <SelectItem value="recording">{t('CamerasPage.status.recording')}</SelectItem>
                  <SelectItem value="error">{t('CamerasPage.status.error')}</SelectItem>
                  <SelectItem value="unknown">{t('CamerasPage.status.unknown')}</SelectItem>
                  <SelectItem value="maintenance">{t('common:statusValues.maintenance')}</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {/* Select All / Deselect All */}
            <div className="flex items-center justify-between px-1">
              <label className="flex items-center gap-2 cursor-pointer text-sm text-muted-foreground">
                <Checkbox
                  checked={allFilteredSelected}
                  disabled={changeable.length === 0}
                  // @ts-expect-error -- indeterminate is valid DOM attr
                  indeterminate={someFilteredSelected && !allFilteredSelected}
                  onCheckedChange={toggleSelectAll}
                />
                {allFilteredSelected ? t('CamerasPage.groupDialog.deselectAll') : t('CamerasPage.groupDialog.selectAll', { count: changeable.length })}
              </label>
              {clearable.length > 0 && (
                <button type="button"
                  className="text-xs text-destructive hover:underline"
                  onClick={() => change(clearable.map((c) => String(c.id)), false)}
                >
                  {t('CamerasPage.groupDialog.clearSelection')}
                </button>
              )}
            </div>

            {someStay && <p className="px-1 text-xs text-muted-foreground">{t('CamerasPage.groupDialog.viewOnlyStay')}</p>}

            {/* Camera List */}
            <ScrollArea className="h-56 border rounded-md">
              {failedRead ? (
                <ErrorState variant="compact" error={failedRead.error} onRetry={() => void failedRead.refetch()} />
              ) : !isRead ? (
                <div className="space-y-2 p-2" aria-busy="true">
                  {[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-9 w-full" />)}
                </div>
              ) : filteredCameras.length === 0 ? (
                <EmptyState
                  icon={Camera}
                  title={t('CamerasPage.groupDialog.noMatchTitle')}
                  description={t('CamerasPage.groupDialog.noMatchDescription')}
                  variant="compact"
                />
              ) : (
                <div className="p-1">
                  {filteredCameras.map((cam) => (
                    <label
                      key={cam.id}
                      className={cn(
                        'flex items-center gap-2 py-1.5 px-2 cursor-pointer rounded transition-colors',
                        selectedIds.has(String(cam.id)) ? 'bg-primary/10' : 'hover:bg-muted/50'
                      )}
                    >
                      <Checkbox aria-label={t('common:DataTable.selectRowNamed', { name: cam.name })}
                        checked={selectedIds.has(String(cam.id))}
                        disabled={!mayPut(cam)}
                        onCheckedChange={(v) => change([String(cam.id)], v === true)}
                      />
                      <div className="flex-1 min-w-0">
                        <span title={cam.name} className="text-sm truncate block">{cam.name}</span>
                        <span title={[cam.nvr?.name, cam.location, cam.ip_address].filter(Boolean).join(' · ')} className="text-xs text-muted-foreground truncate block">
                          {[cam.nvr?.name, cam.location, cam.ip_address].filter(Boolean).join(' · ')}
                        </span>
                      </div>
                      <StatusBadge camera={cam} />
                    </label>
                  ))}
                </div>
              )}
            </ScrollArea>
          </div>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('CamerasPage.actions.cancel')}</Button>
          <Button type="submit" disabled={!name.trim() || createMut.isPending || (!!existingGroup && !members)}>
            {createMut.isPending ? t('CamerasPage.actions.saving') : existingGroup ? t('CamerasPage.actions.update') : t('CamerasPage.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Save View Dialog
// ---------------------------------------------------------------------------

function SaveViewDialog({
  open,
  onOpenChange,
  liveCameraIds,
  layout,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  liveCameraIds: string[];
  layout: string;
}) {
  const { t } = useTranslation('cameras');
  const qc = useQueryClient();
  const { toast } = useToast();
  const [name, setName] = useState('');
  const [shared, setShared] = useState(false);
  // Stays mounted: reopening showed the last saved view's name, so a second save made a duplicate.
  const [wasOpen, setWasOpen] = useState(open);
  if (open !== wasOpen) {
    setWasOpen(open);
    if (open) {
      setName('');
      setShared(false);
    }
  }

  const saveMut = useMutation({
    mutationFn: () =>
      camerasApi.createView({
        name,
        layout,
        camera_ids: liveCameraIds,
        is_shared: shared,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['camera-views'] });
      onOpenChange(false);
    },
    onError: (err) => {
      toast({ title: t('CamerasPage.toasts.saveViewFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any });
    },
  });

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!saveMut.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-sm">
        <DialogHeader>
          <DialogTitle>{t('CamerasPage.saveViewDialog.title')}</DialogTitle>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); saveMut.mutate(); }}>
        <div className="space-y-4 py-2">
          <div className="space-y-2">
            <Label>{t('CamerasPage.saveViewDialog.nameLabel')}</Label>
            <Input aria-label={t('CamerasPage.saveViewDialog.nameLabel')} value={name} onChange={(e) => setName(e.target.value)} placeholder={t('CamerasPage.saveViewDialog.namePlaceholder')} />
          </div>
          <div className="flex items-center justify-between">
            <Label>{t('CamerasPage.saveViewDialog.shareLabel')}</Label>
            <Switch aria-label={t('CamerasPage.saveViewDialog.shareLabel')} checked={shared} onCheckedChange={setShared} />
          </div>
          <DialogDescription className="text-xs">
            {t('CamerasPage.saveViewDialog.summary', { layout, count: liveCameraIds.length })}
          </DialogDescription>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('CamerasPage.actions.cancel')}</Button>
          <Button type="submit" disabled={!name.trim() || saveMut.isPending}>
            {saveMut.isPending ? t('CamerasPage.actions.saving') : t('CamerasPage.actions.saveView')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Create Recording Template Dialog · replaces native prompt()
// ---------------------------------------------------------------------------

function CreateTemplateDialog({
  open,
  onOpenChange,
  onSubmit,
  isPending,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onSubmit: (values: { name: string; description?: string }) => void;
  isPending: boolean;
}) {
  const { t } = useTranslation('cameras');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');

  // Reset fields each time the dialog opens.
  useEffect(() => {
    if (open) { setName(''); setDescription(''); }
  }, [open]);

  const submit = () => {
    const trimmed = name.trim();
    if (!trimmed) return;
    onSubmit({ name: trimmed, description: description.trim() || undefined });
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-sm">
        <DialogHeader>
          <DialogTitle>{t('CamerasPage.templates.createDialogTitle')}</DialogTitle>
          <DialogDescription>{t('CamerasPage.templates.createDialogDescription')}</DialogDescription>
        </DialogHeader>
        <div className="space-y-4 py-2">
          <div className="space-y-2">
            <Label>{t('CamerasPage.templates.nameLabel')} <span className="text-destructive">*</span></Label>
            <Input aria-required="true" aria-label={t('CamerasPage.templates.nameLabel')}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t('CamerasPage.templates.namePlaceholder')}
              autoFocus
              onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); submit(); } }}
            />
          </div>
          <div className="space-y-2">
            <Label>{t('CamerasPage.templates.descriptionLabel')} <span className="text-muted-foreground text-xs">{t('CamerasPage.groupDialog.optional')}</span></Label>
            <Input aria-label={t('CamerasPage.templates.descriptionLabel')}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder={t('CamerasPage.templates.descriptionPlaceholder')}
            />
          </div>
          <p className="text-xs text-muted-foreground">{t('CamerasPage.templates.newRecords', { schedule: describeSchedule(t, NEW_TEMPLATE_SCHEDULE) })}</p>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>{t('CamerasPage.actions.cancel')}</Button>
          <Button onClick={submit} disabled={!name.trim() || isPending}>
            {isPending ? t('CamerasPage.actions.saving') : t('CamerasPage.actions.create')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Sidebar · Groups + Filters
// ---------------------------------------------------------------------------

function CameraSidebar({
  filters,
  onFiltersChange,
  groups,
  cameras,
  total,
  onCreateGroup,
  onEditGroup,
  onDeleteGroup,
  groupsRead,
  className,
}: {
  className?: string;
  filters: Filters;
  onFiltersChange: (f: Filters) => void;
  groups: CameraGroup[];
  cameras: CameraDevice[];
  onCreateGroup: () => void;
  onEditGroup: (group: CameraGroup) => void;
  /** All cameras of the site; `cameras` is one page of those the search finds. */
  total?: number;
  onDeleteGroup: (group: CameraGroup) => void;
  /** The groups read failed: say so, with a retry, instead of listing no groups. */
  groupsRead?: { error: unknown; retry: () => void };
}) {
  const { t } = useTranslation('cameras');
  // The server's own rule for a change here (modules/cameras/api.py).
  const mayManage = useMayWrite('cameras.manage');
  const vendors = useMemo(
    () => [...new Set(cameras.map((c) => c.vendor).filter(Boolean))] as string[],
    [cameras],
  );

  const floors = useMemo(
    () => [...new Set(cameras.map((c) => c.floor).filter(Boolean))] as string[],
    [cameras],
  );

  const [filtersExpanded, setFiltersExpanded] = useState(true);
  const [groupsExpanded, setGroupsExpanded] = useState(true);

  const activeFilterCount = [
    filters.status !== 'all',
    filters.vendor !== 'all',
    filters.hasPtz !== null,
    filters.hasAudio !== null,
    filters.groupId !== null,
    filters.floor !== 'all',
  ].filter(Boolean).length;

  return (
    <aside className={cn('w-60 flex-shrink-0 space-y-1 overflow-y-auto pr-1', className ?? 'max-h-[calc(100vh-120px)] hidden lg:block')}>
      {/* Groups */}
      <div className="rounded-lg border bg-card">
        <button
          aria-expanded={groupsExpanded}
          onClick={() => setGroupsExpanded(!groupsExpanded)}
          className="flex items-center justify-between w-full p-3 text-sm font-medium hover:bg-muted/50 rounded-t-lg"
        >
          <span className="flex items-center gap-2"><Folder className="h-4 w-4" /> {t('CamerasPage.sidebar.groups')}</span>
          {groupsExpanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
        </button>
        {groupsExpanded && (
          <div className="px-2 pb-2 space-y-0.5">
            <button
              aria-pressed={filters.groupId === null}
              onClick={() => onFiltersChange({ ...filters, groupId: null })}
              className={cn(
                'w-full flex items-center justify-between rounded px-2 py-1.5 text-sm hover:bg-muted/50',
                filters.groupId === null && 'bg-primary/10 text-primary font-medium',
              )}
            >
              <span>{t('CamerasPage.sidebar.allCameras')}</span>
              {total !== undefined && <Badge variant="secondary" className="text-[10px] px-1.5">{total}</Badge>}
            </button>

            {groupsRead && <ErrorState variant="compact" error={groupsRead.error} onRetry={groupsRead.retry} />}
            {groups.map((g) => (
              // The button beside Edit and Delete, not around them.
              <div
                key={g.id}
                className={cn(
                  'flex items-center rounded pr-2 text-sm hover:bg-muted/50 group/g',
                  filters.groupId === g.id && 'bg-primary/10 text-primary font-medium',
                )}
              >
                <button
                  type="button"
                  aria-pressed={filters.groupId === g.id}
                  onClick={() => onFiltersChange({ ...filters, groupId: g.id })}
                  className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 rounded py-1.5 pl-2 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <span className="h-2.5 w-2.5 rounded-full flex-shrink-0" style={{ backgroundColor: g.color }} />
                  <span title={g.name} className="truncate">{g.name}</span>
                </button>
                <div className="flex flex-shrink-0 items-center gap-1 pl-1">
                  <Badge variant="secondary" className="text-[10px] px-1.5">{g.camera_count}</Badge>
                  <Button
                    disabled={!mayManage}
                    variant="ghost"
                    size="icon"
                    className="h-5 w-5 opacity-0 group-hover/g:opacity-100 focus-visible:opacity-100 pointer-coarse:h-6 pointer-coarse:w-6 pointer-coarse:opacity-100"
                    aria-label={t('CamerasPage.sidebar.editGroupAria', { name: g.name })} title={t('CamerasPage.sidebar.editGroupAria', { name: g.name })}
                    onClick={() => onEditGroup(g)}
                  >
                    <Pencil className="h-3 w-3 text-muted-foreground" />
                  </Button>
                  <Button
                    disabled={!mayManage}
                    variant="ghost"
                    size="icon"
                    className="h-5 w-5 opacity-0 group-hover/g:opacity-100 focus-visible:opacity-100 pointer-coarse:h-6 pointer-coarse:w-6 pointer-coarse:opacity-100"
                    aria-label={t('CamerasPage.sidebar.deleteGroupAria', { name: g.name })} title={t('CamerasPage.sidebar.deleteGroupAria', { name: g.name })}
                    onClick={() => onDeleteGroup(g)}
                  >
                    <Trash2 className="h-3 w-3 text-muted-foreground" />
                  </Button>
                </div>
              </div>
            ))}

            <Button disabled={!mayManage} variant="ghost" size="sm" className="w-full justify-start gap-2 text-xs" onClick={onCreateGroup}>
              <FolderPlus className="h-3.5 w-3.5" /> {t('CamerasPage.sidebar.newGroup')}
            </Button>
          </div>
        )}
      </div>

      {/* Filters */}
      <div className="rounded-lg border bg-card">
        <button
          aria-expanded={filtersExpanded}
          onClick={() => setFiltersExpanded(!filtersExpanded)}
          className="flex items-center justify-between w-full p-3 text-sm font-medium hover:bg-muted/50 rounded-t-lg"
        >
          <span className="flex items-center gap-2">
            <Filter className="h-4 w-4" />
            {t('CamerasPage.sidebar.filters')}
            {activeFilterCount > 0 && (
              <Badge variant="default" className="text-[10px] px-1.5 py-0">{activeFilterCount}</Badge>
            )}
          </span>
          {filtersExpanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
        </button>
        {filtersExpanded && (
          <div className="px-3 pb-3 space-y-3">
            <div className="space-y-1">
              <Label className="text-xs text-muted-foreground">{t('CamerasPage.filters.statusLabel')}</Label>
              <Select value={filters.status} onValueChange={(v) => onFiltersChange({ ...filters, status: v })}>
                <SelectTrigger aria-label={t('CamerasPage.filters.statusLabel')} className="h-8 text-xs">
                  <SelectValue placeholder={t('CamerasPage.filters.all')} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t('CamerasPage.filters.allStatuses')}</SelectItem>
                  <SelectItem value="online">{t('CamerasPage.status.online')}</SelectItem>
                  <SelectItem value="offline">{t('CamerasPage.status.offline')}</SelectItem>
                  <SelectItem value="recording">{t('CamerasPage.status.recording')}</SelectItem>
                  <SelectItem value="error">{t('CamerasPage.status.error')}</SelectItem>
                  <SelectItem value="unknown">{t('CamerasPage.status.unknown')}</SelectItem>
                  <SelectItem value="maintenance">{t('common:statusValues.maintenance')}</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {vendors.length > 0 && (
              <div className="space-y-1">
                <Label className="text-xs text-muted-foreground">{t('CamerasPage.filters.vendorLabel')}</Label>
                <Select value={filters.vendor} onValueChange={(v) => onFiltersChange({ ...filters, vendor: v })}>
                  <SelectTrigger aria-label={t('CamerasPage.filters.vendorLabel')} className="h-8 text-xs">
                    <SelectValue placeholder={t('CamerasPage.filters.all')} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t('CamerasPage.filters.allVendors')}</SelectItem>
                    {vendors.map((v) => (
                      <SelectItem key={v} value={v}>{vendorLabel(v)}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            )}

            {floors.length > 0 && (
              <div className="space-y-1">
                <Label className="text-xs text-muted-foreground">{t('CamerasPage.filters.floorLabel')}</Label>
                <Select value={filters.floor} onValueChange={(v) => onFiltersChange({ ...filters, floor: v })}>
                  <SelectTrigger aria-label={t('CamerasPage.filters.floorLabel')} className="h-8 text-xs">
                    <SelectValue placeholder={t('CamerasPage.filters.all')} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t('CamerasPage.filters.allFloors')}</SelectItem>
                    {floors.map((f) => (
                      <SelectItem key={f} value={f}>{f}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            )}

            <div className="space-y-2">
              <Label className="text-xs text-muted-foreground">{t('CamerasPage.filters.featuresLabel')}</Label>
              <label className="flex items-center gap-2 text-xs cursor-pointer">
                <Checkbox
                  checked={filters.hasPtz === true}
                  onCheckedChange={(v) => onFiltersChange({ ...filters, hasPtz: v ? true : null })}
                />
                {t('CamerasPage.filters.ptzOnly')}
              </label>
              <label className="flex items-center gap-2 text-xs cursor-pointer">
                <Checkbox
                  checked={filters.hasAudio === true}
                  onCheckedChange={(v) => onFiltersChange({ ...filters, hasAudio: v ? true : null })}
                />
                {t('CamerasPage.filters.audioOnly')}
              </label>
            </div>

            {activeFilterCount > 0 && (
              <Button
                variant="ghost"
                size="sm"
                className="w-full text-xs"
                onClick={() => onFiltersChange({ ...DEFAULT_FILTERS, search: filters.search })}
              >
                {t('CamerasPage.filters.clearFilters')}
              </Button>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}

// ===========================================================================
// MAIN PAGE COMPONENT
// ===========================================================================

const EVENT_COLORS: Record<string, string> = {
  motion: 'bg-info/10 text-info',
  line_cross: 'bg-purple-500/10 text-purple-700 dark:text-purple-400',
  intrusion: 'bg-destructive/10 text-destructive',
  tamper: 'bg-warning/10 text-warning',
  video_loss: 'bg-destructive/10 text-destructive',
  face: 'bg-cyan-500/10 text-cyan-700 dark:text-cyan-400',
};

const VALID_VIEW_MODES = new Set<ViewMode>(['grid', 'list', 'live', 'events', 'health']);

export default function CamerasPage() {
  const { t } = useTranslation('cameras');
  // The server's own rules (modules/cameras/api.py): cameras, groups, views, templates and events, and adding a device.
  const mayManage = useMayWrite('cameras.manage');
  const mayWriteAt = useMayWriteAt();
  const mayAdd = useMayWrite('cameras.nvr');
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();

  // Top-level 2-tab split: Dashboard (visual modes) vs List (canonical table).
  // Pathname drives the active tab so it survives reload + bookmark.
  const isListTab = location.pathname === '/cameras/list';
  const activeTab: 'dashboard' | 'list' = isListTab ? 'list' : 'dashboard';

  // Deep-link: read initial state from URL search params
  const [viewMode, setViewModeState] = useState<ViewMode>(() => {
    if (location.pathname === '/cameras/list') return 'list';
    const v = searchParams.get('view') as ViewMode;
    return v && VALID_VIEW_MODES.has(v) ? v : 'grid';
  });
  // The page stays mounted across Dashboard and List (filters, search and the
  // selection survive the switch), so remember which dashboard view to return to.
  const dashboardViewRef = useRef<ViewMode>(viewMode === 'list' ? 'grid' : viewMode);
  const handleTabChange = useCallback((v: string) => {
    if (v === 'list') {
      navigate('/cameras/list', { replace: true });
      return;
    }
    const view = dashboardViewRef.current;
    navigate(view === 'grid' ? '/cameras' : `/cameras?view=${view}`, { replace: true });
  }, [navigate]);
  const [filters, setFilters] = useState<Filters>(() => ({
    ...DEFAULT_FILTERS,
    status: searchParams.get('status') || 'all',
    search: searchParams.get('search') || '',
    groupId: searchParams.get('group') || null,
  }));
  const [wallLayout, setWallLayoutState] = useState<WallLayout>(() => wallLayoutFrom(searchParams));
  const [wallCameraIds, setWallCameraIdsState] = useState<string[]>(() => {
    const c = searchParams.get('cameras');
    return c ? c.split(',').filter(Boolean) : [];
  });
  // What the wall shows, also when it fills itself: "Save view" saved 0 cameras of a full wall.
  const [shownWallIds, setShownWallIds] = useState<string[]>([]);
  const [selectedCamera, setSelectedCamera] = useState<CameraDevice | null>(null);
  const [liveViewOpen, setLiveViewOpen] = useState(false);
  const [streamingPaused, setStreamingPaused] = useState(false);
  const [showAddDevice, setShowAddDevice] = useState(false);
  const [showGroupDialog, setShowGroupDialog] = useState(false);
  const [editGroup, setEditGroup] = useState<CameraGroup | null>(null);
  const openGroupDialog = (group: CameraGroup | null) => {
    setEditGroup(group);
    setShowGroupDialog(true);
  };
  const [showFilterSheet, setShowFilterSheet] = useState(false);
  const [showSaveView, setShowSaveView] = useState(false);
  const [selectionMode, setSelectionMode] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  // Confirmation / prompt dialogs (replace native confirm()/prompt())
  const [deleteGroupTarget, setDeleteGroupTarget] = useState<CameraGroup | null>(null);
  const [deleteViewTarget, setDeleteViewTarget] = useState<CameraView | null>(null);
  const [deleteTemplateTarget, setDeleteTemplateTarget] = useState<{ id: string; name: string } | null>(null);
  const [bulkDeleteOpen, setBulkDeleteOpen] = useState(false);
  const [showCreateTemplate, setShowCreateTemplate] = useState(false);

  // Deep-link: sync state → URL search params
  const setViewMode = useCallback((mode: ViewMode) => {
    setViewModeState(mode);
    // Clear event selection when leaving events tab to avoid stale state
    if (mode !== 'events') setSelectedEventIds(new Set());
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      if (mode === 'grid') next.delete('view'); else next.set('view', mode);
      return next;
    }, { replace: true });
  }, [setSearchParams]);

  // Force list viewMode + always-on selection when on /cameras/list. A layout
  // effect, so the tab never paints a frame of the other tab's view.
  useLayoutEffect(() => {
    if (isListTab) {
      if (viewMode !== 'list') {
        dashboardViewRef.current = viewMode;
        setViewModeState('list');
      }
      setSelectionMode(true);
    } else if (viewMode === 'list') {
      setViewModeState(dashboardViewRef.current);
      // Back on the dashboard: show a selection made in the list, or leave the
      // list's always-on selection mode behind.
      setSelectionMode(selectedIds.size > 0);
    }
  }, [isListTab, viewMode, selectedIds]);

  const setWallLayout = useCallback((layout: WallLayout) => {
    setWallLayoutState(layout);
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      putWallLayout(next, layout);
      return next;
    }, { replace: true });
  }, [setSearchParams]);

  const setWallCameraIds = useCallback((ids: string[]) => {
    setWallCameraIdsState(ids);
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      if (ids.length === 0) next.delete('cameras'); else next.set('cameras', ids.join(','));
      return next;
    }, { replace: true });
  }, [setSearchParams]);

  // Site context
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // ---- Server-driven list pagination ----
  // The camera fleet can exceed the backend page cap (100), so the list is paged
  // server-side: search + status + site are forwarded to the backend (and live in
  // the queryKey), `total` comes back in the response, and prev/next walk `offset`.
  // This makes every camera reachable and keeps search/status filtering correct
  // across the whole fleet (not just the first page).
  const PAGE_SIZE = 100; // backend Query(le=100) cap
  const [listOffset, setListOffset] = useState(0);

  // Debounce the free-text search so we don't fire a request per keystroke.
  const [debouncedSearch, setDebouncedSearch] = useState(filters.search);
  useEffect(() => {
    const h = setTimeout(() => setDebouncedSearch(filters.search), 300);
    return () => clearTimeout(h);
  }, [filters.search]);

  // Reset to the first page whenever a server-side filter (search/status/site)
  // changes, otherwise we could land on an out-of-range offset.
  useEffect(() => {
    setListOffset(0);
  }, [debouncedSearch, filters.status, selectedSiteId]);

  // Data queries
  const camerasKey = [
    'cameras',
    {
      siteId: selectedSiteId,
      search: debouncedSearch || undefined,
      status: filters.status !== 'all' ? filters.status : undefined,
      limit: PAGE_SIZE,
      offset: listOffset,
    },
  ];
  const { data: lastRead, isLoading, isError, error: camerasError, refetch, isPlaceholderData: camerasWait } = useQuery({
    queryKey: camerasKey,
    placeholderData: keepWhilePaging(camerasKey, 'offset'),
    queryFn: async () =>
      (
        await camerasApi.getAll({
          site_id: selectedSiteId || undefined,
          search: debouncedSearch || undefined,
          status: filters.status !== 'all' ? filters.status : undefined,
          limit: PAGE_SIZE,
          offset: listOffset,
        })
      ).data,
    refetchInterval: pollUntilFinal(30_000),   // auto-refresh status every 30s
    staleTime: 10_000,          // avoid unnecessary refetches within 10s
  });
  const camerasData = isAccessGone(camerasError) ? undefined : lastRead;

  const { data: groupsData, isError: groupsError, error: groupsLoadError, refetch: refetchGroups } = useQuery({
    queryKey: ['camera-groups', { siteId: selectedSiteId }],
    queryFn: async () => (await camerasApi.listGroups()).data,
  });

  const { data: viewsData } = useQuery({
    queryKey: ['camera-views', { siteId: selectedSiteId }],
    queryFn: async () => (await camerasApi.listViews()).data,
  });

  // Fetch group members for filtering when a group is selected
  const { data: activeGroupData, isError: groupReadError, error: groupReadLoadError, refetch: refetchGroup } = useQuery({
    queryKey: ['camera-group-detail', filters.groupId],
    queryFn: () => filters.groupId ? camerasApi.getGroup(filters.groupId) : null,
    enabled: !!filters.groupId,
  });

  const cameras: CameraDevice[] = useMemo(() => camerasData?.items ?? [], [camerasData?.items]);
  // Server-reported total under the active search/status/site filters (for paging).
  const totalCameras: number = camerasData?.total ?? cameras.length;
  // Deleting the last cameras of the last server page left an empty page past the end (lib/paging.ts).
  useEffect(() => {
    if (camerasData && listOffset > 0) {
      const back = clampOffset(listOffset, PAGE_SIZE, totalCameras);
      if (back !== listOffset) setListOffset(back);
    }
  }, [camerasData, listOffset, totalCameras]);
  const groups: CameraGroup[] = groupsData?.items || [];
  const views: CameraView[] = viewsData?.items || [];

  // Mutations
  const deleteGroupMut = useMutation({
    mutationFn: (id: string) => camerasApi.deleteGroup(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['camera-groups'] });
      if (filters.groupId) setFilters((f) => ({ ...f, groupId: null }));
    },
    onError: (err) => {
      toast({ title: t('CamerasPage.toasts.deleteGroupFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any, duration: 5000 });
    },
  });

  const deleteViewMut = useMutation({
    mutationFn: (id: string) => camerasApi.deleteView(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['camera-views'] }),
    onError: (err) => {
      toast({ title: t('CamerasPage.toasts.deleteViewFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any, duration: 5000 });
    },
  });

  // ----------- Events queries -----------
  const [eventFilters, setEventFilters] = useState<{
    event_type: string; acknowledged: string; limit: number; offset: number;
  }>({ event_type: 'all', acknowledged: 'all', limit: 50, offset: 0 });

  const { data: eventsData, refetch: refetchEvents, isLoading: eventsLoading, isError: eventsError, isPlaceholderData: eventsWait } = useQuery({
    queryKey: ['camera-events', eventFilters],
    placeholderData: keepWhilePaging(['camera-events', eventFilters], 'offset'),
    queryFn: async () => {
      const params: Record<string, unknown> = { limit: eventFilters.limit, offset: eventFilters.offset };
      if (eventFilters.event_type !== 'all') params.event_type = eventFilters.event_type;
      if (eventFilters.acknowledged === 'true') params.acknowledged = true;
      if (eventFilters.acknowledged === 'false') params.acknowledged = false;
      return (await camerasApi.getEvents(params as any)).data;
    },
    enabled: viewMode === 'events',
    refetchInterval: viewMode === 'events' ? 15_000 : false,
  });

  const [eventsOffset, eventsList] = usePageTurn(eventFilters.offset, eventsWait);

  // The events are those of all sites, whatever this page is filtered on.
  const eventCameras = useAllCameras(viewMode === 'events');
  const sites = useSiteStore((s) => s.sites);

  // Acknowledging the last events of the last page under "Unacknowledged" left an empty page past the end.
  useEffect(() => {
    if (!eventsData || eventFilters.offset === 0) return;
    const back = clampOffset(eventFilters.offset, eventFilters.limit, eventsData.total ?? 0);
    if (back !== eventFilters.offset) setEventFilters((f) => ({ ...f, offset: back }));
  }, [eventsData, eventFilters.offset, eventFilters.limit]);

  const { data: unackCountData } = useQuery({
    queryKey: ['camera-events-unack-count'],
    queryFn: async () => (await camerasApi.getUnacknowledgedCount()).data,
    refetchInterval: pollUntilFinal(30_000),
  });
  const unacknowledgedCount = unackCountData?.count ?? 0;

  const [selectedEventIds, setSelectedEventIds] = useState<Set<string>>(new Set());
  // Acknowledge takes the ticked events on the page shown and not yet acknowledged. Until 2026-12-08 it took every
  // ticked id: events ticked under another type or status filter, or on another page, were acknowledged unseen and
  // counted in "Acknowledge N".
  const selectedShownEventIds = useMemo(
    () => (eventsData?.items ?? [])
      .filter((e: { id: string; is_acknowledged?: boolean }) => selectedEventIds.has(e.id) && !e.is_acknowledged)
      .map((e: { id: string }) => e.id),
    [eventsData, selectedEventIds],
  );

  const ackEventMut = useMutation({
    mutationFn: (eventId: string) => camerasApi.acknowledgeEvent(eventId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['camera-events'] });
      queryClient.invalidateQueries({ queryKey: ['camera-events-unack-count'] });
    },
    onError: (err) => toast({ title: t('CamerasPage.toasts.ackEventFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }),
  });

  const bulkAckMut = useMutation({
    mutationFn: (ids: string[]) => camerasApi.bulkAcknowledgeEvents(ids),
    onSuccess: (res, ids) => {
      queryClient.invalidateQueries({ queryKey: ['camera-events'] });
      queryClient.invalidateQueries({ queryKey: ['camera-events-unack-count'] });
      setSelectedEventIds(new Set());
      const leftOut = res.data?.left_out ?? 0;
      toast({
        title: t('CamerasPage.toasts.eventsAcknowledged', { count: res.data?.acknowledged_count ?? ids.length }),
        description: leftOut > 0 ? t('common:CameraEventAlerts.feed.leftOut', { count: leftOut }) : undefined,
      });
    },
    onError: (err) => toast({ title: t('CamerasPage.toasts.ackEventsFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }),
  });

  // ----------- Fleet health query -----------
  const { data: fleetHealthData, isLoading: healthLoading, isError: healthError } = useQuery({
    queryKey: ['camera-fleet-health'],
    queryFn: async () => (await camerasApi.getFleetHealth()).data,
    enabled: viewMode === 'health',
    refetchInterval: viewMode === 'health' ? 30_000 : false,
  });

  // Per-camera health for cards (lightweight poll)
  const { data: cameraHealthMap } = useQuery({
    queryKey: ['camera-health-batch', cameras.map((c) => c.id).join(',')],
    queryFn: async () => {
      const onlineCams = cameras.filter((c) => c.status === 'online' || c.status === 'recording').slice(0, 50);
      const results = await Promise.allSettled(
        onlineCams.map((c) => camerasApi.getHealth(String(c.id)).then((r) => ({ id: String(c.id), ...r.data }))),
      );
      const map: Record<string, { is_online: boolean; frame_rate?: number; bitrate_kbps?: number }> = {};
      for (const r of results) {
        if (r.status === 'fulfilled' && r.value) {
          const v = r.value;
          map[v.id] = {
            is_online: v.is_online,
            frame_rate: v.frame_rate ?? undefined,
            bitrate_kbps: v.bitrate_kbps ?? undefined,
          };
        }
      }
      return map;
    },
    enabled: cameras.length > 0,
    refetchInterval: pollUntilFinal(60_000),
    staleTime: 30_000,
  });

  // ----------- Recording templates -----------
  const templatesQuery = useQuery({
    queryKey: ['recording-templates'],
    queryFn: async () => (await camerasApi.listRecordingTemplates()).data,
  });
  const { data: templatesData, refetch: refetchTemplates } = templatesQuery;
  const templates: { id: string; name: string; description?: string; is_builtin?: boolean; schedule: Record<string, unknown> }[] = templatesData || [];

  const deleteTemplateMut = useMutation({
    mutationFn: (id: string) => camerasApi.deleteRecordingTemplate(id),
    onSuccess: () => { refetchTemplates(); toast({ title: t('CamerasPage.toasts.templateDeleted') }); },
    onError: (err) => toast({ title: t('CamerasPage.toasts.deleteTemplateFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }),
  });

  const createTemplateMut = useMutation({
    mutationFn: ({ name, description }: { name: string; description?: string }) =>
      camerasApi.createRecordingTemplate({
        name,
        description,
        schedule: NEW_TEMPLATE_SCHEDULE,
      }),
    onSuccess: (_res, vars) => {
      refetchTemplates();
      setShowCreateTemplate(false);
      toast({ title: t('CamerasPage.toasts.templateCreated', { name: vars.name }) });
    },
    onError: (err) => toast({ title: t('CamerasPage.toasts.createTemplateFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }),
  });

  const applyTemplateMut = useMutation({
    mutationFn: async ({ ids, schedule }: { ids: string[]; schedule: Record<string, unknown> }) => {
      const body = templateToRecordingSchedule(schedule);
      const results = await Promise.allSettled(ids.map((id) => camerasApi.setRecordingSchedule(id, body)));
      return { total: ids.length, failures: results.filter((r) => r.status === 'rejected').map((r) => r.reason as unknown) };
    },
    onSuccess: ({ total, failures }, { ids }) => {
      // The camera's own form kept the schedule from before, and a save there brought it back.
      ids.forEach((id) => void queryClient.invalidateQueries({ queryKey: ['cameras', id, 'recording-schedule'] }));
      if (failures.length === 0) {
        toast({ title: t('CamerasPage.toasts.scheduleApplied', { count: total }) });
        return;
      }
      toast({
        title: failures.length === total
          ? t('CamerasPage.toasts.applyScheduleFailed')
          : t('CamerasPage.toasts.scheduleAppliedPartial', { count: total, succeeded: total - failures.length, total, failed: failures.length }),
        description: getApiErrorMessage(failures[0]),
        variant: 'destructive' as any,
      });
    },
  });

  // Applying replaces what is on the recorder, on every selected camera at once: say what it becomes, and ask.
  const applyTemplate = async (tpl: { name: string; schedule: Record<string, unknown> }) => {
    const ids = selectedShownIds;
    const agreed = await confirm({
      title: t('CamerasPage.templates.applyTitle', { name: tpl.name }),
      description: t(leavesDaysAlone(tpl.schedule) ? 'CamerasPage.templates.applyDescriptionDays' : 'CamerasPage.templates.applyDescription', { schedule: describeSchedule(t, tpl.schedule) }),
      count: ids.length,
      items: cameras.filter((c) => ids.includes(String(c.id))).map((c) => c.name),
      confirmLabel: t('CamerasPage.templates.applyConfirm'),
      destructive: true,
    });
    if (agreed) applyTemplateMut.mutate({ ids, schedule: tpl.schedule });
  };

  // ----------- Bulk camera mutations -----------
  const bulkDeleteMut = useMutation({
    mutationFn: async (ids: string[]) => {
      const results = await Promise.allSettled(ids.map((id) => camerasApi.delete(id)));
      const failed = results.filter((r) => r.status === 'rejected').length;
      return { total: ids.length, failed };
    },
    onSuccess: ({ total, failed }) => {
      queryClient.invalidateQueries({ queryKey: ['cameras'] });
      setSelectedIds(new Set());
      setSelectionMode(false);
      if (failed === 0) {
        toast({ title: t('CamerasPage.toasts.camerasDeleted', { count: total }) });
      } else {
        toast({ title: t('CamerasPage.toasts.camerasDeletedPartial', { succeeded: total - failed, total, failed }), variant: 'destructive' as any });
      }
    },
    onError: (err) => toast({ title: t('CamerasPage.toasts.deleteCamerasFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }),
  });

  const bulkGroupAssignMut = useMutation({
    mutationFn: ({ groupId, cameraIds }: { groupId: string; cameraIds: string[] }) =>
      camerasApi.updateGroup(groupId, { add_camera_ids: cameraIds }),
    onSuccess: (_res, { groupId }) => {
      queryClient.invalidateQueries({ queryKey: ['camera-groups'] });
      // The page filters by it: a group on screen did not show the cameras just added.
      queryClient.invalidateQueries({ queryKey: ['camera-group-detail', groupId] });
      setSelectedIds(new Set());
      toast({ title: t('CamerasPage.toasts.camerasAddedToGroup') });
    },
    onError: (err) => toast({ title: t('CamerasPage.toasts.assignGroupFailed'), description: getApiErrorMessage(err), variant: 'destructive' as any }),
  });

  // The cards and the header count every camera of the site. The list is one page of the filtered cameras: counted
  // from it, a status filter made the whole fleet read "0% reachable".
  const { data: statsData, isLoading: statsLoading, isError: statsError, refetch: refetchStats } = useQuery({
    queryKey: ['cameras', 'stats', selectedSiteId],
    queryFn: async () => (await camerasApi.getStats({ site_id: selectedSiteId || undefined })).data,
    refetchInterval: pollUntilFinal(30_000),
    staleTime: 10_000,
  });
  const stats = { total: statsData?.total ?? 0, online: statsData?.online ?? 0, offline: statsData?.offline ?? 0, error: statsData?.error ?? 0 };

  // Real-time camera event toasts (throttled per camera, max 1 per 10s)
  const toastThrottleRef = useRef<Map<string, number>>(new Map());
  const camerasRef = useRef(cameras);
  camerasRef.current = cameras;

  useEffect(() => {
    const eventLabels: Record<string, string> = {
      motion: t('CamerasPage.eventToasts.motion'),
      line_cross: t('CamerasPage.eventToasts.lineCross'),
      intrusion: t('CamerasPage.eventToasts.intrusion'),
      tamper: t('CamerasPage.eventToasts.tamper'),
      video_loss: t('CamerasPage.eventToasts.videoLoss'),
      face: t('CamerasPage.eventToasts.faceDetect'),
    };
    const throttleMap = toastThrottleRef.current;
    const THROTTLE_MS = 10_000;
    const handler = (e: Event) => {
      const detail = (e as CustomEvent).detail;
      if (!detail?.camera_id) return;

      // Per-camera throttle to prevent UI spam
      const now = Date.now();
      const lastToast = throttleMap.get(detail.camera_id) || 0;
      if (now - lastToast < THROTTLE_MS) return;
      throttleMap.set(detail.camera_id, now);

      const cam = camerasRef.current.find((c) => String(c.id) === detail.camera_id);
      const cameraName = cam?.name || detail.camera_name || t('CamerasPage.unknownCamera');
      const label = eventLabels[cameraEventKind(detail.event_type)] || cameraEventLabel(t, detail.event_type) || t('CamerasPage.eventToasts.genericEvent');
      toast({
        title: `${label} · ${cameraName}`,
        description: detail.description || cam?.location || cam?.ip_address || undefined,
        duration: 8000,
      });
    };
    window.addEventListener('freesdn:camera-event', handler);
    return () => window.removeEventListener('freesdn:camera-event', handler);
  }, [toast, t]);

  // Filtering · includes group membership check
  const groupCameraIds = useMemo(() => {
    if (!filters.groupId) return null;
    // Until the group's members are read, no camera is known to be in it: a pending or failed read showed every
    // camera under the group's name (until 2026-12-08).
    if (!activeGroupData?.data?.cameras) return new Set<string>();
    return new Set(activeGroupData.data.cameras.map((c: { camera_id: string }) => c.camera_id));
  }, [filters.groupId, activeGroupData]);

  const groupMembersUnknown = !!filters.groupId && !activeGroupData?.data?.cameras;

  const filteredCameras = useMemo(() => {
    let result = cameras;

    // NOTE: free-text search + status are applied SERVER-side (forwarded into the
    // query) so they span the whole fleet, not just the loaded page. The filters
    // below are client-side refinements over the current server page, the backend
    // /cameras list API does not (yet) accept vendor/ptz/audio/floor/group.

    // Group filter · only show cameras in the selected group
    if (groupCameraIds) {
      result = result.filter((c) => groupCameraIds.has(String(c.id)));
    }

    if (filters.vendor !== 'all') {
      result = result.filter((c) => c.vendor === filters.vendor);
    }

    if (filters.hasPtz === true) {
      result = result.filter((c) => c.has_ptz);
    }

    if (filters.hasAudio === true) {
      result = result.filter((c) => c.has_audio);
    }

    if (filters.floor !== 'all') {
      result = result.filter((c) => c.floor === filters.floor);
    }

    return result;
  }, [cameras, filters, groupCameraIds]);

  // Cameras are loaded but the sidebar filters hide them all: "no cameras configured" would be false
  // (review 2026-12-19). Clearing keeps the search, as the sidebar's own button does. The status is asked of the
  // server, which then sends none.
  const filtersHideAll = filteredCameras.length === 0 && (cameras.length > 0 || filters.status !== 'all');
  const filtersEmptyState = (
    <EmptyState
      icon={Camera}
      title={t('CamerasPage.empty.noMatchTitle')}
      action={{ label: t('CamerasPage.filters.clearFilters'), onClick: () => setFilters((f) => ({ ...DEFAULT_FILTERS, search: f.search })) }}
    />
  );

  // The list table follows the page's selection, so a bulk-bar "clear" unticks
  // its rows and a selection made on the dashboard shows up ticked in the list.
  const selectedListRows = useMemo(
    () => filteredCameras.filter((c) => selectedIds.has(String(c.id))),
    [filteredCameras, selectedIds],
  );
  // What a bulk action acts on, and counts: the selected cameras the search and filters leave showing. Until
  // 2026-12-08 the bulk actions took every selected id, so a camera picked on the grid and then hidden by a search was
  // deleted, grouped or put on the wall with the rest ("Delete 3 cameras" with one in view).
  const selectedShownIds = useMemo(() => selectedListRows.map((c) => String(c.id)), [selectedListRows]);

  // Grid pagination · 24 cameras per *grid* page to cap simultaneous snapshot
  // polling. This sub-pages WITHIN the current server page (up to PAGE_SIZE=100);
  // when the user pages past the loaded set, the server `offset` advances to fetch
  // the next slice of the fleet (see grid pager below).
  const CAMERAS_PER_PAGE = 24;
  const [gridPage, setGridPage] = useRememberedState<number>('gridPage', 0);

  // Reset the grid sub-page whenever the loaded server page or client refinements
  // change (new offset, new filter result, etc.).
  // Not on mount: a grid page remembered for Back or reload must hold.
  // The next slice of the fleet starts at its first cards, and "Previous" ends at the last ones of the slice before
  // (see below, where the slice that is shown is known).
  const firstGridRun = useRef(true);
  useEffect(() => {
    if (firstGridRun.current) {
      firstGridRun.current = false;
      return;
    }
    setGridPage(0);
  }, [filters, setGridPage]);

  const paginatedCameras = useMemo(() => {
    const start = gridPage * CAMERAS_PER_PAGE;
    return filteredCameras.slice(start, start + CAMERAS_PER_PAGE);
  }, [filteredCameras, gridPage]);

  const gridPageCount = Math.ceil(filteredCameras.length / CAMERAS_PER_PAGE);
  // The grid page is remembered across visits, and deleting or filtering away the last cameras of the last grid page
  // left it past the end: an empty grid with cameras on the earlier pages.
  useEffect(() => {
    if (!isLoading && gridPage !== clampPage(gridPage, gridPageCount)) setGridPage(clampPage(gridPage, gridPageCount));
  }, [isLoading, gridPage, gridPageCount, setGridPage]);

  // Server-page navigation (shared by grid + list). `total` is the server count
  // under the active search/status/site filters; client-only refinements (vendor,
  // ptz, audio, floor, group) narrow the current page but don't change it.
  const [shownOffset, camerasList] = usePageTurn(listOffset, camerasWait);
  const [gridOffset, setGridOffset] = useState(shownOffset);
  const [turnedBack, setTurnedBack] = useState(false);
  if (gridOffset !== shownOffset) {
    // Before the new cards are drawn: "Next" would go off for a moment, and the keyboard focus with it.
    setGridOffset(shownOffset);
    setGridPage(turnedBack ? Math.max(0, gridPageCount - 1) : 0);
    setTurnedBack(false);
  }
  const hasPrevServerPage = shownOffset > 0;
  const hasNextServerPage = shownOffset + cameras.length < totalCameras;
  const serverPageNum = Math.floor(shownOffset / PAGE_SIZE) + 1;
  const serverPageCount = Math.max(1, Math.ceil(totalCameras / PAGE_SIZE));
  const goPrevServerPage = useCallback(
    () => setListOffset((o) => Math.max(0, o - PAGE_SIZE)),
    [],
  );
  const goNextServerPage = useCallback(() => setListOffset((o) => o + PAGE_SIZE), []);

  // Whether client refinements are active (vendor/ptz/audio/floor/group). When
  // they are, prev/next still walk the fleet but we annotate that the page is filtered.
  const clientRefinementActive =
    filters.vendor !== 'all' ||
    filters.hasPtz !== null ||
    filters.hasAudio !== null ||
    filters.floor !== 'all' ||
    filters.groupId !== null;

  // Handlers
  const handleViewStream = useCallback((camera: CameraDevice) => {
    setSelectedCamera(camera);
    setLiveViewOpen(true);
  }, []);

  const handleOpenDetail = useCallback((camera: CameraDevice) => {
    navigate(`/cameras/${camera.id}`);
  }, [navigate]);

  const handleSelect = useCallback((id: string, checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id); else next.delete(id);
      return next;
    });
  }, []);

  // The live wall is a view of the Dashboard tab. From the List tab that is a navigation: setting the view alone was
  // undone by the effect that keeps the list a list. The wall reads its layout and cameras once, so opening it with
  // others needs a new key (a counter: the user's own changes on the wall must not remount it).
  const [wallKey, setWallKey] = useState(0);
  const openLiveWall = useCallback((wall?: { layout?: WallLayout; cameraIds: string[] }) => {
    const layout = wall?.layout ?? wallLayout;
    const ids = wall?.cameraIds ?? wallCameraIds;
    if (wall) {
      setWallLayoutState(layout);
      setWallCameraIdsState(ids);
      setWallKey((k) => k + 1);
    }
    dashboardViewRef.current = 'live';
    setViewModeState('live');
    setSelectedEventIds(new Set());
    const next = new URLSearchParams(searchParams);
    next.set('view', 'live');
    putWallLayout(next, layout);
    if (ids.length === 0) next.delete('cameras'); else next.set('cameras', ids.join(','));
    navigate(`/cameras?${next}`, { replace: !isListTab });
  }, [wallLayout, wallCameraIds, searchParams, navigate, isListTab]);

  const handlePlayAll = useCallback(() => openLiveWall(), [openLiveWall]);

  const handleLoadView = useCallback((view: CameraView) => {
    openLiveWall({ layout: (view.layout || '4x4') as WallLayout, cameraIds: view.camera_ids });
  }, [openLiveWall]);

  const handleAddToLive = useCallback(() => {
    openLiveWall({ cameraIds: selectedShownIds });
    setSelectedIds(new Set());
    setSelectionMode(false);
  }, [openLiveWall, selectedShownIds]);

  /** Open camera live view modal (from wall enlarge button) */
  const handleWallLiveView = useCallback((cameraId: string) => {
    const cam = cameras.find((c) => String(c.id) === cameraId);
    if (cam) {
      setSelectedCamera(cam);
      setLiveViewOpen(true);
    }
  }, [cameras]);

  /** Open camera detail page (from wall double-click) */
  const handleWallOpenDetail = useCallback((cameraId: string) => {
    navigate(`/cameras/${cameraId}`);
  }, [navigate]);

  // Table columns
  const columns: DataTableColumn<CameraDevice>[] = useMemo(() => [
    {
      id: 'name',
      header: t('CamerasPage.columns.camera'),
      accessorFn: (camera) => camera.name?.toLowerCase() ?? '',
      cell: (camera) => (
        <div className="flex items-center gap-3">
          <div className="relative h-10 w-16 rounded bg-muted overflow-hidden flex-shrink-0">
            <SnapshotThumbnail cameraId={String(camera.id)} status={camera.status} paused={streamingPaused} />
          </div>
          <div>
            <div className="font-medium">{camera.name}</div>
            <div className="text-xs text-muted-foreground">{camera.model || vendorLabel(camera.vendor) || t('CamerasPage.unknown')}</div>
          </div>
        </div>
      ),
    },
    {
      id: 'ip_address',
      header: t('CamerasPage.columns.ipAddress'),
      accessorFn: (camera) => camera.ip_address ?? '',
      cell: (camera) => <code className="text-xs">{camera.ip_address || '-'}</code>,
    },
    {
      id: 'location',
      header: t('CamerasPage.columns.location'),
      accessorFn: (camera) => camera.location?.toLowerCase() ?? '',
      cell: (camera) => <span className="text-sm">{camera.location || '-'}</span>,
    },
    {
      id: 'status',
      header: t('CamerasPage.columns.status'),
      accessorFn: (camera) => camera.status,
      cell: (camera) => <StatusBadge camera={camera} />,
    },
    {
      id: 'features',
      header: t('CamerasPage.columns.features'),
      sortable: false,
      cell: (camera) => (
        <div className="flex gap-1">
          {camera.has_ptz && <Badge variant="outline" className="text-[10px]">PTZ</Badge>}
          {camera.has_audio && <Badge variant="outline" className="text-[10px]">{t('CamerasPage.features.audio')}</Badge>}
          {camera.is_recording && <Badge variant="outline" className="text-[10px] text-destructive">REC</Badge>}
        </div>
      ),
    },
    {
      id: 'actions',
      header: '',
      sortable: false,
      cell: (camera) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button aria-label={t('CamerasPage.actions.menuFor', { name: camera.name })} title={t('CamerasPage.actions.menuFor', { name: camera.name })} variant="ghost" size="icon" className="h-8 w-8">
              <MoreHorizontal className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onClick={() => handleOpenDetail(camera)}>
              <Eye className="h-4 w-4 mr-2" /> {t('CamerasPage.actions.detail')}
            </DropdownMenuItem>
            <DropdownMenuItem onClick={() => handleViewStream(camera)}>
              <Video className="h-4 w-4 mr-2" /> {t('CamerasPage.actions.liveView')}
            </DropdownMenuItem>
            {camera.has_ptz && (
              <DropdownMenuItem onClick={() => navigate(`/cameras/${camera.id}/ptz`)}>
                <Move className="h-4 w-4 mr-2" /> {t('CamerasPage.actions.ptzControl')}
              </DropdownMenuItem>
            )}
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={() => navigate(`/cameras/${camera.id}`)}>
              <Settings className="h-4 w-4 mr-2" /> {t('CamerasPage.actions.settings')}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ], [handleOpenDetail, handleViewStream, navigate, streamingPaused, t]);

  // Wall cameras, convert CameraDevice[] to the shape CameraWall expects
  const wallCameras = useMemo(() =>
    cameras.map((c) => ({
      id: String(c.id),
      name: c.name,
      status: c.status as 'online' | 'offline' | 'recording' | 'error',
      ip_address: c.ip_address,
      location: c.location,
      has_ptz: c.has_ptz || false,
      has_audio: c.has_audio || false,
      is_recording: c.is_recording || c.status === 'recording',
      nvr_id: c.nvr_id,
      nvr: c.nvr,
    })),
    [cameras],
  );

  // ===========================================================================
  // RENDER
  // ===========================================================================

  return (
    <div className="space-y-4">
      {/* Header */}
      <PageHeader
        icon={Camera}
        title={t('CamerasPage.title')}
        description={t('CamerasPage.headerDescription', !statsData ? { total: '-', online: '-' } : { count: stats.total, total: stats.total, online: stats.online })}
        onRefresh={() => { void refetch(); void refetchStats(); }}
        refreshing={isLoading}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button asChild variant="outline" size="sm" className="gap-1.5"><Link to="/cameras/display?fill=true&mode=live">
              <Monitor className="h-4 w-4" /> {t('CamerasPage.actions.displayWall')}
            </Link></Button>
            <Button asChild variant="outline" size="sm" className="gap-1.5"><Link to="/cameras/playback">
              <Layers className="h-4 w-4" /> {t('CamerasPage.actions.multiPlayback')}
            </Link></Button>
            <Button variant="outline" size="sm" onClick={handlePlayAll} className="gap-1.5">
              <Play className="h-4 w-4" /> {t('CamerasPage.actions.liveWall')}
            </Button>
            {!isListTab && (
              <Button
                aria-pressed={selectionMode}
                variant={selectionMode ? 'secondary' : 'outline'}
                size="sm"
                onClick={() => { setSelectionMode(!selectionMode); setSelectedIds(new Set()); }}
                className="gap-1.5"
              >
                <Grip className="h-4 w-4" /> {t('CamerasPage.actions.select')}
              </Button>
            )}
            <Button disabled={!mayAdd} size="sm" onClick={() => setShowAddDevice(true)} className="gap-1.5">
              <Plus className="h-4 w-4" /> {t('CamerasPage.actions.addCamera')}
            </Button>
          </div>
        }
      />

      <ViewOnlyNote show={!mayManage && !mayAdd} />

      <StatsGrid
        columns={4}
        isLoading={statsLoading}
        unavailable={statsError && !statsData}
        stats={[
          {
            title: t('CamerasPage.stats.totalCameras'),
            value: stats.total,
            icon: Camera,
            variant: 'primary',
            description: t('CamerasPage.stats.allRegistered'),
          },
          {
            title: t('CamerasPage.stats.online'),
            value: stats.online,
            icon: CheckCircle,
            variant: 'success',
            description: stats.total > 0 ? t('CamerasPage.stats.reachable', { percent: Math.round((stats.online / stats.total) * 100) }) : t('CamerasPage.stats.noCameras'),
          },
          {
            title: t('CamerasPage.stats.recording'),
            // Not tracked yet: no sync sets a camera's recording state, so a count would always read 0.
            value: '-',
            icon: Activity,
            variant: 'info',
            description: t('CamerasPage.stats.recordingNotTracked'),
          },
          {
            title: t('CamerasPage.stats.issues'),
            value: stats.offline + stats.error,
            icon: AlertCircle,
            variant: 'destructive',
            description: t('CamerasPage.stats.issuesDescription', { count: stats.error, offline: stats.offline, errors: stats.error }),
          },
        ]}
      />

      {/* Top-level tab strip · Dashboard (visual modes) vs List (canonical table) */}
      <Tabs value={activeTab} onValueChange={handleTabChange}>
        <TabsList>
          <TabsTrigger value="dashboard" className="gap-1.5">
            <LayoutGrid className="h-4 w-4" />
            {t('CamerasPage.tabs.dashboard')}
          </TabsTrigger>
          <TabsTrigger value="list" className="gap-1.5">
            <List className="h-4 w-4" />
            {t('CamerasPage.tabs.list')}
            <span className="ml-1 rounded-full bg-muted px-1.5 py-0.5 text-[10px] font-medium leading-none text-muted-foreground">
              {!camerasData || groupMembersUnknown ? '-' : clientRefinementActive ? filteredCameras.length : totalCameras}
            </span>
          </TabsTrigger>
        </TabsList>
        {/* Both tabs show the page below, so their panels are empty: no stop for the Tab key. */}
        <TabsContent value="dashboard" tabIndex={-1} />
        <TabsContent value="list" tabIndex={-1} />
      </Tabs>

      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2 sm:gap-3">
        {/* The events are those of all cameras: a search or a status set here would change nothing in them. */}
        {viewMode !== 'events' && <SearchBar
          className="w-full min-w-0 sm:w-auto sm:max-w-sm"
          value={filters.search}
          onChange={(v) => setFilters((f) => ({ ...f, search: v }))}
          placeholder={t('CamerasPage.searchPlaceholder')}
          resultCount={clientRefinementActive ? filteredCameras.length : totalCameras}
          resultsPending={isLoading || filters.search !== debouncedSearch}
        />}

        {viewMode !== 'events' && <Select value={filters.status} onValueChange={(v) => setFilters((f) => ({ ...f, status: v }))}>
          <SelectTrigger aria-label={t('CamerasPage.filters.statusLabel')} className="w-auto min-w-[130px] max-w-[280px] h-9 text-xs lg:hidden">
            <SelectValue placeholder={t('CamerasPage.filters.statusLabel')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('CamerasPage.filters.all')}</SelectItem>
            <SelectItem value="online">{t('CamerasPage.status.online')}</SelectItem>
            <SelectItem value="offline">{t('CamerasPage.status.offline')}</SelectItem>
            <SelectItem value="recording">{t('CamerasPage.status.recording')}</SelectItem>
            <SelectItem value="error">{t('CamerasPage.status.error')}</SelectItem>
            <SelectItem value="unknown">{t('CamerasPage.status.unknown')}</SelectItem>
            <SelectItem value="maintenance">{t('common:statusValues.maintenance')}</SelectItem>
          </SelectContent>
        </Select>}

        {viewMode !== 'events' && viewMode !== 'health' && (
          <Button variant="outline" size="sm" className="h-9 gap-1.5 lg:hidden" onClick={() => setShowFilterSheet(true)}>
            <Filter className="h-4 w-4" /> {t('CamerasPage.sidebar.filters')}
          </Button>
        )}

        <div className="flex-1" />

        {/* Saved views */}
        {views.length > 0 && (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="outline" size="sm" className="gap-1.5" aria-label={t('CamerasPage.actions.views')}>
                <Layers className="h-4 w-4" /> <span className="hidden sm:inline">{t('CamerasPage.actions.views')}</span>
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-52">
              {views.map((v) => (
                <DropdownMenuItem key={v.id} onClick={() => handleLoadView(v)} className="justify-between">
                  <span title={v.name} className="truncate">{v.name}</span>
                  <div className="flex items-center gap-1">
                    <Badge variant="secondary" className="text-[10px] px-1">{v.layout}</Badge>
                    {/* The server lets only its owner delete a shared view. */}
                    {v.is_owner && <Button
                      disabled={!mayManage}
                      variant="ghost"
                      size="icon"
                      className="h-5 w-5"
                      aria-label={t('CamerasPage.actions.deleteViewAria', { name: v.name })} title={t('CamerasPage.actions.deleteViewAria', { name: v.name })}
                      onClick={(e) => { e.stopPropagation(); setDeleteViewTarget(v); }}
                    >
                      <X className="h-3 w-3" />
                    </Button>}
                  </div>
                </DropdownMenuItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>
        )}

        {/* Save View (shown when live wall active) */}
        {viewMode === 'live' && (
          <Button disabled={!mayManage} variant="outline" size="sm" className="gap-1.5" onClick={() => setShowSaveView(true)}>
            <Bookmark className="h-4 w-4" /> {t('CamerasPage.actions.saveView')}
          </Button>
        )}

        {/* View mode toggle · only on Dashboard tab; List moved to top-level tab */}
        {!isListTab && (
          <div className="flex items-center gap-0.5 border rounded-lg p-0.5">
            <Button aria-pressed={viewMode === 'grid'} variant={viewMode === 'grid' ? 'secondary' : 'ghost'} size="icon" className="h-8 w-8" onClick={() => setViewMode('grid')} aria-label={t('CamerasPage.viewModes.grid')} title={t('CamerasPage.viewModes.grid')}>
              <Grid3X3 className="h-4 w-4" />
            </Button>
            <Button aria-pressed={viewMode === 'live'} variant={viewMode === 'live' ? 'secondary' : 'ghost'} size="icon" className="h-8 w-8" onClick={() => setViewMode('live')} aria-label={t('CamerasPage.viewModes.liveWall')} title={t('CamerasPage.viewModes.liveWall')}>
              <LayoutGrid className="h-4 w-4" />
            </Button>
            <div className="w-px h-5 bg-border mx-0.5" />
            <Button aria-pressed={viewMode === 'events'} variant={viewMode === 'events' ? 'secondary' : 'ghost'} size="sm" className="h-8 px-2 text-xs gap-1.5 relative" onClick={() => setViewMode('events')} title={t('CamerasPage.viewModes.events')}>
              <Bell className="h-4 w-4" />
              <span className="hidden sm:inline">{t('CamerasPage.viewModes.events')}</span>
              {unacknowledgedCount > 0 && (
                <span className="absolute -top-1 -right-1 h-4 min-w-4 px-1 rounded-full bg-destructive text-destructive-foreground text-[10px] font-bold flex items-center justify-center">
                  {unacknowledgedCount > 99 ? '99+' : unacknowledgedCount}
                </span>
              )}
            </Button>
            <Button aria-pressed={viewMode === 'health'} variant={viewMode === 'health' ? 'secondary' : 'ghost'} size="sm" className="h-8 px-2 text-xs gap-1.5" onClick={() => setViewMode('health')} title={t('CamerasPage.viewModes.fleetHealth')}>
              <HeartPulse className="h-4 w-4" />
              <span className="hidden sm:inline">{t('CamerasPage.viewModes.health')}</span>
            </Button>
          </div>
        )}
      </div>

      {/* Main content area */}
      <div className="flex gap-4">
        {/* Sidebar · hidden on events/health views */}
        {viewMode !== 'events' && viewMode !== 'health' && (
          <CameraSidebar
            filters={filters}
            onFiltersChange={setFilters}
            groups={groups}
            cameras={cameras}
            groupsRead={groupsError ? { error: groupsLoadError, retry: () => void refetchGroups() } : undefined}
            onCreateGroup={() => openGroupDialog(null)}
            onEditGroup={openGroupDialog}
            total={statsData?.total}
            onDeleteGroup={(group) => setDeleteGroupTarget(group)}
          />
        )}
        <Sheet open={showFilterSheet} onOpenChange={setShowFilterSheet}>
          <SheetContent side="left" aria-describedby={undefined} className="w-[300px] overflow-y-auto p-4 lg:hidden">
            <SheetHeader className="mb-3">
              <SheetTitle>{t('CamerasPage.sidebar.filters')}</SheetTitle>
            </SheetHeader>
            <CameraSidebar
              className="w-full"
              filters={filters}
              onFiltersChange={setFilters}
              groups={groups}
              cameras={cameras}
              groupsRead={groupsError ? { error: groupsLoadError, retry: () => void refetchGroups() } : undefined}
              onCreateGroup={() => { setShowFilterSheet(false); openGroupDialog(null); }}
              onEditGroup={(group) => { setShowFilterSheet(false); openGroupDialog(group); }}
              total={statsData?.total}
              onDeleteGroup={(group) => { setShowFilterSheet(false); setDeleteGroupTarget(group); }}
            />
          </SheetContent>
        </Sheet>

        {/* Content */}
        <div ref={camerasList} className={cn('flex-1 min-w-0', camerasWait && WAITING_ROWS)} aria-busy={camerasWait || undefined}>
          {/* Loading skeleton */}
          {isLoading && viewMode === 'grid' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
              {Array.from({ length: 8 }).map((_, i) => (
                <Card key={`skeleton-${i}`} className="overflow-hidden">
                  <div className="aspect-video bg-muted animate-pulse" />
                  <CardContent noOffset className="p-2.5">
                    <div className="h-4 bg-muted animate-pulse rounded w-3/4" />
                  </CardContent>
                </Card>
              ))}
            </div>
          )}

          {/* The selected group's members could not be read */}
          {filters.groupId && groupReadError && (
            <ErrorState variant="compact" error={groupReadLoadError} onRetry={() => void refetchGroup()} className="mb-4" />
          )}

          {/* Error banner */}
          {isError && (
            <Card role="alert" className="border-destructive/50 bg-destructive/5 mb-4">
              <CardContent noOffset className="p-4 flex items-center gap-3">
                <AlertCircle className="h-5 w-5 text-destructive flex-shrink-0" />
                <div>
                  <p className="font-medium text-destructive">{t('CamerasPage.error.loadCamerasTitle')}</p>
                  <p className="text-sm text-muted-foreground">
                    {getApiErrorMessage(camerasError, t('CamerasPage.error.unexpected'))}
                  </p>
                </div>
                <Button variant="outline" size="sm" className="ml-auto" onClick={() => refetch()}>
                  {t('CamerasPage.actions.retry')}
                </Button>
              </CardContent>
            </Card>
          )}

          {viewMode === 'grid' && !isLoading && (
            <SectionBoundary resetKeys={[viewMode]}>
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
                {paginatedCameras.map((camera) => (
                  <CameraCard
                    key={camera.id}
                    camera={camera}
                    onViewStream={handleViewStream}
                    onOpenDetail={handleOpenDetail}
                    selected={selectedIds.has(String(camera.id))}
                    onSelect={handleSelect}
                    selectionMode={selectionMode}
                    snapshotPaused={streamingPaused}
                    healthData={cameraHealthMap?.[String(camera.id)]}
                  />
                ))}
                {filteredCameras.length === 0 && !isLoading && !isError && !groupMembersUnknown && (
                  <div className="col-span-full">
                    {filters.search.trim() ? (
                      <SearchEmptyState query={filters.search} onClear={() => setFilters((f) => ({ ...f, search: '' }))} />
                    ) : filtersHideAll ? (
                      filtersEmptyState
                    ) : (
                      <EmptyState
                        icon={Camera}
                        title={t('CamerasPage.empty.noCamerasTitle')}
                        description={t('CamerasPage.empty.noCamerasDescription')}
                      />
                    )}
                  </div>
                )}
              </div>

              {/* Grid pagination · Prev/Next walk the 24-card grid sub-pages first,
                  then roll over to the previous/next server page so the WHOLE
                  fleet is reachable (no longer capped at the first 50/100). */}
              {(gridPageCount > 1 || hasPrevServerPage || hasNextServerPage) && (
                <div className="flex flex-wrap items-center justify-center gap-2 pt-4">
                  <Button turnsPage
                    variant="outline"
                    size="sm"
                    disabled={gridPage === 0 && !hasPrevServerPage}
                    busy={camerasWait}
                    onClick={() => {
                      if (gridPage > 0) setGridPage((p) => p - 1);
                      else { setTurnedBack(true); goPrevServerPage(); } // roll back to previous server page
                    }}
                  >
                    <ChevronLeft className="h-4 w-4 mr-1" />
                    {t('CamerasPage.pagination.previous')}
                  </Button>
                  <span className="text-sm text-muted-foreground px-2">
                    {t('CamerasPage.pagination.pageOf', { current: gridPage + 1, total: Math.max(1, gridPageCount) })}
                    {serverPageCount > 1 && (
                      <span className="text-xs ml-1.5">
                        {t('CamerasPage.pagination.serverPage', {
                          current: serverPageNum,
                          total: serverPageCount,
                          defaultValue: `(set ${serverPageNum}/${serverPageCount})`,
                        })}
                      </span>
                    )}
                    <span className="text-xs ml-1.5">
                      {clientRefinementActive
                        ? t('CamerasPage.pagination.cameraCount', { count: filteredCameras.length })
                        : t('CamerasPage.pagination.cameraTotal', { count: totalCameras, defaultValue: `${totalCameras} cameras` })}
                    </span>
                  </span>
                  <Button turnsPage
                    variant="outline"
                    size="sm"
                    disabled={gridPage >= gridPageCount - 1 && !hasNextServerPage}
                    busy={camerasWait}
                    onClick={() => {
                      if (gridPage < gridPageCount - 1) setGridPage((p) => p + 1);
                      else goNextServerPage(); // advance to next server page (offset += PAGE_SIZE)
                    }}
                  >
                    {t('CamerasPage.pagination.next')}
                    <ChevronRight className="h-4 w-4 ml-1" />
                  </Button>
                </div>
              )}
            </SectionBoundary>
          )}

          {viewMode === 'list' && (
            <SectionBoundary resetKeys={[viewMode]}>
              {/* DataTable paginates 25/page WITHIN the loaded server page so only
                  the current page's live SnapshotThumbnails mount. The server-page
                  bar below walks `offset` so the whole fleet is reachable (the list
                  is no longer truncated to the first 50/100 cameras). */}
              {/* The banner above says the read failed; an empty table under it would say there are none. */}
              {/* Only when nothing was ever read: a failed refresh keeps the loaded list (and a filter's own empty
                  state) under the banner (review 2026-12-19). */}
              {!(isError && !camerasData) && <DataTable
                data={filteredCameras} searchQuery={filters.search}
                columns={columns}
                isLoading={isLoading}
                selectable={selectionMode}
                onSelectionChange={(rows) => setSelectedIds(new Set(rows.map((r) => String(r.id))))}
                selectedRows={selectedListRows}
                searchable={false}
                paginated
                defaultPageSize={25}
                itemName={t('CamerasPage.itemNameCameras')}
                partKey={shownOffset}
                emptyState={filtersHideAll && !filters.search.trim() ? filtersEmptyState : undefined}
                getRowId={(row) => String(row.id)}
                getRowLabel={(row) => row.name}
              />}

              {/* Server-page navigation, reachability across the full fleet */}
              {(hasPrevServerPage || hasNextServerPage) && (
                <div className="flex items-center justify-center gap-2 pt-4">
                  <Button turnsPage variant="outline" size="sm" disabled={!hasPrevServerPage} busy={camerasWait} onClick={goPrevServerPage}>
                    <ChevronLeft className="h-4 w-4 mr-1" />
                    {t('CamerasPage.pagination.previous')}
                  </Button>
                  <span className="text-sm text-muted-foreground px-2">
                    {t('CamerasPage.pagination.serverPage', {
                      current: serverPageNum,
                      total: serverPageCount,
                      defaultValue: `set ${serverPageNum}/${serverPageCount}`,
                    })}
                    <span className="text-xs ml-1.5">
                      {t('CamerasPage.pagination.cameraTotal', { count: totalCameras, defaultValue: `${totalCameras} cameras` })}
                    </span>
                  </span>
                  <Button turnsPage variant="outline" size="sm" disabled={!hasNextServerPage} busy={camerasWait} onClick={goNextServerPage}>
                    {t('CamerasPage.pagination.next')}
                    <ChevronRight className="h-4 w-4 ml-1" />
                  </Button>
                </div>
              )}
            </SectionBoundary>
          )}

          {viewMode === 'live' && (
            <SectionBoundary resetKeys={[viewMode]}>
              <CameraWall
                key={wallKey}
                cameras={wallCameras}
                initialLayout={wallLayout}
                initialCameraIds={wallCameraIds}
                onOpenDetail={handleWallOpenDetail}
                onOpenLiveView={handleWallLiveView}
                onLayoutChange={setWallLayout}
                onCameraIdsChange={setWallCameraIds}
                onShownIdsChange={setShownWallIds}
                height="calc(100vh - 280px)"
              />
            </SectionBoundary>
          )}

          {/* EVENTS VIEW */}
          {viewMode === 'events' && (
            <SectionBoundary resetKeys={[viewMode]}>
            <div className="space-y-4">
              {/* Event filters */}
              <div className="flex items-center gap-3 flex-wrap">
                <Select value={eventFilters.event_type} onValueChange={(v) => setEventFilters((f) => ({ ...f, event_type: v, offset: 0 }))}>
                  <SelectTrigger aria-label={t('common:filterLabels.type')} className="w-auto min-w-[160px] max-w-[280px] h-9 text-xs">
                    <SelectValue placeholder={t('CamerasPage.events.eventTypePlaceholder')} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t('CamerasPage.events.allTypes')}</SelectItem>
                    {CAMERA_EVENT_FILTERS.map((type) => <SelectItem key={type} value={type}>{cameraEventLabel(t, type)}</SelectItem>)}
                  </SelectContent>
                </Select>

                <Select value={eventFilters.acknowledged} onValueChange={(v) => setEventFilters((f) => ({ ...f, acknowledged: v, offset: 0 }))}>
                  <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-auto min-w-[160px] max-w-[280px] h-9 text-xs">
                    <SelectValue placeholder={t('CamerasPage.filters.statusLabel')} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t('CamerasPage.filters.allStatus')}</SelectItem>
                    <SelectItem value="false">{t('CamerasPage.events.unacknowledged')}</SelectItem>
                    <SelectItem value="true">{t('CamerasPage.events.acknowledged')}</SelectItem>
                  </SelectContent>
                </Select>

                <div className="flex-1" />

                {selectedShownEventIds.length > 0 && (
                  <Button
                    size="sm"
                    onClick={() => bulkAckMut.mutate(selectedShownEventIds)}
                    disabled={!mayManage || bulkAckMut.isPending}
                    className="gap-1.5"
                  >
                    {bulkAckMut.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <CheckCheck className="h-4 w-4" />}
                    {t('CamerasPage.events.acknowledgeN', { count: selectedShownEventIds.length })}
                  </Button>
                )}

                <Button size="sm" variant="outline" onClick={() => refetchEvents()} className="gap-1.5">
                  <RefreshCw className="h-3.5 w-3.5" /> {t('CamerasPage.actions.refresh')}
                </Button>
              </div>

              {selectedSiteId && <p className="text-xs text-muted-foreground">{t('CamerasPage.events.allSites')}</p>}

              {/* Event list */}
              <Card ref={eventsList}>
                <div className={cn('divide-y', eventsWait && WAITING_ROWS)} aria-busy={eventsWait || undefined}>
                  {eventsLoading && (
                    <div className="space-y-2 p-4">
                      {Array.from({ length: 6 }).map((_, i) => (
                        <div key={i} className="flex items-center gap-3">
                          <Skeleton className="h-10 w-10 rounded-md" />
                          <div className="flex-1 space-y-1.5">
                            <Skeleton className="h-4 w-2/3" />
                            <Skeleton className="h-3 w-1/3" />
                          </div>
                          <Skeleton className="h-5 w-16 rounded-full" />
                        </div>
                      ))}
                    </div>
                  )}
                  {eventsError && (
                    <div role="alert" className="flex items-center gap-2 p-4 text-sm text-destructive bg-destructive/10 rounded-md m-4">
                      <AlertTriangle className="h-4 w-4 shrink-0" />
                      {t('CamerasPage.events.loadFailed')} <Button size="sm" variant="outline" className="ml-2 h-7 text-xs" onClick={() => refetchEvents()}>{t('CamerasPage.actions.retry')}</Button>
                    </div>
                  )}
                  {!eventsLoading && !eventsError && (eventsData?.items ?? []).length === 0 && (
                    <div className="p-8">
                      <EmptyState
                        icon={Bell}
                        title={t('CamerasPage.events.emptyTitle')}
                        description={t('CamerasPage.events.emptyDescription')}
                      />
                    </div>
                  )}
                  {(eventsData?.items ?? []).map((event: any) => {
                    const cam = eventCameras.find(event.camera_id);
                    const site = selectedSiteId && cam?.site_id && cam.site_id !== selectedSiteId ? sites.find((s) => s.id === cam.site_id)?.name : undefined;
                    const cameraName = !cam ? (eventCameras.isLoading ? '…' : t('CamerasPage.unknownCamera'))
                      : site ? t('CamerasPage.events.cameraAtSite', { camera: cam.name, site }) : cam.name;
                    const typeLabel = cameraEventLabel(t, event.event_type);
                    const typeColor = EVENT_COLORS[cameraEventKind(event.event_type)] ?? 'bg-muted-foreground/10 text-muted-foreground';

                    return (
                      <div key={event.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 hover:bg-muted/30 transition-colors">
                        <Checkbox aria-label={t('common:DataTable.selectRowNamed', { name: `${typeLabel}, ${cameraName}` })}
                          checked={selectedEventIds.has(event.id)}
                          disabled={!mayWriteAt('cameras.manage', cam?.site_id) || event.is_acknowledged}
                          onCheckedChange={(v) => {
                            setSelectedEventIds((prev) => {
                              const next = new Set(prev);
                              if (v) next.add(event.id); else next.delete(event.id);
                              return next;
                            });
                          }}
                        />
                        <div className="flex-1 basis-52 min-w-0">
                          <div className="flex items-center gap-2">
                            <Badge variant="secondary" className={cn('shrink-0 text-[10px]', typeColor)}>
                              {typeLabel}
                            </Badge>
                            <span title={cameraName} className="text-sm font-medium truncate">{cameraName}</span>
                          </div>
                          {event.description && (
                            <p title={event.description} className="text-xs text-muted-foreground mt-0.5 truncate">{event.description}</p>
                          )}
                        </div>
                        <div className="ml-auto flex items-center gap-3 shrink-0">
                          <span className="text-xs text-muted-foreground">
                            {event.timestamp ? formatDateTime(new Date(event.timestamp)) : '-'}
                          </span>
                          {event.is_acknowledged ? (
                            <Badge variant="outline" className="text-[10px] gap-1 text-success border-success/30">
                              <CheckCircle className="h-3 w-3" /> {t('CamerasPage.events.ack')}
                            </Badge>
                          ) : (
                            <Button
                              size="sm"
                              variant="outline"
                              className="h-7 text-xs"
                              aria-label={t('rowAction', { action: t('CamerasPage.events.acknowledge'), row: [typeLabel, cameraName, event.timestamp && formatDateTime(new Date(event.timestamp))].filter(Boolean).join(', ') })}
                              onClick={() => ackEventMut.mutate(event.id)}
                              disabled={!mayWriteAt('cameras.manage', cam?.site_id) || ackEventMut.isPending}
                            >
                              {ackEventMut.isPending && ackEventMut.variables === event.id && <Loader2 className="mr-1 h-3 w-3 animate-spin" />}{t('CamerasPage.events.acknowledge')}
                            </Button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>

                {/* Pagination */}
                {(eventsData?.total ?? 0) > eventFilters.limit && (
                  <div className="flex items-center justify-center gap-2 p-3 border-t">
                    <Button turnsPage
                      variant="outline"
                      size="sm"
                      disabled={eventsOffset === 0}
                      busy={eventsWait}
                      onClick={() => setEventFilters((f) => ({ ...f, offset: Math.max(0, f.offset - f.limit) }))}
                    >
                      <ChevronLeft className="h-4 w-4" /> {t('CamerasPage.pagination.previous')}
                    </Button>
                    <span className="text-xs text-muted-foreground">
                      {t('CamerasPage.pagination.range', { from: eventsOffset + 1, to: Math.min(eventsOffset + eventFilters.limit, eventsData?.total ?? 0), total: eventsData?.total ?? 0 })}
                    </span>
                    <Button turnsPage
                      variant="outline"
                      size="sm"
                      disabled={eventsOffset + eventFilters.limit >= (eventsData?.total ?? 0)}
                      busy={eventsWait}
                      onClick={() => setEventFilters((f) => ({ ...f, offset: f.offset + f.limit }))}
                    >
                      {t('CamerasPage.pagination.next')} <ChevronRight className="h-4 w-4" />
                    </Button>
                  </div>
                )}
              </Card>
            </div>
            </SectionBoundary>
          )}

          {/* HEALTH VIEW */}
          {viewMode === 'health' && (
            <SectionBoundary resetKeys={[viewMode]}>
            <div className="space-y-4">
              {healthLoading && (
                <div className="space-y-4">
                  <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
                    {Array.from({ length: 5 }).map((_, i) => (
                      <Skeleton key={i} className="h-24 rounded-xl" />
                    ))}
                  </div>
                  <Skeleton className="h-[280px] w-full rounded-xl" />
                </div>
              )}
              {healthError && (
                <div role="alert" className="flex items-center gap-2 p-4 text-sm text-destructive bg-destructive/10 rounded-md">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  {t('CamerasPage.health.loadFailed')}
                </div>
              )}
              {/* Fleet summary cards */}
              <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
                <Card>
                  <CardContent noOffset className="p-3 flex items-center gap-3">
                    <div className="p-2 rounded-lg bg-info/10">
                      <Camera className="h-5 w-5 text-info" />
                    </div>
                    <div>
                      <p className="text-xs text-muted-foreground">{t('CamerasPage.health.total')}</p>
                      <p className="text-xl font-bold">{fleetHealthData?.total_cameras ?? '-'}</p>
                    </div>
                  </CardContent>
                </Card>
                <Card>
                  <CardContent noOffset className="p-3 flex items-center gap-3">
                    <div className="p-2 rounded-lg bg-success/10">
                      <Wifi className="h-5 w-5 text-success" />
                    </div>
                    <div>
                      <p className="text-xs text-muted-foreground">{t('CamerasPage.status.online')}</p>
                      <p className="text-xl font-bold">{fleetHealthData?.online_cameras ?? '-'}</p>
                    </div>
                  </CardContent>
                </Card>
                <Card>
                  <CardContent noOffset className="p-3 flex items-center gap-3">
                    <div className="p-2 rounded-lg bg-destructive/10">
                      <WifiOff className="h-5 w-5 text-destructive" />
                    </div>
                    <div>
                      <p className="text-xs text-muted-foreground">{t('CamerasPage.status.offline')}</p>
                      <p className="text-xl font-bold">{fleetHealthData?.offline_cameras ?? '-'}</p>
                    </div>
                  </CardContent>
                </Card>
                <Card>
                  <CardContent noOffset className="p-3 flex items-center gap-3">
                    <div className="p-2 rounded-lg bg-primary/10">
                      <Gauge className="h-5 w-5 text-primary" />
                    </div>
                    <div>
                      <p className="text-xs text-muted-foreground">{t('CamerasPage.health.avgBitrate')}</p>
                      <p className="text-xl font-bold">{formatMeasure(fleetHealthData?.avg_bitrate_kbps || null, 'kbps', 0)}</p>
                    </div>
                  </CardContent>
                </Card>
                <Card>
                  <CardContent noOffset className="p-3 flex items-center gap-3">
                    <div className="p-2 rounded-lg bg-warning/10">
                      <Activity className="h-5 w-5 text-warning" />
                    </div>
                    <div>
                      <p className="text-xs text-muted-foreground">{t('CamerasPage.health.totalBandwidth')}</p>
                      <p className="text-xl font-bold">{formatMeasure(fleetHealthData?.total_bandwidth_mbps || null, 'Mbps')}</p>
                    </div>
                  </CardContent>
                </Card>
              </div>

              {/* Per-camera health table */}
              <Card>
                <CardContent className="p-0 sm:p-0">
                  <div className="px-4 py-3 border-b flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold">{t('CamerasPage.health.perCameraTitle')}</h3>
                    <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
                      <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-success" /> {t('CamerasPage.health.healthy')}</span>
                      <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-warning" /> {t('CamerasPage.health.degraded')}</span>
                      <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full border border-muted-foreground" /> {t('CamerasPage.health.noReading')}</span>
                      <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-muted-foreground" /> {t('CamerasPage.status.offline')}</span>
                    </div>
                  </div>
                  <div className="divide-y max-h-[500px] overflow-y-auto">
                    {filteredCameras.map((cam) => {
                      const h = cameraHealthMap?.[String(cam.id)];
                      const isOn = cam.status === 'online' || cam.status === 'recording';
                      // No frame rate means nothing was read (only the first 50 cameras are asked), not a fault.
                      const [dotColor, dotLabel] = !isOn ? ['bg-muted-foreground', statusText(t, cam.status)]
                        : h?.frame_rate == null ? ['border border-muted-foreground', t('CamerasPage.health.noReading')]
                        : h.frame_rate >= 10 ? ['bg-success', t('CamerasPage.health.healthy')]
                        : ['bg-warning', t('CamerasPage.health.degraded')];

                      return (
                        <div key={cam.id} className="flex items-center gap-3 px-4 py-2.5 hover:bg-muted/30 text-sm">
                          <span role="img" aria-label={dotLabel} title={dotLabel} className={cn('h-2.5 w-2.5 rounded-full shrink-0', dotColor)} />
                          <span title={cam.name} className="font-medium truncate min-w-[180px]">{cam.name}</span>
                          <span className="text-xs text-muted-foreground w-24">{statusText(t, shownCameraStatus(cam))}</span>
                          <span className="text-xs font-mono w-20 text-right">
                            {h?.frame_rate != null ? `${h.frame_rate} fps` : '-'}
                          </span>
                          <span className="text-xs font-mono w-24 text-right">
                            {formatMeasure(h?.bitrate_kbps, 'kbps', 0)}
                          </span>
                          <span title={cam.location || cam.ip_address || ''} className="text-xs text-muted-foreground truncate flex-1">
                            {cam.location || cam.ip_address || ''}
                          </span>
                        </div>
                      );
                    })}
                    {filteredCameras.length === 0 && !isLoading && !isError && !groupMembersUnknown && (filters.search.trim() ? (
                      <SearchEmptyState query={filters.search} onClear={() => setFilters((f) => ({ ...f, search: '' }))} />
                    ) : filtersHideAll ? filtersEmptyState : (
                      <div className="p-8">
                        <EmptyState icon={HeartPulse} title={t('CamerasPage.health.emptyTitle')} description={t('CamerasPage.health.emptyDescription')} />
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>

              {/* Recording Templates */}
              <Card>
                <CardContent className="p-0 sm:p-0">
                  <div className="px-4 py-3 border-b flex items-center justify-between">
                    <h3 className="text-sm font-semibold">{t('CamerasPage.templates.title')}</h3>
                    <Button
                      disabled={!mayManage}
                      size="sm"
                      variant="outline"
                      className="gap-1.5 h-7 text-xs"
                      onClick={() => setShowCreateTemplate(true)}
                    >
                      <Plus className="h-3.5 w-3.5" /> {t('CamerasPage.templates.newTemplate')}
                    </Button>
                  </div>
                  <div className="divide-y">
                    <FailedRead read={templatesQuery} className="m-4" />
                    {templatesData?.length === 0 && (
                      <div className="p-6 text-center text-sm text-muted-foreground">
                        {t('CamerasPage.templates.empty')}
                      </div>
                    )}
                    {templates.map((tpl) => (
                      <div key={tpl.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 hover:bg-muted/30">
                        <div className="min-w-0">
                          <p className="text-sm font-medium">{tpl.name}</p>
                          {tpl.description && <p className="text-xs text-muted-foreground">{tpl.description}</p>}
                          <p className="text-xs text-muted-foreground">{describeSchedule(t, tpl.schedule)}</p>
                        </div>
                        <div className="flex items-center gap-2">
                          {tpl.is_builtin && <Badge variant="secondary" className="text-[10px]">{t('CamerasPage.templates.builtIn')}</Badge>}
                          {selectionMode && selectedShownIds.length > 0 && (
                            <Button
                              size="sm"
                              variant="outline"
                              className="h-7 text-xs gap-1"
                              disabled={!mayManage || applyTemplateMut.isPending}
                              onClick={() => void applyTemplate(tpl)}
                            >
                              {applyTemplateMut.isPending && <Loader2 className="h-3 w-3 animate-spin" />}
                              {t('CamerasPage.templates.applyToSelected', { count: selectedShownIds.length })}
                            </Button>
                          )}
                          {!tpl.is_builtin && (
                            <Button
                              disabled={!mayManage}
                              size="icon"
                              variant="ghost"
                              className="h-7 w-7"
                              aria-label={t('CamerasPage.templates.deleteTemplateAria', { name: tpl.name })} title={t('CamerasPage.templates.deleteTemplateAria', { name: tpl.name })}
                              onClick={() => setDeleteTemplateTarget({ id: tpl.id, name: tpl.name })}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>
            </SectionBoundary>
          )}
        </div>
      </div>

      {/* Canonical bulk actions bar (fixed pill, bottom-center) */}
      <BulkActionsBar
        selectedCount={selectedShownIds.length}
        onClear={() => setSelectedIds(new Set())}
        itemName={t('CamerasPage.itemNameCamera')}
        actions={[
          {
            label: t('CamerasPage.bulk.openInLiveWall'),
            icon: Monitor,
            onClick: handleAddToLive,
          },
          {
            label: t('CamerasPage.actions.delete'),
            icon: Trash2,
            variant: 'destructive',
            onClick: () => setBulkDeleteOpen(true),
            // Deleting removes a record, which takes an "admin" level at its site.
            disabled: !selectedListRows.every((c) => mayWriteAt('cameras.manage', c.site_id, 'admin')),
          },
        ]}
      >
        {/* Group picker · sits inline with the canonical actions */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              className="inline-flex items-center gap-2 rounded-full px-3 py-1.5 text-sm font-medium transition-colors hover:bg-background/10 disabled:opacity-50"
              disabled={!mayManage || groups.length === 0}
            >
              <Folder className="h-4 w-4" />
              {t('CamerasPage.bulk.assignGroup')}
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" side="top">
            {groups.length === 0 && (
              <DropdownMenuItem disabled>{t('CamerasPage.bulk.noGroups')}</DropdownMenuItem>
            )}
            {groups.map((g) => (
              <DropdownMenuItem disabled={!mayManage || bulkGroupAssignMut.isPending}
                key={g.id}
                onClick={() => bulkGroupAssignMut.mutate({ groupId: g.id, cameraIds: selectedShownIds })}
              >
                {g.name}
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      </BulkActionsBar>

      {/* Dialogs */}
      <AddDeviceDialog open={showAddDevice} onOpenChange={setShowAddDevice} onSuccess={() => refetch()} />

      {selectedCamera && (
        <CameraLiveViewModal
          open={liveViewOpen}
          onOpenChange={(open) => {
            setLiveViewOpen(open);
            if (!open) setSelectedCamera(null);
          }}
          onStreamingChange={setStreamingPaused}
          camera={{
            id: String(selectedCamera.id),
            name: selectedCamera.name,
            ip_address: selectedCamera.ip_address,
            location: selectedCamera.location,
            model: selectedCamera.model,
            vendor: selectedCamera.vendor,
            nvr_id: selectedCamera.nvr_id,
            nvr: selectedCamera.nvr,
            device_type: selectedCamera.device_type,
            rtsp_main_stream: selectedCamera.rtsp_main_stream,
            status: selectedCamera.status,
            is_recording: selectedCamera.is_recording,
            has_ptz: selectedCamera.has_ptz || false,
            ptz_controls: selectedCamera.ptz_controls,
            has_audio: selectedCamera.has_audio || false,
          }}
        />
      )}

      <GroupDialog open={showGroupDialog} onOpenChange={setShowGroupDialog} existingGroup={editGroup} />

      <SaveViewDialog
        open={showSaveView}
        onOpenChange={setShowSaveView}
        liveCameraIds={viewMode === 'live' ? shownWallIds : wallCameraIds}
        layout={wallLayout}
      />

      {/* Create recording template (replaces native prompt) */}
      <CreateTemplateDialog
        open={showCreateTemplate}
        onOpenChange={setShowCreateTemplate}
        onSubmit={(values) => createTemplateMut.mutate(values)}
        isPending={createTemplateMut.isPending}
      />

      {/* Delete group confirmation (replaces native confirm) */}
      <AlertDialog open={!!deleteGroupTarget} onOpenChange={(o) => !o && setDeleteGroupTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('CamerasPage.deleteDialog.groupTitle')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('CamerasPage.deleteDialog.groupDescription', { name: deleteGroupTarget?.name })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleteGroupMut.isPending}>{t('CamerasPage.actions.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              disabled={deleteGroupMut.isPending}
              onClick={() => {
                if (deleteGroupTarget) deleteGroupMut.mutate(deleteGroupTarget.id);
                setDeleteGroupTarget(null);
              }}
            >
              {t('CamerasPage.actions.delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete saved view confirmation */}
      <AlertDialog open={!!deleteViewTarget} onOpenChange={(o) => !o && setDeleteViewTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('CamerasPage.deleteDialog.viewTitle')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('CamerasPage.deleteDialog.viewDescription', { name: deleteViewTarget?.name })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleteViewMut.isPending}>{t('CamerasPage.actions.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              disabled={deleteViewMut.isPending}
              onClick={() => {
                if (deleteViewTarget) deleteViewMut.mutate(deleteViewTarget.id);
                setDeleteViewTarget(null);
              }}
            >
              {t('CamerasPage.actions.delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete recording template confirmation */}
      <AlertDialog open={!!deleteTemplateTarget} onOpenChange={(o) => !o && setDeleteTemplateTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('CamerasPage.deleteDialog.templateTitle')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('CamerasPage.deleteDialog.templateDescription', { name: deleteTemplateTarget?.name })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleteTemplateMut.isPending}>{t('CamerasPage.actions.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              disabled={deleteTemplateMut.isPending}
              onClick={() => {
                if (deleteTemplateTarget) deleteTemplateMut.mutate(deleteTemplateTarget.id);
                setDeleteTemplateTarget(null);
              }}
            >
              {t('CamerasPage.actions.delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Bulk delete cameras confirmation */}
      <AlertDialog open={bulkDeleteOpen} onOpenChange={(o) => !o && setBulkDeleteOpen(false)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('CamerasPage.deleteDialog.bulkTitle')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('CamerasPage.deleteDialog.bulkDescription', { count: selectedShownIds.length })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={bulkDeleteMut.isPending}>{t('CamerasPage.actions.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              disabled={bulkDeleteMut.isPending}
              onClick={() => {
                bulkDeleteMut.mutate(selectedShownIds);
                setBulkDeleteOpen(false);
              }}
            >
              {t('CamerasPage.actions.delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
