// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Camera Detail / Control Page
 *
 * Full camera management with live view, PTZ, image tuning, recordings and events.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useState, useCallback, useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { useSidebarStore } from '@/stores/sidebarStore';
import { useAuthStore } from '@/stores/authStore';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  ArrowLeft,
  Camera,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Circle,
  Download,
  Eye,
  HardDrive,
  ShieldCheck,
  Trash2,
  Home,
  Image as ImageIcon,
  Info,
  Loader2,
  Monitor,
  Move,
  RefreshCw,
  RotateCcw,
  Save,
  Settings,
  Sliders,
  Square,
  Sun,
  Video,
  VideoOff,
  EyeOff,
  Wifi,
  WifiOff,
  ZoomIn,
  ZoomOut,
  Shield,
  Wrench,
} from 'lucide-react';
import { useMayRead, useMayWrite, usePageSite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { EmptyState, ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { isNotFoundError, withJsonErrorBody } from '@/lib/api/errors';
import { RecorderClockLines } from '@/components/cameras/RecorderClockLines';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { IntegerInput } from '@/components/ui/integer-input';
import { Separator } from '@/components/ui/separator';
import { Skeleton } from '@/components/ui/skeleton';
import { Slider } from '@/components/ui/slider';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';
import { fileNamePart, fileNameTime, saveFile } from '@/lib/saveFile';
import { camerasApi, evidenceApi, getApiErrorMessage, type EvidenceArchive } from '@/lib/api';
import { PageHeader } from '@/components/layout';
import { EventFeedPanel } from '@/components/cameras/CameraEventAlerts';
import { TIMELINE_LIMIT } from '@/lib/recordingSegments';
import { VendorCapabilityNote } from '@/components/cameras/VendorCapabilityNote';
import DetectionConfigPanel from '@/components/cameras/DetectionConfigPanel';
import RecordingSchedulePanel from '@/components/cameras/RecordingSchedulePanel';
import HolidaySchedulePanel from '@/components/cameras/HolidaySchedulePanel';
import PTZToursPanel from '@/components/cameras/PTZToursPanel';
import { useCameraControlPermissions, useMayChangeEvidence, useMayKeepEvidence, useMayReadEvidence } from '@/components/cameras/cameraPermissions';
import { PtzPresetNotice } from '@/components/cameras/PtzPresetNotice';
import { usePtzPad } from '@/components/cameras/usePtzPad';
import { ptzOffers, type PtzControlsReport } from '@/components/cameras/ptzOffers';
import { PtzSwitch } from '@/components/cameras/PtzSwitch';
import CameraHealthPanel from '@/components/cameras/CameraHealthPanel';
import { CameraClockCard } from '@/components/cameras/CameraClockCard';
import { CameraAccessPanel } from '@/components/cameras/CameraAccessPanel';
import { CameraAddressCard } from '@/components/cameras/CameraAddressCard';
import { StreamAddressCard } from '@/components/cameras/StreamAddressCard';
import { lacksStreamAddress } from '@/components/cameras/streamAddress';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { formatDateTime } from '@/lib/formatLocale';
import { formatSpan } from '@/lib/duration';
import { formatBytes } from '@/lib/bytes';
import { formatPercent } from '@/lib/number';
import { vendorLabel } from '@/components/ui/type-badge';
import { NotReportedBadge } from '@/components/cameras/NotReportedBadge';
import { NOT_REPORTED, shownCameraStatus } from '@/lib/cameraStatus';
import { humanizeValue } from '@/lib/statusText';
import { Checkbox } from '@/components/ui/checkbox';
import type { ImageSettingsResponse } from '@/lib/api/cameras';
import { LocalTimeInput } from '@/components/ui/local-time-input';
import { TimeZoneNote } from '@/components/ui/time-zone-note';
import { IMAGE_LEVELS, WDR_MODES, changedImageSettings, type ImageLevel, type WdrMode } from './imageLevels';
import { CameraNotOffered } from '@/components/cameras/CameraNotOffered';
import { isAccessGone, isNotSupportedError, pollUntilFinal } from '@/lib/api/liveRead';

// ─── Types ──────────────────────────────────────────────────────────────────

interface CameraDetail {
  id: string;
  name: string;
  description?: string;
  ip_address: string;
  port: number;
  mac_address?: string;
  vendor?: string;
  model?: string;
  firmware_version?: string;
  serial_number?: string;
  camera_type: string;
  device_type?: string;
  status: 'online' | 'offline' | 'recording' | 'error' | 'unknown';
  is_recording: boolean;
  has_ptz: boolean;
  ptz_controls?: PtzControlsReport;
  has_audio: boolean;
  has_two_way_audio: boolean;
  has_ir: boolean;
  resolution_width?: number;
  resolution_height?: number;
  location?: string;
  floor?: string;
  channel_id?: number;
  nvr_id?: string;
  nvr?: { reports_camera_status?: boolean | null } | null;
  // The web API port (ISAPI, ONVIF) of a standalone camera; null: not known, the backend's default applies.
  web_port?: number | null;
  site_id: string;
  last_seen?: string;
  motion_detection_enabled: boolean;
  rtsp_main_stream?: string;
  rtsp_sub_stream?: string;
  // Backend returns a boolean 'configured' flag here, never the key string.
  stream_encryption_key?: boolean;
  settings?: Record<string, any>;
  created_at?: string;
  updated_at?: string;
}

/** The API's image settings: every level and mode is null when the camera does not report it. */
type ImageSettings = ImageSettingsResponse;

interface PTZPreset {
  id: number;
  name: string;
  enabled?: boolean;
}

// ─── Constants ──────────────────────────────────────────────────────────────

const VALID_TABS = new Set(['overview', 'stream', 'ptz', 'image', 'recordings', 'events', 'detection', 'schedule', 'health', 'access']);
/** Tabs only a Hikvision camera has. */
const HIKVISION_TABS = new Set(['image', 'detection', 'schedule']);
const DEFAULT_TAB = 'overview';
/** Tabs where every change takes cameras.manage: who may only move the camera can change nothing there. */
const MANAGE_TABS = new Set(['image', 'recordings', 'events', 'detection', 'schedule']);

// ─── Main Page ──────────────────────────────────────────────────────────────

// One report per distinct bad id, so a render loop cannot flood the console.
const reportedBadId = new Set<string>();

export default function CameraDetailPage() {
  const { t } = useTranslation('cameras');
  // The server's own rules (modules/cameras/api.py): settings, and moving the camera.
  const mayManage = useMayWrite('cameras.manage');
  const mayMove = useMayWrite('cameras.ptz');
  const { id, tab } = useParams<{ id: string; tab?: string }>();
  const navigate = useNavigate();
  // Granting and revoking camera permissions is cameras.access (site admins
  // and above); the tab is not offered to anyone the API would refuse.
  const canManageAccess = useAuthStore((s) => s.hasPermission('cameras.access'));
  // The same for the picture settings: reading them is cameras.manage.
  const mayReadImage = useMayRead('cameras.manage');
  const mayGrant = useMayWrite('cameras.access');
  const openTab =
    tab && VALID_TABS.has(tab) && (tab !== 'access' || canManageAccess) && (tab !== 'image' || mayReadImage) ? tab : DEFAULT_TAB;

  // This route is the '/cameras/:id' CATCH-ALL (see modules/cameras/manifest),
  // so anything that does not match an earlier literal path arrives here --
  // including a malformed link such as '/cameras/[object Object]' produced by
  // interpolating an object instead of its id. Without this check that value
  // is handed to the API, which answers 422, and the page then claims the
  // camera "has been removed" -- a confusing lie about a camera that never
  // existed. Validate the shape first and say what is actually wrong.
  const idLooksValid =
    !!id && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);

  // ── Camera data ─────────────────────────────────────────
  const {
    data: cameraRes,
    isLoading,
    isError,
    error,
    refetch,
    dataUpdatedAt: cameraUpdatedAt,
  } = useQuery({
    queryKey: ['camera', id],
    queryFn: () => camerasApi.getById(id!),
    // Never spend a request on a param that cannot be a camera id.
    enabled: idLooksValid,
    refetchInterval: pollUntilFinal(30_000),
  });

  const camera: CameraDetail | undefined = cameraRes?.data;
  usePageSite(camera?.site_id);
  // An address of a tab that this camera does not have opens the overview, not an empty page.
  const lacksTab = !!camera && ((openTab === 'ptz' && !camera.has_ptz) || (HIKVISION_TABS.has(openTab) && camera.device_type !== 'hikvision'));
  const activeTab = lacksTab ? DEFAULT_TAB : openTab;

  // ── Tab change via URL ──────────────────────────────────
  const handleTabChange = useCallback(
    (value: string) => {
      navigate(`/cameras/${id}/${value}`, { replace: true });
    },
    [id, navigate],
  );

  // ── Loading state ───────────────────────────────────────
  if (isLoading) {
    return (
      <div className="space-y-6">
        <div className="flex items-center gap-4">
          <Skeleton className="h-10 w-10 rounded-lg" />
          <div className="space-y-2">
            <Skeleton className="h-6 w-48" />
            <Skeleton className="h-4 w-32" />
          </div>
        </div>
        <Skeleton className="h-96 w-full" />
      </div>
    );
  }

  // ── Malformed link ─────────────────────────────────────
  // Distinct from "not found": nothing was deleted, the address is not a
  // camera id at all. Saying "removed" sends the operator hunting a deletion
  // that never happened.
  if (!idLooksValid) {
    // Name the source. Every /cameras/${...} in the tree interpolates a real
    // id, so whatever produced this is not visible by reading the code -- the
    // previous route is the only lead the next occurrence will give us.
    if (!reportedBadId.has(String(id))) {
      reportedBadId.add(String(id));
      // recentRoutes is derived on trackVisit; after a FULL page load only the
      // persisted recentRoutesV2 is populated, so read both or the report says
      // "unknown" exactly when it is most needed.
      const st = useSidebarStore.getState() as unknown as {
        recentRoutes?: string[];
        recentRoutesV2?: { path: string }[];
      };
      const trail = st.recentRoutes?.length
        ? st.recentRoutes
        : (st.recentRoutesV2 ?? []).map((r) => r.path);
      console.error(
        `[FreeSDN] /cameras/:id received a non-id param (${String(id)}). ` +
          `Arrived from: ${trail.find((p) => !p.includes('[object')) ?? 'unknown'}. ` +
          'Something interpolated an object into a camera route.'
      );
    }
    return (
      <EmptyState
        icon={VideoOff}
        headingLevel={1}
        title={t('CameraDetailPage.invalidLink.title')}
        description={t('CameraDetailPage.invalidLink.description')}
        action={{
          label: t('CameraDetailPage.notFound.backToCameras'),
          icon: ArrowLeft,
          onClick: () => navigate('/cameras'),
        }}
      />
    );
  }

  // ── Error / Not Found ──────────────────────────────────
  // Only a 404 means it does not exist; any other failure is a load error with a retry.
  if (isError && (!camera || isAccessGone(error)) && !isNotFoundError(error)) {
    return <ErrorState error={error} onRetry={() => void refetch()} back={{ label: t('CameraDetailPage.notFound.backToCameras'), to: '/cameras' }} />;
  }

  // A refresh that failed keeps the page, with a note; only a 404 says that it is gone.
  if (!camera || isNotFoundError(error)) {
    return (
      <EmptyState
        icon={VideoOff}
        headingLevel={1}
        title={t('CameraDetailPage.notFound.title')}
        description={t('CameraDetailPage.notFound.description')}
        action={{
          label: t('CameraDetailPage.notFound.backToCameras'),
          icon: ArrowLeft,
          onClick: () => navigate('/cameras'),
        }}
      />
    );
  }

  const isHikvision = camera.device_type === 'hikvision';

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={Camera}
        title={camera.name}
        subtitle={[
          camera.model,
          camera.ip_address,
          camera.channel_id != null
            ? t('CameraDetailPage.header.channel', { channel: camera.channel_id })
            : null,
        ]
          .filter(Boolean)
          .join(' · ')}
        onRefresh={() => refetch()}
        actions={
          <div className="flex items-center gap-2">
            <StatusBadge camera={camera} />
            <Button asChild variant="outline"><Link to="/cameras">
              <ArrowLeft className="h-4 w-4 mr-2" />
              {t('CameraDetailPage.header.back')}
            </Link></Button>
          </div>
        }
      />
      {/* The badge says it on hover only, which a phone has not. */}
      {shownCameraStatus(camera) === NOT_REPORTED && (
        <p className="text-sm text-muted-foreground">{t('common:NotReportedBadge.why')}</p>
      )}
      <ViewOnlyNote show={!mayManage && (MANAGE_TABS.has(activeTab) || (!mayMove && !mayGrant))} />
      <StaleReadBanner show={isError} updatedAt={cameraUpdatedAt} onRetry={() => void refetch()} />

      {/* Tabs */}
      <Tabs value={activeTab} onValueChange={handleTabChange}>
        <TabsList>
          <TabsTrigger value="overview" className="gap-1.5">
            <Info className="h-3.5 w-3.5" />
            {t('CameraDetailPage.tabs.overview')}
          </TabsTrigger>
          <TabsTrigger value="stream" className="gap-1.5">
            <Video className="h-3.5 w-3.5" />
            {t('CameraDetailPage.tabs.liveView')}
          </TabsTrigger>
          {camera.has_ptz && (
            <TabsTrigger value="ptz" className="gap-1.5">
              <Move className="h-3.5 w-3.5" />
              {t('CameraDetailPage.tabs.ptz')}
            </TabsTrigger>
          )}
          {isHikvision && mayReadImage && (
            <TabsTrigger value="image" className="gap-1.5">
              <Sliders className="h-3.5 w-3.5" />
              {t('CameraDetailPage.tabs.image')}
            </TabsTrigger>
          )}
          <TabsTrigger value="recordings" className="gap-1.5">
            <HardDrive className="h-3.5 w-3.5" />
            {t('CameraDetailPage.tabs.recordings')}
          </TabsTrigger>
          <TabsTrigger value="events" className="gap-1.5">
            <Monitor className="h-3.5 w-3.5" />
            {t('CameraDetailPage.tabs.events')}
          </TabsTrigger>
          {isHikvision && (
            <TabsTrigger value="detection" className="gap-1.5">
              <Eye className="h-3.5 w-3.5" />
              {t('CameraDetailPage.tabs.detection')}
            </TabsTrigger>
          )}
          {isHikvision && (
            <TabsTrigger value="schedule" className="gap-1.5">
              <HardDrive className="h-3.5 w-3.5" />
              {t('CameraDetailPage.tabs.schedule')}
            </TabsTrigger>
          )}
          <TabsTrigger value="health" className="gap-1.5">
            <Activity className="h-3.5 w-3.5" />
            {t('CameraDetailPage.tabs.health')}
          </TabsTrigger>
          {canManageAccess && (
            <TabsTrigger value="access" className="gap-1.5">
              <Shield className="h-3.5 w-3.5" />
              {t('CameraDetailPage.tabs.access')}
            </TabsTrigger>
          )}
        </TabsList>

        <TabsContent value="overview" className="mt-4">
          <OverviewTab camera={camera} />
        </TabsContent>

        <TabsContent value="stream" className="mt-4">
          <StreamTab camera={camera} />
        </TabsContent>

        {camera.has_ptz && (
          <TabsContent value="ptz" className="mt-4">
            <PTZTab camera={camera} />
          </TabsContent>
        )}

        {isHikvision && (
          <TabsContent value="image" className="mt-4">
            <ImageSettingsTab camera={camera} />
          </TabsContent>
        )}

        <TabsContent value="recordings" className="mt-4">
          <RecordingsTab camera={camera} />
        </TabsContent>

        <TabsContent value="events" className="mt-4">
          <EventsTab camera={camera} />
        </TabsContent>

        {isHikvision && (
          <TabsContent value="detection" className="mt-4">
            <DetectionConfigPanel cameraId={camera.id} vendor={camera.vendor} />
          </TabsContent>
        )}

        {isHikvision && (
          <TabsContent value="schedule" className="mt-4">
            <div className="space-y-6">
              <RecordingSchedulePanel cameraId={camera.id} />
              <HolidaySchedulePanel cameraId={camera.id} nvrId={camera.nvr_id} />
            </div>
          </TabsContent>
        )}

        <TabsContent value="health" className="mt-4">
          <div className="space-y-6">
            <CameraHealthPanel cameraId={camera.id} notReported={shownCameraStatus(camera) === NOT_REPORTED} />
            {isHikvision && <CameraClockCard cameraId={camera.id} />}
          </div>
        </TabsContent>

        {canManageAccess && (
          <TabsContent value="access" className="mt-4">
            <CameraAccessPanel cameraId={camera.id} cameraName={camera.name} />
          </TabsContent>
        )}
      </Tabs>
    </div>
  );
}

// ─── Status Badge ───────────────────────────────────────────────────────────

function StatusBadge({ camera, onMedia = false }: { camera: CameraDetail; onMedia?: boolean }) {
  const { t } = useTranslation('cameras');
  const status = shownCameraStatus(camera);
  const cfg: Record<string, { icon: typeof Wifi; label: string; cls: string }> = {
    online: { icon: Wifi, label: t('CameraDetailPage.status.online'), cls: 'bg-success/10 text-success border-success/20' },
    offline: { icon: WifiOff, label: t('CameraDetailPage.status.offline'), cls: 'bg-destructive/10 text-destructive border-destructive/20' },
    recording: { icon: Circle, label: t('CameraDetailPage.status.recording'), cls: 'bg-info/10 text-info border-info/20 animate-pulse' },
    error: { icon: WifiOff, label: t('CameraDetailPage.status.error'), cls: 'bg-warning/10 text-warning border-warning/20' },
    maintenance: { icon: Wrench, label: t('common:statusValues.maintenance'), cls: 'bg-warning/10 text-warning border-warning/20' },
    unknown: { icon: WifiOff, label: t('CameraDetailPage.status.unknown'), cls: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20' },
  };
  if (status === NOT_REPORTED) return <NotReportedBadge className={cn(onMedia && 'bg-card')} />;
  const c = cfg[status] || cfg.unknown;
  const Icon = c.icon;
  return (
    <Badge variant="outline" className={cn('gap-1', c.cls)}>
      <Icon className="h-3 w-3" />
      {c.label}
    </Badge>
  );
}

// ─── Overview Tab ───────────────────────────────────────────────────────────

function OverviewTab({ camera }: { camera: CameraDetail }) {
  const { t } = useTranslation('cameras');
  // The server's own rule for a change here (modules/cameras/api.py).
  const mayManage = useMayWrite('cameras.manage');
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  // stream_encryption_key on the camera is a boolean 'configured' flag, never the key
  // string. The editable input is always independent and starts blank.
  const [encryptionKey, setEncryptionKey] = useState('');
  const [showKey, setShowKey] = useState(false);

  const { toast } = useToast();
  const encKeyMut = useMutation({
    mutationFn: (key: string) => camerasApi.update(camera.id, { stream_encryption_key: key || '' }),
    onSuccess: (_, key) => {
      queryClient.invalidateQueries({ queryKey: ['camera', camera.id] });
      setEncryptionKey((typed) => (typed === key ? '' : typed));
      toast({ title: t(`CameraDetailPage.overview.encryption.${key ? 'savedToast' : 'removedToast'}`) });
    },
    onError: (err) => {
      toast({ title: t('CameraDetailPage.overview.encryption.saveFailedToast'), description: getApiErrorMessage(err), variant: 'destructive' as any });
    },
  });

  // A standalone camera's web port (a camera behind an NVR is reached through the NVR's). Empty sends null.
  const [webPort, setWebPort] = useState<number | null>(camera.web_port ?? null);
  useEffect(() => setWebPort(camera.web_port ?? null), [camera.web_port]);
  const webPortChanged = webPort !== (camera.web_port ?? null);
  const webPortMut = useMutation({
    mutationFn: (port: number | null) => camerasApi.update(camera.id, { web_port: port }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['camera', camera.id] });
      toast({ title: t('CameraDetailPage.overview.webPort.savedToast') });
    },
    onError: (err) => {
      toast({ title: t('CameraDetailPage.overview.webPort.saveFailedToast'), description: getApiErrorMessage(err), variant: 'destructive' as any });
    },
  });

  const isHikvision = (camera.vendor || '').toLowerCase().includes('hikvision');
  const keyConfigured = !!camera.stream_encryption_key;
  const keyChanged = encryptionKey !== '';

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Camera info card */}
      <Card className="lg:col-span-2 lg:self-start">
        <CardHeader>
          <CardTitle className="text-base flex items-center gap-2">
            <Info className="h-4 w-4" />
            {t('CameraDetailPage.overview.deviceInformation')}
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-2 gap-x-8 gap-y-3 text-sm">
            <InfoRow label={t('CameraDetailPage.overview.fields.name')} value={camera.name} />
            <InfoRow label={t('CameraDetailPage.overview.fields.ipAddress')} value={camera.ip_address} mono />
            <InfoRow label={t('CameraDetailPage.overview.fields.port')} value={String(camera.port)} mono />
            <InfoRow label={t('CameraDetailPage.overview.fields.macAddress')} value={camera.mac_address} mono />
            <InfoRow label={t('CameraDetailPage.overview.fields.vendor')} value={vendorLabel(camera.vendor)} />
            <InfoRow label={t('CameraDetailPage.overview.fields.model')} value={camera.model} />
            <InfoRow label={t('CameraDetailPage.overview.fields.firmware')} value={camera.firmware_version} />
            <InfoRow label={t('CameraDetailPage.overview.fields.serialNumber')} value={camera.serial_number} mono />
            <InfoRow label={t('CameraDetailPage.overview.fields.cameraType')} value={camera.camera_type ? t(`CameraDetailPage.cameraTypes.${camera.camera_type}`, { defaultValue: humanizeValue(camera.camera_type) }) : camera.camera_type} />
            <InfoRow label={t('CameraDetailPage.overview.fields.deviceType')} value={camera.device_type ? vendorLabel(camera.device_type) : camera.device_type} />
            <InfoRow label={t('CameraDetailPage.overview.fields.location')} value={camera.location} />
            <InfoRow label={t('CameraDetailPage.overview.fields.floor')} value={camera.floor} />
            {camera.channel_id != null && (
              <InfoRow label={t('CameraDetailPage.overview.fields.nvrChannel')} value={String(camera.channel_id)} />
            )}
            <InfoRow
              label={t('CameraDetailPage.overview.fields.lastSeen')}
              value={camera.last_seen ? formatDateTime(new Date(camera.last_seen)) : undefined}
            />
            <InfoRow
              label={t('CameraDetailPage.overview.fields.created')}
              value={camera.created_at ? formatDateTime(new Date(camera.created_at)) : undefined}
            />
          </div>
        </CardContent>
      </Card>

      {/* Capabilities card */}
      <div className="space-y-4">
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <Settings className="h-4 w-4" />
              {t('CameraDetailPage.overview.capabilities.title')}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {mayManage
              ? <PtzSwitch cameraId={camera.id} on={camera.has_ptz} />
              : <CapabilityRow label={t('CameraDetailPage.overview.capabilities.ptz')} enabled={camera.has_ptz} />}
            <CapabilityRow label={t('CameraDetailPage.overview.capabilities.audio')} enabled={camera.has_audio} />
            <CapabilityRow label={t('CameraDetailPage.overview.capabilities.twoWayAudio')} enabled={camera.has_two_way_audio} />
            <CapabilityRow label={t('CameraDetailPage.overview.capabilities.infrared')} enabled={camera.has_ir} />
            <CapabilityRow label={t('CameraDetailPage.overview.capabilities.motionDetection')} enabled={camera.motion_detection_enabled} />
            {/* No sync sets a camera's recording state yet, so "No" here would be a guess. */}
            <div className="flex items-center justify-between gap-3">
              <span className="text-sm">{t('CameraDetailPage.overview.capabilities.recording')}</span>
              <span className="text-right text-xs text-muted-foreground">{t('CamerasPage.stats.recordingNotTracked')}</span>
            </div>
          </CardContent>
        </Card>

        {!!camera.resolution_width && !!camera.resolution_height && (
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t('CameraDetailPage.overview.resolution')}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">
                {camera.resolution_width} × {camera.resolution_height}
              </div>
            </CardContent>
          </Card>
        )}

        {!camera.nvr_id && <CameraAddressCard camera={camera} />}
        {!camera.nvr_id && <StreamAddressCard camera={camera} />}
        {camera.nvr_id && camera.rtsp_main_stream && (
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t('CameraDetailPage.overview.streamUrls.title')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              {camera.rtsp_main_stream && (
                <div>
                  <Label className="text-xs text-muted-foreground">{t('CameraDetailPage.overview.streamUrls.mainStream')}</Label>
                  <code title={camera.rtsp_main_stream} className="block truncate mt-0.5">{camera.rtsp_main_stream}</code>
                </div>
              )}
              {camera.rtsp_sub_stream && (
                <div>
                  <Label className="text-xs text-muted-foreground">{t('CameraDetailPage.overview.streamUrls.subStream')}</Label>
                  <code title={camera.rtsp_sub_stream} className="block truncate mt-0.5">{camera.rtsp_sub_stream}</code>
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {/* Stream Encryption Key · Hikvision cameras with encrypted streams */}
        {isHikvision && (
          <Card>
            <CardHeader>
              <CardTitle className="text-base flex items-center gap-2">
                <Settings className="h-4 w-4" />
                {t('CameraDetailPage.overview.encryption.title')}
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <p className="text-xs text-muted-foreground">
                {t('CameraDetailPage.overview.encryption.description')}
              </p>
              <form onSubmit={e => e.preventDefault()}>
                <div className="space-y-2">
                  <Label htmlFor="enc-key" className="text-xs">{t('CameraDetailPage.overview.encryption.keyLabel')}</Label>
                  <div className="flex gap-2">
                    <Input
                      id="enc-key"
                      type={showKey ? 'text' : 'password'}
                      placeholder={t('CameraDetailPage.overview.encryption.keyPlaceholder')}
                      value={encryptionKey}
                      readOnly={!mayManage}
                      onChange={(e) => setEncryptionKey(e.target.value)}
                      className="font-mono text-xs"
                      autoComplete="new-password"
                    />
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => setShowKey(!showKey)}
                      className="shrink-0"
                      aria-label={showKey ? t('common:hideSecret') : t('common:showSecret')}
                      aria-pressed={showKey}
                    >
                      {showKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                    </Button>
                  </div>
                </div>
              </form>
              <div className="flex flex-wrap items-center gap-2">
                <DisabledReason reason={mayManage ? undefined : t('common:CameraClockCard.needsManage')}>
                  <Button
                    size="sm"
                    disabled={!mayManage || !keyChanged || encKeyMut.isPending}
                    onClick={() => encKeyMut.mutate(encryptionKey)}
                  >
                    {encKeyMut.isPending ? (
                      <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Save className="mr-1.5 h-3.5 w-3.5" />
                    )}
                    {t('CameraDetailPage.overview.encryption.saveKey')}
                  </Button>
                </DisabledReason>
                {keyConfigured && (
                  <Button disabled={!mayManage || encKeyMut.isPending}
                    variant="outline"
                    size="sm"
                    onClick={async () => {
                      const ok = await confirm({
                        title: t('CameraDetailPage.overview.encryption.removeConfirm.title'),
                        description: t('CameraDetailPage.overview.encryption.removeConfirm.description'),
                        confirmLabel: t('CameraDetailPage.overview.encryption.removeConfirm.action'),
                        destructive: true,
                      });
                      if (!ok) return;
                      setEncryptionKey('');
                      encKeyMut.mutate('');
                    }}
                  >
                    {encKeyMut.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}{t('CameraDetailPage.overview.encryption.removeKey')}
                  </Button>
                )}
                {encKeyMut.isSuccess && encKeyMut.variables && !keyChanged && (
                  <span role="status" className="text-xs text-success">{t('CameraDetailPage.overview.encryption.saved')}</span>
                )}
              </div>
              {keyConfigured && (
                <div className="flex items-center gap-1.5">
                  <Badge variant="outline" className="text-xs bg-success/10 text-success border-success/20">
                    {t('CameraDetailPage.overview.encryption.keyConfigured')}
                  </Badge>
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {!camera.nvr_id && (
          <Card>
            <CardHeader>
              <CardTitle className="text-base flex items-center gap-2">
                <Settings className="h-4 w-4" />
                {t('CameraDetailPage.overview.webPort.title')}
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <p className="text-xs text-muted-foreground">{t('CameraDetailPage.overview.webPort.description')}</p>
              <form
                className="space-y-2"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (mayManage && webPortChanged) webPortMut.mutate(webPort);
                }}
              >
                <Label htmlFor="camera-web-port" className="text-xs">{t('CameraDetailPage.overview.webPort.label')}</Label>
                <div className="flex gap-2">
                  <IntegerInput
                    id="camera-web-port"
                    min={1}
                    max={65535}
                    value={webPort}
                    readOnly={!mayManage}
                    onValueChange={setWebPort}
                    onClear={() => setWebPort(null)}
                    placeholder={t('CameraDetailPage.overview.webPort.placeholder')}
                    className="font-mono text-xs"
                  />
                  <DisabledReason reason={mayManage ? undefined : t('common:CameraClockCard.needsManage')}>
                    <Button type="submit" size="sm" className="shrink-0" disabled={!mayManage || !webPortChanged || webPortMut.isPending}>
                      {webPortMut.isPending ? (
                        <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Save className="mr-1.5 h-3.5 w-3.5" />
                      )}
                      {t('CameraDetailPage.overview.webPort.save')}
                    </Button>
                  </DisabledReason>
                </div>
              </form>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}

/** Hikvision / ONVIF image setting values ("close", "IrisFirst", "OFF") in the reader's language. */
function useImageValue() {
  const { t } = useTranslation('cameras');
  return (value: string | null | undefined) =>
    value
      ? t(`CameraDetailPage.image.values.${value.toLowerCase()}`, { defaultValue: value })
      : t('CameraDetailPage.image.notReported');
}

function InfoRow({ label, value, mono }: { label: string; value?: string | null; mono?: boolean }) {
  return (
    <div>
      <span className="text-muted-foreground">{label}</span>
      <div className={cn('font-medium wrap-anywhere', mono && 'font-mono text-xs', !value && 'text-muted-foreground')}>
        {value || '-'}
      </div>
    </div>
  );
}

function CapabilityRow({ label, enabled }: { label: string; enabled: boolean }) {
  const { t } = useTranslation('cameras');
  return (
    <div className="flex items-center justify-between">
      <span className="text-sm">{label}</span>
      <Badge variant={enabled ? 'default' : 'outline'} className="text-xs">
        {enabled ? t('CameraDetailPage.common.yes') : t('CameraDetailPage.common.no')}
      </Badge>
    </div>
  );
}

// ─── Live View Tab ──────────────────────────────────────────────────────────

/** Its own component, so that only this line is drawn again every second and not the picture. */
function RunningClock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = setInterval(() => setNow(new Date()), 1_000);
    return () => clearInterval(timer);
  }, []);
  return <>{formatDateTime(now)}</>;
}

function StreamTab({ camera }: { camera: CameraDetail }) {
  const { t } = useTranslation('cameras');
  const { toast } = useToast();
  const [quality, setQuality] = useState<'main' | 'sub'>('sub');
  const [streamError, setStreamError] = useState(false);
  const [streamLoading, setStreamLoading] = useState(true);
  const [isSnapshotSaving, setIsSnapshotSaving] = useState(false);
  const [retryCount, setRetryCount] = useState(0);

  const isOnline = camera.status === 'online' || camera.status === 'recording';
  const [streamUrl, setStreamUrl] = useState('');

  // Fetch a short-lived stream token for the MJPEG URL
  useEffect(() => {
    if (!isOnline) {
      setStreamUrl('');
      return;
    }
    let cancelled = false;
    setStreamLoading(true);
    setStreamError(false);
    camerasApi.getMjpegStreamUrlAsync(camera.id, quality).then((url) => {
      if (!cancelled) setStreamUrl(url);
    }).catch(() => {
      // Stream token fetch failed · show error state
      if (!cancelled) {
        setStreamUrl('');
        setStreamError(true);
        setStreamLoading(false);
      }
    });
    return () => { cancelled = true; };
  }, [camera.id, isOnline, quality, retryCount]);

  // Reset loading/error state when stream URL changes
  useEffect(() => {
    if (streamUrl) {
      setStreamLoading(true);
      setStreamError(false);
    }
  }, [streamUrl]);

  const handleStreamLoad = useCallback(() => {
    setStreamLoading(false);
    setStreamError(false);
  }, []);

  const handleStreamError = useCallback(() => {
    setStreamLoading(false);
    setStreamError(true);
  }, []);

  const handleRetry = useCallback(() => {
    setStreamError(false);
    setStreamLoading(true);
    setRetryCount((c) => c + 1);
  }, []);

  const handleDownloadSnapshot = useCallback(async () => {
    try {
      setIsSnapshotSaving(true);
      const res = await camerasApi.getSnapshot(camera.id);
      saveFile(`${fileNamePart(camera.name, 'camera')}_${fileNameTime()}.jpg`, res.data as Blob);
    } catch (err) {
      toast({ title: t('CameraLiveViewModal.snapshotFailed', { ns: 'common' }), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setIsSnapshotSaving(false);
    }
  }, [camera.id, camera.name, t, toast]);

  return (
    <Card>
      <CardContent className="p-0 sm:p-0">
        <div className="relative aspect-video on-dark bg-black rounded-lg overflow-hidden flex items-center justify-center">
          {isOnline ? (
            <>
              {/* MJPEG stream via <img> · browsers render multipart/x-mixed-replace natively.
                  Rendered only once the tokenised URL exists: src="" makes the
                  browser re-request the current page (React warns on it), and
                  the spinner below already covers the wait. */}
              {!streamError && streamUrl && (
                <img
                  key={`${camera.id}-${quality}`}
                  src={streamUrl}
                  alt={camera.name}
                  className="w-full h-full object-contain"
                  onLoad={handleStreamLoad}
                  onError={handleStreamError}
                />
              )}

              {/* Loading spinner */}
              {streamLoading && !streamError && (
                <div className="absolute inset-0 flex items-center justify-center">
                  <div className="text-center text-white/60">
                    <Loader2 className="h-10 w-10 mx-auto mb-3 animate-spin" />
                    <p className="text-sm">{t('CameraDetailPage.stream.connecting')}</p>
                    <p className="text-xs text-white/60 mt-1">
                      {quality === 'main'
                        ? t('CameraDetailPage.stream.mainStreamHd')
                        : t('CameraDetailPage.stream.subStreamSd')}
                    </p>
                  </div>
                </div>
              )}

              {/* Stream error */}
              {streamError && (
                <div className="text-center text-white/60">
                  {/* On a phone the reason and Retry need the room of the icon and the address. */}
                  <VideoOff className={cn('h-16 w-16 mx-auto mb-4 text-destructive/60', lacksStreamAddress(camera) && 'hidden sm:block')} />
                  <p className="text-sm">{t('CameraDetailPage.stream.unavailable')}</p>
                  <p className={cn('text-xs text-white/60 mt-1 mb-3', lacksStreamAddress(camera) && 'hidden sm:block')}>{camera.ip_address}</p>
                  {lacksStreamAddress(camera) && (
                    <p className="mx-auto mb-3 max-w-md px-4 text-xs text-white/80">{t('CameraDetailPage.stream.noAddress')}</p>
                  )}
                  <Button
                    size="sm"
                    variant="outline"
                    className="text-white border-white/30 hover:bg-white/10"
                    onClick={handleRetry}
                  >
                    <RefreshCw className="h-3 w-3 mr-1" />
                    {t('CameraDetailPage.stream.retry')}
                  </Button>
                </div>
              )}
            </>
          ) : (
            <div className="text-center text-white/60">
              <VideoOff className="h-16 w-16 mx-auto mb-4" />
              <p className="text-sm">{t('CameraDetailPage.stream.offline')}</p>
              <p className="text-xs text-white/60 mt-1">{t('CameraDetailPage.stream.unableToConnect')}</p>
            </div>
          )}

          {/* Timestamp overlay */}
          <div className="absolute top-3 left-3 bg-black/60 px-2 py-1 rounded text-xs text-white font-mono">
            {camera.name} &middot; <RunningClock />
          </div>

          {/* Recording indicator */}
          {camera.is_recording && (
            <div className="absolute top-3 right-3 flex items-center gap-2 bg-destructive/80 px-2 py-1 rounded">
              <Circle className="h-2 w-2 fill-white text-white animate-pulse" />
              <span className="text-xs text-white font-medium">REC</span>
            </div>
          )}

          {/* Controls */}
          <div className="absolute bottom-0 left-0 right-0 bg-gradient-to-t from-black/80 to-transparent p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <StatusBadge camera={camera} onMedia />
                {camera.has_ptz && (
                  <Badge variant="outline" className="text-white border-white/30 text-xs">
                    <Move className="h-3 w-3 mr-1" />
                    PTZ
                  </Badge>
                )}
              </div>
              <div className="flex items-center gap-1">
                {/* Quality toggle */}
                {isOnline && (
                  <TooltipProvider>
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <Button
                          variant="ghost"
                          size="sm"
                          className="text-white hover:bg-white/20 h-8 text-xs px-2"
                          onClick={() => setQuality(q => q === 'sub' ? 'main' : 'sub')}
                        >
                          {quality === 'main' ? 'HD' : 'SD'}
                        </Button>
                      </TooltipTrigger>
                      <TooltipContent>
                        {quality === 'main'
                          ? t('CameraDetailPage.stream.switchToSub')
                          : t('CameraDetailPage.stream.switchToMain')}
                      </TooltipContent>
                    </Tooltip>
                  </TooltipProvider>
                )}
                <TooltipProvider>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button aria-label={t('cameras:CameraDetailPage.stream.downloadSnapshot')}
                        variant="ghost"
                        size="icon"
                        className="text-white hover:bg-white/20 h-8 w-8"
                        onClick={handleDownloadSnapshot}
                        disabled={isSnapshotSaving || !isOnline}
                      >
                        {isSnapshotSaving
                          ? <Loader2 className="h-4 w-4 animate-spin" />
                          : <Download className="h-4 w-4" />
                        }
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent>{t('CameraDetailPage.stream.downloadSnapshot')}</TooltipContent>
                  </Tooltip>
                </TooltipProvider>
              </div>
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// ─── PTZ Control Tab ────────────────────────────────────────────────────────

function PTZTab({ camera }: { camera: CameraDetail }) {
  const { t } = useTranslation('cameras');
  const { toast } = useToast();
  const [speed, setSpeed] = useState(50);
  const isOnline = camera.status === 'online' || camera.status === 'recording';
  // Moving and going to a preset are cameras.ptz; a viewer sees the pad
  // disabled with the reason instead of a "PTZ command failed" toast.
  const { canPtz, liveBlocked } = useCameraControlPermissions();
  // Read-only mode refuses moves and presets; Stop still goes through, so it only needs the permission.
  const canMove = isOnline && canPtz && !liveBlocked;
  const canStop = isOnline && canPtz;
  const offers = ptzOffers(camera);

  // Fetch presets
  const { data: presetsRes, isLoading: presetsLoading, isError: presetsFailed, error: presetsError, refetch: refetchPresets } = useQuery({
    queryKey: ['camera-ptz-presets', camera.id],
    queryFn: () => camerasApi.getPTZPresets(camera.id),
    // The read needs cameras.ptz too: a viewer would only get a refusal.
    enabled: isOnline && camera.has_ptz && offers.presets && canPtz,
  });

  const presets: PTZPreset[] = presetsRes?.data?.items || [];

  const { hold, stop, goToPreset } = usePtzPad({
    cameraId: camera.id,
    speed,
    enabled: canMove,
    onFailed: (what, err) => toast({
      title: t('CameraDetailPage.ptz.commandFailed'),
      description: what === 'stop' ? t('CameraLiveViewModal.ptz.stopFailed', { ns: 'common' }) : getApiErrorMessage(err),
      variant: 'destructive' as any,
    }),
  });

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Stream preview */}
      <div className="lg:col-span-2">
        <StreamTab camera={camera} />
      </div>

      {/* PTZ Controls panel */}
      <div className="space-y-6">
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <Move className="h-4 w-4" />
              {t('CameraDetailPage.ptz.control')}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-6">
            {!canPtz && !offers.none && (
              <p className="text-xs text-muted-foreground">{t('CameraPermissions.needsPtz', { ns: 'common' })}</p>
            )}
            {canPtz && liveBlocked && !offers.none && (
              <p role="status" className="text-xs text-muted-foreground">{t('CameraPermissions.readOnlyLive', { ns: 'common' })}</p>
            )}
            {offers.none && <p className="text-sm text-muted-foreground">{t('CameraLiveViewModal.ptz.none', { ns: 'common' })}</p>}
            {/* Direction pad: always three columns, it is a compass */}
            {offers.panTilt && <div className="flex justify-center">
              <div className="grid grid-cols-3 gap-1.5" role="group" aria-label={t('CameraDetailPage.ptz.control')}>
                <div />
                <Button
                  variant="secondary"
                  size="icon"
                  className="h-12 w-12 touch-none select-none"
                  disabled={!canMove}
                  aria-label={t('CameraLiveViewModal.ptz.panUp', { ns: 'common' })} title={t('CameraLiveViewModal.ptz.panUp', { ns: 'common' })}
                  {...hold('up')}
                >
                  <ChevronUp className="h-6 w-6" />
                </Button>
                <div />
                <Button
                  variant="secondary"
                  size="icon"
                  className="h-12 w-12 touch-none select-none"
                  disabled={!canMove}
                  aria-label={t('CameraLiveViewModal.ptz.panLeft', { ns: 'common' })} title={t('CameraLiveViewModal.ptz.panLeft', { ns: 'common' })}
                  {...hold('left')}
                >
                  <ChevronLeft className="h-6 w-6" />
                </Button>
                <Button
                  variant="secondary"
                  size="icon"
                  className="h-12 w-12"
                  disabled={!canStop}
                  aria-label={t('PTZToursPanel.actions.stop', { ns: 'common' })} title={t('PTZToursPanel.actions.stop', { ns: 'common' })}
                  onClick={stop}
                >
                  <Square className="h-4 w-4" />
                </Button>
                <Button
                  variant="secondary"
                  size="icon"
                  className="h-12 w-12 touch-none select-none"
                  disabled={!canMove}
                  aria-label={t('CameraLiveViewModal.ptz.panRight', { ns: 'common' })} title={t('CameraLiveViewModal.ptz.panRight', { ns: 'common' })}
                  {...hold('right')}
                >
                  <ChevronRight className="h-6 w-6" />
                </Button>
                <div />
                <Button
                  variant="secondary"
                  size="icon"
                  className="h-12 w-12 touch-none select-none"
                  disabled={!canMove}
                  aria-label={t('CameraLiveViewModal.ptz.panDown', { ns: 'common' })} title={t('CameraLiveViewModal.ptz.panDown', { ns: 'common' })}
                  {...hold('down')}
                >
                  <ChevronDown className="h-6 w-6" />
                </Button>
                <div />
              </div>
            </div>}

            {/* Zoom */}
            {offers.zoom && <div className="flex items-center justify-center gap-3">
              <Button
                variant="outline"
                size="icon"
                className="h-10 w-10 touch-none select-none"
                disabled={!canMove}
                aria-label={t('CameraLiveViewModal.ptz.zoomOut', { ns: 'common' })} title={t('CameraLiveViewModal.ptz.zoomOut', { ns: 'common' })}
                {...hold('zoom_out')}
              >
                <ZoomOut className="h-5 w-5" />
              </Button>
              <span className="text-sm text-muted-foreground font-medium w-12 text-center">{t('CameraDetailPage.ptz.zoom')}</span>
              <Button
                variant="outline"
                size="icon"
                className="h-10 w-10 touch-none select-none"
                disabled={!canMove}
                aria-label={t('CameraLiveViewModal.ptz.zoomIn', { ns: 'common' })} title={t('CameraLiveViewModal.ptz.zoomIn', { ns: 'common' })}
                {...hold('zoom_in')}
              >
                <ZoomIn className="h-5 w-5" />
              </Button>
            </div>}

            {/* Without the arrows their middle, Stop, is missing too. */}
            {!offers.panTilt && !offers.none && <div className="flex justify-center">
              <Button variant="secondary" size="sm" className="gap-1.5" disabled={!canStop} onClick={stop}>
                <Square className="h-3.5 w-3.5" />
                {t('PTZToursPanel.actions.stop', { ns: 'common' })}
              </Button>
            </div>}

            {!offers.none && <Separator />}

            {/* Speed slider */}
            {!offers.none && <div className="space-y-2">
              <div className="flex items-center justify-between">
                <Label className="text-sm">{t('CameraDetailPage.ptz.speed')}</Label>
                <span className="text-sm text-muted-foreground font-mono">{formatPercent(speed)}</span>
              </div>
              <Slider
                aria-label={t('CameraDetailPage.ptz.speed')}
                value={[speed]}
                min={1}
                max={100}
                step={1}
                onValueChange={([v]) => setSpeed(v)}
              />
            </div>}
          </CardContent>
        </Card>

        {/* Presets: read and used with cameras.ptz only */}
        {canPtz && offers.presets && <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <Home className="h-4 w-4" />
              {t('CameraDetailPage.ptz.presets')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            {presets.length > 0 ? (
              <div className="grid grid-cols-2 lg:grid-cols-1 xl:grid-cols-2 gap-2">
                {presets.map((p) => (
                  <Button
                    key={p.id}
                    variant="outline"
                    size="sm"
                    className="text-xs h-auto min-h-9 min-w-0 justify-start whitespace-normal text-left"
                    disabled={!canMove}
                    onClick={() => goToPreset(p.id)}
                  >
                    <span className="font-mono text-muted-foreground mr-1.5">{p.id}.</span>
                    <span className="min-w-0 break-words">{p.name || t('CameraDetailPage.ptz.presetName', { id: p.id })}</span>
                  </Button>
                ))}
              </div>
            ) : (
              <PtzPresetNotice
                isOnline={isOnline}
                isLoading={presetsLoading}
                isError={presetsFailed}
                error={presetsError}
                onRetry={() => void refetchPresets()}
                className="text-sm text-muted-foreground text-center py-4"
              />
            )}
          </CardContent>
        </Card>}

        {/* PTZ Tours: read with cameras.ptz, like the presets */}
        {canPtz && offers.presets && <PTZToursPanel cameraId={camera.id} isOnline={isOnline} />}
      </div>
    </div>
  );
}

// ─── Image Settings Tab ─────────────────────────────────────────────────────

function ImageSettingsTab({ camera }: { camera: CameraDetail }) {
  const { t } = useTranslation('cameras');
  // A "read" level at the site opens this tab; the server takes a change only with "write" (modules/cameras/api.py).
  const mayManage = useMayWrite('cameras.manage');
  const imageValue = useImageValue();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [localSettings, setLocalSettings] = useState<ImageSettings | null>(null);
  const [isDirty, setIsDirty] = useState(false);
  // Counts the changes, so a change made while a save runs stays unsaved instead of being dropped.
  const edits = useRef(0);

  const {
    data: imgRes,
    isLoading,
    isError,
    error: imageError,
    refetch,
  } = useQuery({
    queryKey: ['camera-image-settings', camera.id],
    queryFn: () => camerasApi.getImageSettings(camera.id),
    enabled: camera.device_type === 'hikvision',
  });

  const serverSettings: ImageSettings | undefined = imgRes?.data;

  // Sync local state when server data arrives
  useEffect(() => {
    if (serverSettings && !isDirty) {
      setLocalSettings(serverSettings);
    }
  }, [serverSettings, isDirty]);

  const saveMutation = useMutation({
    mutationFn: (data: Record<string, any>) => camerasApi.setImageSettings(camera.id, data),
    onMutate: () => ({ edits: edits.current }),
    // The camera is read again before the form follows it: letting go first put the old values back until the answer.
    onSuccess: async (_reply, sent, { edits: before }) => {
      const read = await refetch();
      // No answer to that read: what was sent is the best known.
      if (read.isError) {
        queryClient.setQueryData<typeof imgRes>(['camera-image-settings', camera.id], (old) => old && { ...old, data: { ...old.data, ...sent } });
      }
      if (edits.current === before) setIsDirty(false);
    },
    onError: (err) => toast({ title: t('CameraDetailPage.image.saveFailedToast'), description: getApiErrorMessage(err), variant: 'destructive' as any }),
  });

  const handleChange = (key: ImageLevel, value: number) => {
    if (!localSettings) return;
    setLocalSettings({ ...localSettings, [key]: value });
    edits.current += 1;
    setIsDirty(true);
  };

  const withLevel = (text: string, level: number | null | undefined) =>
    level == null ? text : t('CameraDetailPage.image.withLevel', { value: text, level });

  const handleReset = () => {
    if (serverSettings) {
      setLocalSettings(serverSettings);
      setIsDirty(false);
    }
  };

  const handleSave = () => {
    if (!localSettings) return;
    saveMutation.mutate(changedImageSettings(localSettings, serverSettings));
  };

  if (isLoading) {
    return (
      <Card>
        <CardContent noOffset className="py-12">
          <div className="flex items-center justify-center gap-2 text-muted-foreground">
            <Loader2 className="h-5 w-5 animate-spin" />
            {t('CameraDetailPage.image.loading')}
          </div>
        </CardContent>
      </Card>
    );
  }

  // Image settings the camera does not offer (501): its answer, with no retry.
  if (!localSettings && isError && isNotSupportedError(imageError)) {
    return (
      <Card>
        <CardContent noOffset className="py-6">
          <CameraNotOffered error={imageError} />
        </CardContent>
      </Card>
    );
  }

  if (!localSettings) {
    return (
      <Card>
        <CardContent noOffset className="py-12 text-center">
          <ImageIcon className="h-12 w-12 text-muted-foreground mx-auto mb-3" />
          <p className="text-muted-foreground">
            {isError ? t('CameraDetailPage.image.readFailed') : t('CameraDetailPage.image.unavailable')}
          </p>
          <Button variant="outline" className="mt-4" onClick={() => refetch()}>
            <RefreshCw className="h-4 w-4 mr-2" />
            {t('CameraDetailPage.image.retry')}
          </Button>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Stream preview */}
      <div className="lg:col-span-2">
        <StreamTab camera={camera} />
      </div>

      {/* Image controls */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <CardTitle className="text-base flex items-center gap-2">
              <Sliders className="h-4 w-4" />
              {t('CameraDetailPage.image.title')}
            </CardTitle>
            {isDirty && (
              <Badge variant="secondary" className="text-xs">{t('CameraDetailPage.image.unsaved')}</Badge>
            )}
          </div>
        </CardHeader>
        <CardContent className="space-y-6">
          {IMAGE_LEVELS.map((key) => (
            <ImageSlider
              key={key}
              label={t(`CameraDetailPage.image.${key}`)}
              icon={IMAGE_LEVEL_ICONS[key]}
              value={localSettings[key]}
              onChange={(v) => handleChange(key, v)}
              disabled={!mayManage}
            />
          ))}

          <Separator />

          {/* Extra info */}
          {/* The camera's own words (Hikvision ISAPI), translated; an unknown value as sent, a missing one as not reported. */}
          <InfoRow label={t('CameraDetailPage.image.exposureMode')} value={imageValue(localSettings.exposure_mode)} />
          <InfoRow label={t('CameraDetailPage.image.irCutFilter')} value={imageValue(localSettings.ir_cut_filter_type)} />
          <InfoRow label={t('CameraDetailPage.image.backlight')} value={imageValue(localSettings.backlight_mode)} />
          {localSettings.wdr_mode != null ? (
            // The camera reports a WDR mode (ffef2d6a2): on, off, or left to the camera, saved with the levels.
            <div role="group" aria-labelledby={`wdr-label-${camera.id}`} className="space-y-2">
              <span id={`wdr-label-${camera.id}`} className="text-muted-foreground">{t('CameraDetailPage.image.wdr')}</span>
              <div className="flex flex-wrap items-center gap-2">
                {WDR_MODES.map((mode: WdrMode) => (
                  <Button
                    key={mode}
                    type="button"
                    size="sm"
                    variant={localSettings.wdr_mode === mode ? 'default' : 'outline'}
                    aria-pressed={localSettings.wdr_mode === mode}
                    disabled={!mayManage}
                    onClick={() => {
                      if (localSettings.wdr_mode === mode) return;
                      setLocalSettings({ ...localSettings, wdr_mode: mode });
                      edits.current += 1;
                      setIsDirty(true);
                    }}
                  >
                    {t(`CameraDetailPage.image.wdrMode.${mode}`)}
                  </Button>
                ))}
                {localSettings.wdr_mode === 'open' && localSettings.wdr_level != null && (
                  <span className="text-xs text-muted-foreground">
                    {t('CameraDetailPage.image.wdrLevel', { level: localSettings.wdr_level })}
                  </span>
                )}
              </div>
              <p className="text-xs text-muted-foreground">{t('CameraDetailPage.image.wdrHelp')}</p>
            </div>
          ) : (
            <InfoRow
              label={t('CameraDetailPage.image.wdr')}
              value={withLevel(
                localSettings.wdr_enabled == null
                  ? t('CameraDetailPage.image.notReported')
                  : localSettings.wdr_enabled ? t('CameraDetailPage.common.enabled') : t('CameraDetailPage.common.disabled'),
                localSettings.wdr_enabled ? localSettings.wdr_level : null,
              )}
            />
          )}
          <InfoRow
            label={t('CameraDetailPage.image.noiseReduction')}
            value={withLevel(imageValue(localSettings.noise_reduce_mode), localSettings.noise_reduce_level)}
          />

          <Separator />

          {/* Action buttons */}
          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              className="flex-1"
              disabled={!isDirty}
              onClick={handleReset}
            >
              <RotateCcw className="h-4 w-4 mr-2" />
              {t('CameraDetailPage.image.reset')}
            </Button>
            <Button
              className="flex-1"
              disabled={!mayManage || !isDirty || saveMutation.isPending}
              onClick={handleSave}
            >
              {saveMutation.isPending ? (
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              ) : (
                <Save className="h-4 w-4 mr-2" />
              )}
              {t('CameraDetailPage.image.save')}
            </Button>
          </div>

          {saveMutation.isError && (
            <p role="alert" className="text-xs text-destructive text-center">
              {t('CameraDetailPage.image.saveError')}
            </p>
          )}
          {saveMutation.isSuccess && !isDirty && (
            <p role="status" className="text-xs text-success text-center">
              {t('CameraDetailPage.image.saveSuccess')}
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

const IMAGE_LEVEL_ICONS: Record<ImageLevel, React.ReactNode> = {
  brightness: <Sun className="h-4 w-4" />,
  contrast: <Circle className="h-4 w-4" />,
  saturation: <ImageIcon className="h-4 w-4" />,
  sharpness: <Settings className="h-4 w-4" />,
  hue: <RotateCcw className="h-4 w-4" />,
};

/** One image level; a level the camera does not report says so and offers no slider (there is no value to move from). */
function ImageSlider({
  label,
  icon,
  value,
  onChange,
  disabled,
  min = 0,
  max = 100,
}: {
  label: string;
  icon: React.ReactNode;
  value: number | null | undefined;
  onChange: (v: number) => void;
  disabled?: boolean;
  min?: number;
  max?: number;
}) {
  const { t } = useTranslation('cameras');
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-sm">
          {icon}
          <span>{label}</span>
        </div>
        {value == null ? (
          <span className="text-sm text-muted-foreground">{t('CameraDetailPage.image.notReported')}</span>
        ) : (
          <span className="text-sm font-mono text-muted-foreground w-8 text-right">{value}</span>
        )}
      </div>
      {value != null && (
        <Slider
          value={[value]}
          min={min}
          max={max}
          step={1}
          aria-label={label}
          disabled={disabled}
          onValueChange={([v]) => onChange(v)}
        />
      )}
    </div>
  );
}

// ─── Recordings Tab ─────────────────────────────────────────────────────────

function RecordingsTab({ camera }: { camera: CameraDetail }) {
  const { t } = useTranslation('cameras');
  // The server also asks the role for a clip or an evidence hold: site admin or above (modules/cameras/api.py).
  const mayExport = useMayKeepEvidence();
  const mayChangeEvidence = useMayChangeEvidence();
  const mayReadHolds = useMayReadEvidence();
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');

  // Export clip state
  const [exportStart, setExportStart] = useState<number | null>(null);
  const [exportEnd, setExportEnd] = useState<number | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exportSuccess, setExportSuccess] = useState(false);
  // Chain-of-custody: burn operator + export time into the clip (default on).
  const [exportWatermark, setExportWatermark] = useState(true);

  // ── Evidence holds (legal hold) ──
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();
  const { data: evidenceHolds, error: evidenceHoldsError, refetch: refetchEvidenceHolds } = useQuery({
    queryKey: ['evidence', camera.id],
    queryFn: () => evidenceApi.list(camera.id).then((r): EvidenceArchive[] => r.data.items),
    refetchInterval: pollUntilFinal(10_000),
    enabled: mayReadHolds,
  });
  const holdMut = useMutation({
    mutationFn: () =>
      evidenceApi.create({
        camera_id: camera.id,
        start_time: new Date(exportStart ?? NaN).toISOString(),
        end_time: new Date(exportEnd ?? NaN).toISOString(),
        watermark: exportWatermark,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['evidence', camera.id] });
      toast({ title: t('CameraDetailPage.recordings.evidence.held') });
    },
    onError: (err) =>
      toast({
        title: t('CameraDetailPage.recordings.evidence.holdFailed'),
        description: getApiErrorMessage(err, ''),
        variant: 'destructive',
      }),
  });
  const deleteHoldMut = useMutation({
    mutationFn: (holdId: string) => evidenceApi.remove(holdId),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['evidence', camera.id] }),
    onError: (err) =>
      toast({
        title: t('CameraDetailPage.recordings.evidence.releaseFailed'),
        description: getApiErrorMessage(err, ''),
        variant: 'destructive',
      }),
  });
  const exportSuccessTimerRef = useRef<ReturnType<typeof setTimeout>>(undefined);

  useEffect(() => {
    return () => { clearTimeout(exportSuccessTimerRef.current); };
  }, []);

  // Recording AVAILABILITY comes from the live NVR (adapter.search_recordings via
  // GET /cameras/{id}/timeline), NOT the DB recordings table, FreeSDN doesn't
  // itself record, so that table is always empty. This mirrors RecordingTimeline.tsx;
  // querying getRecordings() here was the reason this list always showed "none".
  // Both days picked, the last before the first: nothing to ask the NVR for ("YYYY-MM-DD" sorts as text).
  const listRangeBad = !!startDate && !!endDate && endDate < startDate;
  const { data: timelineRes, isLoading, error: timelineError, refetch: refetchTimeline } = useQuery({
    queryKey: ['camera-recordings-timeline', camera.id, startDate, endDate],
    enabled: !listRangeBad,
    queryFn: async () => {
      const now = Date.now();
      const startISO = startDate
        ? new Date(`${startDate}T00:00:00`).toISOString()
        : new Date(now - 24 * 60 * 60 * 1000).toISOString();
      const endISO = endDate
        ? new Date(`${endDate}T23:59:59`).toISOString()
        : new Date(now).toISOString();
      const { data } = await camerasApi.getCameraTimeline(camera.id, startISO, endISO);
      return data;
    },
  });

  // supported=false → the NVR/vendor has no recording search (distinct from "none found").
  const recordingSupported = timelineRes ? timelineRes.supported !== false : true;
  const recordings = (Array.isArray(timelineRes?.segments) ? timelineRes!.segments : []).map(
    (s: { start: string; end: string; type?: string }, i: number) => {
      const startMs = new Date(s.start).getTime();
      const endMs = new Date(s.end).getTime();
      return {
        id: `${s.start}-${i}`,
        start_time: s.start,
        end_time: s.end,
        duration: Math.max(0, Math.round((endMs - startMs) / 1000)),
        recording_type: s.type,
      };
    },
  );

  // Pre-fill export range from a recording row
  const prefillExport = useCallback((rec: any) => {
    if (rec.start_time) {
      // The exact borders. As texts of a field they lost their seconds: a clip within one minute could not be exported,
      // every other one missed its last seconds.
      const start = new Date(rec.start_time).getTime();
      setExportStart(start);
      if (rec.end_time) {
        setExportEnd(new Date(rec.end_time).getTime());
      } else if (rec.duration) {
        setExportEnd(start + rec.duration * 1000);
      }
    }
  }, []);

  // Export handler · downloads clip as .mp4
  const handleExport = useCallback(async () => {
    if (exportStart === null || exportEnd === null) return;
    setExporting(true);
    setExportError(null);
    setExportSuccess(false);
    try {
      const startISO = new Date(exportStart).toISOString();
      const endISO = new Date(exportEnd).toISOString();

      // Validate: end > start, max 4 hours
      const diffMs = new Date(endISO).getTime() - new Date(startISO).getTime();
      if (diffMs <= 0) {
        setExportError(t('CameraDetailPage.recordings.errors.endAfterStart'));
        return;
      }
      if (diffMs > 4 * 60 * 60 * 1000) {
        setExportError(t('CameraDetailPage.recordings.errors.maxDuration'));
        return;
      }

      const resp = await camerasApi.exportVideoClip(camera.id, {
        start_time: startISO,
        end_time: endISO,
        watermark: exportWatermark,
      });

      // Download blob as file
      const blob = resp.data instanceof Blob ? resp.data : new Blob([resp.data]);
      saveFile(`${fileNamePart(camera.name, 'camera')}_${fileNameTime(exportStart)}.mp4`, blob);
      setExportSuccess(true);
      clearTimeout(exportSuccessTimerRef.current);
      exportSuccessTimerRef.current = setTimeout(() => setExportSuccess(false), 5000);
    } catch (err: unknown) {
      setExportError(getApiErrorMessage(await withJsonErrorBody(err), t('CameraDetailPage.recordings.errors.exportFailed')));
    } finally {
      setExporting(false);
    }
  }, [camera.id, camera.name, exportStart, exportEnd, exportWatermark, t]);

  return (
    <div className="space-y-4">
      <VendorCapabilityNote vendor={camera.vendor} feature="recordings" />
      {/* ── Export Clip Card ── */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <Download className="h-4 w-4" />
            {t('CameraDetailPage.recordings.exportClip.title')}
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex flex-wrap items-start gap-3">
            <div className="space-y-1">
              <label className="text-xs font-medium text-muted-foreground">{t('CameraDetailPage.recordings.exportClip.start')}</label>
              <LocalTimeInput aria-label={t('CameraDetailPage.recordings.exportClip.start')}
                seconds
                value={exportStart}
                onChange={(ms) => { setExportStart(ms); setExportError(null); }}
                className="h-9 text-xs w-52"
              />
            </div>
            <div className="space-y-1">
              <label className="text-xs font-medium text-muted-foreground">{t('CameraDetailPage.recordings.exportClip.end')}</label>
              <LocalTimeInput aria-label={t('CameraDetailPage.recordings.exportClip.end')}
                seconds
                value={exportEnd}
                onChange={(ms) => { setExportEnd(ms); setExportError(null); }}
                className="h-9 text-xs w-52"
              />
            </div>
            <Button
              size="sm"
              disabled={!mayExport || !exportStart || !exportEnd || exporting}
              onClick={handleExport}
              className="gap-1.5 sm:mt-5"
            >
              {exporting ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  {t('CameraDetailPage.recordings.exportClip.exporting')}
                </>
              ) : (
                <>
                  <Download className="h-4 w-4" />
                  {t('CameraDetailPage.recordings.exportClip.downloadClip')}
                </>
              )}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={!mayChangeEvidence('write', camera.site_id) || !exportStart || !exportEnd || holdMut.isPending}
              onClick={() => holdMut.mutate()}
              className="gap-1.5 sm:mt-5"
              title={t('CameraDetailPage.recordings.evidence.holdHint')}
            >
              {holdMut.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
              {t('CameraDetailPage.recordings.evidence.hold')}
            </Button>
            <label className="flex min-h-9 items-center gap-1.5 text-xs sm:mt-5 text-muted-foreground cursor-pointer select-none">
              <Checkbox
                checked={exportWatermark}
                onCheckedChange={(v) => setExportWatermark(v === true)}
              />
              {t('CameraDetailPage.recordings.exportClip.watermark')}
            </label>
          </div>
          <TimeZoneNote className="mt-2" />
          <p className="text-[11px] text-muted-foreground mt-1">
            {t('CameraDetailPage.recordings.exportClip.custodyHint')}
          </p>
          {exportError && (
            <p role="alert" className="text-xs text-destructive mt-2">{exportError}</p>
          )}
          {exportSuccess && (
            <p role="status" className="text-xs text-success mt-2">{t('CameraDetailPage.recordings.exportClip.downloadSuccess')}</p>
          )}
          {exportStart && exportEnd && !exportError && (
            <p className="text-xs text-muted-foreground mt-2">
              {t('CameraDetailPage.recordings.exportClip.duration')}: {(() => {
                const diffMs = exportEnd - exportStart;
                if (diffMs <= 0) return '-';
                return formatSpan(diffMs < 60_000 ? Math.ceil(diffMs / 1000) : Math.round(diffMs / 60_000) * 60);
              })()}
              {' '}{t('CameraDetailPage.recordings.exportClip.maxHours')}
            </p>
          )}
        </CardContent>
      </Card>

      {/* ── Recording List Card ── */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-base flex items-center gap-2">
              <HardDrive className="h-4 w-4" />
              {t('CameraDetailPage.recordings.list.title')}
            </CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <Input aria-label={t('CameraDetailPage.recordings.list.startDate')}
                type="date"
                value={startDate}
                onChange={(e) => setStartDate(e.target.value)}
                className="h-8 text-xs w-36"
                placeholder={t('CameraDetailPage.recordings.list.startDate')}
              />
              <span className="text-muted-foreground text-xs">{t('CameraDetailPage.recordings.list.to')}</span>
              <Input aria-label={t('CameraDetailPage.recordings.list.endDate')}
                type="date"
                value={endDate}
                onChange={(e) => setEndDate(e.target.value)}
                className="h-8 text-xs w-36"
                placeholder={t('CameraDetailPage.recordings.list.endDate')}
              />
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {listRangeBad ? (
            <p role="alert" className="text-sm text-destructive">{t('CameraDetailPage.recordings.errors.endAfterStart')}</p>
          ) : isLoading ? (
            <div className="space-y-2">
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} className="h-12 w-full" />
              ))}
            </div>
          ) : timelineError ? (
            <ErrorState variant="compact" error={timelineError} onRetry={() => void refetchTimeline()} />
          ) : recordings.length > 0 ? (
            <>
            {recordings.length >= TIMELINE_LIMIT && <p className="mb-2 text-xs text-muted-foreground">{t('common:recordingLimit.range', { count: TIMELINE_LIMIT })}</p>}
            <div className="divide-y rounded-lg border">
              {recordings.map((rec: any, idx: number) => (
                <div key={rec.id || idx} className="flex items-center justify-between px-4 py-3">
                  <div>
                    <div className="text-sm font-medium">
                      {rec.start_time ? formatDateTime(new Date(rec.start_time)) : t('CameraDetailPage.recordings.list.unknown')}
                    </div>
                    <div className="text-xs text-muted-foreground">
                      {t('CameraDetailPage.recordings.list.durationLabel')}: {rec.duration ? formatSpan(rec.duration, { smallest: 'second' }) : '-'}
                      {rec.file_size ? ` · ${formatBytes(rec.file_size)}` : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    {mayExport && (
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-8 w-8"
                        aria-label={t('rowAction', { action: t('CameraDetailPage.recordings.list.exportThisClip'), row: rec.start_time ? formatDateTime(new Date(rec.start_time)) : t('CameraDetailPage.recordings.list.unknown') })} title={t('CameraDetailPage.recordings.list.exportThisClip')}
                        onClick={() => prefillExport(rec)}
                      >
                        <Download className="h-4 w-4" />
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </div>
            </>
          ) : !recordingSupported ? (
            <div className="text-center py-8 text-muted-foreground">
              <HardDrive className="h-10 w-10 mx-auto mb-3 opacity-40" />
              <p className="text-sm">{t('CameraDetailPage.recordings.list.notSupported')}</p>
            </div>
          ) : (
            <div className="text-center py-8 text-muted-foreground">
              <HardDrive className="h-10 w-10 mx-auto mb-3 opacity-40" />
              <p className="text-sm">{t('CameraDetailPage.recordings.list.empty')}</p>
            </div>
          )}
        </CardContent>
      </Card>

      {/* ── Evidence Holds (legal hold / chain-of-custody) ── */}
      {/* A failed read must not hide the holds: the card stays, with the error. */}
      {!!evidenceHoldsError && !evidenceHolds && (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base flex items-center gap-2">
              <ShieldCheck className="h-4 w-4" />
              {t('CameraDetailPage.recordings.evidence.title')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <ErrorState variant="compact" error={evidenceHoldsError} onRetry={() => void refetchEvidenceHolds()} />
          </CardContent>
        </Card>
      )}
      {evidenceHolds && evidenceHolds.length > 0 && (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base flex items-center gap-2">
              <ShieldCheck className="h-4 w-4" />
              {t('CameraDetailPage.recordings.evidence.title')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="divide-y rounded-lg border">
              {evidenceHolds.map((h: EvidenceArchive) => (
                <div key={h.id} className="flex items-center justify-between gap-3 px-4 py-3">
                  <div className="min-w-0">
                    <div className="text-sm font-medium">
                      {formatDateTime(new Date(h.start_time))} → {formatDateTime(new Date(h.end_time), 'time')}
                    </div>
                    <RecorderClockLines clock={h.recorder_clock} />
                    <div className="text-xs text-muted-foreground flex items-center gap-2 flex-wrap mt-0.5">
                      {h.status === 'ready' ? (
                        <span className="inline-flex items-center gap-1 text-success">
                          <ShieldCheck className="h-3 w-3" />
                          {t('CameraDetailPage.recordings.evidence.statusReady')}
                        </span>
                      ) : h.status === 'failed' ? (
                        <span className="text-destructive">
                          {t('CameraDetailPage.recordings.evidence.statusFailed')}
                          {h.error ? `: ${h.error}` : ''}
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1">
                          <Loader2 className="h-3 w-3 animate-spin" />
                          {t('CameraDetailPage.recordings.evidence.statusArchiving')}
                        </span>
                      )}
                      {h.file_size ? <span>· {formatBytes(h.file_size)}</span> : null}
                      {h.watermarked ? <span>· {t('CameraDetailPage.recordings.evidence.watermarked')}</span> : null}
                    </div>
                    {h.sha256 && (
                      <div className="text-[10px] font-mono text-muted-foreground truncate mt-0.5" title={h.sha256}>
                        SHA-256 {h.sha256}
                      </div>
                    )}
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    {mayExport && h.status === 'ready' && (
                      <Button asChild variant="ghost" size="icon" className="h-8 w-8">
                        <a
                          href={evidenceApi.downloadUrl(h.id)}
                          title={t('CameraDetailPage.recordings.evidence.download')}
                          aria-label={t('rowAction', { action: t('CameraDetailPage.recordings.evidence.download'), row: `${formatDateTime(new Date(h.start_time))} → ${formatDateTime(new Date(h.end_time), 'time')}` })}
                        >
                          <Download className="h-4 w-4" />
                        </a>
                      </Button>
                    )}
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-8 w-8 text-destructive"
                      aria-label={t('rowAction', { action: t('CameraDetailPage.recordings.evidence.release'), row: `${formatDateTime(new Date(h.start_time))} → ${formatDateTime(new Date(h.end_time), 'time')}` })} title={t('CameraDetailPage.recordings.evidence.release')}
                      disabled={!mayChangeEvidence('admin', camera.site_id) || deleteHoldMut.isPending}
                      onClick={async () => {
                        const ok = await confirm({
                          title: t('CameraDetailPage.recordings.evidence.confirmReleaseTitle'),
                          description: t('CameraDetailPage.recordings.evidence.confirmReleaseBody'),
                          items: [
                            `${camera.name}: ${formatDateTime(new Date(h.start_time))} → ${formatDateTime(new Date(h.end_time), 'time')}`,
                          ],
                          confirmLabel: t('CameraDetailPage.recordings.evidence.releaseAction'),
                          destructive: true,
                        });
                        if (ok) {
                          deleteHoldMut.mutate(h.id);
                        }
                      }}
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
            <p className="text-[11px] text-muted-foreground mt-2">
              {t('CameraDetailPage.recordings.evidence.hint')}
            </p>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// ─── Events Tab ─────────────────────────────────────────────────────────────

function EventsTab({ camera }: { camera: CameraDetail }) {
  return <EventFeedPanel cameraId={camera.id} limit={100} />;
}
