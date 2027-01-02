/* eslint-disable @typescript-eslint/no-explicit-any */
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import React, { useCallback, useState, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { getDeviceTypeLabel } from '@/components/ui/device-type-icon';
import { statusText } from '@/lib/statusText';
import { cronText } from '@/pages/backups/cronText';
import { useParams, useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  HardDrive,
  Download,
  Upload,
  RefreshCw,
  MoreVertical,
  CheckCircle,
  Clock,
  Play,
  Settings,
  Plus,
  Trash2,
  Edit,
  ArrowUpCircle,
  Calendar,
  Shield,
  History,
  Package,
  XCircle,
  Loader2,
  AlertTriangle,
  Camera,
  Globe,
  Lock,
  Network,
  Phone,
  Plug,
  Radio,
  Server,
  Thermometer,
  type LucideIcon,
} from 'lucide-react';
import { PageHeader } from '@/components/layout';
import { useMayWrite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { useAuthStore } from '@/stores/authStore';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { useFirstPageOf, useStepBack } from '@/hooks/useStepBack';
import { useWhenFinished } from '@/hooks/useWhenFinished';
import { Button } from '@/components/ui/button';
import { TimeZoneSelect } from '@/components/ui/time-zone-select';
import { browserZone } from '@/lib/timezones';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { SearchBar } from '@/components/ui/search-bar';
import { typeLabel, vendorLabel } from '@/components/ui/type-badge';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Label } from '@/components/ui/label';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Progress } from '@/components/ui/progress';
import { Checkbox } from '@/components/ui/checkbox';
import { Textarea } from '@/components/ui/textarea';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { firmwareDeviceOutcome, firmwareRollout } from './jobStatus';
import { devicesApi, firmwareApi, FirmwareSummary, type FirmwareSchedule } from '@/lib/api';
import { AssigneeName } from '@/pages/enterprise/components/AssigneeName';
import { useSiteStore } from '@/stores/siteStore';
import { BatchProgressDialog, BatchDeviceStatus } from '@/components/ui/batch-progress-dialog';
import { getApiErrorMessage } from '@/lib/api/errors';
import { fileProblem, FIRMWARE_MAX, isDocument, uploadFailure } from '@/lib/intake';
import { readAllPages } from '@/lib/api/readAllPages';
import { formatDateTime } from '@/lib/formatLocale';
import { StatsGrid } from '@/components/ui/stats-grid';
import { formatBytes as formatByteSize } from '@/lib/bytes';
import { pressable, PRESSABLE_ROW_FOCUS } from '@/lib/pressable';
import { usePageTurn } from '@/hooks/usePageTurn';
import { keepWhilePaging, WAITING_ROWS } from '@/lib/paging';
import { cn } from '@/lib/utils';
import { Skeleton } from '@/components/ui/skeleton';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useViewPreference } from '@/hooks/useViewPreference';
import { formatPercent } from '@/lib/number';

/** One device of a job by name. The server's rows carry its id only; a device that was removed since keeps that id. */
function JobDeviceName({ id }: { id: string }) {
  const { data: names, isLoading } = useQuery({
    queryKey: ['devices', 'names'],
    queryFn: async () => new Map((await readAllPages<{ id: string; name: string }>(500, (page) => devicesApi.getAll({ page, per_page: 500 })))
      .map((d) => [d.id, d.name])),
    staleTime: 30000,
  });
  if (isLoading) return <Skeleton className="h-4 w-24" />;
  return <>{names?.get(id) || id}</>;
}

const DEVICES_PAGE_SIZE = 50;
/** The most files or jobs the server sends in one page (firmware.py). */
const MAX_PAGE = 100;

// Helper functions
const formatBytes = (bytes: number) => {
  return formatByteSize(bytes, { fixed: true });
};

const getStatusIcon = (status: string) => {
  switch (status) {
    case 'running':
      return <Loader2 className="h-4 w-4 animate-spin text-info" />;
    case 'completed':
      return <CheckCircle className="h-4 w-4 text-success" />;
    case 'failed':
      return <XCircle className="h-4 w-4 text-destructive" />;
    case 'pending':
    case 'scheduled':
      return <Clock className="h-4 w-4 text-warning" />;
    default:
      return <Clock className="h-4 w-4 text-muted-foreground" />;
  }
};

const getDeviceTypeIcon = (type: string): LucideIcon => {
  switch (type) {
    case 'access_point':
      return Radio;
    case 'switch':
      return Network;
    case 'camera':
      return Camera;
    case 'router':
      return Globe;
    case 'nvr':
    case 'dvr':
      return Server;
    case 'gateway':
    case 'firewall':
      return Shield;
    case 'access_control':
      return Lock;
    case 'intercom':
    case 'voip_phone':
      return Phone;
    case 'iot':
      return Plug;
    case 'sensor':
      return Thermometer;
    default:
      return Package;
  }
};

/** Inline device-type icon · small (h-3.5) for inline labels. */
function DeviceTypeIcon({ type, className }: { type: string | null | undefined; className?: string }) {
  const Icon = getDeviceTypeIcon(type ?? 'unknown');
  return <Icon className={className ?? 'inline h-3.5 w-3.5 mr-1'} aria-hidden="true" />;
}

export default function FirmwarePage() {
  const { t } = useTranslation('firmware');
  const { t: backupWords } = useTranslation('backup');
  // The server's own rules (firmware.py): what starts, plans, repeats or stops an upgrade asks for a permission, a file
  // in the catalog for the role of an organization admin. Checking for updates only needs firmware:read.
  const mayUpgrade = useMayWrite('firmware:upgrade');
  const mayKeepFiles = useAuthStore((s) => !s.user || s.user.is_superuser || s.user.is_org_admin);
  // A check saves each device's status, so an account limited to some sites needs "write" there.
  const mayCheck = useMayWrite('firmware:read', undefined, 'write');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();
  const navigate = useNavigate();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const [searchParams] = useSearchParams();
  const { tab: urlTab } = useParams<{ tab?: string }>();
  const activeTab = ['devices', 'repository', 'jobs', 'schedules'].includes(urlTab || '') ? urlTab! : 'devices';
  const setActiveTab = (v: string) => navigate(v === 'devices' ? '/firmware' : `/firmware/${v}`, { replace: true });
  const [searchQuery, setSearchQuery] = useState('');
  const [filterVendor, setFilterVendor] = useState<string | null>(null);
  const [filterType, setFilterType] = useState<string | null>(
    searchParams.get('device_type') || null
  );
  const [showUpdatesOnly, setShowUpdatesOnly] = useState(false);
  const [devicesPage, setDevicesPage] = useRememberedState<number>('devicesPage', 1);
  const [selectedDevices, setSelectedDevices] = useState<string[]>([]);
  const [viewMode, setViewMode] = useViewPreference('firmware', 'table', ['table', 'grouped'] as const);
  const [expandedJob, setExpandedJob] = useState<string | null>(null);
  const [batchProgressOpen, setBatchProgressOpen] = useState(false);
  const [batchDevices, setBatchDevices] = useState<BatchDeviceStatus[]>([]);
  
  // Dialogs
  const [upgradeDialogOpen, setUpgradeDialogOpen] = useState(false);
  const [scheduleDialogOpen, setScheduleDialogOpen] = useState(false);
  const [editingScheduleId, setEditingScheduleId] = useState<string | null>(null);
  const [releaseNotesOpen, setReleaseNotesOpen] = useState(false);
  const [selectedFirmware, setSelectedFirmware] = useState<FirmwareSummary | null>(null);
  const [uploadDialogOpen, setUploadDialogOpen] = useState(false);

  // Upload form
  const [uploadForm, setUploadForm] = useState({
    file: null as File | null,
    vendor: '',
    model: '',
    version: '',
    release_type: 'stable',
  });

  // API queries
  const { data: summary, isLoading: summaryLoading, isError: summaryError } = useQuery({
    queryKey: ['firmware', 'summary', selectedSiteId],
    queryFn: () => firmwareApi.getSummary(selectedSiteId || undefined).then(r => r.data),
    staleTime: 30000,
  });

  const devicesKey = [
    'firmware', 'devices', 'status',
    selectedSiteId, filterType, filterVendor, showUpdatesOnly, searchQuery, devicesPage,
  ];
  const { data: deviceStatusResp, isLoading: devicesLoading, isError: devicesError, isPlaceholderData: devicesWait } = useQuery({
    queryKey: devicesKey,
    placeholderData: keepWhilePaging(devicesKey, devicesKey.length - 1),
    queryFn: () =>
      firmwareApi
        .listDeviceStatus({
          site_id: selectedSiteId || undefined,
          device_type: filterType || undefined,
          vendor: filterVendor || undefined,
          update_available: showUpdatesOnly || undefined,
          search: searchQuery.trim() || undefined,
          page: devicesPage,
          page_size: DEVICES_PAGE_SIZE,
        })
        .then(r => r.data),
    staleTime: 30000,
  });
  const deviceStatus = deviceStatusResp?.items ?? [];
  const [shownPage, devicesList] = usePageTurn(devicesPage, devicesWait);
  const devicesTotal = deviceStatusResp?.total ?? 0;
  const devicesTotalPages = Math.max(1, Math.ceil(devicesTotal / DEVICES_PAGE_SIZE));
  useFirstPageOf(selectedSiteId ?? '', () => setDevicesPage(1));
  useStepBack(devicesPage, deviceStatusResp && devicesTotalPages, setDevicesPage);

  const { data: firmwares, isLoading: firmwaresLoading, isError: firmwaresError, error: firmwaresFailure, refetch: refetchFirmwares } = useQuery({
    queryKey: ['firmware', 'repository'],
    // Every file: an upgrade can use only one that is listed here.
    queryFn: () => readAllPages<FirmwareSummary>(MAX_PAGE, (page) => firmwareApi.listFirmwares({ page, page_size: MAX_PAGE })),
    staleTime: 60000,
  });

  const { data: jobsPage, isLoading: jobsLoading, isError: jobsError } = useQuery({
    queryKey: ['firmware', 'jobs'],
    queryFn: () => firmwareApi.listJobs({ page_size: MAX_PAGE }).then(r => r.data),
    staleTime: 10000,
    // There is no WS push for firmware job progress, so poll while any job is
    // non-terminal (mirrors the CamerasPage events conditional-refetch pattern).
    // FirmwareJobStatus terminal states are completed/failed/cancelled/
    // partially_failed; pending + running are the only in-flight states, so we
    // poll while one exists and stop once every job is terminal (no idle poll).
    refetchInterval: (query) => {
      const data = (query.state.data?.items ?? []) as Array<{ status: string }>;
      const active = data.some((j) => ['pending', 'running'].includes(j.status));
      return active ? 5000 : false;
    },
  });
  const jobs = jobsPage?.items;
  useWhenFinished(jobs?.filter((j) => j.status === 'pending' || j.status === 'running').length, useCallback(() => {
    for (const part of ['summary', 'devices']) void queryClient.invalidateQueries({ queryKey: ['firmware', part] });
  }, [queryClient]));
  const jobsTotal = jobsPage?.total ?? 0;
  const runningJob = jobs?.find((j) => j.status === 'running');

  const { data: schedules, isLoading: schedulesLoading, isError: schedulesError, error: schedulesFailure, refetch: refetchSchedules } = useQuery({
    queryKey: ['firmware', 'schedules'],
    queryFn: () => firmwareApi.listSchedules().then(r => r.data?.items ?? []),
    staleTime: 60000,
  });

  // Upgrade form
  const [upgradeForm, setUpgradeForm] = useState({
    firmware_id: '',
    backup_before: true,
    rollback_on_failure: false,
  });

  // Schedule form
  const [scheduleForm, setScheduleForm] = useState({
    name: '',
    description: '',
    device_type: '' as string,
    vendor: '' as string,
    auto_latest: true,
    frequency: 'weekly',
    day_of_week: 6,
    time_of_day: '02:00',
    timezone: browserZone(),
    backup_before: true,
    rollback_on_failure: true,
    notify_before: true,
    is_enabled: true,
  });

  // Summary stats from API
  const totalDevices = summary?.total_devices || 0;
  const upToDate = summary?.up_to_date || 0;
  const updatesAvailable = summary?.update_available || 0;
  const criticalUpdates = summary?.critical_updates || 0;
  // Vendors present in this fleet, as the API reports them (lowercase ids).
  // A fixed 'TP-Link' / 'Hikvision' list matched no device: vendors are ids.
  const vendorOptions = Object.keys(summary?.by_vendor ?? {}).sort((a, b) => typeLabel(a).localeCompare(typeLabel(b)));

  // Filtering. Search/site/type/vendor/updates are all applied server-side
  // (see the listDeviceStatus query above); these guards are a harmless
  // secondary filter over the returned page.
  const filteredDevices = (deviceStatus || []).filter(device => {
    if (filterVendor && device.vendor !== filterVendor) return false;
    if (filterType && device.device_type !== filterType) return false;
    if (showUpdatesOnly && !device.update_available) return false;
    return true;
  });

  // Mutations
  const hasQueryError = summaryError || devicesError || firmwaresError || jobsError || schedulesError;

  const checkUpdatesMut = useMutation({
    mutationFn: (deviceIds?: string[]) => firmwareApi.checkUpdates(deviceIds?.length ? { device_ids: deviceIds } : undefined),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firmware'] });
    },
    onError: (err: Error) => {
      toast({ title: t('FirmwarePage.toasts.operationFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const errDetail = (err: any) => getApiErrorMessage(err, t('FirmwarePage.toasts.unknownError'));

  // Schedule create
  const createScheduleMut = useMutation({
    mutationFn: () =>
      firmwareApi.createSchedule({
        name: scheduleForm.name.trim(),
        description: scheduleForm.description || undefined,
        is_enabled: scheduleForm.is_enabled,
        device_type: scheduleForm.device_type || undefined,
        vendor: scheduleForm.vendor || undefined,
        auto_latest: scheduleForm.auto_latest,
        release_type: 'stable',
        frequency: scheduleForm.frequency,
        time_of_day: scheduleForm.time_of_day,
        // Without a zone the server reads the time as UTC: Sunday 02:00 was Saturday 18:00 in Los Angeles.
        timezone: scheduleForm.timezone,
        day_of_week: scheduleForm.frequency === 'weekly' ? scheduleForm.day_of_week : undefined,
        backup_before: scheduleForm.backup_before,
        rollback_on_failure: scheduleForm.rollback_on_failure,
        max_concurrent: 1,
        batch_size: 5,
        delay_between_batches: 60,
        notify_before: scheduleForm.notify_before,
        notify_before_hours: 24,
        notify_on_complete: true,
        notify_on_failure: true,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firmware', 'schedules'] });
      toast({ title: t('FirmwarePage.toasts.scheduleCreated') });
      setScheduleDialogOpen(false);
      setEditingScheduleId(null);
      setScheduleForm({
        name: '', description: '', device_type: '', vendor: '', auto_latest: true,
        frequency: 'weekly', day_of_week: 6, time_of_day: '02:00', timezone: browserZone(), backup_before: true,
        rollback_on_failure: true, notify_before: true, is_enabled: true,
      });
    },
    onError: (err: any) => {
      toast({ title: t('FirmwarePage.toasts.operationFailed'), description: errDetail(err), variant: 'destructive' });
    },
  });

  // Schedule update (edit)
  const updateScheduleMut = useMutation({
    mutationFn: (id: string) =>
      firmwareApi.updateSchedule(id, {
        name: scheduleForm.name.trim(),
        // Sent as is, emptied included: the server keeps a field left out.
        description: scheduleForm.description.trim(),
        is_enabled: scheduleForm.is_enabled,
        device_type: scheduleForm.device_type || undefined,
        vendor: scheduleForm.vendor || undefined,
        auto_latest: scheduleForm.auto_latest,
        frequency: scheduleForm.frequency,
        time_of_day: scheduleForm.time_of_day,
        // Without a zone the server reads the time as UTC: Sunday 02:00 was Saturday 18:00 in Los Angeles.
        timezone: scheduleForm.timezone,
        day_of_week: scheduleForm.frequency === 'weekly' ? scheduleForm.day_of_week : undefined,
        backup_before: scheduleForm.backup_before,
        rollback_on_failure: scheduleForm.rollback_on_failure,
        notify_before: scheduleForm.notify_before,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firmware', 'schedules'] });
      toast({ title: t('FirmwarePage.toasts.scheduleSaved') });
      setScheduleDialogOpen(false);
      setEditingScheduleId(null);
      setScheduleForm({
        name: '', description: '', device_type: '', vendor: '', auto_latest: true,
        frequency: 'weekly', day_of_week: 6, time_of_day: '02:00', timezone: browserZone(), backup_before: true,
        rollback_on_failure: true, notify_before: true, is_enabled: true,
      });
    },
    onError: (err: any) => {
      toast({ title: t('FirmwarePage.toasts.operationFailed'), description: errDetail(err), variant: 'destructive' });
    },
  });

  const toggleScheduleMut = useMutation({
    mutationFn: (s: { id: string; enabled: boolean }) => firmwareApi.toggleSchedule(s.id, s.enabled),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['firmware', 'schedules'] }),
    onError: (err: any) => {
      toast({ title: t('FirmwarePage.toasts.operationFailed'), description: errDetail(err), variant: 'destructive' });
    },
  });

  const runScheduleNowMut = useMutation({
    mutationFn: (id: string) => firmwareApi.runScheduleNow(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firmware'] });
      toast({ title: t('FirmwarePage.toasts.scheduleStarted') });
    },
    onError: (err: any) => {
      toast({ title: t('FirmwarePage.toasts.operationFailed'), description: errDetail(err), variant: 'destructive' });
    },
  });

  const deleteScheduleMut = useMutation({
    mutationFn: (id: string) => firmwareApi.deleteSchedule(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firmware', 'schedules'] });
      toast({ title: t('FirmwarePage.toasts.scheduleDeleted') });
    },
    onError: (err: any) => {
      toast({ title: t('FirmwarePage.toasts.operationFailed'), description: errDetail(err), variant: 'destructive' });
    },
  });

  // Job actions
  const cancelJobMut = useMutation({
    mutationFn: (jobId: string) => firmwareApi.cancelJob(jobId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firmware', 'jobs'] });
      toast({ title: t('FirmwarePage.toasts.jobCancelled') });
    },
    onError: (err: any) => {
      toast({ title: t('FirmwarePage.toasts.operationFailed'), description: errDetail(err), variant: 'destructive' });
    },
  });

  // Repository cache (download)
  const cacheFirmwareMut = useMutation({
    mutationFn: (id: string) => firmwareApi.cacheFirmware(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firmware', 'repository'] });
      toast({ title: t('FirmwarePage.toasts.imageCached') });
    },
    onError: (err: any) => {
      toast({ title: t('FirmwarePage.toasts.operationFailed'), description: errDetail(err), variant: 'destructive' });
    },
  });

  // Upload firmware
  const resetUploadForm = () =>
    setUploadForm({ file: null, vendor: '', model: '', version: '', release_type: 'stable' });

  const uploading = useRef<AbortController | null>(null);
  const uploadInput = useRef<HTMLInputElement>(null);
  const uploadProblem = uploadForm.file
    ? isDocument(uploadForm.file)
      ? t('common:intake.file.type', { name: uploadForm.file.name, takes: t('common:intake.firmware') })
      : fileProblem(uploadForm.file, { max: FIRMWARE_MAX })
    : undefined;
  const uploadFirmwareMut = useMutation({
    mutationFn: (data: { file: File; vendor: string; model: string; version: string; release_type: string; signal: AbortSignal }) =>
      firmwareApi.uploadFirmware(data.file, {
        vendor: data.vendor,
        model: data.model,
        version: data.version,
        release_type: data.release_type,
      }, data.signal),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firmware', 'repository'] });
      toast({ title: t('FirmwarePage.toasts.imageUploaded') });
      setUploadDialogOpen(false);
      resetUploadForm();
    },
    onError: async (err: any, sent) => {
      // Stopped, or no answer: the file may be there all the same.
      queryClient.invalidateQueries({ queryKey: ['firmware', 'repository'] });
      if (sent.signal.aborted) {
        toast({ title: t('common:intake.stopped'), description: t('common:intake.stoppedHint') });
        return;
      }
      const { text, chooseAgain } = await uploadFailure(err, sent.file, t('common:intake.lost'), t('FirmwarePage.toasts.unknownError'));
      if (chooseAgain) {
        setUploadForm((prev) => (prev.file === sent.file ? { ...prev, file: null } : prev));
        if (uploadInput.current) uploadInput.current.value = '';
      }
      toast({ title: t('FirmwarePage.toasts.operationFailed'), description: text, variant: 'destructive' });
    },
  });
  /** Cancel, Escape or the cross: an upload on its way is stopped. */
  const closeUpload = () => {
    if (uploadFirmwareMut.isPending) uploading.current?.abort();
    setUploadDialogOpen(false);
    resetUploadForm();
  };

  const handleSubmitUpload = () => {
    if (!uploadForm.file || !uploadForm.vendor.trim() || !uploadForm.model.trim() || !uploadForm.version.trim()) {
      toast({ title: t('FirmwarePage.toasts.validationError'), variant: 'destructive' });
      return;
    }
    if (uploadProblem) return;
    uploading.current = new AbortController();
    uploadFirmwareMut.mutate({
      signal: uploading.current.signal,
      file: uploadForm.file,
      vendor: uploadForm.vendor.trim(),
      model: uploadForm.model.trim(),
      version: uploadForm.version.trim(),
      release_type: uploadForm.release_type,
    });
  };

  /** When the server runs a schedule: without a weekday on Sunday, without a day on the first, and on the last day of a month that has no 29th to 31st. */
  const runsAt = (schedule: Pick<FirmwareSchedule, 'frequency' | 'time_of_day' | 'day_of_week' | 'day_of_month'>) => {
    const [hour, minute] = (schedule.time_of_day || '02:00').split(':').map(Number);
    const day = schedule.day_of_month || 1;
    if (schedule.frequency === 'monthly' && day > 28) {
      return backupWords('BackupsPage.cron.monthLastDayAt', { day, time: [hour, minute].map((n) => String(n).padStart(2, '0')).join(':') });
    }
    const days = schedule.frequency === 'monthly' ? `${day} * *` : `* * ${((schedule.day_of_week ?? 6) + 1) % 7}`;
    return cronText(backupWords, `${minute} ${hour} ${days}`);
  };

  const handleEditSchedule = (schedule: FirmwareSchedule) => {
    setEditingScheduleId(schedule.id);
    setScheduleForm({
      name: schedule.name,
      description: schedule.description || '',
      device_type: schedule.device_type || '',
      vendor: schedule.vendor || '',
      auto_latest: schedule.auto_latest,
      frequency: schedule.frequency,
      day_of_week: schedule.day_of_week ?? 6,
      time_of_day: schedule.time_of_day || '02:00',
      timezone: schedule.timezone || 'UTC',
      backup_before: schedule.backup_before,
      rollback_on_failure: schedule.rollback_on_failure,
      notify_before: schedule.notify_before,
      is_enabled: schedule.is_enabled,
    });
    setScheduleDialogOpen(true);
  };

  const handleSubmitSchedule = () => {
    if (!scheduleForm.name.trim()) {
      toast({ title: t('FirmwarePage.toasts.validationError'), variant: 'destructive' });
      return;
    }
    if (editingScheduleId) {
      updateScheduleMut.mutate(editingScheduleId);
    } else {
      createScheduleMut.mutate();
    }
  };

  const handleUpgrade = (devices: string[]) => {
    setSelectedDevices(devices);
    setUpgradeDialogOpen(true);
  };

  const handleStartUpgrade = async () => {
    if (!upgradeForm.firmware_id) {
      toast({ title: t('FirmwarePage.toasts.validationError'), description: t('FirmwarePage.toasts.selectFirmware'), variant: 'destructive' });
      return;
    }

    // Submission and queue acceptance are pending, not execution.
    const batchItems: BatchDeviceStatus[] = selectedDevices.map(id => {
      const dev = (deviceStatus || []).find(d => d.device_id === id);
      return { id, name: dev?.device_name || id, status: 'pending' as const };
    });
    setBatchDevices(batchItems);
    setUpgradeDialogOpen(false);
    setUpgradeForm({ firmware_id: '', backup_before: true, rollback_on_failure: false });
    setBatchProgressOpen(true);

    try {
      const result = await firmwareApi.createJob({
        device_ids: selectedDevices,
        firmware_id: upgradeForm.firmware_id,
        backup_before: upgradeForm.backup_before,
        rollback_on_failure: upgradeForm.rollback_on_failure,
      });
      // If job was created successfully, mark based on response
      const jobData = (result?.data as unknown) as Record<string, unknown> | undefined;
      setBatchDevices(prev => prev.map(device => ({
        ...device, ...firmwareDeviceOutcome(jobData, device.id),
      })));
      queryClient.invalidateQueries({ queryKey: ['firmware'] });
    } catch (error) {
      setBatchDevices(prev => prev.map(d => ({ ...d, status: 'failed' as const, message: t('FirmwarePage.batch.failedToStart') })));
      toast({ title: t('FirmwarePage.toasts.upgradeFailed'), description: getApiErrorMessage(error, t('FirmwarePage.toasts.unknownError')), variant: 'destructive' });
    }
    setSelectedDevices([]);
  };

  const handleCheckSelected = () => {
    checkUpdatesMut.mutate(shownSelection.map((d) => d.device_id));
  };

  // Only ticked devices the filters leave showing.
  const shownSelection = filteredDevices.filter((d) => selectedDevices.includes(d.device_id));
  const updatableSelected = shownSelection.filter((d) => d.update_available).map((d) => d.device_id);

  return (
    <div className="space-y-6">
        {/* Header */}
        <PageHeader
          title={t('FirmwarePage.header.title')}
          description={t('FirmwarePage.header.description')}
          icon={HardDrive}
          onRefresh={() => queryClient.invalidateQueries({ queryKey: ['firmware'] })}
          refreshing={summaryLoading}
          secondaryActions={[
            {
              label: t('FirmwarePage.actions.uploadFirmware'),
              icon: Upload,
              onClick: () => setUploadDialogOpen(true),
              disabled: !mayKeepFiles,
            }
          ]}
        />

        <ViewOnlyNote show={!mayUpgrade && !mayKeepFiles} />

        <div role="status" className="rounded-lg border border-warning/40 bg-warning/10 p-4 text-sm">
          {t('FirmwarePage.catalogExecutionUnavailable')}
        </div>

      {hasQueryError && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('FirmwarePage.errors.partialLoad')}</span>
          </CardContent>
        </Card>
      )}

      {/* Summary Cards */}
      <StatsGrid
        columns={4}
        isLoading={summaryLoading}
        unavailable={summaryError && !summary}
        stats={[
          {
            title: t('FirmwarePage.stats.totalDevices'),
            value: totalDevices,
            icon: HardDrive,
            variant: 'default',
            description: t('FirmwarePage.stats.managedDevices'),
          },
          {
            title: t('FirmwarePage.stats.upToDate'),
            value: upToDate,
            icon: CheckCircle,
            variant: 'success',
            description: t('FirmwarePage.stats.upToDatePercent', {
              percent: totalDevices > 0 ? Math.round((upToDate / totalDevices) * 100) : 0,
            }),
          },
          {
            title: t('FirmwarePage.stats.updatesAvailable'),
            value: updatesAvailable,
            icon: ArrowUpCircle,
            variant: updatesAvailable > 0 ? 'info' : 'default',
            description: t('FirmwarePage.stats.devicesNeedUpdating'),
          },
          {
            title: t('FirmwarePage.stats.criticalUpdates'),
            value: criticalUpdates,
            icon: Shield,
            variant: criticalUpdates > 0 ? 'destructive' : 'default',
            description: t('FirmwarePage.stats.securityUpdatesPending'),
          },
        ]}
      />

      {/* Active Jobs Banner */}
      {runningJob && (
        <Card className="border-info/40 bg-info/10">
          <CardContent noOffset className="py-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex min-w-0 items-center gap-4">
                <Loader2 className="h-6 w-6 shrink-0 animate-spin text-info" />
                <div>
                  <h2 className="font-medium">{t('FirmwarePage.banner.upgradeInProgress')}</h2>
                  <p className="text-sm text-muted-foreground">
                    {t('FirmwarePage.banner.devicesCompleted', { count: runningJob.total_devices, completed: runningJob.successful, total: runningJob.total_devices })}
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-4">
                <Progress value={runningJob.progress} className="w-32 h-3" aria-label={t('FirmwarePage.banner.upgradeInProgress')} />
                <span className="text-sm font-medium">{formatPercent(runningJob.progress)}</span>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setActiveTab('jobs');
                    setExpandedJob(runningJob.id);
                  }}
                >
                  {t('FirmwarePage.actions.viewDetails')}
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Main Content */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="devices">
            <HardDrive className="mr-2 h-4 w-4" />
            {t('FirmwarePage.tabs.devices')}
          </TabsTrigger>
          <TabsTrigger value="repository">
            <Package className="mr-2 h-4 w-4" />
            {t('FirmwarePage.tabs.repository')}
          </TabsTrigger>
          <TabsTrigger value="jobs">
            <History className="mr-2 h-4 w-4" />
            {t('FirmwarePage.tabs.jobs')}
          </TabsTrigger>
          <TabsTrigger value="schedules">
            <Calendar className="mr-2 h-4 w-4" />
            {t('FirmwarePage.tabs.schedules')}
          </TabsTrigger>
        </TabsList>

        {/* Devices Tab */}
        <TabsContent value="devices" className="space-y-4">
          {/* Toolbar */}
          <div className="flex flex-col sm:flex-row gap-4 items-start sm:items-center justify-between">
            <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto sm:flex-1">
              <SearchBar
                value={searchQuery}
                onChange={(v) => { setSearchQuery(v); setDevicesPage(1); }}
                placeholder={t('FirmwarePage.filters.searchPlaceholder')}
                resultCount={devicesTotal} resultsPending={devicesLoading}
              />
              <Select
                value={filterVendor || 'all'}
                onValueChange={(v) => { setFilterVendor(v === 'all' ? null : v); setDevicesPage(1); }}
              >
                <SelectTrigger aria-label={t('common:filterLabels.vendor')} className="w-auto min-w-[160px] max-w-[280px]">
                  <SelectValue placeholder={t('FirmwarePage.filters.vendor')} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t('FirmwarePage.filters.allVendors')}</SelectItem>
                  {vendorOptions.map((v) => (
                    <SelectItem key={v} value={v}>{typeLabel(v)}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select
                value={filterType || 'all'}
                onValueChange={(v) => { setFilterType(v === 'all' ? null : v); setDevicesPage(1); }}
              >
                <SelectTrigger aria-label={t('common:filterLabels.deviceType')} className="w-auto min-w-[160px] max-w-[280px]">
                  <SelectValue placeholder={t('FirmwarePage.filters.type')} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t('FirmwarePage.deviceTypes.all')}</SelectItem>
                  <SelectItem value="access_point">{t('FirmwarePage.deviceTypes.accessPoint')}</SelectItem>
                  <SelectItem value="switch">{t('FirmwarePage.deviceTypes.switch')}</SelectItem>
                  <SelectItem value="router">{t('FirmwarePage.deviceTypes.router')}</SelectItem>
                  <SelectItem value="gateway">{t('FirmwarePage.deviceTypes.gateway')}</SelectItem>
                  <SelectItem value="firewall">{t('FirmwarePage.deviceTypes.firewall')}</SelectItem>
                  <SelectItem value="camera">{t('FirmwarePage.deviceTypes.camera')}</SelectItem>
                  <SelectItem value="nvr">{t('FirmwarePage.deviceTypes.nvr')}</SelectItem>
                  <SelectItem value="dvr">{t('FirmwarePage.deviceTypes.dvr')}</SelectItem>
                  <SelectItem value="access_control">{t('FirmwarePage.deviceTypes.accessControl')}</SelectItem>
                  <SelectItem value="intercom">{t('FirmwarePage.deviceTypes.intercom')}</SelectItem>
                  <SelectItem value="voip_phone">{t('FirmwarePage.deviceTypes.voipPhone')}</SelectItem>
                  <SelectItem value="iot">{t('FirmwarePage.deviceTypes.iot')}</SelectItem>
                  <SelectItem value="sensor">{t('FirmwarePage.deviceTypes.sensor')}</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="flex items-center gap-3">
              <div className="flex items-center gap-2">
                <Checkbox
                  id="updates-only"
                  checked={showUpdatesOnly}
                  onCheckedChange={(checked) => { setShowUpdatesOnly(!!checked); setDevicesPage(1); }}
                />
                <Label htmlFor="updates-only" className="text-sm">
                  {t('FirmwarePage.filters.updatesOnly')}
                </Label>
              </div>
              <div className="flex rounded-md border bg-muted/50 p-0.5">
                <Button
                  aria-pressed={viewMode === 'table'}
                  variant={viewMode === 'table' ? 'secondary' : 'ghost'}
                  size="sm"
                  className="h-7 px-2.5 text-xs"
                  onClick={() => setViewMode('table')}
                >
                  {t('FirmwarePage.viewMode.table')}
                </Button>
                <Button
                  aria-pressed={viewMode === 'grouped'}
                  variant={viewMode === 'grouped' ? 'secondary' : 'ghost'}
                  size="sm"
                  className="h-7 px-2.5 text-xs"
                  onClick={() => setViewMode('grouped')}
                >
                  {t('FirmwarePage.viewMode.byVersion')}
                </Button>
              </div>
            </div>
          </div>

          {/* Bulk Action Bar */}
          {shownSelection.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/50 px-4 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="secondary" className="text-sm whitespace-nowrap">
                  {t('FirmwarePage.bulk.selected', { count: shownSelection.length })}
                </Badge>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setSelectedDevices([])}
                >
                  {t('FirmwarePage.bulk.deselectAll')}
                </Button>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={handleCheckSelected}
                  disabled={!mayCheck || checkUpdatesMut.isPending}
                >
                  {checkUpdatesMut.isPending ? (
                    <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                  ) : (
                    <RefreshCw className="mr-2 h-4 w-4" />
                  )}
                  {t('FirmwarePage.actions.checkForUpdates')}
                </Button>
                <Button
                  size="sm"
                  onClick={() => handleUpgrade(updatableSelected)}
                  disabled={!mayUpgrade || updatableSelected.length === 0}
                >
                  <ArrowUpCircle className="mr-2 h-4 w-4" />
                  {updatableSelected.length > 0
                    ? t('FirmwarePage.actions.upgradeCount', { count: updatableSelected.length })
                    : t('FirmwarePage.actions.upgrade')}
                </Button>
              </div>
            </div>
          )}

          {/* Devices Table View */}
          {viewMode === 'table' && (
          <Card ref={devicesList}>
            <Table className={cn(devicesWait && WAITING_ROWS)} aria-busy={devicesWait || undefined}>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-12">
                    <Checkbox aria-label={t('common:DataTable.selectAllRows')}
                      checked={
                        filteredDevices.length > 0 &&
                        shownSelection.length === filteredDevices.length
                      }
                      onCheckedChange={(checked) => {
                        if (checked) {
                          setSelectedDevices(filteredDevices.map(d => d.device_id));
                        } else {
                          setSelectedDevices([]);
                        }
                      }}
                    />
                  </TableHead>
                  <TableHead>{t('FirmwarePage.table.device')}</TableHead>
                  <TableHead>{t('FirmwarePage.table.type')}</TableHead>
                  <TableHead>{t('FirmwarePage.table.currentVersion')}</TableHead>
                  <TableHead>{t('FirmwarePage.table.latestVersion')}</TableHead>
                  <TableHead>{t('FirmwarePage.table.status')}</TableHead>
                  <TableHead>{t('FirmwarePage.table.lastChecked')}</TableHead>
                  <TableHead className="text-right">{t('FirmwarePage.table.actions')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {devicesLoading && (
                  <TableRow>
                    <TableCell colSpan={8} className="py-8">
                      <div className="flex items-center justify-center text-muted-foreground">
                        <RefreshCw className="mr-2 h-5 w-5 animate-spin" />
                        {t('common:loading')}
                      </div>
                    </TableCell>
                  </TableRow>
                )}
                {!devicesLoading && filteredDevices.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={8} className="text-center py-8 text-muted-foreground">
                      {devicesError ? t('FirmwarePage.errors.partialLoad') : t('common:noResults')}
                    </TableCell>
                  </TableRow>
                )}
                {!devicesLoading && filteredDevices.map((device) => (
                  <TableRow key={device.device_id}>
                    <TableCell>
                      <Checkbox aria-label={t('common:DataTable.selectRowNamed', { name: device.device_name })}
                        checked={selectedDevices.includes(device.device_id)}
                        onCheckedChange={(checked) => {
                          if (checked) {
                            setSelectedDevices([...selectedDevices, device.device_id]);
                          } else {
                            setSelectedDevices(selectedDevices.filter(id => id !== device.device_id));
                          }
                        }}
                      />
                    </TableCell>
                    <TableCell>
                      <div>
                        <div className="font-medium">{device.device_name}</div>
                        <div className="text-sm text-muted-foreground">
                          {vendorLabel(device.vendor)} {device.model}
                        </div>
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline">
                        <DeviceTypeIcon type={device.device_type} />
                        {typeLabel(device.device_type ?? 'unknown')}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono">{device.current_version}</TableCell>
                    <TableCell>
                      {device.latest_version ? (
                        <span className="font-mono">{device.latest_version}</span>
                      ) : (
                        <span className="text-muted-foreground">-</span>
                      )}
                    </TableCell>
                    <TableCell>
                      {device.is_up_to_date ? (
                        <Badge variant="outline" className="bg-success/10 text-success border-success/20">
                          <CheckCircle className="mr-1 h-3 w-3" />
                          {t('FirmwarePage.status.upToDate')}
                        </Badge>
                      ) : device.critical_update_available ? (
                        <Badge variant="destructive">
                          <Shield className="mr-1 h-3 w-3" />
                          {t('FirmwarePage.status.critical')}
                        </Badge>
                      ) : device.update_available ? (
                        <Badge variant="secondary">
                          <ArrowUpCircle className="mr-1 h-3 w-3" />
                          {t('FirmwarePage.status.updateAvailable')}
                        </Badge>
                      ) : (
                        /* Neither flag: the installed or the newest version is not known. */
                        <Badge variant="outline" className="text-muted-foreground">
                          {t('FirmwarePage.status.unknown')}
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell>
                      {device.last_checked_at ? (
                        formatDateTime(new Date(device.last_checked_at), 'date')
                      ) : (
                        <span className="text-muted-foreground">{t('FirmwarePage.common.never')}</span>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                          <Button aria-label={t('FirmwarePage.actions.menuFor', { name: device.device_name })} variant="ghost" size="icon">
                            <MoreVertical className="h-4 w-4" />
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end">
                          {device.update_available && (
                            <>
                              <DropdownMenuItem disabled={!mayUpgrade} onClick={() => handleUpgrade([device.device_id])}>
                                <ArrowUpCircle className="mr-2 h-4 w-4" />
                                {t('FirmwarePage.actions.upgradeNow')}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                            </>
                          )}
                          <DropdownMenuItem disabled={!mayCheck || checkUpdatesMut.isPending}
                            onClick={() => checkUpdatesMut.mutate([device.device_id])}
                          >
                            <RefreshCw className="mr-2 h-4 w-4" />
                            {t('FirmwarePage.actions.checkForUpdates')}
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Card>
          )}

          {/* Grouped by Version View */}
          {viewMode === 'grouped' && (
          <div ref={devicesList} className={cn('space-y-4', devicesWait && WAITING_ROWS)} aria-busy={devicesWait || undefined}>
            {filteredDevices.length === 0 && (
              <Card>
                <CardContent
                  className="py-8 text-center text-muted-foreground"
                  role={devicesError ? 'alert' : undefined}
                  aria-busy={devicesLoading || undefined}
                >
                  {devicesLoading
                    ? <Skeleton className="h-8 w-full" />
                    : devicesError ? t('FirmwarePage.errors.partialLoad') : t('common:noResults')}
                </CardContent>
              </Card>
            )}
            {(() => {
              // Group devices by current firmware version
              const versionGroups = new Map<string, typeof filteredDevices>();
              filteredDevices.forEach(device => {
                const ver = device.current_version || t('FirmwarePage.common.unknown');
                if (!versionGroups.has(ver)) versionGroups.set(ver, []);
                versionGroups.get(ver)!.push(device);
              });
              // Sort: versions with updates first, then alphabetically
              const sorted = [...versionGroups.entries()].sort(([aVer, aDevs], [bVer, bDevs]) => {
                const aHasUpdates = aDevs.some(d => d.update_available);
                const bHasUpdates = bDevs.some(d => d.update_available);
                if (aHasUpdates !== bHasUpdates) return aHasUpdates ? -1 : 1;
                return aVer.localeCompare(bVer);
              });
              return sorted.map(([version, devices]) => {
                const hasUpdates = devices.some(d => d.update_available);
                const hasCritical = devices.some(d => d.critical_update_available);
                const latestVer = devices.find(d => d.latest_version)?.latest_version;
                return (
                  <Card key={version} className={hasCritical ? 'border-destructive/30' : hasUpdates ? 'border-warning/30' : ''}>
                    <CardHeader className="pb-3">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-3">
                          <CardTitle className="text-base font-mono">{version}</CardTitle>
                          <Badge variant="secondary">{t('FirmwarePage.grouped.deviceCount', { count: devices.length })}</Badge>
                          {hasCritical ? (
                            <Badge variant="destructive"><Shield className="mr-1 h-3 w-3" />{t('FirmwarePage.grouped.criticalUpdateNeeded')}</Badge>
                          ) : hasUpdates ? (
                            <Badge variant="outline" className="text-warning border-warning/30 bg-warning/10">
                              <ArrowUpCircle className="mr-1 h-3 w-3" />
                              {t('FirmwarePage.grouped.updateTo', { version: latestVer || t('FirmwarePage.grouped.latest') })}
                            </Badge>
                          ) : !devices.every(d => d.is_up_to_date) ? (
                            <Badge variant="outline" className="text-muted-foreground">{t('FirmwarePage.status.unknown')}</Badge>
                          ) : (
                            <Badge variant="outline" className="bg-success/10 text-success border-success/20">
                              <CheckCircle className="mr-1 h-3 w-3" />{t('FirmwarePage.status.upToDate')}
                            </Badge>
                          )}
                        </div>
                        {hasUpdates && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={!mayUpgrade}
                            onClick={() => handleUpgrade(devices.filter(d => d.update_available).map(d => d.device_id))}
                          >
                            <ArrowUpCircle className="mr-2 h-4 w-4" />
                            {t('FirmwarePage.grouped.upgradeAll', { count: devices.filter(d => d.update_available).length })}
                          </Button>
                        )}
                      </div>
                    </CardHeader>
                    <CardContent className="pt-0">
                      <div className="flex flex-wrap gap-2">
                        {devices.map(d => (
                          <div key={d.device_id} className="flex items-center gap-1.5 rounded-md border bg-muted/30 px-2.5 py-1.5 text-sm">
                            <DeviceTypeIcon type={d.device_type} className="h-3.5 w-3.5 text-muted-foreground" />
                            <span className="font-medium">{d.device_name}</span>
                            <span className="text-xs text-muted-foreground">{d.model}</span>
                          </div>
                        ))}
                      </div>
                    </CardContent>
                  </Card>
                );
              });
            })()}
          </div>
          )}

          {/* Pagination (server-side) */}
          {devicesTotalPages > 1 && (
            <div className="flex items-center justify-between rounded-lg border bg-muted/50 px-4 py-3">
              <p className="text-xs text-muted-foreground">
                {t('common:pagination.page', { current: shownPage, total: devicesTotalPages })}
              </p>
              <div className="flex gap-2">
                <Button turnsPage
                  variant="outline"
                  size="sm"
                  onClick={() => setDevicesPage((p) => Math.max(1, p - 1))}
                  disabled={shownPage === 1}
                  busy={devicesWait}
                >
                  {t('common:previous')}
                </Button>
                <Button turnsPage
                  variant="outline"
                  size="sm"
                  onClick={() => setDevicesPage((p) => Math.min(devicesTotalPages, p + 1))}
                  disabled={shownPage >= devicesTotalPages}
                  busy={devicesWait}
                >
                  {t('common:next')}
                </Button>
              </div>
            </div>
          )}
        </TabsContent>

        {/* Repository Tab */}
        <TabsContent value="repository" className="space-y-4">
          {firmwaresLoading && (
            <div className="flex items-center justify-center py-8">
              <RefreshCw className="h-6 w-6 animate-spin text-muted-foreground" />
              <span className="ml-2 text-muted-foreground">{t('FirmwarePage.repository.loading')}</span>
            </div>
          )}
          {!firmwaresLoading && firmwaresError && (!firmwares || firmwares.length === 0) && (
            <ErrorState error={firmwaresFailure} onRetry={() => void refetchFirmwares()} variant="card" />
          )}
          {!firmwaresLoading && !firmwaresError && (!firmwares || firmwares.length === 0) && (
            <Card>
              <EmptyState
                icon={Package}
                title={t('FirmwarePage.repository.emptyTitle')}
                description={t('FirmwarePage.repository.emptyDescription')}
              />
            </Card>
          )}
          {firmwares && firmwares.length > 0 && (
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
            {firmwares.map((firmware) => (
              <Card key={firmware.id}>
                <CardHeader className="pb-2">
                  <div className="flex items-center gap-3">
                    <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10 text-primary">
                      <DeviceTypeIcon type={firmware.device_type || 'unknown'} className="h-5 w-5" />
                    </div>
                    <div>
                      <CardTitle className="text-lg">{vendorLabel(firmware.vendor)} {firmware.model}</CardTitle>
                      <CardDescription>{firmware.version}</CardDescription>
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="flex flex-wrap gap-2">
                    {/* Among the badges: in the corner of the card it lay over the name on a phone. */}
                    {firmware.is_critical && (
                      <Badge variant="destructive" className="text-xs">
                        <Shield className="mr-1 h-3 w-3" />
                        {t('FirmwarePage.repository.security')}
                      </Badge>
                    )}
                    <Badge variant="outline">
                      {t(`FirmwarePage.uploadDialog.releaseTypes.${firmware.release_type}`, { defaultValue: firmware.release_type })}
                    </Badge>
                    {firmware.is_latest && (
                      <Badge variant="outline" className="bg-success/10 text-success border-success/20">{t('FirmwarePage.repository.latest')}</Badge>
                    )}
                    {firmware.is_recommended && (
                      <Badge variant="outline" className="bg-info/10 text-info border-info/20">{t('FirmwarePage.repository.recommended')}</Badge>
                    )}
                    {firmware.is_cached && (
                      <Badge variant="outline" className="bg-purple-500/10 text-purple-600 dark:text-purple-400 border-purple-500/20">{t('FirmwarePage.repository.cached')}</Badge>
                    )}
                  </div>

                  <div className="text-sm space-y-1">
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">{t('FirmwarePage.repository.released')}</span>
                      <span>{firmware.release_date ? formatDateTime(new Date(firmware.release_date), 'date') : t('FirmwarePage.common.notAvailable')}</span>
                    </div>
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">{t('FirmwarePage.repository.size')}</span>
                      <span>{firmware.file_size_bytes == null ? '-' : formatBytes(firmware.file_size_bytes)}</span>
                    </div>
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">{t('FirmwarePage.repository.installed')}</span>
                      <span>{t('FirmwarePage.repository.installedCount', { upToDate: firmware.devices_up_to_date, count: firmware.device_count })}</span>
                    </div>
                  </div>

                  <div className="flex gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      className="flex-1"
                      aria-label={t('FirmwarePage.actions.rowAction', { action: t('FirmwarePage.repository.releaseNotes'), name: `${vendorLabel(firmware.vendor)} ${firmware.model} ${firmware.version}` })}
                      onClick={() => {
                        setSelectedFirmware(firmware);
                        setReleaseNotesOpen(true);
                      }}
                    >
                      {t('FirmwarePage.repository.releaseNotes')}
                    </Button>
                    {!firmware.is_cached && (
                      <Button aria-label={t('FirmwarePage.actions.rowAction', { action: t('common:download'), name: `${vendorLabel(firmware.vendor)} ${firmware.model} ${firmware.version}` })}
                        title={t('common:download')}
                        variant="outline"
                        size="sm"
                        disabled={!mayKeepFiles || (cacheFirmwareMut.isPending && cacheFirmwareMut.variables === firmware.id)}
                        onClick={() => cacheFirmwareMut.mutate(firmware.id)}
                      >
                        {cacheFirmwareMut.isPending && cacheFirmwareMut.variables === firmware.id ? (
                          <Loader2 className="h-4 w-4 animate-spin" />
                        ) : (
                          <Download className="h-4 w-4" />
                        )}
                      </Button>
                    )}
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
          )}
        </TabsContent>

        {/* Jobs Tab */}
        <TabsContent value="jobs" className="space-y-4">
          <Card>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('FirmwarePage.jobs.status')}</TableHead>
                  <TableHead>{t('FirmwarePage.jobs.version')}</TableHead>
                  <TableHead>{t('FirmwarePage.jobs.devices')}</TableHead>
                  <TableHead>{t('FirmwarePage.jobs.progress')}</TableHead>
                  <TableHead>{t('FirmwarePage.jobs.started')}</TableHead>
                  <TableHead>{t('FirmwarePage.jobs.initiatedBy')}</TableHead>
                  <TableHead className="text-right">{t('FirmwarePage.table.actions')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {jobs?.map((job) => {
                  const rollout = firmwareRollout(job);
                  return (
                  <React.Fragment key={job.id}>
                    <TableRow
                      className={cn('cursor-pointer hover:bg-muted/50', PRESSABLE_ROW_FOCUS)}
                      onClick={() => setExpandedJob(expandedJob === job.id ? null : job.id)}
                      {...pressable(() => setExpandedJob(expandedJob === job.id ? null : job.id), { role: null, label: `${job.firmware_version}, ${statusText(t, job.status)}` })}
                      aria-expanded={expandedJob === job.id}
                    >
                      <TableCell>
                        <div className="flex items-center gap-2">
                          {getStatusIcon(job.status)}
                          <span>{statusText(t, job.status)}</span>
                        </div>
                      </TableCell>
                      <TableCell className="font-mono">{job.firmware_version}</TableCell>
                      <TableCell>
                        {job.successful} / {job.total_devices}
                        {job.failed > 0 && (
                          <span className="text-destructive ml-2">{t('FirmwarePage.jobs.failedCount', { count: job.failed })}</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <Progress value={job.progress} className="w-24 h-2" aria-label={t('FirmwarePage.jobs.progress')} />
                          <span className="text-sm">{formatPercent(job.progress)}</span>
                        </div>
                      </TableCell>
                      <TableCell className="min-w-32">
                        {job.started_at ? formatDateTime(new Date(job.started_at)) : '-'}
                      </TableCell>
                      <TableCell>{job.created_by ? <AssigneeName userId={job.created_by} /> : '-'}</TableCell>
                      <TableCell className="text-right">
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button aria-label={t('FirmwarePage.actions.menuFor', { name: [job.firmware_version, job.started_at && formatDateTime(new Date(job.started_at))].filter(Boolean).join(', ') })} variant="ghost" size="icon" onClick={(e) => e.stopPropagation()}>
                              <MoreVertical className="h-4 w-4" />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end">
                            <DropdownMenuItem onClick={() => setExpandedJob(expandedJob === job.id ? null : job.id)}>
                              <Settings className="mr-2 h-4 w-4" />
                              {expandedJob === job.id ? t('FirmwarePage.actions.hideDetails') : t('FirmwarePage.actions.viewDetails')}
                            </DropdownMenuItem>
                            {job.status === 'running' && (
                              <DropdownMenuItem disabled={!mayUpgrade || cancelJobMut.isPending}
                                className="text-destructive"
                                onClick={() => cancelJobMut.mutate(job.id)}
                              >
                                <XCircle className="mr-2 h-4 w-4" />
                                {t('FirmwarePage.actions.cancel')}
                              </DropdownMenuItem>
                            )}
                          </DropdownMenuContent>
                        </DropdownMenu>
                      </TableCell>
                    </TableRow>
                    {/* Expanded per-device rollout detail */}
                    {expandedJob === job.id && (
                      <TableRow>
                        <TableCell colSpan={7} className="bg-muted/30 p-4">
                          {/* On a narrow screen the table scrolls sideways: the details keep to the part one sees. */}
                          <div className="sticky left-4 max-w-[calc(100vw-4rem)] space-y-3 lg:static lg:max-w-none">
                            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
                              <span className="font-medium">{t('FirmwarePage.rollout.title')}</span>
                              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                                <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-success" />{t('FirmwarePage.rollout.completed', { count: job.successful })}</span>
                                <span className="flex items-center gap-1"><span className={cn('h-2 w-2 rounded-full bg-info', rollout.running > 0 && 'animate-pulse')} />{t('FirmwarePage.rollout.inProgress', { count: rollout.running })}</span>
                                <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-destructive" />{t('FirmwarePage.rollout.failed', { count: job.failed })}</span>
                                <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-muted-foreground" />{t('FirmwarePage.rollout.pending', { count: rollout.pending })}</span>
                                {rollout.notRun > 0 && <span>{t('FirmwarePage.rollout.notRun', { count: rollout.notRun })}</span>}
                              </div>
                            </div>
                            {job.error_message && <p className="text-xs text-destructive">{job.error_message}</p>}
                            {/* Per-device progress bar */}
                            <div className="flex h-3 rounded-full overflow-hidden bg-muted">
                              {job.successful > 0 && (
                                <div className="bg-success transition-all" style={{ width: `${(job.successful / job.total_devices) * 100}%` }} />
                              )}
                              {rollout.running > 0 && (
                                <div className="bg-info animate-pulse transition-all" style={{ width: `${(rollout.running / job.total_devices) * 100}%` }} />
                              )}
                              {job.failed > 0 && (
                                <div className="bg-destructive transition-all" style={{ width: `${(job.failed / job.total_devices) * 100}%` }} />
                              )}
                            </div>
                            {/* Per-device status grid */}
                            {(job as any).devices && Array.isArray((job as any).devices) ? (
                              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                                {(job as any).devices.map((dr: any) => (
                                  <div key={dr.device_id || dr.device_name} className="flex items-center justify-between rounded-md border px-3 py-2 text-sm">
                                    <div className="flex items-center gap-2">
                                      {dr.status === 'completed' || dr.status === 'success' ? (
                                        <CheckCircle className="h-4 w-4 text-success" />
                                      ) : dr.status === 'running' || dr.status === 'upgrading' ? (
                                        <Loader2 className="h-4 w-4 text-info animate-spin" />
                                      ) : dr.status === 'failed' ? (
                                        <XCircle className="h-4 w-4 text-destructive" />
                                      ) : (
                                        <Clock className="h-4 w-4 text-muted-foreground" />
                                      )}
                                      <span className="font-medium min-w-0 break-words">{dr.device_name || <JobDeviceName id={dr.device_id} />}</span>
                                    </div>
                                    <span className="text-xs text-muted-foreground">{statusText(t, dr.status)}</span>
                                  </div>
                                ))}
                              </div>
                            ) : (
                              <p className="text-xs text-muted-foreground">
                                {t('FirmwarePage.rollout.perDeviceHint')}
                              </p>
                            )}
                            {/* Timing info */}
                            <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs text-muted-foreground pt-1">
                              {job.started_at && <span>{t('FirmwarePage.rollout.startedAt', { time: formatDateTime(new Date(job.started_at)) })}</span>}
                              {job.completed_at && <span>{t('FirmwarePage.rollout.completedAt', { time: formatDateTime(new Date(job.completed_at)) })}</span>}
                              {job.backup_before && <span className="flex items-center gap-1"><CheckCircle className="h-3 w-3 text-success" />{t('FirmwarePage.rollout.backupBeforeUpgrade')}</span>}
                              {job.rollback_on_failure && <span className="flex items-center gap-1"><RefreshCw className="h-3 w-3" />{t('FirmwarePage.rollout.autoRollbackEnabled')}</span>}
                            </div>
                          </div>
                        </TableCell>
                      </TableRow>
                    )}
                  </React.Fragment>
                  );
                })}
                {(!jobs || jobs.length === 0) && jobsLoading && (
                  <TableRow>
                    <TableCell colSpan={7} aria-busy="true">
                      <Skeleton className="h-8 w-full" />
                    </TableCell>
                  </TableRow>
                )}
                {(!jobs || jobs.length === 0) && !jobsLoading && (
                  <TableRow>
                    <TableCell colSpan={7} className="text-center py-8 text-muted-foreground" role={jobsError ? 'alert' : undefined}>
                      {/* A failed read is not an empty history. */}
                      {jobsError ? t('common:StatsGrid.unavailable') : t('FirmwarePage.jobs.empty')}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </Card>
          {jobs && jobsTotal > jobs.length && (
            <p className="text-sm text-muted-foreground">
              {t('FirmwarePage.jobs.newestOnly', { shown: jobs.length, total: jobsTotal })}
            </p>
          )}
        </TabsContent>

        {/* Schedules Tab */}
        <TabsContent value="schedules" className="space-y-4">
          {/* Catalogue schedules have no executor: every job they queued failed before reaching a device. Creating,
              turning on and running one are off (the backend refuses them too); a schedule can still be read,
              turned off and deleted. */}
          <Alert className="border-warning/40 [&>svg]:text-warning">
            <AlertTriangle className="h-4 w-4" />
            <AlertTitle>{t('FirmwarePage.schedules.unavailableTitle')}</AlertTitle>
            <AlertDescription>{t('FirmwarePage.schedules.unavailableDescription')}</AlertDescription>
          </Alert>
          <div className="flex justify-end">
            <Button disabled title={t('FirmwarePage.schedules.unavailableTitle')} onClick={() => { setEditingScheduleId(null); setScheduleDialogOpen(true); }}>
              <Plus className="mr-2 h-4 w-4" />
              {t('FirmwarePage.schedules.create')}
            </Button>
          </div>

          {schedulesLoading && (
            <div className="flex items-center justify-center py-8">
              <RefreshCw className="h-6 w-6 animate-spin text-muted-foreground" />
              <span className="ml-2 text-muted-foreground">{t('FirmwarePage.schedules.loading')}</span>
            </div>
          )}

          {!schedulesLoading && schedulesError && (!schedules || schedules.length === 0) && (
            <ErrorState error={schedulesFailure} onRetry={() => void refetchSchedules()} variant="card" />
          )}
          {!schedulesLoading && !schedulesError && (!schedules || schedules.length === 0) && (
            <Card>
              <EmptyState
                icon={Calendar}
                title={t('FirmwarePage.schedules.emptyTitle')}
                description={t('FirmwarePage.schedules.emptyDescription')}
              />
            </Card>
          )}

          {schedules && schedules.length > 0 && (
          <div className="grid gap-4">
            {schedules.map((schedule) => (
              <Card key={schedule.id}>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-3">
                      <Switch aria-label={t('common:enableNamed', { name: schedule.name })}
                        checked={schedule.is_enabled}
                        disabled={!mayUpgrade || toggleScheduleMut.isPending || !schedule.is_enabled}
                        onCheckedChange={(enabled) => toggleScheduleMut.mutate({ id: schedule.id, enabled })}
                      />
                      <div>
                        <CardTitle className="text-lg">{schedule.name}</CardTitle>
                        <CardDescription>{schedule.description}</CardDescription>
                      </div>
                    </div>
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button aria-label={t('FirmwarePage.actions.menuFor', { name: schedule.name })} variant="ghost" size="icon">
                          <MoreVertical className="h-4 w-4" />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem disabled={!mayUpgrade} onClick={() => handleEditSchedule(schedule)}>
                          <Edit className="mr-2 h-4 w-4" />
                          {t('FirmwarePage.actions.edit')}
                        </DropdownMenuItem>
                        <DropdownMenuItem disabled onClick={() => runScheduleNowMut.mutate(schedule.id)}>
                          <Play className="mr-2 h-4 w-4" />
                          {t('FirmwarePage.actions.runNow')}
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem
                          className="text-destructive"
                          disabled={!mayUpgrade}
                          onClick={async () => {
                            const ok = await confirm({
                              title: t('FirmwarePage.confirm.deleteSchedule.title', { name: schedule.name }),
                              description: t('FirmwarePage.confirm.deleteSchedule.description'),
                              items: [schedule.name],
                              confirmLabel: t('FirmwarePage.confirm.deleteSchedule.confirmLabel'),
                              destructive: true,
                            });
                            if (ok) deleteScheduleMut.mutate(schedule.id);
                          }}
                        >
                          <Trash2 className="mr-2 h-4 w-4" />
                          {t('FirmwarePage.actions.delete')}
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                    <div>
                      <span className="text-muted-foreground">{t('FirmwarePage.schedules.target')}</span>
                      <div className="font-medium">
                        {schedule.device_type ? getDeviceTypeLabel(schedule.device_type) : t('FirmwarePage.schedules.allTypes')}
                      </div>
                    </div>
                    <div>
                      <span className="text-muted-foreground">{t('FirmwarePage.schedules.schedule')}</span>
                      <div className="font-medium first-letter:uppercase">
                        {schedule.frequency === 'on_release'
                          ? t('FirmwarePage.scheduleDialog.frequency.onRelease')
                          : t('FirmwarePage.schedules.runsAt', { when: runsAt(schedule), zone: schedule.timezone || 'UTC' })}
                      </div>
                    </div>
                    <div>
                      <span className="text-muted-foreground">{t('FirmwarePage.schedules.totalRuns')}</span>
                      <div className="font-medium">{schedule.total_runs}</div>
                    </div>
                    <div>
                      <span className="text-muted-foreground">{t('FirmwarePage.schedules.lastRun')}</span>
                      <div className="font-medium flex items-center gap-1">
                        {schedule.last_run_at && (
                          <CheckCircle className="h-3 w-3 text-success" />
                        )}
                        {schedule.last_run_at ? formatDateTime(new Date(schedule.last_run_at), 'date') : t('FirmwarePage.common.never')}
                      </div>
                    </div>
                  </div>
                  {schedule.next_run_at && (
                    <div className="mt-3 flex items-center gap-2 text-sm text-muted-foreground">
                      <Clock className="h-4 w-4" />
                      {t('FirmwarePage.schedules.nextRun', { time: formatDateTime(new Date(schedule.next_run_at)) })}
                    </div>
                  )}
                </CardContent>
              </Card>
            ))}
          </div>
          )}
        </TabsContent>
      </Tabs>

      {/* Upgrade Dialog */}
      <Dialog open={upgradeDialogOpen} onOpenChange={setUpgradeDialogOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t('FirmwarePage.upgradeDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('FirmwarePage.upgradeDialog.description', { count: selectedDevices.length })}
            </DialogDescription>
          </DialogHeader>

          <p className="rounded-lg border border-warning/40 bg-warning/10 p-3 text-sm">{t('FirmwarePage.upgradeDialog.unavailable')}</p>

          <div className="space-y-4">
            <div className="space-y-2">
              <Label>{t('FirmwarePage.upgradeDialog.targetFirmware')}</Label>
              <Select
                value={upgradeForm.firmware_id}
                onValueChange={(v) => setUpgradeForm({ ...upgradeForm, firmware_id: v })}
              >
                <SelectTrigger aria-label={t('FirmwarePage.upgradeDialog.targetFirmware')}>
                  <SelectValue placeholder={t('FirmwarePage.upgradeDialog.selectFirmwarePlaceholder')} />
                </SelectTrigger>
                <SelectContent>
                  {firmwares?.map((fw) => (
                    <SelectItem key={fw.id} value={fw.id}>
                      {vendorLabel(fw.vendor)} {fw.model} {fw.version}
                      {fw.is_critical && ` ${t('FirmwarePage.upgradeDialog.criticalSuffix')}`}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <Label>{t('FirmwarePage.upgradeDialog.backupBefore')}</Label>
                  <p className="text-xs text-muted-foreground">
                    {t('FirmwarePage.upgradeDialog.backupBeforeHint')}
                  </p>
                </div>
                <Switch aria-label={t('FirmwarePage.upgradeDialog.backupBefore')}
                  disabled
                  checked={upgradeForm.backup_before}
                  onCheckedChange={(checked) => setUpgradeForm({ ...upgradeForm, backup_before: checked })}
                />
              </div>
              <div className="flex items-center justify-between">
                <div>
                  <Label>{t('FirmwarePage.upgradeDialog.rollbackOnFailure')}</Label>
                  <p className="text-xs text-muted-foreground">
                    {t('FirmwarePage.upgradeDialog.rollbackOnFailureHint')}
                  </p>
                </div>
                <Switch aria-label={t('FirmwarePage.upgradeDialog.rollbackOnFailure')}
                  disabled
                  checked={upgradeForm.rollback_on_failure}
                  onCheckedChange={(checked) => setUpgradeForm({ ...upgradeForm, rollback_on_failure: checked })}
                />
              </div>
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setUpgradeDialogOpen(false)}>
              {t('FirmwarePage.actions.cancel')}
            </Button>
            <Button disabled onClick={handleStartUpgrade}>
              {t('FirmwarePage.upgradeDialog.startUpgrade')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Upload Firmware Dialog */}
      <Dialog
        open={uploadDialogOpen}
        onOpenChange={(open) => { if (open) setUploadDialogOpen(true); else closeUpload(); }}
      >
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t('FirmwarePage.uploadDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('FirmwarePage.uploadDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); handleSubmitUpload(); }}>

          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="firmware-upload-file">{t('FirmwarePage.uploadDialog.file')}</Label>
              <Input
                id="firmware-upload-file"
                type="file"
                onChange={(e) => {
                  const file = e.target.files?.[0] ?? null;
                  setUploadForm((prev) => ({
                    ...prev,
                    file,
                    // The version starts as the file's name, until somebody types one. Another file brings its own.
                    version: prev.version && prev.version !== prev.file?.name ? prev.version : (file?.name ?? ''),
                  }));
                }}
                ref={uploadInput}
                aria-invalid={uploadProblem ? true : undefined}
                aria-describedby={uploadProblem ? 'firmware-upload-problem' : undefined}
              />
              {uploadProblem && <p id="firmware-upload-problem" role="alert" className="text-xs text-destructive wrap-anywhere">{uploadProblem}</p>}
              {uploadForm.file && (
                <p className="text-xs text-muted-foreground">
                  {uploadForm.file.name} · {formatBytes(uploadForm.file.size)}
                </p>
              )}
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label>{t('FirmwarePage.uploadDialog.vendor')}</Label>
                <Input aria-label={t('FirmwarePage.uploadDialog.vendor')}
                  value={uploadForm.vendor}
                  onChange={(e) => setUploadForm({ ...uploadForm, vendor: e.target.value })}
                  placeholder={t('FirmwarePage.uploadDialog.vendorPlaceholder')}
                />
              </div>
              <div className="space-y-2">
                <Label>{t('FirmwarePage.uploadDialog.model')}</Label>
                <Input aria-label={t('FirmwarePage.uploadDialog.model')}
                  value={uploadForm.model}
                  onChange={(e) => setUploadForm({ ...uploadForm, model: e.target.value })}
                  placeholder={t('FirmwarePage.uploadDialog.modelPlaceholder')}
                />
              </div>
            </div>

            <div className="space-y-2">
              <Label>{t('FirmwarePage.uploadDialog.version')}</Label>
              <Input aria-label={t('FirmwarePage.uploadDialog.version')}
                value={uploadForm.version}
                onChange={(e) => setUploadForm({ ...uploadForm, version: e.target.value })}
                placeholder={t('FirmwarePage.uploadDialog.versionPlaceholder')}
              />
            </div>

            <div className="space-y-2">
              <Label>{t('FirmwarePage.uploadDialog.releaseType')}</Label>
              <Select
                value={uploadForm.release_type}
                onValueChange={(v) => setUploadForm({ ...uploadForm, release_type: v })}
              >
                <SelectTrigger aria-label={t('FirmwarePage.uploadDialog.releaseType')}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="stable">{t('FirmwarePage.uploadDialog.releaseTypes.stable')}</SelectItem>
                  <SelectItem value="beta">{t('FirmwarePage.uploadDialog.releaseTypes.beta')}</SelectItem>
                  <SelectItem value="rc">{t('FirmwarePage.uploadDialog.releaseTypes.rc')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={closeUpload}>
              {t('FirmwarePage.actions.cancel')}
            </Button>
            <Button
              type="submit"
              disabled={
                uploadFirmwareMut.isPending ||
                !uploadForm.file ||
                !!uploadProblem ||
                !uploadForm.vendor.trim() ||
                !uploadForm.model.trim() ||
                !uploadForm.version.trim()
              }
            >
              {uploadFirmwareMut.isPending && (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              )}
              <Upload className="mr-2 h-4 w-4" />
              {t('FirmwarePage.actions.uploadFirmware')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Release Notes Dialog */}
      <Dialog open={releaseNotesOpen} onOpenChange={setReleaseNotesOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>
              {vendorLabel(selectedFirmware?.vendor)} {selectedFirmware?.model} {selectedFirmware?.version}
            </DialogTitle>
            <DialogDescription>
              {t('FirmwarePage.releaseNotesDialog.released', { date: selectedFirmware?.release_date ? formatDateTime(new Date(selectedFirmware.release_date), 'date') : t('FirmwarePage.common.notAvailable') })}
            </DialogDescription>
          </DialogHeader>

          <div className="prose prose-sm dark:prose-invert max-h-96 overflow-y-auto">
            <div className="whitespace-pre-wrap">
              {selectedFirmware?.release_notes || t('FirmwarePage.releaseNotesDialog.noNotes')}
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setReleaseNotesOpen(false)}>
              {t('FirmwarePage.actions.close')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Schedule Dialog */}
      <Dialog
        open={scheduleDialogOpen}
        onOpenChange={(open) => {
          setScheduleDialogOpen(open);
          if (!open) setEditingScheduleId(null);
        }}
      >
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{editingScheduleId ? t('FirmwarePage.scheduleDialog.editTitle') : t('FirmwarePage.scheduleDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('FirmwarePage.scheduleDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); handleSubmitSchedule(); }}>

          <div className="space-y-4 max-h-96 overflow-y-auto">
            <div className="space-y-2">
              <Label>{t('FirmwarePage.scheduleDialog.name')}</Label>
              <Input aria-label={t('FirmwarePage.scheduleDialog.name')}
                value={scheduleForm.name}
                onChange={(e) => setScheduleForm({ ...scheduleForm, name: e.target.value })}
                placeholder={t('FirmwarePage.scheduleDialog.namePlaceholder')}
              />
            </div>

            <div className="space-y-2">
              <Label>{t('FirmwarePage.scheduleDialog.descriptionLabel')}</Label>
              <Textarea aria-label={t('FirmwarePage.scheduleDialog.descriptionLabel')}
                value={scheduleForm.description}
                onChange={(e) => setScheduleForm({ ...scheduleForm, description: e.target.value })}
                placeholder={t('FirmwarePage.scheduleDialog.descriptionPlaceholder')}
                rows={2}
              />
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label>{t('FirmwarePage.scheduleDialog.scheduleType')}</Label>
                <Select
                  value={scheduleForm.frequency}
                  onValueChange={(v) => setScheduleForm({ ...scheduleForm, frequency: v })}
                >
                  <SelectTrigger aria-label={t('FirmwarePage.scheduleDialog.scheduleType')}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="weekly">{t('FirmwarePage.scheduleDialog.frequency.weekly')}</SelectItem>
                    <SelectItem value="monthly">{t('FirmwarePage.scheduleDialog.frequency.monthly')}</SelectItem>
                    <SelectItem value="on_release">{t('FirmwarePage.scheduleDialog.frequency.onRelease')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {scheduleForm.frequency === 'weekly' && (
                <div className="space-y-2">
                  <Label>{t('FirmwarePage.scheduleDialog.dayOfWeek')}</Label>
                  <Select
                    value={String(scheduleForm.day_of_week)}
                    onValueChange={(v) => setScheduleForm({ ...scheduleForm, day_of_week: Number(v) })}
                  >
                    <SelectTrigger aria-label={t('FirmwarePage.scheduleDialog.dayOfWeek')}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'].map((day, i) => (
                        <SelectItem key={i} value={String(i)}>{t(`FirmwarePage.days.${day}`)}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
              {scheduleForm.frequency === 'monthly' && (
                <p className="self-end text-sm text-muted-foreground">
                  {runsAt({ ...scheduleForm, day_of_month: schedules?.find((s) => s.id === editingScheduleId)?.day_of_month })}
                </p>
              )}
            </div>

            {scheduleForm.frequency !== 'on_release' && (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="space-y-2">
                  <Label>{t('FirmwarePage.scheduleDialog.time')}</Label>
                  <Input aria-label={t('FirmwarePage.scheduleDialog.time')}
                    type="time"
                    value={scheduleForm.time_of_day}
                    onChange={(e) => setScheduleForm({ ...scheduleForm, time_of_day: e.target.value })}
                  />
                </div>
                <div className="space-y-2">
                  <Label>{t('common:timeZone')}</Label>
                  <TimeZoneSelect label={t('common:timeZone')} value={scheduleForm.timezone} onChange={(timezone) => setScheduleForm({ ...scheduleForm, timezone })} />
                </div>
              </div>
            )}

            <div className="flex items-center justify-between">
              <div>
                <Label>{t('FirmwarePage.scheduleDialog.autoLatest')}</Label>
                <p className="text-xs text-muted-foreground">
                  {t('FirmwarePage.scheduleDialog.autoLatestHint')}
                </p>
              </div>
              <Switch aria-label={t('FirmwarePage.scheduleDialog.autoLatest')}
                checked={scheduleForm.auto_latest}
                onCheckedChange={(checked) => setScheduleForm({ ...scheduleForm, auto_latest: checked })}
              />
            </div>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setScheduleDialogOpen(false)}>
              {t('FirmwarePage.actions.cancel')}
            </Button>
            <Button
              type="submit"
              disabled={!editingScheduleId || createScheduleMut.isPending || updateScheduleMut.isPending}
            >
              {(createScheduleMut.isPending || updateScheduleMut.isPending) && (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              )}
              {editingScheduleId ? t('common:save') : t('FirmwarePage.schedules.create')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Batch Progress Dialog */}
      <BatchProgressDialog
        open={batchProgressOpen}
        onOpenChange={setBatchProgressOpen}
        title={t('FirmwarePage.batch.title')}
        description={t('FirmwarePage.batch.description')}
        devices={batchDevices}
        onCancel={() => {
          setBatchDevices(prev => prev.map(d => d.status === 'running' || d.status === 'pending' ? { ...d, status: 'failed' as const, message: t('FirmwarePage.batch.cancelled') } : d));
        }}
        onRetryFailed={() => {
          const failedIds = batchDevices.filter(d => d.status === 'failed').map(d => d.id);
          setSelectedDevices(failedIds);
          setBatchProgressOpen(false);
          setUpgradeDialogOpen(true);
        }}
      />
      </div>
  );
}
