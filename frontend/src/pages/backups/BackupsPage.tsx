/* eslint-disable @typescript-eslint/no-explicit-any */
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState, useMemo, useCallback, useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import { useSiteStore } from '@/stores/siteStore';
import { useAuthStore, type User } from '@/stores/authStore';
import {
  Archive,
  Plus,
  Filter,
  MoreVertical,
  Download,
  Upload,
  Trash2,
  RefreshCw,
  Calendar,
  Clock,
  HardDrive,
  Cloud,
  Server,
  CheckCircle,
  XCircle,
  Loader2,
  RotateCcw,
  Play,
  Pause,
  Settings2,
  Shield,
  AlertTriangle,
  Eye,
  Timer,
  Database,
  FileJson,
  Info,
  History,
  MapPin,
  FolderSync,
  ExternalLink,
  Zap,
} from 'lucide-react';
import { PageHeader, PageTabs, type PageTab } from '@/components/layout';
import { CapabilityMaturityBadge } from '@/components/ui/capability-maturity-badge';
import { StatusBadge, type StatusVariant } from '@/components/ui/status-indicator';
import { EmptyState, SearchEmptyState, NoResultsState, ErrorState } from '@/components/ui/empty-state';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { Button } from '@/components/ui/button';
import { SearchBar } from '@/components/ui/search-bar';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { Alert, AlertTitle, AlertDescription } from '@/components/ui/alert';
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
import { FormDialog } from '@/components/ui/form-dialog';
import { FormControl, FormField, FormItem, FormLabel, FormMessage } from '@/components/ui/form';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import { Card, CardContent } from '@/components/ui/card';
import { StatsGrid } from '@/components/ui/stats-grid';
import { api, getApiErrorMessage, parseApiError, backupApi, sitePickerQuery } from '@/lib/api';
import type { BackupManifestPreview, RestoreJob } from '@/lib/api';
import { Checkbox } from '@/components/ui/checkbox';
import { cn } from '@/lib/utils';
import { isDemoMode } from '@/demo/mode';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { beginVaultExport } from '@/lib/api/vaultExportTransport';
import { CONFIG_UNPACKED_MAX, fileProblem, packed, packedText, textOf, UPLOAD_MAX, uploadFailure } from '@/lib/intake';
import { jsonProblem } from '@/lib/jsonText';
import { VaultExportDialog, type OwnedVaultScope } from './VaultExportDialog';
import { BulkDeleteResultDialog, type RefusedDelete } from './BulkDeleteResultDialog';
import { DatabaseBackupStatusCard } from './DatabaseBackupStatusCard';
import { DeviceConfigBackupsSection } from './DeviceConfigBackupsSection';
import { formatDateTime } from '@/lib/formatLocale';
import { formatBytes as formatByteSize } from '@/lib/bytes';
import { formatDecimal, formatPercent } from '@/lib/number';
import { Skeleton } from '@/components/ui/skeleton';
import { cronText } from './cronText';
import { TimeZoneSelect } from '@/components/ui/time-zone-select';
import { browserZone } from '@/lib/timezones';
import { defaultStorageChoice, resolveStorageChoice, StorageChoiceItems, type StorageChoice } from './StorageChoices';
import { pressable, PRESSABLE_FOCUS } from '@/lib/pressable';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useStepBack } from '@/hooks/useStepBack';
import { useWhenFinished } from '@/hooks/useWhenFinished';
import { NewTabHint } from '@/components/ui/new-tab-hint';
import { humanizeValue, keyLabel } from '@/lib/statusText';

interface Backup {
  id: string;
  name: string;
  description: string | null;
  backup_type: string;
  status: string;
  progress: number;
  started_at: string | null;
  completed_at: string | null;
  storage_type: string;
  storage_path: string | null;
  storage_location_id: string | null;
  file_size: number | null;
  site_id: string | null;
  device_ids: string[];
  include_devices: boolean;
  include_vlans: boolean;
  include_ssids: boolean;
  include_users: boolean;
  include_automation: boolean;
  is_encrypted: boolean;
  include_secrets: boolean;
  artifact_integrity?: 'recorded' | 'legacy_unverified' | 'invalid';
  retention_days: number;
  expires_at: string | null;
  error_message: string | null;
  created_at: string;
  created_by_id: string | null;
  schedule_id: string | null;
}

interface BackupSchedule {
  id: string;
  name: string;
  description: string | null;
  cron_expression: string | null;
  timezone: string;
  backup_type: string;
  site_id: string | null;
  device_ids: string[];
  include_devices: boolean;
  include_vlans: boolean;
  include_ssids: boolean;
  include_users: boolean;
  include_automation: boolean;
  storage_type: string;
  storage_location_id: string | null;
  is_encrypted: boolean;
  retention_days: number;
  max_backups: number;
  is_enabled: boolean;
  last_run_at: string | null;
  next_run_at: string | null;
  created_at: string;
}

interface BackupFormData {
  name: string;
  description: string;
  backup_type: string;
  site_id: string;
  device_ids: string[];
  include_devices: boolean;
  include_vlans: boolean;
  include_ssids: boolean;
  include_users: boolean;
  include_automation: boolean;
  storage_type: string;
  storage_location_id: string;
  is_encrypted: boolean;
  // Full ("vault") backup: include ALL secrets (credentials + logins), sealed under
  // the operator passphrase. include_secrets=false → the secret-free config snapshot.
  include_secrets: boolean;
  passphrase: string;
  retention_days: number;
}

interface ScheduleFormData {
  name: string;
  description: string;
  cron_expression: string;
  timezone: string;
  backup_type: string;
  site_id: string;
  device_ids: string[];
  include_devices: boolean;
  include_vlans: boolean;
  include_ssids: boolean;
  include_users: boolean;
  include_automation: boolean;
  storage_type: string;
  storage_location_id: string;
  is_encrypted: boolean;
  retention_days: number;
  max_backups: number;
  retention_type: 'days' | 'count' | 'size';
  max_size_mb: number;
}

interface RestoreOptions {
  restore_devices: boolean;
  restore_vlans: boolean;
  restore_ssids: boolean;
  restore_users: boolean;
  restore_automation: boolean;
  overwrite_existing: boolean;
  dry_run: boolean;
  // Required to restore a Full (.fsdnvault) backup — the operator passphrase.
  passphrase: string;
}

/** Whether a restore, or its preview, brings automation rules back. An older server does so whatever it is told. */
function restoresRules(job: RestoreJob): boolean {
  const report = job.dry_run ? job.dry_run_report : job.restore_log;
  return Boolean(report?.contributors.some(
    (section) => (section.created?.automation_rules ?? 0) + (section.updated?.automation_rules ?? 0) > 0,
  ));
}

type ImportSummary = Record<string, Record<string, number>>;
/**
 * What an import adds, keeps and leaves out. The server counts a record that was deleted here, or whose site or
 * controller was, among the skipped ones: it is not an existing item that was kept. `without` came in without its
 * stored credential or its controller.
 */
function importTotals(summary: ImportSummary | null | undefined, only?: string) {
  const entries = only ? [summary?.[only]] : Object.values(summary ?? {});
  const sum = (...keys: string[]) =>
    entries.reduce((total, entry) => total + keys.reduce((n, key) => n + (entry?.[key] || 0), 0), 0);
  const leftOut = sum('rejected_deleted', 'rejected_parent');
  return { added: sum('created', 'updated'), kept: sum('skipped') - leftOut, leftOut, without: sum('credentials_missing', 'controllers_missing') };
}

// Older servers can return completed with contributor errors. Inspect both
// the job and its structured report before presenting a successful recovery.
function restoreOutcome(job: RestoreJob) {
  const report = job.dry_run ? job.dry_run_report : job.restore_log;
  const failed = job.status === 'failed' || (report?.summary.contributors_failed ?? 0) > 0 ||
    (report?.summary.total_errors ?? 0) > 0 ||
    Boolean(report?.contributors.some((section) =>
      section.status === 'error' || section.status === 'schema_mismatch' || section.errors?.length,
    ));
  const confirmed = job.status === 'completed' && Boolean(report) && !failed;
  const messageKey = failed
    ? job.dry_run ? 'dryRunFailed' : 'restorePartialFailure'
    : confirmed ? job.dry_run ? 'dryRunComplete' : 'restoreComplete' : 'restoreUnconfirmed';
  return { report, failed, confirmed, messageKey };
}

const BACKUP_STATUS_VARIANT: Record<string, StatusVariant> = {
  pending: 'pending',
  in_progress: 'syncing',
  completed: 'success',
  failed: 'error',
  cancelled: 'neutral',
};

const storageIcons: Record<string, React.ReactNode> = {
  local: <HardDrive className="h-4 w-4" />,
  s3: <Cloud className="h-4 w-4" />,
  sftp: <Server className="h-4 w-4" />,
  ftp: <FolderSync className="h-4 w-4" />,
  nfs: <Server className="h-4 w-4" />,
  google_drive: <Cloud className="h-4 w-4" />,
  dropbox: <Cloud className="h-4 w-4" />,
  webdav: <Cloud className="h-4 w-4" />,
};

// Common cron presets for easy selection. Labels/descriptions are stored as
// translation key suffixes and resolved at the render site via t().
const cronPresets = [
  { labelKey: 'everyHour', value: '0 * * * *', descKey: 'everyHour' },
  { labelKey: 'daily2am', value: '0 2 * * *', descKey: 'daily2am' },
  { labelKey: 'dailyMidnight', value: '0 0 * * *', descKey: 'dailyMidnight' },
  { labelKey: 'weeklySunday', value: '0 2 * * 0', descKey: 'weeklySunday' },
  { labelKey: 'weeklyMonday', value: '0 2 * * 1', descKey: 'weeklyMonday' },
  { labelKey: 'monthly1st', value: '0 2 1 * *', descKey: 'monthly1st' },
  { labelKey: 'every6h', value: '0 */6 * * *', descKey: 'every6h' },
  { labelKey: 'every12h', value: '0 */12 * * *', descKey: 'every12h' },
];

const defaultFormData: BackupFormData = {
  name: '',
  description: '',
  backup_type: 'full',
  site_id: 'all',
  device_ids: [],
  include_devices: true,
  include_vlans: true,
  include_ssids: true,
  include_users: true,
  include_automation: true,
  storage_type: 'local',
  storage_location_id: '',
  is_encrypted: true,
  include_secrets: false,
  passphrase: '',
  retention_days: 30,
};

// The server's own limits. The page stopped at 365 days and 100 backups.
const MAX_RETENTION_DAYS = 3650;
const MAX_KEPT_BACKUPS = 1000;

// zod schema backing the Create Backup FormDialog. Matches BackupFormData
// shape one-to-one. `device_ids` and `storage_location_id` are managed
// outside the form (the inline UI only sets storage_type, which may carry a
// "location:<uuid>" prefix that's parsed at submit time).
const buildBackupFormSchema = (t: (key: string) => string) =>
  z.object({
    name: z.string().trim().min(1, t('BackupsPage.validation.nameRequired')),
    description: z.string(),
    backup_type: z.string().min(1),
    site_id: z.string(),
    device_ids: z.array(z.string()),
    include_devices: z.boolean(),
    include_vlans: z.boolean(),
    include_ssids: z.boolean(),
    include_users: z.boolean(),
    include_automation: z.boolean(),
    storage_type: z.string().min(1),
    storage_location_id: z.string(),
    is_encrypted: z.boolean(),
    include_secrets: z.boolean(),
    passphrase: z.string(),
    retention_days: z.coerce.number().int().min(1).max(MAX_RETENTION_DAYS),
  }).superRefine((values, ctx) => {
    // A full backup is sealed with it, 12 to 512 characters. Without this the dialog closed and the request was
    // refused with "start fresh confirmation in the current account", which says nothing about the passphrase.
    if (!values.include_secrets) return;
    const at = { origin: 'string', inclusive: true, path: ['passphrase'], input: values.passphrase };
    const length = [...values.passphrase].length;
    if (length < 12) ctx.addIssue({ code: 'too_small', minimum: 12, ...at });
    else if (length > 512) ctx.addIssue({ code: 'too_big', maximum: 512, ...at });
  });
type BackupFormSchemaValues = z.infer<ReturnType<typeof buildBackupFormSchema>>;

const newScheduleFormData = (): ScheduleFormData => ({
  name: '',
  description: '',
  cron_expression: '0 2 * * *',
  timezone: browserZone(),
  backup_type: 'full',
  site_id: '',
  device_ids: [],
  include_devices: true,
  include_vlans: true,
  include_ssids: true,
  include_users: true,
  include_automation: true,
  storage_type: 'local',
  storage_location_id: '',
  is_encrypted: true,
  retention_days: 30,
  max_backups: 7,
  retention_type: 'count',
  max_size_mb: 1024,
});

const defaultRestoreOptions: RestoreOptions = {
  restore_devices: true,
  restore_vlans: true,
  restore_ssids: true,
  restore_users: false,
  restore_automation: true,
  overwrite_existing: false,
  dry_run: false,
  passphrase: '',
};

/** A completed backup can carry a note as well, such as why it is kept past its date. That is no failure. */
const noteBox = (status: string) =>
  status === 'completed' ? 'bg-warning/10 border-warning/20 text-warning' : 'bg-destructive/10 border-destructive/20 text-destructive';

function formatBytes(bytes: number | null): string {
  if (!bytes) return '0 B';
  return formatByteSize(bytes, { decimals: 2 });
}

function formatDate(date: string | null): string {
  if (!date) return '-';
  return formatDateTime(new Date(date));
}

// Human labels for the DB enum strings we'd otherwise render raw
// (``rollback_slot``, ``device_config``, ``google_drive`` …). Operators
// should never see snake_case identifiers in the UI. The translatable
// labels live under BackupsPage.backupTypeLabels.* / storageTypeLabels.*;
// these maps hold the key suffix per enum value.
const BACKUP_TYPE_LABEL_KEYS: Record<string, string> = {
  full: 'full',
  device_config: 'deviceConfig',
  site_config: 'siteConfig',
  rollback_slot: 'rollbackSlot',
};
type TFn = (key: string, options?: Record<string, unknown>) => string;
function humanizeBackupType(t: TFn, type: string | null | undefined): string {
  if (!type) return '-';
  const keySuffix = BACKUP_TYPE_LABEL_KEYS[type];
  if (keySuffix) return t(`BackupsPage.backupTypeLabels.${keySuffix}`);
  return humanizeValue(type);
}

const STORAGE_TYPE_LABEL_KEYS: Record<string, string> = {
  local: 'local',
  s3: 's3',
  sftp: 'sftp',
  ftp: 'ftp',
  nfs: 'nfs',
  google_drive: 'googleDrive',
  dropbox: 'dropbox',
  webdav: 'webdav',
  truenas: 'truenas',
};
/** A module of a backup by its name: the archive holds its id ("vpn"), which read "Vpn". */
function backupModuleName(t: TFn, id: string): string {
  return t(`BackupsPage.modules.${id}`, { defaultValue: keyLabel(id) });
}

/** What a module holds, as "Sites 3, Site access 9": the archive counts by table name. */
function backupModuleItems(t: TFn, counts: Record<string, number>): string {
  return Object.entries(counts)
    .map(([key, n]) => `${t(`BackupsPage.moduleItems.${key}`, { defaultValue: keyLabel(key) })} ${n}`)
    .join(', ');
}

function humanizeStorageType(t: TFn, type: string | null | undefined): string {
  if (!type) return '-';
  const keySuffix = STORAGE_TYPE_LABEL_KEYS[type];
  if (keySuffix) return t(`BackupsPage.storageTypeLabels.${keySuffix}`);
  return humanizeValue(type);
}

function formatRelativeTime(t: TFn, date: string | null): string {
  if (!date) return t('BackupsPage.time.never');
  const now = new Date();
  const then = new Date(date);
  const diff = now.getTime() - then.getTime();

  const minutes = Math.floor(diff / 60000);
  const hours = Math.floor(diff / 3600000);
  const days = Math.floor(diff / 86400000);

  if (minutes < 1) return t('BackupsPage.time.justNow');
  if (minutes < 60) return t('BackupsPage.time.minutesAgo', { n: minutes });
  if (hours < 24) return t('BackupsPage.time.hoursAgo', { n: hours });
  if (days < 7) return t('BackupsPage.time.daysAgo', { n: days });
  return formatDate(date);
}

/** The backups list, one page at a time (the server sends 20 unless asked, 200 at most). */
const BACKUPS_PER_PAGE = 50;
interface BackupList { items?: Backup[]; total?: number; pages?: number }

/** How many of the listed backups are still being made. */
const underWay = (list?: BackupList) => list?.items?.filter((b) => b.status === 'pending' || b.status === 'in_progress').length;

const backupListQuery = (search: string, status: string, siteId: string | null, page: number) => ({
  queryKey: ['backups', search, status, { siteId, page }],
  queryFn: async () => {
    const params = new URLSearchParams({ page: String(page), per_page: String(BACKUPS_PER_PAGE) });
    if (search) params.append('search', search);
    if (status !== 'all') params.append('status', status);
    if (siteId) params.append('site_id', siteId);
    const response = await api.get<BackupList>(`/backups?${params.toString()}`);
    return response.data;
  },
  // A backup made by a schedule ends without a word to this page.
  refetchInterval: (query: { state: { data?: BackupList } }): number | false => (underWay(query.state.data) ? 5_000 : false),
});

function ListPager({ page, pages, onPage }: { page: number; pages: number | undefined; onPage: (page: number) => void }) {
  const { t } = useTranslation('common');
  if (!pages || pages < 2) return null;
  return (
    <div className="flex items-center justify-end gap-2 text-sm text-muted-foreground">
      <span>{t('pagination.page', { current: page, total: pages })}</span>
      <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>{t('previous')}</Button>
      <Button variant="outline" size="sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>{t('next')}</Button>
    </div>
  );
}

// Browser affordances mirror the server policy; the API remains authoritative.
function mayAccessArchive(user: User | null, secrets: boolean): boolean {
  return Boolean(user?.is_active && (secrets ? user.is_superuser : user.is_org_admin || user.is_superuser));
}

type ArchiveActor = Pick<User, 'id' | 'organization_id'>;

function captureArchiveActor(): ArchiveActor | null {
  const user = useAuthStore.getState().user;
  return user ? { id: user.id, organization_id: user.organization_id } : null;
}

function mayDispatchArchive(actor: ArchiveActor | null, secrets: boolean): boolean {
  const current = useAuthStore.getState().user;
  return Boolean(actor && current && actor.id === current.id &&
    actor.organization_id === current.organization_id && mayAccessArchive(current, secrets));
}

export default function BackupsPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('backup');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();
  const archiveUser = useAuthStore((state) => state.user);
  const canManageArchives = mayAccessArchive(archiveUser, false);
  const canManageVaults = mayAccessArchive(archiveUser, true);
  // Restore, its preview and Import are for a super administrator, like the vaults.
  const canRestore = canManageVaults;
  // Build the zod schema with localized validation messages. Memoized on t
  // so it only rebuilds when the active language changes.
  const backupFormSchema = useMemo(() => buildBackupFormSchema(t), [t]);
  // Localized label for a backup status enum value. Falls back to the
  // humanized raw value for any status we don't have a translation for.
  const statusLabel = (status: string): string => {
    const map: Record<string, string> = {
      pending: 'BackupsPage.status.pending',
      in_progress: 'BackupsPage.status.inProgress',
      completed: 'BackupsPage.status.completed',
      failed: 'BackupsPage.status.failed',
      cancelled: 'BackupsPage.status.cancelled',
    };
    const key = map[status];
    return key ? t(key) : humanizeValue(status);
  };
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useRememberedState<string>('statusFilter', 'all');
  const [selectedBackupIds, setSelectedBackupIds] = useState<Set<string>>(new Set());
  const [isDialogOpen, setIsDialogOpen] = useState(false);
  const [archiveFormEpoch, setArchiveFormEpoch] = useState(0);
  useEffect(() => {
    // FormDialog normally resets only on reopen. Remount this particular form
    // on identity/authority changes so its stored passphrase is discarded now.
    setIsDialogOpen(false);
    setArchiveFormEpoch((epoch) => epoch + 1);
  }, [archiveUser?.id, archiveUser?.organization_id, canManageVaults, canManageArchives]);
  const [vaultFlow, setVaultFlow] = useState<{ scope: OwnedVaultScope; kind: 'create' | 'recorded' | 'legacy' } | null>(null);
  const vaultOwned = useRef<OwnedVaultScope | null>(null);
  const closeVault = () => { vaultOwned.current?.dispose(); vaultOwned.current = null; setVaultFlow(null); };
  const openVault = (intent: Parameters<typeof beginVaultExport>[0], kind: 'create' | 'recorded' | 'legacy') => {
    if (isDemoMode) throw new Error(t('common:DemoBanner.notHere'));
    if (vaultOwned.current) throw new Error(t('vaultConfirmation.alreadyOpen', 'Close the current vault confirmation first.'));
    const scope = beginVaultExport(intent); vaultOwned.current = scope; setVaultFlow({ scope, kind });
  };
  useEffect(() => () => { vaultOwned.current?.dispose(); vaultOwned.current = null; }, []);
  const [deleteConfirmId, setDeleteConfirmId] = useState<string | null>(null);
  // Why the delete could not remove the backup (its destination cannot prune, or did not confirm the file is gone):
  // the record can then only be forgotten, which leaves the file alone. Kept with the backup it is about: a delete
  // still running when its dialog is closed may answer while another backup's dialog is open (review 2026-12-19).
  const [refusal, setRefusal] = useState<{ id: string; message: string } | null>(null);
  const deleteRefusal = refusal && refusal.id === deleteConfirmId ? refusal.message : null;
  const closeDelete = () => {
    setDeleteConfirmId(null);
    setRefusal(null);
  };
  // A late answer closes only the dialog of the backup it is about.
  const closeDeleteOf = (id: string) => setDeleteConfirmId((cur) => (cur === id ? null : cur));
  const [restoreDialogBackup, setRestoreDialogBackup] = useState<Backup | null>(null);
  
  // New state for enhanced features
  const [isScheduleDialogOpen, setIsScheduleDialogOpen] = useState(false);
  const [scheduleFormData, setScheduleFormData] = useState<ScheduleFormData>(newScheduleFormData);
  const [editingSchedule, setEditingSchedule] = useState<BackupSchedule | null>(null);
  const [restoreOptions, setRestoreOptions] = useState<RestoreOptions>(defaultRestoreOptions);
  // typed-confirmation required before destructive (non-dry-run)
  // restore can be triggered. User must type the backup name OR "RESTORE".
  const [restoreConfirmText, setRestoreConfirmText] = useState('');
  // Retain the completed request's preview or applied report for review.
  // Transport success alone does not establish successful recovery.
  const [restoreResult, setRestoreResult] = useState<RestoreJob | null>(null);
  const restoreResultOutcome = restoreResult ? restoreOutcome(restoreResult) : null;
  const restoreReport = restoreResultOutcome?.report ?? null;
  const restoreConfirmed = restoreResultOutcome?.confirmed ?? false;
  // Enterprise backup v2: which manifest contributors the operator has
  // selected to restore. null = "all" (the default before the manifest
  // loads, and the value sent when every restorable contributor is
  // checked). A Set of ids = restore only those.
  const [selectedContributors, setSelectedContributors] = useState<Set<string> | null>(null);
  const [deleteScheduleId, setDeleteScheduleId] = useState<string | null>(null);
  const [viewHistoryBackup, setViewHistoryBackup] = useState<Backup | null>(null);
  const [showCronHelp, setShowCronHelp] = useState(false);
  
  // Instant export/import state
  const [isExporting, setIsExporting] = useState(false);
  const [isImporting, setIsImporting] = useState(false);
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importPreview, setImportPreview] = useState<any>(null);
  const [showImportDialog, setShowImportDialog] = useState(false);
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // Fetch backups
  const [listPage, setListPage] = useRememberedState<number>('listPage', 1);
  const [historyPage, setHistoryPage] = useRememberedState<number>('historyPage', 1);
  // Another filter or site starts at its first page, with nothing selected that is no longer on screen. Not on
  // opening: Back and reload return to the remembered page.
  const shown = useRef({ searchQuery, statusFilter, selectedSiteId });
  useEffect(() => {
    const before = shown.current;
    shown.current = { searchQuery, statusFilter, selectedSiteId };
    const site = before.selectedSiteId !== selectedSiteId;
    if (site) setHistoryPage(1);
    if (site || before.searchQuery !== searchQuery || before.statusFilter !== statusFilter) {
      setListPage(1);
      setSelectedBackupIds(new Set());
    }
  }, [searchQuery, statusFilter, selectedSiteId, setListPage, setHistoryPage]);
  const { data: backupsData, isLoading: backupsLoading, isError: backupsError, error: backupsFailure, refetch: refetchBackups } =
    useQuery(backupListQuery(searchQuery, statusFilter, selectedSiteId, listPage));
  // History and the timeline show every backup, whatever the Backups tab is filtered on.
  const { data: historyData, isLoading: historyLoading, isError: historyError, error: historyFailure, refetch: refetchHistory } =
    useQuery(backupListQuery('', 'all', selectedSiteId, historyPage));
  const { data: recentData } = useQuery(backupListQuery('', 'all', selectedSiteId, 1));
  useWhenFinished(underWay(recentData), useCallback(() => {
    for (const key of ['backups', 'backup-stats', 'backup-schedules']) void queryClient.invalidateQueries({ queryKey: [key] });
  }, [queryClient]));
  useStepBack(listPage, backupsData?.pages, setListPage);
  useStepBack(historyPage, historyData?.pages, setHistoryPage);

  // Fetch schedules
  const { data: schedulesData, isLoading: schedulesLoading, isError: schedulesError, error: schedulesFailure, refetch: refetchSchedules } = useQuery({
    queryKey: ['backup-schedules', { siteId: selectedSiteId }],
    queryFn: async () => {
      const params = new URLSearchParams();
      if (selectedSiteId) params.append('site_id', selectedSiteId);
      const response = await api.get(`/backups/schedules?${params.toString()}`);
      return response.data;
    },
  });

  // Fetch backup stats
  const { data: statsData, isLoading: statsLoading, isError: statsError } = useQuery({
    queryKey: ['backup-stats', { siteId: selectedSiteId }],
    queryFn: async () => {
      const params = new URLSearchParams();
      if (selectedSiteId) params.append('site_id', selectedSiteId);
      const response = await api.get(`/backups/stats?${params.toString()}`);
      return response.data;
    },
  });

  // Fetch sites for dropdown
  const { data: sitesData, isError: sitesError } = useQuery(sitePickerQuery);

  // Fetch storage locations
  const { data: storageLocations, isLoading: storageLoading, isError: storageError, refetch: _refetchStorageLocations } = useQuery({
    queryKey: ['storage-locations', { siteId: selectedSiteId }],
    queryFn: async () => {
      const response = await api.get('/backups/storage-locations');
      return response.data;
    },
  });

  // Fetch supported storage types
  const { data: _supportedStorageTypes, isError: storageTypesError } = useQuery({
    queryKey: ['storage-types', { siteId: selectedSiteId }],
    queryFn: async () => {
      const response = await api.get('/backups/storage-locations/types/supported');
      return response.data;
    },
  });

  // Create backup mutation
  const createMutation = useMutation({
    mutationFn: async ({ data, actor }: { data: BackupFormData; actor: ArchiveActor | null }) => {
      // Bind queued work to the initiating account and organization as well as live authority.
      if (data.include_secrets || !mayDispatchArchive(actor, false)) {
        throw new Error(t('BackupsPage.permissions.archiveAuthorityRequired'));
      }
      const response = await api.post('/backups', data);
      return response.data;
    },
    onSuccess: (backup: Partial<Backup>) => {
      queryClient.invalidateQueries({ queryKey: ['backups'] });
      queryClient.invalidateQueries({ queryKey: ['backup-stats'] });
      setIsDialogOpen(false);
      // The server answers when the backup has ended. One that missed a section is "completed" with a message.
      if (backup?.status === 'failed' || backup?.error_message) {
        toast({
          title: t(backup.status === 'failed' ? 'BackupsPage.toasts.backupFailed.title' : 'BackupsPage.toasts.backupIncomplete.title'),
          description: backup.error_message || t('BackupsPage.toasts.createBackupFailed'),
          variant: 'destructive',
        });
      } else if (backup?.status === 'completed') {
        toast({ title: t('BackupsPage.toasts.backupComplete.title'), description: backup.name });
      } else {
        toast({ title: t('BackupsPage.toasts.backupStarted.title'), description: t('BackupsPage.toasts.backupStarted.message') });
      }
    },
    onError: (error: any) => {
      // A request that was cut off leaves a backup that is still being made.
      queryClient.invalidateQueries({ queryKey: ['backups'] });
      toast({
        title: t('BackupsPage.toasts.error'),
        description: getApiErrorMessage(error, t('BackupsPage.toasts.createBackupFailed')),
        variant: 'destructive',
      });
    },
  });

  // Forgetting is offered only where it can work: the backend itself said the destination could not remove the file
  // (its error envelope carries a request id; a proxy's bare 503 says nothing), and the backup is not held for
  // remote-write recovery, which the forget refuses with the same 409.
  const canForgetAfter = (error: any, id: string): boolean => {
    const status = error?.response?.status;
    const held = (backupsData?.items ?? []).some(
      (b: { id: string; remote_write_recovery_required?: boolean }) => b.id === id && b.remote_write_recovery_required,
    );
    return (status === 409 || status === 503) && parseApiError(error).requestId !== null && !held;
  };

  // Delete backup mutation
  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      await api.delete(`/backups/${id}`);
    },
    onSuccess: (_data: void, id: string) => {
      queryClient.invalidateQueries({ queryKey: ['backups'] });
      queryClient.invalidateQueries({ queryKey: ['backup-stats'] });
      closeDeleteOf(id);
      toast({
        title: t('BackupsPage.toasts.backupDeleted.title'),
        description: t('BackupsPage.toasts.backupDeleted.message'),
      });
    },
    onError: (error: any, id: string) => {
      if (canForgetAfter(error, id)) {
        setRefusal({ id, message: getApiErrorMessage(error, t('BackupsPage.toasts.deleteBackupFailed')) });
        return;
      }
      toast({
        title: t('BackupsPage.toasts.error'),
        description: getApiErrorMessage(error, t('BackupsPage.toasts.deleteBackupFailed')),
        variant: 'destructive',
      });
    },
  });

  // Bulk delete: one result for the whole selection, and the backups that stayed are named with the reason.
  const [bulkRefused, setBulkRefused] = useState<{ total: number; refused: RefusedDelete[] } | null>(null);
  const bulkDeleteMutation = useMutation({
    mutationFn: async (targets: { id: string; name: string }[]) => {
      const results = await Promise.allSettled(targets.map((b) => api.delete(`/backups/${b.id}`)));
      return targets.flatMap((b, i): RefusedDelete[] => {
        const result = results[i];
        if (result.status === 'fulfilled') return [];
        return [{
          ...b,
          message: getApiErrorMessage(result.reason, t('BackupsPage.toasts.deleteBackupFailed')),
          canForget: canForgetAfter(result.reason, b.id),
        }];
      });
    },
    onSuccess: (refused, targets) => {
      queryClient.invalidateQueries({ queryKey: ['backups'] });
      queryClient.invalidateQueries({ queryKey: ['backup-stats'] });
      const deleted = targets.length - refused.length;
      if (refused.length > 0) setBulkRefused({ total: targets.length, refused });
      if (deleted > 0) toast({ title: t('BackupsPage.bulk.deleted', { count: deleted }) });
    },
  });

  // Forget a backup's record, leaving its file where it is: for a record the delete cannot remove.
  const forgetMutation = useMutation({
    mutationFn: async (id: string) => {
      await api.post(`/backups/${id}/forget`);
    },
    onSuccess: (_data: void, id: string) => {
      queryClient.invalidateQueries({ queryKey: ['backups'] });
      queryClient.invalidateQueries({ queryKey: ['backup-stats'] });
      closeDeleteOf(id);
      setBulkRefused((cur) => cur && { ...cur, refused: cur.refused.filter((r) => r.id !== id) });
      toast({
        title: t('BackupsPage.toasts.backupForgotten.title'),
        description: t('BackupsPage.toasts.backupForgotten.message'),
      });
    },
    onError: (error: any) => {
      toast({
        title: t('BackupsPage.toasts.error'),
        description: getApiErrorMessage(error, t('BackupsPage.toasts.forgetBackupFailed')),
        variant: 'destructive',
      });
    },
  });

  // Toggle schedule mutation
  const toggleScheduleMutation = useMutation({
    mutationFn: async ({ id, is_enabled }: { id: string; is_enabled: boolean }) => {
      const response = await api.post(`/backups/schedules/${id}/toggle`, { is_enabled });
      return response.data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['backup-schedules'] });
      toast({
        title: t('BackupsPage.toasts.scheduleUpdated.title'),
        description: t('BackupsPage.toasts.scheduleToggled.message'),
      });
    },
    onError: (error: any) => {
      toast({
        title: t('BackupsPage.toasts.error'),
        description: getApiErrorMessage(error, t('BackupsPage.toasts.toggleScheduleFailed')),
        variant: 'destructive',
      });
    },
  });

  // Restore mutation. The endpoint returns the final job, including failures.
  const restoreMutation = useMutation({
    mutationFn: async (
      data: { backup_id: string; contributors?: string[] } & RestoreOptions,
    ) => {
      // With the rules switched off, look first: a server that restores them anyway is stopped before it writes.
      if (!data.dry_run && !data.restore_automation) {
        const preview = await api.post<RestoreJob>('/backups/restore', { ...data, dry_run: true });
        if (restoresRules(preview.data)) return preview.data;
      }
      const response = await api.post<RestoreJob>('/backups/restore', data);
      return response.data;
    },
    onMutate: () => setRestoreResult(null),
    onSuccess: (data, sent) => {
      const outcome = restoreOutcome(data);
      setRestoreResult(data);
      setRestoreConfirmText('');
      setRestoreOptions((options) => ({ ...options, passphrase: '' }));
      queryClient.invalidateQueries({ queryKey: ['backups'] });
      queryClient.invalidateQueries({ queryKey: ['backup-stats'] });
      if (data.dry_run && !sent.dry_run) {
        toast({
          title: t('BackupsPage.toasts.rulesNotLeftOut.title'),
          description: t('BackupsPage.toasts.rulesNotLeftOut.message'),
          variant: 'destructive',
        });
        return;
      }
      toast({
        title: t(`BackupsPage.toasts.${outcome.messageKey}.title`),
        description: t(`BackupsPage.toasts.${outcome.messageKey}.message`),
        ...(!outcome.confirmed ? { variant: 'destructive' as const } : {}),
      });
    },
    onError: (error: any) => {
      setRestoreConfirmText('');
      setRestoreOptions((options) => ({ ...options, passphrase: '' }));
      toast({
        title: t('BackupsPage.toasts.error'),
        description: getApiErrorMessage(error, t('BackupsPage.toasts.restoreFailed')),
        variant: 'destructive',
      });
    },
  });

  // Manifest preview for the selective-restore dialog. Fetched when the
  // restore dialog opens; lets the operator pick which modules
  // (contributors) to restore + greys out incompatible ones.
  const {
    data: restoreManifest,
    isLoading: manifestLoading,
    isError: manifestError,
    error: manifestFailure,
  } = useQuery<BackupManifestPreview>({
    queryKey: ['backup-manifest', restoreDialogBackup?.id],
    queryFn: async () => {
      const res = await backupApi.previewManifest(restoreDialogBackup!.id);
      return res.data;
    },
    enabled: !!restoreDialogBackup,
    staleTime: 60_000,
  });

  // Build the contributor list the dialog drives off, only restorable
  // ones can be toggled. ``selectedContributors === null`` means "all
  // restorable" (the default). Helper to decide if a given id is checked.
  const isContributorChecked = (id: string): boolean =>
    selectedContributors === null || selectedContributors.has(id);

  const toggleContributor = (id: string, restorableIds: string[]): void => {
    // Any selection change invalidates a previously-run preview.
    setRestoreResult(null);
    setSelectedContributors((prev) => {
      // Start from the explicit set, or the full restorable set if we
      // were in "all" mode.
      const next = new Set(prev ?? restorableIds);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      // If the operator re-checked everything, collapse back to null
      // ("all") so the restore request omits the contributors filter.
      if (restorableIds.every((r) => next.has(r)) && next.size === restorableIds.length) {
        return null;
      }
      return next;
    });
  };

  // The contributor ids to send with the restore request: undefined when
  // "all" is selected (omit the filter), else the explicit array.
  const restoreContributorSelection = (): string[] | undefined => {
    if (selectedContributors === null) return undefined;
    return Array.from(selectedContributors);
  };

  // Patch a restore option and drop any previewed dry-run result, which
  // would no longer reflect the new options.
  const updateRestoreOption = (patch: Partial<RestoreOptions>): void => {
    setRestoreOptions((prev) => ({ ...prev, ...patch }));
    setRestoreResult(null);
  };

  // Reset the contributor selection to "all" whenever the restore dialog
  // opens for a different backup (or closes). Keying on the backup id
  // avoids carrying a stale selection across restores without touching
  // every open/close call site.
  useEffect(() => {
    setSelectedContributors(null);
    setRestoreResult(null);
  }, [restoreDialogBackup?.id]);

  // Create schedule mutation
  const createScheduleMutation = useMutation({
    mutationFn: async (data: Partial<ScheduleFormData>) => {
      const response = await api.post('/backups/schedules', data);
      return response.data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['backup-schedules'] });
      setIsScheduleDialogOpen(false);
      setScheduleFormData(newScheduleFormData());
      toast({
        title: t('BackupsPage.toasts.scheduleCreated.title'),
        description: t('BackupsPage.toasts.scheduleCreated.message'),
      });
    },
    onError: (error: any) => {
      toast({
        title: t('BackupsPage.toasts.error'),
        description: getApiErrorMessage(error, t('BackupsPage.toasts.createScheduleFailed')),
        variant: 'destructive',
      });
    },
  });

  // Update schedule mutation
  const updateScheduleMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: Partial<ScheduleFormData> }) => {
      const response = await api.put(`/backups/schedules/${id}`, data);
      return response.data;
    },
    onSuccess: (stored: Partial<BackupSchedule>, { data }) => {
      queryClient.invalidateQueries({ queryKey: ['backup-schedules'] });
      setIsScheduleDialogOpen(false);
      setEditingSchedule(null);
      setScheduleFormData(newScheduleFormData());
      // The server can leave a cleared site or location as it was (E333): its answer says what is stored.
      const kept = [
        !data.site_id && stored?.site_id ? siteName(stored.site_id) : null,
        !data.storage_location_id && stored?.storage_location_id ? locationName(stored.storage_location_id) : null,
      ].filter(Boolean);
      if (kept.length > 0) {
        toast({
          title: t('BackupsPage.toasts.scheduleKept.title'),
          description: t('BackupsPage.toasts.scheduleKept.message', { kept: kept.join(', ') }),
          variant: 'destructive',
        });
        return;
      }
      toast({
        title: t('BackupsPage.toasts.scheduleUpdated.title'),
        description: t('BackupsPage.toasts.scheduleUpdated.message'),
      });
    },
    onError: (error: any) => {
      toast({
        title: t('BackupsPage.toasts.error'),
        description: getApiErrorMessage(error, t('BackupsPage.toasts.updateScheduleFailed')),
        variant: 'destructive',
      });
    },
  });

  // Delete schedule mutation
  const deleteScheduleMutation = useMutation({
    mutationFn: async (id: string) => {
      await api.delete(`/backups/schedules/${id}`);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['backup-schedules'] });
      setDeleteScheduleId(null);
      toast({
        title: t('BackupsPage.toasts.scheduleDeleted.title'),
        description: t('BackupsPage.toasts.scheduleDeleted.message'),
      });
    },
    onError: (error: any) => {
      toast({
        title: t('BackupsPage.toasts.error'),
        description: getApiErrorMessage(error, t('BackupsPage.toasts.deleteScheduleFailed')),
        variant: 'destructive',
      });
    },
  });

  // Download backup mutation
  const downloadBackupMutation = useMutation({
    mutationFn: async ({ backup, actor }: { backup: Backup; actor: ArchiveActor | null }) => {
      if (backup.include_secrets || !mayDispatchArchive(actor, false)) {
        throw new Error(t('BackupsPage.permissions.archiveAuthorityRequired'));
      }
      const response = await api.get(`/backups/${backup.id}/download`, {
        responseType: 'blob',
      });
      // A response can arrive after an account switch even if dispatch was authorized.
      if (!mayDispatchArchive(actor, backup.include_secrets)) {
        throw new Error(t('BackupsPage.permissions.archiveAuthorityRequired'));
      }
      // Get filename from Content-Disposition header or use .fsdn extension
      const contentDisposition = response.headers?.['content-disposition'];
      let filename = `${backup.name}.fsdn`;
      if (contentDisposition) {
        const match = contentDisposition.match(/filename="?(.+?)"?$/);
        if (match) filename = match[1];
      }
      // Create download link
      const url = window.URL.createObjectURL(new Blob([response.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', filename);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    },
    onError: (error: any) => {
      toast({
        title: t('BackupsPage.toasts.downloadFailed.title'),
        description: getApiErrorMessage(error, t('BackupsPage.toasts.downloadBackupFailed')),
        variant: 'destructive',
      });
    },
  });

  const requestDownload = (backup: Backup) => {
    if (!backup.include_secrets) {
      downloadBackupMutation.mutate({ backup, actor: captureArchiveActor() }); return;
    }
    try {
      if (!mayAccessArchive(useAuthStore.getState().user, true)) throw new Error();
      if (backup.artifact_integrity === 'recorded') {
        openVault({ kind: 'download_recorded', backup_id: backup.id }, 'recorded');
      } else if (backup.artifact_integrity === 'legacy_unverified' || backup.artifact_integrity === undefined) {
        // No request is issued until the dialog's explicit legacy acknowledgment.
        openVault({ kind: 'observe_legacy', backup_id: backup.id, legacy_acknowledged: true }, 'legacy');
      } else throw new Error();
      setViewHistoryBackup(null);
    } catch {
      toast({ title: t('BackupsPage.toasts.downloadFailed.title'),
        description: isDemoMode ? t('common:DemoBanner.notHere') : t('vaultConfirmation.cannotStart', 'Vault confirmation cannot start. Check the current account and archive integrity, and close any earlier confirmation.'), variant: 'destructive' });
    }
  };

  const resetScheduleForm = () => {
    // A new schedule starts on the site picked in the header (All Sites leaves it to the user).
    setScheduleFormData({
      ...newScheduleFormData(), site_id: selectedSiteId ?? '', storage_type: defaultStorageChoice(storageLocations),
    });
    setEditingSchedule(null);
  };

  const handleScheduleSubmit = () => {
    const submitData = {
      name: scheduleFormData.name.trim(),
      description: scheduleFormData.description || null,
      cron_expression: scheduleFormData.cron_expression,
      timezone: scheduleFormData.timezone,
      // The type never changed what a backup holds, so it is no longer asked.
      backup_type: 'full',
      site_id: scheduleFormData.site_id || null,
      device_ids: scheduleFormData.device_ids,
      include_devices: scheduleFormData.include_devices,
      include_vlans: scheduleFormData.include_vlans,
      include_ssids: scheduleFormData.include_ssids,
      include_users: scheduleFormData.include_users,
      include_automation: scheduleFormData.include_automation,
      ...resolveStorageChoice(scheduleFormData.storage_type, storageLocations, editingSchedule?.storage_type),
      is_encrypted: scheduleFormData.is_encrypted,
      retention_days: scheduleFormData.retention_days,
      max_backups: scheduleFormData.max_backups,
    };

    if (editingSchedule) {
      updateScheduleMutation.mutate({ id: editingSchedule.id, data: submitData as any });
    } else {
      createScheduleMutation.mutate(submitData as any);
    }
  };

  const handleEditSchedule = (schedule: BackupSchedule) => {
    setEditingSchedule(schedule);
    // If schedule has a storage_location_id, use it; otherwise use the storage_type
    const storageValue = schedule.storage_location_id 
      ? `location:${schedule.storage_location_id}` 
      : schedule.storage_type;
    setScheduleFormData({
      name: schedule.name,
      description: schedule.description || '',
      cron_expression: schedule.cron_expression ?? '',
      timezone: schedule.timezone,
      backup_type: schedule.backup_type,
      site_id: schedule.site_id || '',
      device_ids: schedule.device_ids || [],
      include_devices: schedule.include_devices,
      include_vlans: schedule.include_vlans,
      include_ssids: schedule.include_ssids,
      include_users: schedule.include_users,
      include_automation: schedule.include_automation,
      storage_type: storageValue,
      storage_location_id: schedule.storage_location_id || '',
      is_encrypted: schedule.is_encrypted,
      retention_days: schedule.retention_days,
      max_backups: schedule.max_backups,
      retention_type: 'count',
      max_size_mb: 1024,
    });
    setIsScheduleDialogOpen(true);
  };

  // Handle instant export (pfSense/OPNsense style)
  const handleInstantExport = async () => {
    setIsExporting(true);
    try {
      const response = await api.get('/backups/export', {
        params: {
          include_devices: true,
          include_vlans: true,
          include_ssids: true,
          include_users: false,
          include_automation: true,
          include_settings: true,
          compress: false,
        },
        responseType: 'blob',
      });
      
      // Get filename from response headers or generate one
      const contentDisposition = response.headers['content-disposition'];
      let filename = 'freesdn_config.json';
      if (contentDisposition) {
        const matches = /filename="?([^"]+)"?/.exec(contentDisposition);
        if (matches && matches[1]) {
          filename = matches[1];
        }
      }
      
      // Create download link
      const url = window.URL.createObjectURL(new Blob([response.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', filename);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
      
      toast({
        title: t('BackupsPage.toasts.exportComplete.title'),
        description: t('BackupsPage.toasts.exportComplete.message'),
      });
    } catch (error: unknown) {
      console.error('Export failed:', error);
      toast({
        title: t('BackupsPage.toasts.exportFailed.title'),
        description: getApiErrorMessage(error, t('BackupsPage.toasts.exportConfigFailed')),
        variant: 'destructive',
      });
    } finally {
      setIsExporting(false);
    }
  };

  /** The file as the server reads it, or why it cannot. Notepad saves an export as UTF-16 or with a mark in front. */
  const importable = async (file: File): Promise<File | string> => {
    // A full backup goes on to the server, which says where that is restored.
    const json = file.name.toLowerCase().endsWith('.json');
    const problem = fileProblem(file, { max: json ? CONFIG_UNPACKED_MAX : UPLOAD_MAX, ends: ['.fsdn', '.json', '.gz', '.fsdnvault'], takes: t('common:intake.file.config') });
    if (problem) return problem;
    if (!json) return file;
    // Export has no limit, and the web server stops at 50 MB: a large one goes out packed, as the server reads it too.
    // The server says what is wrong with it then.
    const large = file.size > UPLOAD_MAX ? await packedText(file) : null;
    if (large) return fileProblem(large) ?? large;
    const text = await textOf(file);
    if (text === null) return t('common:intake.file.encoding', { name: file.name });
    try {
      JSON.parse(text);
    } catch {
      return jsonProblem(text) ?? file;
    }
    const utf8 = new File([text], file.name, { type: file.type });
    if (utf8.size <= UPLOAD_MAX) return utf8;
    const small = await packed(utf8);
    return fileProblem(small) ?? small;
  };

  // Handle import file selection
  const handleImportClick = () => {
    const input = document.createElement('input');
    input.type = 'file';
    // The export too: a server that cannot read it says so.
    input.accept = '.fsdn,.json,.gz';
    input.onchange = async (e) => {
      const chosen = (e.target as HTMLInputElement).files?.[0];
      if (chosen) {
        setIsImporting(true);
        try {
          const file = await importable(chosen);
          if (typeof file === 'string') {
            toast({ title: t('BackupsPage.toasts.importFailed.title'), description: file, variant: 'destructive' });
            return;
          }
          setImportFile(file);
          // Do a dry run first to preview
          const formData = new FormData();
          formData.append('file', file);
          const response = await api.post('/backups/import', formData, {
            params: { dry_run: true },
            headers: { 'Content-Type': 'multipart/form-data' },
          });
          setImportPreview(response.data);
          setShowImportDialog(true);
        } catch (error: unknown) {
          console.error('Import preview failed:', error);
          toast({
            title: t('BackupsPage.toasts.importFailed.title'),
            description: getApiErrorMessage(error, t('BackupsPage.toasts.readImportFailed')),
            variant: 'destructive',
          });
          setImportFile(null);
        } finally {
          setIsImporting(false);
        }
      }
    };
    input.click();
  };

  const importing = useRef<AbortController | null>(null);
  /** The server goes on with an import that has begun. With one that does not answer the window could not be closed. */
  const closeImport = () => {
    importing.current?.abort();
    setShowImportDialog(false);
    setImportFile(null);
    setImportPreview(null);
  };

  // Execute actual import
  const handleConfirmImport = async () => {
    if (!importFile) return;

    const { signal } = (importing.current = new AbortController());
    setIsImporting(true);
    try {
      const formData = new FormData();
      formData.append('file', importFile);
      const response = await api.post('/backups/import', formData, {
        params: { dry_run: false },
        headers: { 'Content-Type': 'multipart/form-data' },
        signal,
      });
      
      const totals = importTotals(response.data.imported);
      const newUsers = response.data.imported?.users?.created || 0;
      // The server names what it left out, and says there what the new accounts need.
      const named = totals.leftOut + totals.without > 0 ? response.data.message : undefined;
      toast({
        title: t('BackupsPage.toasts.importComplete.title'),
        description: [
          t('BackupsPage.toasts.importResult.added', { count: totals.added }),
          t('BackupsPage.toasts.importResult.kept', { count: totals.kept }),
          ...(totals.leftOut > 0 ? [t('BackupsPage.importDialog.leftOut', { count: totals.leftOut })] : []),
          // Imported accounts cannot sign in until someone sets them up; the server says so only in English.
          ...(named ? [named] : []),
          ...(newUsers > 0 && !named ? [t('BackupsPage.toasts.importResult.newUsers', { count: newUsers })] : []),
        ].join(' '),
        ...(named ? { duration: 20_000 } : {}),
      });

      importing.current = null;
      closeImport();

      // Refresh all data
      queryClient.invalidateQueries();
    } catch (error: unknown) {
      if (signal.aborted) {
        toast({ title: t('common:intake.stopped'), description: t('BackupsPage.toasts.importLost') });
        queryClient.invalidateQueries();
        return;
      }
      console.error('Import failed:', error);
      toast({
        title: t('BackupsPage.toasts.importFailed.title'),
        description: (await uploadFailure(error, importFile, t('BackupsPage.toasts.importLost'), t('BackupsPage.toasts.importConfigFailed'))).text,
        variant: 'destructive',
      });
    } finally {
      importing.current = null;
      setIsImporting(false);
    }
  };

  // would_import[key] is a per-entity summary object { created, updated, skipped, ... }: what would be added, and
  // what is already here and stays as it is.
  const importPreviewCount = (key: string): string => {
    const { added, kept } = importTotals(importPreview?.would_import, key);
    return t('BackupsPage.importDialog.newAndKept', { added, kept });
  };
  const previewTotals = importTotals(importPreview?.would_import);

  const backups = useMemo(() => backupsData?.items ?? [], [backupsData?.items]);
  const history: Backup[] = historyData?.items ?? [];
  const schedules = schedulesData || [];
  // The one completed backup that is selected, when nothing else is: what Restore in the bulk bar works on.
  const restorableSelection: Backup | undefined = selectedBackupIds.size === 1
    ? backups.find((b: Backup) => selectedBackupIds.has(b.id) && b.status === 'completed')
    : undefined;
  const sites: { id: string; name: string }[] = sitesData?.items || [];
  const siteName = (id: string) => sites.find((site) => site.id === id)?.name ?? t('BackupsPage.schedules.oneSite');
  const locationName = (id: string) =>
    storageLocations?.find((loc: StorageChoice) => loc.id === id)?.name ?? t('BackupsPage.storageOptions.unknownLocation');
  const stats = statsData || {};

  // Computed values for UI
  const completedBackups = useMemo(() =>
    (recentData?.items ?? []).filter((b: Backup) => b.status === 'completed'),
    [recentData?.items]
  );
  
  // Storage Used reflects the backend aggregate across ALL backups, not just
  // the current page. Fall back to the page sum if the aggregate is absent.
  const totalStorageUsed = useMemo(() =>
    stats.total_size_bytes ??
      backups.reduce((sum: number, b: Backup) => sum + (b.file_size || 0), 0),
    [stats.total_size_bytes, backups]
  );

  const hasQueryError = backupsError || schedulesError || statsError || sitesError || storageError || storageTypesError;

  return (
    <div className="space-y-6">
        {/* Header */}
        <PageHeader
          title={t('BackupsPage.header.title')}
          titleBadge={<CapabilityMaturityBadge capabilityId="backup_restore" />}
          description={t('BackupsPage.header.description')}
          icon={Archive}
          onRefresh={() => {
            refetchBackups();
            refetchHistory();
            refetchSchedules();
          }}
          refreshing={backupsLoading}
          primaryAction={{
            label: t('BackupsPage.actions.newBackup'),
            icon: Plus,
            disabled: !canManageArchives,
            onClick: () => {
              setIsDialogOpen(true);
            }
          }}
        />

        {!canManageVaults && (
          <p role="note" className="text-sm text-muted-foreground">
            {t('BackupsPage.permissions.archiveAuthorityRequired')}
          </p>
        )}

        {/* Scope banner, readiness distinguish this
            portable-config feature from full-system disaster recovery. */}
        <Alert>
          <Info className="h-4 w-4" />
          <AlertTitle>{t('BackupsPage.scopeBanner.title')}</AlertTitle>
          <AlertDescription>
            {t('BackupsPage.scopeBanner.part1Before')} <code>.fsdn</code>{' '}
            {t('BackupsPage.scopeBanner.part1After')} <code>pg-backup</code>{' '}
            {t('BackupsPage.scopeBanner.part2')}{' '}
            <a
              href="https://docs.freesdn.org/deploy/backups-and-restore/"
              target="_blank"
              rel="noopener noreferrer"
              className="font-medium underline underline-offset-2"
            >
              {t('BackupsPage.scopeBanner.guideLink')}
              <ExternalLink className="ml-0.5 inline h-3 w-3 align-baseline" aria-hidden="true" />
              <NewTabHint />
            </a>.
          </AlertDescription>
        </Alert>

        {/* The instance's own disaster-recovery dumps: OFF on a fresh install
            until a GPG key is installed (admins only). */}
        <DatabaseBackupStatusCard />

        {hasQueryError && (
          <Card role="alert" className="border-destructive">
            <CardContent noOffset className="p-4 flex items-center gap-3">
              <AlertTriangle className="h-5 w-5 text-destructive" />
              <span className="text-sm">{t('BackupsPage.errors.partialLoad')}</span>
            </CardContent>
          </Card>
        )}

        {/* Network device configuration history (read-only exports). */}
        <DeviceConfigBackupsSection />

        {/* Quick Actions Bar */}
        <Card>
          <CardContent noOffset className="flex flex-wrap items-center justify-between gap-3 p-4">
            <div className="flex min-w-0 flex-1 basis-56 items-center gap-2">
              <FileJson className="h-5 w-5 shrink-0 text-primary" />
              <div>
                <h3 className="text-sm font-medium text-foreground">{t('BackupsPage.quickActions.title')}</h3>
                <p className="text-xs text-muted-foreground">{t('BackupsPage.quickActions.subtitle')}</p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={handleInstantExport}
                disabled={isExporting || !canManageArchives}
                className="gap-2"
              >
                {isExporting ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Download className="h-4 w-4" />
                )}
                {isExporting ? t('BackupsPage.quickActions.exporting') : t('BackupsPage.quickActions.exportConfig')}
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={handleImportClick}
                disabled={isImporting || !canRestore}
                className="gap-2"
              >
                {isImporting ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Upload className="h-4 w-4" />
                )}
                {isImporting ? t('BackupsPage.quickActions.reading') : t('BackupsPage.quickActions.importConfig')}
              </Button>
              <div className="hidden h-6 w-px bg-border lg:block" />
              <Button asChild variant="outline" size="sm" className="gap-2"><Link to="/backups/storage-locations">
                  <FolderSync className="h-4 w-4" />
                  {t('BackupsPage.actions.storageLocations')}
                </Link></Button>
            </div>
          </CardContent>
        </Card>

        {/* Stats Cards */}
        <StatsGrid
          columns={4}
          isLoading={statsLoading}
          // A failed read with nothing cached has no count to give (error-state sweep, 2026-12-19).
          stats={[
            { title: t('BackupsPage.stats.totalBackups'), value: stats.total_backups || 0, icon: Archive, variant: 'primary', unavailable: statsError && !statsData },
            { title: t('BackupsPage.stats.completed'), value: stats.completed_backups || 0, icon: CheckCircle, variant: 'success', unavailable: statsError && !statsData },
            { title: t('BackupsPage.stats.failed'), value: stats.failed_backups || 0, icon: XCircle, variant: 'destructive', unavailable: statsError && !statsData },
            {
              unavailable: statsError && !statsData && backupsError && !backupsData,
              title: t('BackupsPage.stats.storageUsed'),
              value: formatBytes(totalStorageUsed),
              icon: HardDrive,
              variant: 'primary',
              description: schedulesData && t('BackupsPage.stats.activeSchedules', {
                count: schedules.filter((s: BackupSchedule) => s.is_enabled).length,
              }),
            },
          ]}
        />

        {/* Storage Locations CTA */}
        {(storageError || storageLoading) && !storageLocations ? null : (!storageLocations || storageLocations.length === 0) ? (
          <div className="relative overflow-hidden rounded-lg border border-dashed border-primary/40 bg-primary/5 p-6">
            <div className="flex items-center gap-4">
              <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-full bg-primary/10">
                <FolderSync className="h-6 w-6 text-primary" />
              </div>
              <div className="flex-1">
                <h3 className="text-sm font-semibold text-foreground">{t('BackupsPage.storageCta.noneTitle')}</h3>
                <p className="mt-1 text-sm text-muted-foreground">
                  {t('BackupsPage.storageCta.noneDescription')}
                </p>
              </div>
              <Button asChild className="gap-2 shrink-0"><Link to="/backups/storage-locations">
                  <Settings2 className="h-4 w-4" />
                  {t('BackupsPage.storageCta.configure')}
                </Link></Button>
            </div>
          </div>
        ) : (
          <Card>
            <CardContent noOffset className="flex flex-wrap items-center justify-between gap-3 p-4">
              <div className="flex min-w-0 flex-1 basis-40 items-center gap-3">
                <FolderSync className="h-5 w-5 shrink-0 text-primary" />
                <div>
                  <span className="text-sm font-medium text-foreground">
                    {storageLocations.length === 1
                      ? t('BackupsPage.storageCta.countOne', { count: storageLocations.length })
                      : t('BackupsPage.storageCta.countMany', { count: storageLocations.length })}
                  </span>
                  <p className="text-xs text-muted-foreground">{t('BackupsPage.storageCta.configuredForBackups')}</p>
                </div>
              </div>
              <Button asChild variant="outline" size="sm" className="gap-2"><Link to="/backups/storage-locations">
                  <Settings2 className="h-4 w-4" />
                  {t('BackupsPage.storageCta.manage')}
                </Link></Button>
            </CardContent>
          </Card>
        )}

        {/* Storage Overview Panel - only show when there are backups */}
        {completedBackups.length > 0 && (
          <Card>
            <CardContent noOffset className="p-4">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-2">
                  <Database className="h-5 w-5 shrink-0 text-primary" />
                  <h3 className="font-medium text-foreground">{t('BackupsPage.timeline.title')}</h3>
                </div>
                <Badge variant="outline" className="text-xs">
                  {t('BackupsPage.timeline.lastN', { count: Math.min(completedBackups.length, 10) })}
                </Badge>
              </div>
              <div className="relative">
                {/* Timeline visualization */}
                <div className="flex items-end gap-1 h-20 mb-2">
                  {completedBackups.slice(0, 10).reverse().map((backup: Backup, _idx: number) => {
                    const maxSize = Math.max(...completedBackups.slice(0, 10).map((b: Backup) => b.file_size || 1));
                    const height = Math.max(10, ((backup.file_size || 0) / maxSize) * 100);
                    return (
                      <div
                        key={backup.id}
                        // h-full + inner items-end so the percentage-height
                        // bar resolves against the 80px (h-20) container.
                        // Without h-full the wrapper is auto-height and a
                        // ``height: X%`` child collapses to 0px → invisible
                        // bars (the empty-timeline bug).
                        className={cn('flex-1 h-full flex items-end group relative cursor-pointer', PRESSABLE_FOCUS)}
                        onClick={() => setViewHistoryBackup(backup)} {...pressable(() => setViewHistoryBackup(backup))}
                        // The tooltip is hidden from the accessibility tree until hover: the bar names itself.
                        aria-label={t('BackupsPage.timeline.barLabel', {
                          name: backup.name,
                          size: formatBytes(backup.file_size),
                          when: formatRelativeTime(t, backup.created_at),
                        })}
                      >
                        <div
                          className={cn(
                            "w-full rounded-t transition-all group-hover:bg-primary",
                            backup.schedule_id ? "bg-primary/60" : "bg-primary/40"
                          )}
                          style={{ height: `${height}%` }}
                        />
                        {/* Tooltip */}
                        <div aria-hidden="true" className="absolute bottom-full left-1/2 -translate-x-1/2 mb-2 hidden group-hover:block group-focus-visible:block z-10">
                          <div className="bg-popover border border-border rounded-lg p-2 shadow-lg text-xs whitespace-nowrap">
                            <p className="font-medium">{backup.name}</p>
                            <p className="text-muted-foreground">{formatBytes(backup.file_size)}</p>
                            <p className="text-muted-foreground">{formatRelativeTime(t, backup.created_at)}</p>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
                <div className="flex justify-between text-xs text-muted-foreground">
                  <span>{t('BackupsPage.timeline.oldest')}</span>
                  <span>{t('BackupsPage.timeline.mostRecent')}</span>
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {/* Tabs */}
        <PageTabs
          basePath="/backups"
          tabs={[
            {
              value: 'backups',
              label: t('BackupsPage.tabs.backups'),
              count: (backupsData?.total ?? backups.length) || undefined,
              content: (
                <div className="space-y-4">
            {/* Filters */}
            <div className="flex items-center gap-4 max-sm:flex-col max-sm:items-stretch max-sm:gap-2">
              <SearchBar
                className="flex-1 max-w-md"
                value={searchQuery}
                onChange={setSearchQuery}
                placeholder={t('BackupsPage.filters.searchPlaceholder')}
                resultCount={backupsData?.total ?? backups.length}
                resultsPending={backupsLoading}
              />
              <Select value={statusFilter} onValueChange={setStatusFilter}>
                <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-auto min-w-[180px] max-w-[280px] max-sm:w-full max-sm:max-w-none">
                  <Filter className="h-4 w-4 mr-2" />
                  <SelectValue placeholder={t('BackupsPage.filters.statusPlaceholder')} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t('BackupsPage.filters.allStatus')}</SelectItem>
                  <SelectItem value="pending">{t('BackupsPage.status.pending')}</SelectItem>
                  <SelectItem value="in_progress">{t('BackupsPage.status.inProgress')}</SelectItem>
                  <SelectItem value="completed">{t('BackupsPage.status.completed')}</SelectItem>
                  <SelectItem value="failed">{t('BackupsPage.status.failed')}</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {/* Backups Table */}
            {backupsLoading ? (
              <div className="space-y-2">
                {[...Array(5)].map((_, i) => (
                  <div
                    key={i}
                    className="h-16 bg-card border border-border rounded-lg animate-pulse"
                  />
                ))}
              </div>
            ) : backups.length === 0 && backupsError ? (
              <ErrorState error={backupsFailure} onRetry={() => void refetchBackups()} variant="card" />
            ) : backups.length === 0 && searchQuery.trim() ? (
              <SearchEmptyState query={searchQuery} onClear={() => setSearchQuery('')} variant="card" />
            ) : backups.length === 0 && statusFilter !== 'all' ? (
              // The status filter hides them; it is remembered between visits.
              <NoResultsState onClear={() => setStatusFilter('all')} />
            ) : backups.length === 0 ? (
              <EmptyState
                icon={Archive}
                title={t('BackupsPage.empty.noBackups.title')}
                description={t('BackupsPage.empty.noBackups.description')}
                action={canManageArchives ? { label: t('BackupsPage.actions.newBackup'), onClick: () => setIsDialogOpen(true), icon: Plus } : undefined}
                variant="card"
              />
            ) : (
              <div className="space-y-2">
                {backups.map((backup: Backup) => (
                  <div
                    key={backup.id}
                    className="bg-card border border-border rounded-lg p-4 hover:border-primary/50 transition-colors"
                  >
                    <div className="flex items-center justify-between gap-3">
                      <div className="flex min-w-0 flex-1 items-center gap-3 sm:gap-4">
                        {/* The shared Checkbox, not a native input: the native box
                            rendered as a bright white square in the default dark theme. */}
                        <Checkbox
                          checked={selectedBackupIds.has(backup.id)}
                          onCheckedChange={() => {
                            setSelectedBackupIds((prev) => {
                              const next = new Set(prev);
                              if (next.has(backup.id)) next.delete(backup.id); else next.add(backup.id);
                              return next;
                            });
                          }}
                          aria-label={t('BackupsPage.actions.selectItem', { name: backup.name })}
                        />
                        <div className="hidden h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-primary/20 sm:flex">
                          {storageIcons[backup.storage_type] || <Archive className="h-5 w-5" />}
                        </div>
                        <div className="min-w-0">
                          <h3 className="font-medium text-foreground flex flex-wrap items-center gap-x-2 gap-y-1 break-words">
                            {backup.name}
                            {backup.backup_type === 'rollback_slot' && (
                              <Badge
                                variant="outline"
                                className="text-[10px] border-warning/40 text-warning"
                                title={t('BackupsPage.rollbackBadge.tooltip')}
                              >
                                {t('BackupsPage.rollbackBadge.label')}
                              </Badge>
                            )}
                          </h3>
                          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-muted-foreground">
                            <span>{formatDate(backup.created_at)}</span>
                            <span aria-hidden="true" className="hidden sm:inline">•</span>
                            <span>{formatBytes(backup.file_size)}</span>
                            {backup.is_encrypted && (
                              <>
                                <span aria-hidden="true" className="hidden sm:inline">•</span>
                                <Badge variant="outline" className="text-xs">{t('BackupsPage.common.encrypted')}</Badge>
                              </>
                            )}
                          </div>
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-2 sm:gap-4">
                        {backup.status === 'in_progress' && (
                          <div className="hidden w-32 sm:block">
                            <Progress value={backup.progress} className="h-2" aria-label={backup.name} />
                            <span className="text-xs text-muted-foreground">
                              {formatPercent(backup.progress)}
                            </span>
                          </div>
                        )}
                        <StatusBadge variant={BACKUP_STATUS_VARIANT[backup.status] || 'neutral'}>
                          {statusLabel(backup.status)}
                        </StatusBadge>
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-8 w-8"
                              aria-label={t('BackupsPage.actions.menuFor', { name: backup.name })}
                            >
                              <MoreVertical className="h-4 w-4" />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end">
                            {backup.status === 'completed' && (
                              <>
                                <DropdownMenuItem
                                  disabled={!mayAccessArchive(archiveUser, backup.include_secrets)}
                                  onClick={() => requestDownload(backup)}
                                >
                                  <Download className="h-4 w-4 mr-2" />
                                  {t('BackupsPage.actions.download')}
                                </DropdownMenuItem>
                                <DropdownMenuItem
                                  disabled={!canRestore}
                                  onClick={() => {
                                    setRestoreDialogBackup(backup);
                                    setRestoreOptions(defaultRestoreOptions);
                                    setRestoreConfirmText('');
                                  }}
                                >
                                  <RotateCcw className="h-4 w-4 mr-2" />
                                  {t('BackupsPage.actions.restore')}
                                </DropdownMenuItem>
                                <DropdownMenuItem
                                  onClick={() => setViewHistoryBackup(backup)}
                                >
                                  <Eye className="h-4 w-4 mr-2" />
                                  {t('BackupsPage.actions.viewDetails')}
                                </DropdownMenuItem>
                                <DropdownMenuSeparator />
                              </>
                            )}
                            <DropdownMenuItem
                              disabled={!canManageArchives}
                              className="text-destructive"
                              onClick={() => setDeleteConfirmId(backup.id)}
                            >
                              <Trash2 className="h-4 w-4 mr-2" />
                              {t('BackupsPage.actions.delete')}
                            </DropdownMenuItem>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      </div>
                    </div>

                    {backup.error_message && (
                      <div className={cn('mt-2 p-2 border rounded text-sm', noteBox(backup.status))}>
                        {backup.error_message}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
            <ListPager page={listPage} pages={backupsData?.pages} onPage={(page) => { setListPage(page); setSelectedBackupIds(new Set()); }} />
                </div>
              ),
            },
            {
              value: 'schedules',
              label: t('BackupsPage.tabs.schedules'),
              count: schedules.length || undefined,
              content: (
                <div className="space-y-4">
            {/* Schedule Header with Create Button */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-lg font-medium text-foreground">{t('BackupsPage.schedules.heading')}</h3>
                <p className="text-sm text-muted-foreground">{t('BackupsPage.schedules.subheading')}</p>
              </div>
              <Button
                className="gap-2"
                disabled={!canManageArchives}
                onClick={() => {
                  resetScheduleForm();
                  setIsScheduleDialogOpen(true);
                }}
              >
                <Plus className="h-4 w-4" />
                {t('BackupsPage.actions.createSchedule')}
              </Button>
            </div>

            {/* Schedules List */}
            {schedulesLoading ? (
              <div className="space-y-2">
                {[...Array(3)].map((_, i) => (
                  <div
                    key={i}
                    className="h-24 bg-card border border-border rounded-lg animate-pulse"
                  />
                ))}
              </div>
            ) : schedules.length === 0 && schedulesError ? (
              <ErrorState error={schedulesFailure} onRetry={() => void refetchSchedules()} variant="card" />
            ) : schedules.length === 0 ? (
              <EmptyState
                icon={Calendar}
                title={t('BackupsPage.empty.noSchedules.title')}
                description={t('BackupsPage.empty.noSchedules.description')}
                action={canManageArchives ? {
                  label: t('BackupsPage.actions.createSchedule'),
                  onClick: () => { resetScheduleForm(); setIsScheduleDialogOpen(true); },
                  icon: Plus,
                } : undefined}
                variant="card"
              />
            ) : (
              <div className="space-y-3">
                {schedules.map((schedule: BackupSchedule) => (
                  <div
                    key={schedule.id}
                    className={cn(
                      "bg-card border rounded-lg p-4 transition-all",
                      schedule.is_enabled 
                        ? "border-primary/30 hover:border-primary/50" 
                        : "border-dashed border-border bg-muted/30 hover:border-border/80"
                    )}
                  >
                    <div className="flex items-start justify-between max-sm:flex-col max-sm:gap-3">
                      <div className="flex items-start gap-4">
                        <div
                          className={cn(
                            'h-12 w-12 shrink-0 rounded-lg flex items-center justify-center',
                            schedule.is_enabled
                              ? 'bg-primary/20 text-primary'
                              : 'bg-muted text-muted-foreground'
                          )}
                        >
                          {schedule.is_enabled ? (
                            <Timer className="h-6 w-6" />
                          ) : (
                            <Pause className="h-6 w-6" />
                          )}
                        </div>
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <h3 className="font-medium text-foreground">{schedule.name}</h3>
                            <Badge variant={schedule.is_enabled ? 'default' : 'secondary'} className="text-xs">
                              {schedule.is_enabled ? t('BackupsPage.schedules.active') : t('BackupsPage.schedules.paused')}
                            </Badge>
                          </div>
                          {schedule.description && (
                            <p className="text-sm text-muted-foreground">{schedule.description}</p>
                          )}
                          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-muted-foreground mt-2">
                            {schedule.cron_expression && (
                              <div className="flex items-center gap-1">
                                <Clock className="h-3.5 w-3.5" />
                                <code className="whitespace-nowrap px-1.5 py-0.5 bg-muted rounded text-xs">
                                  {schedule.cron_expression}
                                </code>
                                <span className="text-xs">({cronText(t, schedule.cron_expression)}, {schedule.timezone})</span>
                              </div>
                            )}
                            <div className="flex items-center gap-1">
                              <MapPin className="h-3.5 w-3.5" />
                              <span>{schedule.site_id ? siteName(schedule.site_id) : t('BackupsPage.createDialog.allSites')}</span>
                            </div>
                            <div className="flex items-center gap-1">
                              <Database className="h-3.5 w-3.5" />
                              <span>{t('BackupsPage.schedules.keepBackups', { count: schedule.max_backups })}</span>
                            </div>
                            <div className="flex items-center gap-1">
                              <Calendar className="h-3.5 w-3.5" />
                              <span>{t('BackupsPage.schedules.retainDays', { count: schedule.retention_days })}</span>
                            </div>
                            {schedule.is_encrypted && (
                              <div className="flex items-center gap-1 text-success">
                                <Shield className="h-3.5 w-3.5" />
                                <span>{t('BackupsPage.common.encrypted')}</span>
                              </div>
                            )}
                          </div>
                        </div>
                      </div>

                      <div className="flex items-center gap-3 max-sm:w-full max-sm:justify-between">
                        <div className="text-right max-sm:text-left">
                          <div className="text-xs text-muted-foreground">{t('BackupsPage.schedules.lastRun')}</div>
                          <div className="text-sm font-medium text-foreground">
                            {formatRelativeTime(t, schedule.last_run_at)}
                          </div>
                          {/* A paused schedule keeps its last planned time on record, but does not run then. */}
                          {schedule.is_enabled && schedule.next_run_at && (
                            <>
                              <div className="text-xs text-muted-foreground mt-1">{t('BackupsPage.schedules.nextRun')}</div>
                              <div className="text-xs text-primary">
                                {formatDate(schedule.next_run_at)}
                              </div>
                            </>
                          )}
                        </div>
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button aria-label={t('BackupsPage.actions.menuFor', { name: schedule.name })} variant="ghost" size="icon" className="h-8 w-8 shrink-0">
                              <MoreVertical className="h-4 w-4" />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end">
                            <DropdownMenuItem disabled={toggleScheduleMutation.isPending || !canManageArchives}
                              onClick={() => toggleScheduleMutation.mutate({ id: schedule.id, is_enabled: !schedule.is_enabled })}
                            >
                              {schedule.is_enabled ? (
                                <>
                                  <Pause className="h-4 w-4 mr-2" />
                                  {t('BackupsPage.actions.pauseSchedule')}
                                </>
                              ) : (
                                <>
                                  <Play className="h-4 w-4 mr-2" />
                                  {t('BackupsPage.actions.resumeSchedule')}
                                </>
                              )}
                            </DropdownMenuItem>
                            <DropdownMenuItem disabled={!canManageArchives} onClick={() => handleEditSchedule(schedule)}>
                              <Settings2 className="h-4 w-4 mr-2" />
                              {t('BackupsPage.actions.editSchedule')}
                            </DropdownMenuItem>
                            <DropdownMenuItem
                              disabled={!canManageArchives}
                              onClick={() => {
                                // Create an immediate backup using the schedule's settings
                                const submitData: any = {
                                  name: t('BackupsPage.schedules.manualRunName', { name: schedule.name }),
                                  description: t('BackupsPage.schedules.manualRunDescription', { name: schedule.name }),
                                  backup_type: schedule.backup_type,
                                  site_id: schedule.site_id || null,
                                  device_ids: schedule.device_ids || [],
                                  include_devices: schedule.include_devices,
                                  include_vlans: schedule.include_vlans,
                                  include_ssids: schedule.include_ssids,
                                  include_users: schedule.include_users,
                                  include_automation: schedule.include_automation,
                                  storage_type: schedule.storage_type,
                                  storage_location_id: schedule.storage_location_id || null,
                                  is_encrypted: schedule.is_encrypted,
                                  retention_days: schedule.retention_days,
                                };
                                createMutation.mutate({ data: submitData, actor: captureArchiveActor() });
                              }}
                            >
                              <RefreshCw className="h-4 w-4 mr-2" />
                              {t('BackupsPage.actions.runNow')}
                            </DropdownMenuItem>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem
                              disabled={!canManageArchives}
                              className="text-destructive"
                              onClick={() => setDeleteScheduleId(schedule.id)}
                            >
                              <Trash2 className="h-4 w-4 mr-2" />
                              {t('BackupsPage.actions.deleteSchedule')}
                            </DropdownMenuItem>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
                </div>
              ),
            },
            {
              value: 'history',
              label: t('BackupsPage.tabs.history'),
              content: (
                <div className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-lg font-medium text-foreground">{t('BackupsPage.history.heading')}</h3>
                <p className="text-sm text-muted-foreground">{t('BackupsPage.history.subheading')}</p>
              </div>
            </div>

            {historyLoading ? (
              <div className="space-y-2" aria-busy="true">
                {Array.from({ length: 3 }).map((_, i) => (
                  <Skeleton key={i} className="h-14 w-full" />
                ))}
              </div>
            ) : history.length === 0 && historyError ? (
              <ErrorState error={historyFailure} onRetry={() => void refetchHistory()} variant="card" />
            ) : history.length === 0 ? (
              <EmptyState
                icon={History}
                title={t('BackupsPage.empty.noHistory.title')}
                description={t('BackupsPage.empty.noHistory.description')}
                variant="card"
              />
            ) : (
              <div className="bg-card border border-border rounded-lg divide-y divide-border">
                {history.map((backup: Backup, index: number) => (
                  <div key={backup.id} className="p-4 hover:bg-muted/50 transition-colors">
                    <div className="flex items-center gap-4">
                      {/* Timeline indicator · uses semantic backup status tone */}
                      <div className="flex flex-col items-center">
                        <div className={cn(
                          'h-3 w-3 rounded-full',
                          backup.status === 'completed' && 'bg-success',
                          backup.status === 'failed' && 'bg-destructive',
                          backup.status === 'in_progress' && 'bg-info',
                          backup.status === 'pending' && 'bg-warning',
                          (backup.status === 'cancelled' || !backup.status) && 'bg-muted',
                        )} />
                        {index < history.length - 1 && (
                          <div className="w-0.5 h-12 bg-border mt-1" />
                        )}
                      </div>

                      {/* Backup info */}
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2 max-sm:flex-wrap">
                          <span title={backup.name} className="font-medium text-foreground truncate max-sm:whitespace-normal max-sm:break-words">{backup.name}</span>
                          <StatusBadge variant={BACKUP_STATUS_VARIANT[backup.status] || 'neutral'} size="sm">
                            {statusLabel(backup.status)}
                          </StatusBadge>
                          {backup.schedule_id && (
                            <Badge variant="outline" className="text-xs">
                              <Timer className="h-3 w-3 mr-1" />
                              {t('BackupsPage.history.scheduled')}
                            </Badge>
                          )}
                        </div>
                        <div className="flex items-center gap-3 text-sm text-muted-foreground mt-1 max-sm:flex-wrap max-sm:gap-x-2 max-sm:gap-y-0">
                          <span>{formatDate(backup.created_at)}</span>
                          {backup.file_size && (
                            <>
                              <span>•</span>
                              <span>{formatBytes(backup.file_size)}</span>
                            </>
                          )}
                          {backup.is_encrypted && (
                            <>
                              <span>•</span>
                              <span className="flex items-center gap-1 text-success">
                                <Shield className="h-3 w-3" />
                                {t('BackupsPage.common.encrypted')}
                              </span>
                            </>
                          )}
                        </div>
                        {backup.error_message && (
                          <p title={backup.error_message} className={cn('text-sm mt-1 line-clamp-3 break-words', backup.status === 'completed' ? 'text-warning' : 'text-destructive')}>{backup.error_message}</p>
                        )}
                      </div>
                      
                      {/* Actions */}
                      {backup.status === 'completed' && (
                        <div className="flex items-center gap-2">
                          <Button aria-label={t('BackupsPage.actions.rowAction', { action: t('common:download'), name: backup.name })} title={t('common:download')}
                            variant="ghost" 
                            size="sm"
                            disabled={!mayAccessArchive(archiveUser, backup.include_secrets)}
                                  onClick={() => requestDownload(backup)}
                          >
                            <Download className="h-4 w-4" />
                          </Button>
                          <Button aria-label={t('BackupsPage.actions.rowAction', { action: t('common:restore'), name: backup.name })} title={t('common:restore')}
                            variant="ghost" 
                            size="sm"
                            disabled={!canRestore}
                            onClick={() => {
                              setRestoreDialogBackup(backup);
                              setRestoreOptions(defaultRestoreOptions);
                              setRestoreConfirmText('');
                            }}
                          >
                            <RotateCcw className="h-4 w-4" />
                          </Button>
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
            <ListPager page={historyPage} pages={historyData?.pages} onPage={setHistoryPage} />
                </div>
              ),
            },
          ] satisfies PageTab[]}
        />

        {vaultFlow && <VaultExportDialog scope={vaultFlow.scope} kind={vaultFlow.kind} onClose={closeVault}
          onComplete={result => {
            closeVault();
            queryClient.invalidateQueries({ queryKey: ['backups'] });
            queryClient.invalidateQueries({ queryKey: ['backup-stats'] });
            // The transport hands on only that something is missing; the row carries the reason.
            if (result.kind === 'created' && (result.status === 'failed' || result.incomplete)) {
              toast({
                title: t(result.status === 'failed' ? 'BackupsPage.toasts.backupFailed.title' : 'BackupsPage.toasts.backupIncomplete.title'),
                description: t('BackupsPage.toasts.reasonInList'), variant: 'destructive',
              });
              return;
            }
            toast({ title: result.kind === 'created'
              ? t(result.status === 'completed' ? 'BackupsPage.toasts.backupComplete.title' : 'BackupsPage.toasts.backupStarted.title')
              : t('vaultConfirmation.downloadDispatched', 'Vault download started'),
              description: result.kind === 'downloaded' ? t('vaultConfirmation.verifySaved', 'Verify the saved file. A browser download request does not prove the file was saved.') : undefined });
          }} />}

        {/* Create Backup Dialog · built on FormDialog */}
        <FormDialog<BackupFormSchemaValues>
          key={`archive-create-${archiveFormEpoch}`}
          open={isDialogOpen}
          onOpenChange={setIsDialogOpen}
          title={t('BackupsPage.createDialog.title')}
          description={t('BackupsPage.createDialog.description')}
          schema={backupFormSchema}
          defaultValues={{ ...defaultFormData, storage_type: defaultStorageChoice(storageLocations) }}
          submitLabel={t('BackupsPage.actions.createBackup')}
          contentClassName="max-w-2xl"
          onSubmit={async (values) => {
            const submitData = {
              name: values.name,
              description: values.description || null,
              backup_type: values.backup_type,
              site_id: values.site_id === 'all' ? null : values.site_id || null,
              include_devices: values.include_devices,
              include_vlans: values.include_vlans,
              include_ssids: values.include_ssids,
              include_users: values.include_users,
              include_automation: values.include_automation,
              ...resolveStorageChoice(values.storage_type, storageLocations),
              is_encrypted: values.is_encrypted,
              include_secrets: values.include_secrets,
              passphrase: values.include_secrets ? values.passphrase : undefined,
              retention_days: values.retention_days,
            };
            if (values.include_secrets) {
              if (!values.is_encrypted) throw new Error(t('vaultConfirmation.encryptionRequired', 'Vault encryption is required.'));
              openVault({ kind: 'create', backup: { ...submitData, passphrase: values.passphrase, include_secrets: true, is_encrypted: true } }, 'create');
              // Discard the form's copy immediately. The owned transport retains
              // the original intent; no passphrase enters a mutation cache.
              setIsDialogOpen(false); setArchiveFormEpoch(epoch => epoch + 1);
              return;
            }
            await createMutation.mutateAsync({ data: submitData as any, actor: captureArchiveActor() });
          }}
        >
          {(form) => (
            <div className="grid grid-cols-2 gap-4">
              <FormField
                control={form.control}
                name="name"
                render={({ field }) => (
                  <FormItem className="col-span-2">
                    <FormLabel>{t('BackupsPage.createDialog.nameLabel')}</FormLabel>
                    <FormControl>
                      <Input placeholder={t('BackupsPage.createDialog.namePlaceholder')} {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />

              <div className="col-span-2">
                <FormField
                  control={form.control}
                  name="description"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>{t('BackupsPage.createDialog.descriptionLabel')}</FormLabel>
                      <FormControl>
                        <Input placeholder={t('BackupsPage.createDialog.descriptionPlaceholder')} {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />
              </div>

              <FormField
                control={form.control}
                name="site_id"
                render={({ field }) => (
                  <FormItem className="max-sm:col-span-2">
                    <FormLabel>{t('BackupsPage.createDialog.siteLabel')}</FormLabel>
                    <Select value={field.value} onValueChange={field.onChange}>
                      <FormControl>
                        <SelectTrigger>
                          <SelectValue placeholder={t('BackupsPage.createDialog.allSites')} />
                        </SelectTrigger>
                      </FormControl>
                      <SelectContent>
                        <SelectItem value="all">{t('BackupsPage.createDialog.allSites')}</SelectItem>
                        {sites.map((site: any) => (
                          <SelectItem key={site.id} value={site.id}>
                            {site.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <FormMessage />
                  </FormItem>
                )}
              />

              <FormField
                control={form.control}
                name="storage_type"
                render={({ field }) => (
                  <FormItem className="max-sm:col-span-2">
                    <FormLabel>{t('BackupsPage.createDialog.storageLabel')}</FormLabel>
                    <Select value={field.value} onValueChange={field.onChange}>
                      <FormControl>
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                      </FormControl>
                      <SelectContent>
                        <StorageChoiceItems locations={storageLocations} current={field.value} icons={storageIcons} typeLabel={(type) => humanizeStorageType(t, type)} />
                      </SelectContent>
                    </Select>
                    <p className="text-xs text-muted-foreground">
                      <Link to="/backups/storage-locations" className="text-primary hover:underline">{t('BackupsPage.createDialog.manageStorageLink')}</Link>
                    </p>
                    <FormMessage />
                  </FormItem>
                )}
              />

              <FormField
                control={form.control}
                name="retention_days"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('BackupsPage.createDialog.retentionLabel')}</FormLabel>
                    <FormControl>
                      <Input type="number" min={1} max={MAX_RETENTION_DAYS} {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />

              <FormField
                control={form.control}
                name="is_encrypted"
                render={({ field }) => (
                  <FormItem>
                    <div className="flex items-center justify-between py-2">
                      <div>
                        <FormLabel>{t('BackupsPage.createDialog.encryptionLabel')}</FormLabel>
                        <p className="text-sm text-muted-foreground">{t('BackupsPage.createDialog.encryptionHelp')}</p>
                      </div>
                      <FormControl>
                        <Switch checked={field.value} onCheckedChange={field.onChange} disabled={form.watch('include_secrets')} />
                      </FormControl>
                    </div>
                    <FormMessage />
                  </FormItem>
                )}
              />

              {/* Full ("vault") backup: include ALL secrets, sealed under an operator
                  passphrase. Off = the secret-free config snapshot (.fsdn). */}
              <FormField
                control={form.control}
                name="include_secrets"
                render={({ field }) => (
                  <FormItem className="col-span-2">
                    <div className="flex items-center justify-between gap-4 py-2">
                      <div>
                        <FormLabel>{t('BackupsPage.createDialog.fullBackupLabel')}</FormLabel>
                        <p className="text-sm text-muted-foreground">{t('BackupsPage.createDialog.fullBackupHelp')}</p>
                        {!canManageVaults && <p className="text-sm text-muted-foreground">{t('BackupsPage.permissions.fullVaultAuthorityRequired')}</p>}
                      </div>
                      <FormControl>
                        <Switch checked={field.value} onCheckedChange={value => { field.onChange(value); if (value) form.setValue('is_encrypted', true); }} disabled={!canManageVaults} />
                      </FormControl>
                    </div>
                    <FormMessage />
                  </FormItem>
                )}
              />

              {form.watch('include_secrets') && (
                <div className="col-span-2 space-y-3">
                  <div className="bg-destructive/10 border border-destructive/30 rounded-lg p-3 flex items-start gap-2">
                    <AlertTriangle className="h-4 w-4 text-destructive mt-0.5 shrink-0" />
                    <div className="text-sm text-destructive">
                      <strong>{t('BackupsPage.createDialog.fullBackupWarnLabel')}</strong>{' '}
                      {t('BackupsPage.createDialog.fullBackupWarnText')}
                    </div>
                  </div>
                  <p className="text-sm text-muted-foreground">{t('BackupsPage.createDialog.fullBackupNotHeld')}</p>
                  <FormField
                    control={form.control}
                    name="passphrase"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>{t('BackupsPage.createDialog.passphraseLabel')}</FormLabel>
                        <FormControl>
                          <Input
                            type="password"
                            autoComplete="new-password"
                            placeholder={t('BackupsPage.createDialog.passphrasePlaceholder')}
                            {...field}
                          />
                        </FormControl>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                </div>
              )}

              <div className="col-span-2 border border-border rounded-lg p-4">
                <Label className="mb-3 block">{t('BackupsPage.include.title')}</Label>
                <div className="grid grid-cols-2 gap-4">
                  <FormField
                    control={form.control}
                    name="include_devices"
                    render={({ field }) => (
                      <div className="flex items-center justify-between">
                        <Label className="font-normal leading-normal">{t('BackupsPage.include.devices')}</Label>
                        <Switch aria-label={t('BackupsPage.include.devices')} checked={field.value} onCheckedChange={field.onChange} />
                      </div>
                    )}
                  />
                  <FormField
                    control={form.control}
                    name="include_users"
                    render={({ field }) => (
                      <div className="flex items-center justify-between">
                        <Label className="font-normal leading-normal">{t('BackupsPage.include.users')}</Label>
                        <Switch aria-label={t('BackupsPage.include.users')} checked={field.value} onCheckedChange={field.onChange} />
                      </div>
                    )}
                  />
                  <FormField
                    control={form.control}
                    name="include_automation"
                    render={({ field }) => (
                      <div className="flex items-center justify-between">
                        <Label className="font-normal leading-normal">{t('BackupsPage.include.automation')}</Label>
                        <Switch aria-label={t('BackupsPage.include.automation')} checked={field.value} onCheckedChange={field.onChange} />
                      </div>
                    )}
                  />
                </div>
              </div>
            </div>
          )}
        </FormDialog>

        {/* Delete Confirmation Dialog */}
        <Dialog
          open={!!deleteConfirmId}
          onOpenChange={closeDelete}
        >
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{t('BackupsPage.deleteDialog.title')}</DialogTitle>
              <DialogDescription>
                {t('BackupsPage.deleteDialog.description', { name: backups.find((b: Backup) => b.id === deleteConfirmId)?.name ?? deleteConfirmId ?? '' })}
              </DialogDescription>
            </DialogHeader>
            {deleteRefusal && (
              <Alert className="border-warning/40 [&>svg]:text-warning">
                <AlertTriangle className="h-4 w-4" />
                <AlertTitle>{t('BackupsPage.deleteDialog.refusedTitle')}</AlertTitle>
                <AlertDescription className="space-y-2">
                  <p>{deleteRefusal}</p>
                  <p>{t('BackupsPage.deleteDialog.forgetExplain')}</p>
                </AlertDescription>
              </Alert>
            )}
            <DialogFooter>
              <Button variant="outline" onClick={closeDelete}>
                {t('BackupsPage.actions.cancel')}
              </Button>
              {deleteRefusal ? (
                <Button
                  variant="destructive"
                  onClick={() => deleteConfirmId && forgetMutation.mutate(deleteConfirmId)}
                  disabled={forgetMutation.isPending}
                >
                  {t('BackupsPage.actions.forgetRecord')}
                </Button>
              ) : (
                <Button
                  variant="destructive"
                  onClick={() => deleteConfirmId && deleteMutation.mutate(deleteConfirmId)}
                  disabled={deleteMutation.isPending}
                >
                  {t('BackupsPage.actions.deleteBackup')}
                </Button>
              )}
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Enhanced Restore Dialog */}
        <Dialog
          open={!!restoreDialogBackup}
          onOpenChange={() => {
            setRestoreDialogBackup(null);
            setRestoreOptions(defaultRestoreOptions);
            setRestoreConfirmText('');
            setRestoreResult(null);
          }}
        >
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <RotateCcw className="h-5 w-5" />
                {t('BackupsPage.restoreDialog.title')}
              </DialogTitle>
              <DialogDescription>
                {t('BackupsPage.restoreDialog.description', { name: restoreDialogBackup?.name ?? '' })}
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-4 py-4">
              {/* Backup Info */}
              <div className="bg-muted/50 rounded-lg p-4 space-y-2">
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">{t('BackupsPage.restoreDialog.created')}</span>
                  <span className="font-medium">{formatDate(restoreDialogBackup?.created_at || null)}</span>
                </div>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">{t('BackupsPage.restoreDialog.size')}</span>
                  <span className="font-medium">{formatBytes(restoreDialogBackup?.file_size || null)}</span>
                </div>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">{t('BackupsPage.restoreDialog.type')}</span>
                  <Badge variant="outline">{humanizeBackupType(t, restoreDialogBackup?.backup_type)}</Badge>
                </div>
                {restoreDialogBackup?.is_encrypted && (
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('BackupsPage.restoreDialog.security')}</span>
                    <span className="flex items-center gap-1 text-success">
                      <Shield className="h-3.5 w-3.5" />
                      {t('BackupsPage.common.encrypted')}
                    </span>
                  </div>
                )}
              </div>

              {/* Modules to restore (enterprise backup v2, selective
                  restore). Reads the backup's manifest and lets the
                  operator pick which contributors to apply. Incompatible
                  sections (schema major mismatch / module not installed)
                  are shown but disabled. */}
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <Label className="text-base">{t('BackupsPage.restoreDialog.modulesTitle')}</Label>
                  {restoreManifest && !restoreManifest.requires_passphrase && (
                    <span className="text-xs text-muted-foreground">
                      {selectedContributors === null
                        ? t('BackupsPage.restoreDialog.allModules')
                        : t('BackupsPage.restoreDialog.selectedCount', {
                            selected: selectedContributors.size,
                            total: restoreManifest.contributors.length,
                          })}
                    </span>
                  )}
                </div>

                {manifestLoading && (
                  <div className="flex items-center gap-2 text-sm text-muted-foreground p-3">
                    <Loader2 className="h-4 w-4 animate-spin" />
                    {t('BackupsPage.restoreDialog.readingManifest')}
                  </div>
                )}

                {manifestError && (
                  <div className="bg-muted/30 rounded-lg p-3 text-sm text-muted-foreground">
                    <p>{t('BackupsPage.restoreDialog.manifestError')}</p>
                    <p className="mt-1">{getApiErrorMessage(manifestFailure)}</p>
                  </div>
                )}

                {restoreManifest && (
                  <div className="bg-muted/30 rounded-lg p-3 text-sm text-muted-foreground">
                    {restoreManifest.requires_passphrase && (
                      <p>{t('BackupsPage.restoreDialog.sealedManifest')}</p>
                    )}
                    <p>{t(
                      restoreManifest.artifact_integrity === 'verified'
                        ? 'BackupsPage.restoreDialog.integrityVerified'
                        : restoreManifest.artifact_integrity === 'recorded'
                          ? 'BackupsPage.restoreDialog.integrityRecorded'
                          : restoreManifest.artifact_integrity === 'invalid'
                            ? 'BackupsPage.restoreDialog.integrityInvalid'
                            : 'BackupsPage.restoreDialog.integrityUnknown',
                    )}</p>
                  </div>
                )}

                {restoreManifest && !restoreManifest.requires_passphrase && (() => {
                  const restorableIds = restoreManifest.contributors
                    .filter((c) => c.restorable)
                    .map((c) => c.id);
                  return (
                    <div className="space-y-2">
                      {restoreManifest.contributors.map((c) => {
                        const totalRows = Object.values(c.counts).reduce((a, b) => a + b, 0);
                        return (
                          <div
                            key={c.id}
                            className={`flex items-start justify-between p-3 rounded-lg border ${
                              c.restorable
                                ? 'bg-muted/30 border-border'
                                : 'bg-muted/10 border-dashed border-border/60'
                            }`}
                          >
                            <div className="flex items-start gap-3">
                              <Checkbox
                                checked={c.restorable && isContributorChecked(c.id)}
                                disabled={!c.restorable}
                                onCheckedChange={() => toggleContributor(c.id, restorableIds)}
                                className="mt-0.5"
                                aria-label={t('BackupsPage.restoreDialog.restoreModuleAria', { module: backupModuleName(t, c.id) })}
                              />
                              <div>
                                <div className="text-sm font-medium flex items-center gap-2">
                                  {backupModuleName(t, c.id)}
                                  <Badge variant="outline" className="text-[10px]">
                                    {t('BackupsPage.restoreDialog.schemaBadge', { version: c.schema_version })}
                                  </Badge>
                                </div>
                                <p className="text-xs text-muted-foreground">
                                  {t('BackupsPage.restoreDialog.itemCount', { count: totalRows })}
                                  {Object.keys(c.counts).length > 0 && (
                                    <span className="ml-1">
                                      ({backupModuleItems(t, c.counts)})
                                    </span>
                                  )}
                                </p>
                                {!c.restorable && c.incompatibility_reason && (
                                  <p className="text-xs text-warning mt-1 flex items-start gap-1">
                                    <AlertTriangle className="h-3 w-3 mt-0.5 shrink-0" />
                                    {c.incompatibility_reason}
                                  </p>
                                )}
                              </div>
                            </div>
                          </div>
                        );
                      })}
                      {selectedContributors?.size === 0 && (
                        <p role="alert" className="text-xs text-warning p-2">{t('BackupsPage.restoreDialog.selectModule')}</p>
                      )}
                      {restorableIds.length === 0 && (
                        <div className="text-xs text-warning p-2">
                          {t('BackupsPage.restoreDialog.noRestorableModules')}
                        </div>
                      )}
                    </div>
                  );
                })()}
              </div>

              {/* What to restore. VLANs and SSIDs are never in a backup, so there are no switches for those. */}
              <div className="space-y-3">
                <Label className="text-base">{t('BackupsPage.restoreDialog.whatToRestore')}</Label>
                <div className="flex items-center justify-between p-3 bg-muted/30 rounded-lg">
                  <div className="flex items-center gap-2">
                    <Server className="h-4 w-4 text-muted-foreground" />
                    <Label className="font-normal leading-normal">{t('BackupsPage.include.devices')}</Label>
                  </div>
                  <Switch aria-label={t('BackupsPage.include.devices')}
                    checked={restoreOptions.restore_devices}
                    onCheckedChange={(checked) =>
                      updateRestoreOption({ restore_devices: checked })
                    }
                  />
                </div>
                <div className="flex items-center justify-between gap-3 p-3 bg-muted/30 rounded-lg">
                  <div className="flex items-start gap-2">
                    <Zap className="h-4 w-4 mt-0.5 shrink-0 text-muted-foreground" />
                    <div>
                      <Label className="font-normal leading-normal">{t('BackupsPage.include.automation')}</Label>
                      <p className="text-xs text-muted-foreground">
                        {t(restoreOptions.restore_automation
                          ? 'BackupsPage.restoreDialog.automationNote'
                          : 'BackupsPage.restoreDialog.automationKept')}
                      </p>
                    </div>
                  </div>
                  <Switch aria-label={t('BackupsPage.include.automation')}
                    checked={restoreOptions.restore_automation}
                    onCheckedChange={(checked) =>
                      updateRestoreOption({ restore_automation: checked })
                    }
                  />
                </div>
                {!restoreDialogBackup?.include_secrets && (
                  <p className="text-xs text-muted-foreground">{t('BackupsPage.restoreDialog.usersNote')}</p>
                )}
              </div>

              {/* Restore Options */}
              <div className="space-y-3">
                <Label className="text-base">{t('BackupsPage.restoreDialog.options')}</Label>
                <div className="space-y-2">
                  <div className="flex items-center justify-between p-3 bg-muted/30 rounded-lg">
                    <div>
                      <Label className="leading-normal">{t('BackupsPage.restoreDialog.overwriteTitle')}</Label>
                      <p className="text-xs text-muted-foreground">{t('BackupsPage.restoreDialog.overwriteHelp')}</p>
                    </div>
                    <Switch aria-label={t('BackupsPage.restoreDialog.overwriteTitle')}
                      checked={restoreOptions.overwrite_existing}
                      onCheckedChange={(checked) =>
                        updateRestoreOption({ overwrite_existing: checked })
                      }
                    />
                  </div>
                </div>
              </div>

              {/* Warning */}
              <div className="bg-warning/10 border border-warning/20 rounded-lg p-3 flex items-start gap-2">
                <AlertTriangle className="h-4 w-4 text-warning mt-0.5 shrink-0" />
                <div className="text-sm text-warning">
                  <strong>{t('BackupsPage.restoreDialog.warningLabel')}</strong> {t('BackupsPage.restoreDialog.warningText')}
                </div>
              </div>

              {/* A snapshot carries no secrets: they must be typed again, and pg-backup is for full recovery (mirrors
                  the page banner). A vault brings the ones it holds. */}
              <div className="bg-info/10 border border-info/20 rounded-lg p-3 flex items-start gap-2">
                <Info className="h-4 w-4 text-info mt-0.5 shrink-0" />
                <div className="text-sm text-info">
                  {restoreDialogBackup?.include_secrets ? t('BackupsPage.restoreDialog.vaultNote') : (
                    <>
                      <strong>{t('BackupsPage.restoreDialog.credentialNoteLabel')}</strong>{' '}
                      {t('BackupsPage.restoreDialog.credentialNoteText')}
                    </>
                  )}
                </div>
              </div>

              {/* Keep applied and preview outcomes visible, including failures. */}
              {restoreResult && restoreResultOutcome && (
                <Alert variant={!restoreConfirmed ? 'destructive' : 'default'}>
                  {!restoreConfirmed ? <AlertTriangle className="h-4 w-4" /> : <CheckCircle className="h-4 w-4" />}
                  <AlertTitle>{t(`BackupsPage.toasts.${restoreResultOutcome.messageKey}.title`)}</AlertTitle>
                  <AlertDescription>
                    {t(`BackupsPage.toasts.${restoreResultOutcome.messageKey}.message`)}
                    {restoreResult.error_message && <p className="mt-1">{restoreResult.error_message}</p>}
                  </AlertDescription>
                </Alert>
              )}
              {restoreResult && !restoreOptions.restore_automation && restoresRules(restoreResult) && (
                <p role="alert" className="flex items-start gap-1 text-sm text-warning">
                  <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
                  {t('BackupsPage.restoreDialog.rulesNotLeftOut')}
                </p>
              )}
              {restoreReport && (
                <div className="rounded-lg border border-info/30 bg-info/5 p-3 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                      <Eye className="h-4 w-4 text-info" />
                      {t(restoreResult?.dry_run ? 'BackupsPage.dryRun.header' : 'BackupsPage.restoreResult.header')}
                    </div>
                    <div className="flex items-center gap-3 text-xs">
                      <span className="text-success">{t('BackupsPage.dryRun.createCount', { count: restoreReport.summary.total_created })}</span>
                      <span className="text-info">{t('BackupsPage.dryRun.updateCount', { count: restoreReport.summary.total_updated })}</span>
                      <span className="text-muted-foreground">{t('BackupsPage.dryRun.skipCount', { count: restoreReport.summary.total_skipped })}</span>
                      {restoreReport.summary.total_errors > 0 && (
                        <span className="text-destructive">{t('BackupsPage.dryRun.errorCount', { count: restoreReport.summary.total_errors })}</span>
                      )}
                    </div>
                  </div>
                  <div className="space-y-1.5">
                    {restoreReport.contributors.map((c) => {
                      const sum = (o: Record<string, number>) =>
                        Object.values(o ?? {}).reduce((a, b) => a + b, 0);
                      const created = sum(c.created);
                      const updated = sum(c.updated);
                      const skipped = sum(c.skipped);
                      const failed = c.status === 'error' || c.status === 'schema_mismatch';
                      return (
                        <div
                          key={c.contributor_id}
                          className="flex items-center justify-between gap-2 rounded bg-background/40 px-2.5 py-1.5 text-xs"
                        >
                          <div className="flex items-center gap-2">
                            {failed ? (
                              <XCircle className="h-3.5 w-3.5 text-destructive shrink-0" />
                            ) : (
                              <CheckCircle className="h-3.5 w-3.5 text-success shrink-0" />
                            )}
                            <span className="font-medium">{backupModuleName(t, c.contributor_id)}</span>
                          </div>
                          <div className="flex items-center gap-3 text-right">
                            {created > 0 && <span className="text-success">+{created}</span>}
                            {updated > 0 && <span className="text-info">~{updated}</span>}
                            {skipped > 0 && (
                              <span className="text-muted-foreground">{t('BackupsPage.dryRun.skippedSuffix', { count: skipped })}</span>
                            )}
                            {created === 0 && updated === 0 && skipped === 0 && !failed && (
                              <span className="text-muted-foreground">{t('BackupsPage.dryRun.noChanges')}</span>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                  {/* Surface per-contributor errors + warnings (e.g.
                      cross-tenant rejects) so the operator sees them
                      before committing. */}
                  {restoreReport.contributors.some(
                    (c) => c.warnings?.length || c.errors?.length,
                  ) && (
                    <div className="space-y-1 border-t border-border/50 pt-2">
                      {restoreReport.contributors
                        .flatMap((c) => [
                          ...(c.errors ?? []).map((msg) => ({
                            kind: 'error' as const,
                            cid: c.contributor_id,
                            msg,
                          })),
                          ...(c.warnings ?? []).map((msg) => ({
                            kind: 'warn' as const,
                            cid: c.contributor_id,
                            msg,
                          })),
                        ])
                        .map((item, i) => (
                          <p
                            key={`${item.cid}-${i}`}
                            className={cn(
                              'flex items-start gap-1 text-xs',
                              item.kind === 'error' ? 'text-destructive' : 'text-warning',
                            )}
                          >
                            <AlertTriangle className="h-3 w-3 mt-0.5 shrink-0" />
                            <span>
                              <span className="font-medium">{backupModuleName(t, item.cid)}:</span>{' '}
                              {item.msg}
                            </span>
                          </p>
                        ))}
                    </div>
                  )}
                </div>
              )}

              {/* Full (.fsdnvault) backup: the operator passphrase is required to
                  decrypt + re-key it onto this instance. */}
              {restoreDialogBackup?.include_secrets && (
                <div className="space-y-2">
                  <Label htmlFor="restore-passphrase" className="text-sm">
                    {t('BackupsPage.restoreDialog.passphraseLabel')}
                  </Label>
                  <Input
                    id="restore-passphrase"
                    type="password"
                    autoComplete="new-password"
                    value={restoreOptions.passphrase}
                    onChange={(e) =>
                      setRestoreOptions((o) => ({ ...o, passphrase: e.target.value }))
                    }
                    placeholder={t('BackupsPage.restoreDialog.passphrasePlaceholder')}
                  />
                </div>
              )}

              {/* typed confirmation, must match backup name or "RESTORE". */}
              <div className="space-y-2">
                <Label htmlFor="restore-confirm" className="text-sm">
                  {t('BackupsPage.restoreDialog.confirmTypePrefix')}{' '}
                  <span className="font-mono font-semibold">
                    {restoreDialogBackup?.name || 'RESTORE'}
                  </span>{' '}
                  {t('BackupsPage.restoreDialog.confirmTypeOr')}{' '}
                  <span className="font-mono font-semibold">RESTORE</span>{' '}
                  {t('BackupsPage.restoreDialog.confirmTypeSuffix')}
                </Label>
                <Input
                  id="restore-confirm"
                  value={restoreConfirmText}
                  onChange={(e) => setRestoreConfirmText(e.target.value)}
                  placeholder={t('BackupsPage.restoreDialog.confirmPlaceholder')}
                  autoComplete="off"
                />
              </div>
            </div>

            <DialogFooter className="gap-2">
              <Button 
                variant="outline" 
                onClick={() => {
                  setRestoreDialogBackup(null);
                  setRestoreOptions(defaultRestoreOptions);
                  setRestoreConfirmText('');
                }}
              >
                {t('BackupsPage.actions.cancel')}
              </Button>
              <Button
                variant="outline"
                onClick={() => {
                  if (!restoreDialogBackup) return;
                  restoreMutation.mutate({
                    backup_id: restoreDialogBackup.id,
                    ...restoreOptions,
                    contributors: restoreContributorSelection(),
                    dry_run: true,
                  });
                }}
                disabled={restoreMutation.isPending || selectedContributors?.size === 0}
                className="gap-2"
              >
                <Eye className="h-4 w-4" />
                {t('BackupsPage.actions.previewChanges')}
              </Button>
              <Button
                onClick={() => {
                  if (!restoreDialogBackup) return;
                  restoreMutation.mutate({
                    backup_id: restoreDialogBackup.id,
                    ...restoreOptions,
                    contributors: restoreContributorSelection(),
                    dry_run: false,
                  });
                }}
                disabled={
                  restoreMutation.isPending ||
                  selectedContributors?.size === 0 ||
                  // require typed confirmation. Accept either the
                  // exact backup name OR the sentinel "RESTORE".
                  (restoreConfirmText !== 'RESTORE' &&
                    restoreConfirmText !== (restoreDialogBackup?.name ?? ''))
                }
                className="gap-2"
              >
                {restoreMutation.isPending ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <RotateCcw className="h-4 w-4" />
                )}
                {t('BackupsPage.actions.restoreNow')}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Schedule Create/Edit Dialog */}
        <Dialog
          open={isScheduleDialogOpen}
          onOpenChange={(open) => {
            if (!open) {
              setIsScheduleDialogOpen(false);
              setEditingSchedule(null);
              resetScheduleForm();
            }
          }}
        >
          <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Calendar className="h-5 w-5 shrink-0" />
                {editingSchedule ? t('BackupsPage.scheduleDialog.editTitle') : t('BackupsPage.scheduleDialog.createTitle')}
              </DialogTitle>
              <DialogDescription>
                {t('BackupsPage.scheduleDialog.description')}
              </DialogDescription>
            </DialogHeader>
            <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); handleScheduleSubmit(); }}>

            <div className="space-y-6 py-4">
              {/* Basic Info */}
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="schedule-name">{t('BackupsPage.scheduleDialog.nameLabel')}</Label>
                  <Input
                    id="schedule-name"
                    value={scheduleFormData.name}
                    onChange={(e) => setScheduleFormData({ ...scheduleFormData, name: e.target.value })}
                    placeholder={t('BackupsPage.scheduleDialog.namePlaceholder')}
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="schedule-site">{t('BackupsPage.scheduleDialog.siteLabel')}</Label>
                  <Select
                    value={scheduleFormData.site_id || 'all'}
                    onValueChange={(value) => setScheduleFormData({ ...scheduleFormData, site_id: value === 'all' ? '' : value })}
                  >
                    <SelectTrigger id="schedule-site" aria-label={t('BackupsPage.scheduleDialog.siteLabel')}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">{t('BackupsPage.createDialog.allSites')}</SelectItem>
                      {scheduleFormData.site_id && !sites.some((site) => site.id === scheduleFormData.site_id) && (
                        <SelectItem value={scheduleFormData.site_id}>{siteName(scheduleFormData.site_id)}</SelectItem>
                      )}
                      {sites.map((site) => (
                        <SelectItem key={site.id} value={site.id}>{site.name}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="space-y-2">
                <Label htmlFor="schedule-description">{t('BackupsPage.scheduleDialog.descriptionLabel')}</Label>
                <Input
                  id="schedule-description"
                  value={scheduleFormData.description}
                  onChange={(e) => setScheduleFormData({ ...scheduleFormData, description: e.target.value })}
                  placeholder={t('BackupsPage.scheduleDialog.descriptionPlaceholder')}
                />
              </div>

              {/* Schedule Configuration */}
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <Label className="text-base">{t('BackupsPage.scheduleDialog.scheduleLabel')}</Label>
                  <Button type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => setShowCronHelp(!showCronHelp)}
                    className="gap-1 text-xs"
                  >
                    <Info className="h-3.5 w-3.5" />
                    {showCronHelp ? t('BackupsPage.scheduleDialog.hideHelp') : t('BackupsPage.scheduleDialog.showHelp')}
                  </Button>
                </div>

                {showCronHelp && (
                  <div className="bg-muted/50 rounded-lg p-3 text-sm space-y-2">
                    <p className="text-muted-foreground">
                      <strong>{t('BackupsPage.scheduleDialog.cronFormatLabel')}</strong> {t('BackupsPage.scheduleDialog.cronFormatValue')}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {t('BackupsPage.scheduleDialog.cronExampleLabel')} <code className="bg-muted px-1 rounded">0 2 * * *</code> {t('BackupsPage.scheduleDialog.cronExampleValue')}
                    </p>
                  </div>
                )}

                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>{t('BackupsPage.scheduleDialog.quickPresets')}</Label>
                    <Select
                      value=""
                      onValueChange={(value) => setScheduleFormData({ ...scheduleFormData, cron_expression: value })}
                    >
                      <SelectTrigger aria-label={t('BackupsPage.scheduleDialog.quickPresets')}>
                        <SelectValue placeholder={t('BackupsPage.scheduleDialog.selectPreset')} />
                      </SelectTrigger>
                      <SelectContent>
                        {cronPresets.map((preset) => (
                          <SelectItem key={preset.value} value={preset.value}>
                            <div className="flex flex-col">
                              <span>{t(`BackupsPage.cronPresets.${preset.labelKey}.label`)}</span>
                              <span className="text-xs text-muted-foreground">{t(`BackupsPage.cronPresets.${preset.descKey}.description`)}</span>
                            </div>
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="cron-expression">{t('BackupsPage.scheduleDialog.cronExpressionLabel')}</Label>
                    <Input
                      id="cron-expression"
                      value={scheduleFormData.cron_expression}
                      onChange={(e) => setScheduleFormData({ ...scheduleFormData, cron_expression: e.target.value })}
                      placeholder="0 2 * * *"
                      className="font-mono"
                    />
                    <p className="text-xs text-muted-foreground">
                      {cronText(t, scheduleFormData.cron_expression)}
                    </p>
                  </div>
                </div>

                <div className="space-y-2">
                  <Label>{t('BackupsPage.scheduleDialog.timezone')}</Label>
                  <TimeZoneSelect
                    label={t('BackupsPage.scheduleDialog.timezone')}
                    value={scheduleFormData.timezone}
                    onChange={(timezone) => setScheduleFormData({ ...scheduleFormData, timezone })}
                  />
                </div>
              </div>

              {/* Retention Policy */}
              <div className="space-y-3">
                <Label className="text-base">{t('BackupsPage.scheduleDialog.retentionPolicy')}</Label>
                <div className="bg-muted/30 rounded-lg p-4 space-y-4">
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label htmlFor="max-backups" className="flex items-center gap-2">
                        <Database className="h-4 w-4 shrink-0" />
                        {t('BackupsPage.scheduleDialog.maxBackupsLabel')}
                      </Label>
                      <IntegerInput
                        id="max-backups"
                        min={1}
                        max={MAX_KEPT_BACKUPS}
                        value={scheduleFormData.max_backups}
                        onValueChange={(n) => setScheduleFormData({
                          ...scheduleFormData,
                          max_backups: n
                        })}
                      />
                      <p className="text-xs text-muted-foreground">
                        {t('BackupsPage.scheduleDialog.maxBackupsHelp', { count: scheduleFormData.max_backups })}
                      </p>
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="retention-days" className="flex items-center gap-2">
                        <Calendar className="h-4 w-4 shrink-0" />
                        {t('BackupsPage.scheduleDialog.retentionDaysLabel')}
                      </Label>
                      <IntegerInput
                        id="retention-days"
                        min={1}
                        max={MAX_RETENTION_DAYS}
                        value={scheduleFormData.retention_days}
                        onValueChange={(n) => setScheduleFormData({
                          ...scheduleFormData,
                          retention_days: n
                        })}
                      />
                      <p className="text-xs text-muted-foreground">
                        {t('BackupsPage.scheduleDialog.retentionDaysHelp', { count: scheduleFormData.retention_days })}
                      </p>
                    </div>
                  </div>
                </div>
              </div>

              {/* Storage & Security */}
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-2">
                  <Label>{t('BackupsPage.createDialog.storageLabel')}</Label>
                  <Select
                    value={scheduleFormData.storage_type}
                    onValueChange={(value) => setScheduleFormData({ ...scheduleFormData, storage_type: value })}
                  >
                    <SelectTrigger aria-label={t('BackupsPage.createDialog.storageLabel')}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <StorageChoiceItems locations={storageLocations} current={scheduleFormData.storage_type} icons={storageIcons} typeLabel={(type) => humanizeStorageType(t, type)} />
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex items-center justify-between p-3 bg-muted/30 rounded-lg">
                  <div className="flex items-center gap-2">
                    <Shield className="h-4 w-4 text-success" />
                    <div>
                      <Label className="leading-normal">{t('BackupsPage.createDialog.encryptionLabel')}</Label>
                      <p className="text-xs text-muted-foreground">{t('BackupsPage.scheduleDialog.encryptFilesHelp')}</p>
                    </div>
                  </div>
                  <Switch aria-label={t('BackupsPage.createDialog.encryptionLabel')}
                    checked={scheduleFormData.is_encrypted}
                    onCheckedChange={(checked) => setScheduleFormData({ ...scheduleFormData, is_encrypted: checked })}
                  />
                </div>
              </div>

              {/* What to Include */}
              <div className="space-y-3">
                <Label className="text-base">{t('BackupsPage.include.title')}</Label>
                <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
                  {/*
                    "Include VLANs" and "Include SSIDs" were REMOVED here.

                    A backup contains sites, controllers, credentials,
                    automation rules, devices and users -- that is the whole of
                    BackupService's restore_map. It has never contained VLANs
                    or SSIDs. The two flags were threaded through three layers
                    and recorded in the archive's own metadata, and read by
                    nothing: there is no `if include_vlans:` anywhere.

                    So the toggles asked an operator to make a choice that
                    changed nothing, and the archive then claimed to describe
                    its own contents using their answer. On a disaster restore
                    that is the worst possible place to be reassured: someone
                    would reasonably believe their VLANs were in the file.

                    Reinstating them means actually collecting and restoring
                    those rows (with the controller-sync ordering that implies),
                    not re-adding the switches.
                  */}
                  {[
                    { key: 'include_devices', labelKey: 'devices', icon: Server },
                    { key: 'include_users', labelKey: 'users', icon: Shield },
                    { key: 'include_automation', labelKey: 'automation', icon: Settings2 },
                  ].map(({ key, labelKey, icon: Icon }) => (
                    <div key={key} className="flex items-center justify-between p-3 bg-muted/30 rounded-lg">
                      <div className="flex items-center gap-2">
                        <Icon className="h-4 w-4 text-muted-foreground" />
                        <Label className="font-normal leading-normal">{t(`BackupsPage.include.${labelKey}`)}</Label>
                      </div>
                      <Switch
                        aria-label={t(`BackupsPage.include.${labelKey}`)}
                        checked={scheduleFormData[key as keyof ScheduleFormData] as boolean}
                        onCheckedChange={(checked) => setScheduleFormData({ 
                          ...scheduleFormData, 
                          [key]: checked 
                        })}
                      />
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <DialogFooter>
              <Button type="button" 
                variant="outline" 
                onClick={() => {
                  setIsScheduleDialogOpen(false);
                  setEditingSchedule(null);
                  resetScheduleForm();
                }}
              >
                {t('BackupsPage.actions.cancel')}
              </Button>
              <Button
                type="submit"
                disabled={
                  createScheduleMutation.isPending ||
                  updateScheduleMutation.isPending ||
                  !scheduleFormData.name.trim() ||
                  !scheduleFormData.cron_expression
                }
                className="gap-2"
              >
                {(createScheduleMutation.isPending || updateScheduleMutation.isPending) ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Calendar className="h-4 w-4" />
                )}
                {editingSchedule ? t('BackupsPage.actions.updateSchedule') : t('BackupsPage.actions.createSchedule')}
              </Button>
            </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>

        {/* Delete Schedule Confirmation */}
        <Dialog
          open={!!deleteScheduleId}
          onOpenChange={() => setDeleteScheduleId(null)}
        >
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{t('BackupsPage.deleteScheduleDialog.title')}</DialogTitle>
              <DialogDescription>
                {t('BackupsPage.deleteScheduleDialog.description', { name: schedules.find((s: BackupSchedule) => s.id === deleteScheduleId)?.name ?? deleteScheduleId ?? '' })}
              </DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <Button variant="outline" onClick={() => setDeleteScheduleId(null)}>
                {t('BackupsPage.actions.cancel')}
              </Button>
              <Button
                variant="destructive"
                onClick={() => deleteScheduleId && deleteScheduleMutation.mutate(deleteScheduleId)}
                disabled={deleteScheduleMutation.isPending}
              >
                {deleteScheduleMutation.isPending ? (
                  <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                ) : (
                  <Trash2 className="h-4 w-4 mr-2" />
                )}
                {t('BackupsPage.actions.deleteSchedule')}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Backup Detail Dialog */}
        <Dialog
          open={!!viewHistoryBackup}
          onOpenChange={() => setViewHistoryBackup(null)}
        >
          <DialogContent className="max-w-lg">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <FileJson className="h-5 w-5" />
                {t('BackupsPage.detailDialog.title')}
              </DialogTitle>
            </DialogHeader>
            {viewHistoryBackup && (
              <div className="space-y-4 py-4">
                <div className="space-y-2">
                  <h3 className="font-medium">{viewHistoryBackup.name}</h3>
                  {viewHistoryBackup.description && (
                    <p className="text-sm text-muted-foreground">{viewHistoryBackup.description}</p>
                  )}
                </div>

                <div className="bg-muted/50 rounded-lg p-4 space-y-2 text-sm">
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">{t('BackupsPage.detailDialog.status')}</span>
                    <StatusBadge variant={BACKUP_STATUS_VARIANT[viewHistoryBackup.status] || 'neutral'}>
                      {statusLabel(viewHistoryBackup.status)}
                    </StatusBadge>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">{t('BackupsPage.restoreDialog.created')}</span>
                    <span>{formatDate(viewHistoryBackup.created_at)}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">{t('BackupsPage.restoreDialog.size')}</span>
                    <span>{formatBytes(viewHistoryBackup.file_size)}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">{t('BackupsPage.restoreDialog.type')}</span>
                    <span>{humanizeBackupType(t, viewHistoryBackup.backup_type)}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">{t('BackupsPage.detailDialog.storage')}</span>
                    <span className="flex items-center gap-1">
                      {storageIcons[viewHistoryBackup.storage_type]}
                      {humanizeStorageType(t, viewHistoryBackup.storage_type)}
                    </span>
                  </div>
                  {viewHistoryBackup.is_encrypted && (
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">{t('BackupsPage.common.encrypted')}</span>
                      <span className="text-success flex items-center gap-1">
                        <Shield className="h-3.5 w-3.5" />
                        {t('BackupsPage.detailDialog.yes')}
                      </span>
                    </div>
                  )}
                  {viewHistoryBackup.expires_at && (
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">{t('BackupsPage.detailDialog.expires')}</span>
                      <span>{formatDate(viewHistoryBackup.expires_at)}</span>
                    </div>
                  )}
                </div>

                <div className="space-y-2">
                  <Label className="text-sm">{t('BackupsPage.detailDialog.includedInBackup')}</Label>
                  <div className="flex flex-wrap gap-2">
                    {viewHistoryBackup.include_devices && <Badge variant="secondary">{t('BackupsPage.include.devices')}</Badge>}
                    {viewHistoryBackup.include_users && <Badge variant="secondary">{t('BackupsPage.include.users')}</Badge>}
                    {viewHistoryBackup.include_automation && <Badge variant="secondary">{t('BackupsPage.include.automation')}</Badge>}
                  </div>
                </div>

                {viewHistoryBackup.error_message && (
                  <div className={cn('border rounded-lg p-3 text-sm', noteBox(viewHistoryBackup.status))}>
                    {viewHistoryBackup.error_message}
                  </div>
                )}
              </div>
            )}
            <DialogFooter>
              <Button variant="outline" onClick={() => setViewHistoryBackup(null)}>
                {t('BackupsPage.actions.close')}
              </Button>
              {viewHistoryBackup?.status === 'completed' && (
                <>
                  <Button
                    variant="outline"
                    disabled={!mayAccessArchive(archiveUser, Boolean(viewHistoryBackup?.include_secrets))}
                    onClick={() => viewHistoryBackup && requestDownload(viewHistoryBackup)}
                    className="gap-2"
                  >
                    <Download className="h-4 w-4" />
                    {t('BackupsPage.actions.download')}
                  </Button>
                  <Button
                    disabled={!canRestore}
                    onClick={() => {
                      if (viewHistoryBackup) {
                        setViewHistoryBackup(null);
                        setRestoreDialogBackup(viewHistoryBackup);
                        setRestoreOptions(defaultRestoreOptions);
                        setRestoreConfirmText('');
                      }
                    }}
                    className="gap-2"
                  >
                    <RotateCcw className="h-4 w-4" />
                    {t('BackupsPage.actions.restore')}
                  </Button>
                </>
              )}
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Import Preview Dialog */}
        <Dialog
          open={showImportDialog}
          onOpenChange={(open) => { if (!open) closeImport(); }}
        >
          {/* A key pressed by mistake, or a click beside the window, does not stop an import. The buttons do. */}
          <DialogContent
            className="max-w-lg"
            onEscapeKeyDown={(e) => { if (isImporting) e.preventDefault(); }}
            onInteractOutside={(e) => { if (isImporting) e.preventDefault(); }}
          >
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Upload className="h-5 w-5" />
                {t('BackupsPage.importDialog.title')}
              </DialogTitle>
              <DialogDescription>
                {t('BackupsPage.importDialog.description')}
              </DialogDescription>
            </DialogHeader>

            {importFile && importPreview && (
              <div className="space-y-4 py-4">
                {/* File Info */}
                <div className="flex items-center gap-3 p-3 bg-muted/50 rounded-lg">
                  <FileJson className="h-8 w-8 text-primary" />
                  <div>
                    <p className="font-medium text-sm">{importFile.name}</p>
                    <p className="text-xs text-muted-foreground">
                      {formatDecimal((importFile.size / 1024), 2)} KB
                    </p>
                  </div>
                </div>

                {/* What will be imported */}
                <div className="space-y-2">
                  <Label className="text-sm font-medium">{t('BackupsPage.importDialog.contains')}</Label>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="flex flex-wrap justify-between gap-x-2 p-2 bg-muted/30 rounded text-sm">
                      <span className="text-muted-foreground">{t('BackupsPage.include.devices')}</span>
                      <span className="font-medium">{importPreviewCount('devices')}</span>
                    </div>
                    <div className="flex flex-wrap justify-between gap-x-2 p-2 bg-muted/30 rounded text-sm">
                      <span className="text-muted-foreground">{t('BackupsPage.importDialog.sites')}</span>
                      <span className="font-medium">{importPreviewCount('sites')}</span>
                    </div>
                    <div className="flex flex-wrap justify-between gap-x-2 p-2 bg-muted/30 rounded text-sm">
                      <span className="text-muted-foreground">{t('BackupsPage.importDialog.controllers')}</span>
                      <span className="font-medium">{importPreviewCount('controllers')}</span>
                    </div>
                    <div className="flex flex-wrap justify-between gap-x-2 p-2 bg-muted/30 rounded text-sm">
                      <span className="text-muted-foreground">{t('BackupsPage.include.users')}</span>
                      <span className="font-medium">{importPreviewCount('users')}</span>
                    </div>
                  </div>
                </div>

                {(previewTotals.leftOut > 0 || previewTotals.without > 0) && (
                  <div className="text-sm text-warning space-y-1">
                    {previewTotals.leftOut > 0 && (
                      <p>{t('BackupsPage.importDialog.leftOut', { count: previewTotals.leftOut })}</p>
                    )}
                    {/* The server names them. */}
                    {importPreview.message && <p className="text-xs break-words">{importPreview.message}</p>}
                  </div>
                )}

                {/* Metadata */}
                {importPreview.metadata && (
                  <div className="p-3 bg-muted/30 rounded-lg text-xs text-muted-foreground space-y-1">
                    <p><span className="font-medium">{t('BackupsPage.importDialog.metadataCreated')}</span> {importPreview.metadata.created_at ? formatDate(importPreview.metadata.created_at) : t('BackupsPage.importDialog.unknown')}</p>
                    {/* Exports do not carry an author field, collect_backup_data()
                        writes version/schema_version/created_at/freesdn_version only.
                        ``created_by`` would always render "Unknown", so it is omitted. */}
                    <p><span className="font-medium">{t('BackupsPage.importDialog.metadataVersion')}</span> {importPreview.metadata.product_version || t('BackupsPage.importDialog.unknown')}</p>
                  </div>
                )}

                {/* Warning */}
                <div className="flex items-start gap-2 p-3 bg-warning/10 border border-warning/20 rounded-lg">
                  <AlertTriangle className="h-4 w-4 text-warning mt-0.5 shrink-0" />
                  <p className="text-sm text-warning">
                    {t('BackupsPage.importDialog.warning')}
                  </p>
                </div>
              </div>
            )}

            <DialogFooter>
              <Button
                variant="outline"
                onClick={closeImport}
              >
                {t('BackupsPage.actions.cancel')}
              </Button>
              <Button
                onClick={handleConfirmImport}
                disabled={isImporting}
                className="gap-2"
              >
                {isImporting ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    {t('BackupsPage.importDialog.importing')}
                  </>
                ) : (
                  <>
                    <Upload className="h-4 w-4" />
                    {t('BackupsPage.importDialog.importNow')}
                  </>
                )}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        <BulkDeleteResultDialog
          total={bulkRefused?.total ?? 0}
          refused={bulkRefused?.refused ?? []}
          forgetting={forgetMutation.isPending}
          onForget={(id) => forgetMutation.mutate(id)}
          onClose={() => setBulkRefused(null)}
        />

        {/* Bulk Actions */}
        <BulkActionsBar
          selectedCount={selectedBackupIds.size}
          itemName={t('BackupsPage.bulk.itemName')}
          onClear={() => setSelectedBackupIds(new Set())}
          actions={[
            // One backup is restored at a time, so Restore shows for exactly one completed backup.
            ...(restorableSelection ? [{
              label: t('BackupsPage.actions.restore'),
              icon: RotateCcw,
              disabled: !canRestore,
              onClick: () => {
                setRestoreDialogBackup(restorableSelection);
                setRestoreOptions(defaultRestoreOptions);
                setRestoreConfirmText('');
                setSelectedBackupIds(new Set());
              },
            }] : []),
            {
              label: t('BackupsPage.actions.download'),
              icon: Download,
              disabled: !backups.some((b: Backup) => selectedBackupIds.has(b.id) && b.status === 'completed')
                || backups.some((b: Backup) => selectedBackupIds.has(b.id) && !mayAccessArchive(archiveUser, b.include_secrets)),
              onClick: () => {
                const selected = backups.filter((b: Backup) => selectedBackupIds.has(b.id) && b.status === 'completed');
                if (selected.some((b: Backup) => !mayAccessArchive(useAuthStore.getState().user, b.include_secrets))) return;
                if (selected.some((b: Backup) => b.include_secrets)) {
                  toast({ title: t('vaultConfirmation.title', 'Confirm vault export'), description: t('vaultConfirmation.individual', 'Download vault archives individually. Each needs its own account confirmation.') });
                  return;
                }
                selected.forEach((b: Backup) => requestDownload(b));
                setSelectedBackupIds(new Set());
              },
            },
            {
              label: t('BackupsPage.actions.delete'),
              icon: Trash2,
              variant: 'destructive' as const,
              disabled: bulkDeleteMutation.isPending || !canManageArchives,
              onClick: async () => {
                const ids = [...selectedBackupIds];
                // A selected backup outside the current list still shows, by its id.
                const targets = ids.map((id) => ({ id, name: backups.find((b: Backup) => b.id === id)?.name || id }));
                const ok = await confirm({
                  title: t('BackupsPage.bulk.deleteConfirm', { count: ids.length }),
                  description: t('BackupsPage.bulk.deleteBody'),
                  count: ids.length,
                  items: targets.map((b) => b.name),
                  confirmLabel: t('BackupsPage.bulk.deleteAction'),
                  destructive: true,
                });
                if (ok) {
                  bulkDeleteMutation.mutate(targets);
                  setSelectedBackupIds(new Set());
                }
              },
            },
          ]}
        />
      </div>
  );
}