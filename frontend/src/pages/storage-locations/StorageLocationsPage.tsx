// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState, useMemo, useCallback, useEffect, useRef, useId, useSyncExternalStore } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import {
  Plus,
  MoreHorizontal,
  Pencil,
  Trash2,
  TestTube2,
  CheckCircle2,
  XCircle,
  HardDrive,
  Cloud,
  Server,
  FolderSync,
  Globe,
  Box,
  CloudCog,
  Loader2,
  ArrowLeft,
  Star,
  RefreshCw,
  Eye,
  EyeOff,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { SearchBar } from '@/components/ui/search-bar';
import { Badge } from '@/components/ui/badge';
import { Label } from '@/components/ui/label';
import { Skeleton } from '@/components/ui/skeleton';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import { EmptyState, SearchEmptyState, NoResultsState, ErrorState } from '@/components/ui/empty-state';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { FormDialog } from '@/components/ui/form-dialog';
import { FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from '@/components/ui/form';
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
  api,
  storageLocationsApi,
  type StorageLocation,
  type StorageLocationCreate,
  type StorageLocationUpdate,
  type StorageLocationTestResult,
  type StorageTypeInfo,
  type StorageTypeField,
  type BackupStorageType,
} from '@/lib/api';
import { cn } from '@/lib/utils';
import { PageHeader } from '@/components/layout';
import { useToast } from '@/hooks/use-toast';
import { useAuthStore } from '@/stores/authStore';
import { beginStorageProbe, StorageProbeError } from '@/lib/api/storageProbeTransport';
import { getApiErrorMessage } from '@/lib/api/errors';
import { everyController } from '@/lib/api/everyRow';
import { formatLocale } from '@/lib/formatLocale';
import { pressable, PRESSABLE_FOCUS } from '@/lib/pressable';
import { useRememberedState } from '@/hooks/useRememberedState';
import { changedDescription } from '@/lib/changedDescription';
import { jsonProblem } from '@/lib/jsonText';
import { storageFieldLabel, storageFieldPlaceholder, storageTypeDescription, storageTypeName } from './storageText';

// ─── Icon map for storage types ─────────────────────────────────────────────
const STORAGE_ICONS: Record<string, React.ElementType> = {
  local: HardDrive,
  s3: Cloud,
  sftp: Server,
  ftp: FolderSync,
  google_drive: CloudCog,
  dropbox: Box,
  webdav: Globe,
};

function getStorageIcon(type: string) {
  return STORAGE_ICONS[type] || HardDrive;
}

// ─── Format timestamp ───────────────────────────────────────────────────────
function formatDate(iso: string | null | undefined, neverLabel = 'Never') {
  if (!iso) return neverLabel;
  return new Date(iso).toLocaleString(formatLocale(), {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

// ─── Credential / config split ──────────────────────────────────────────────
//
// The form collects every storage-type field into one flat `config` record,
// secrets included, and the page posted that record straight through as
// `config`. The backend REJECTS that: `_validate_storage_config` raises on any
// credential-class key, on purpose, so secrets go to `credentials` and get
// Fernet-encrypted into `encrypted_credentials` instead of sitting in a
// plaintext JSONB blob.
//
// So creating an S3, SFTP, Azure or any other location with a secret returned
// 422 with "config['secret_key'] looks like a credential", every time. Every
// remote storage backend the product offers was unconfigurable; only the local
// filesystem type, which has no secret, could be created at all.
//
// The split below mirrors `_looks_like_credential_key` in
// `app/schemas/backup.py` so the client and the validator agree. Field
// metadata (`type: 'password'`) is the primary signal; the name patterns are
// the safety net for a backend that ships a secret field typed as text.
const CREDENTIAL_KEY_PATTERNS = [
  'password',
  'passwd',
  'passphrase',
  'secret',
  'privatekey',
  'apikey',
  'accesskey',
  'token',
  'clientsecret',
  'servicekey',
  'bearer',
];

function looksLikeCredentialKey(key: string): boolean {
  const normalized = key.toLowerCase().replace(/[_-]/g, '');
  // Path / file indirection is exempt, same as the backend: the secret lives
  // in the file the path points at, not in this value.
  if (/(path|file|filename|filepath)$/.test(normalized)) return false;
  return CREDENTIAL_KEY_PATTERNS.some((pattern) => normalized.includes(pattern));
}

function splitStorageValues(
  config: Record<string, string | undefined>,
  fields: StorageTypeField[],
): { config: Record<string, string>; credentials: Record<string, string> } {
  const secretByName = new Map(fields.map((f) => [f.name, f.type === 'password']));
  const plain: Record<string, string> = {};
  const secrets: Record<string, string> = {};
  for (const [key, value] of Object.entries(config)) {
    // A field left blank is not sent. Stored as "" it hid the server's default: port "" failed every backup (E928).
    if (!value?.trim()) continue;
    if (secretByName.get(key) || looksLikeCredentialKey(key)) {
      secrets[key] = value;
    } else {
      plain[key] = value;
    }
  }
  return { config: plain, credentials: secrets };
}

// ─── Form schema ────────────────────────────────────────────────────────────
//
// Storage type fields are dynamic (fetched from API), so the `config` map is
// typed as `Record<string, string>`. Per-field "required" validation is
// applied at submit time via superRefine using the field metadata for the
// currently-selected storage type. In edit mode all secret fields are
// optional ("leave blank to keep").

const buildStorageFormSchema = (t: TFunction) =>
  z.object({
    name: z.string().trim().min(1, t('StorageLocationsPage.validation.nameRequired')),
    description: z.string(),
    storage_type: z.string().min(1, t('StorageLocationsPage.validation.storageTypeRequired')),
    is_default: z.boolean(),
    // A field nobody touched has no value yet. Requiring a string here refused every form with such a field.
    config: z.record(z.string(), z.string().optional()),
  });

type StorageFormValues = z.infer<ReturnType<typeof buildStorageFormSchema>>;

const emptyDefaults: StorageFormValues = {
  name: '',
  description: '',
  storage_type: '',
  is_default: false,
  config: {},
};

/** The values a new location starts with: what the form shows as a default is what it sends. */
const fieldDefaults = (fields: StorageTypeField[]): Record<string, string> =>
  Object.fromEntries(fields.filter((f) => f.default != null).map((f) => [f.name, String(f.default)]));

/** The fields that say where a location is. The server wants the login again when one of them changes (E924). */
const ADDRESS_FIELDS = ['host', 'port', 'url', 'endpoint_url'];

/** Whether an edit names a new address without the login: the server refuses it if the location has one stored. */
function needsLoginAgain(config: Record<string, string | undefined>, fields: StorageTypeField[]): boolean {
  const filled = (name: string) => !!config[name]?.trim();
  const secrets = fields.filter((f) => f.type === 'password');
  return secrets.length > 0 && ADDRESS_FIELDS.some(filled) && !secrets.some((f) => filled(f.name));
}

/** Build the schema with mode-aware required-field validation, for the type that is selected at submit time. */
function storageSchemaForMode(mode: 'create' | 'edit', fieldsOf: (type: string) => StorageTypeField[], t: TFunction) {
  return buildStorageFormSchema(t).superRefine((data, ctx) => {
    // The key file of a Google service account. The server says "not valid JSON" at most, not where.
    const pasted = data.config.credentials_json;
    const problem = pasted?.trim() && fieldsOf(data.storage_type).some((f) => f.name === 'credentials_json') ? jsonProblem(pasted, 'object') : undefined;
    if (problem) ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['config', 'credentials_json'], message: problem });
    if (mode === 'edit') return; // edit: required fields can be left blank to keep existing
    for (const field of fieldsOf(data.storage_type)) {
      if (!field.required) continue;
      const v = data.config[field.name];
      if (field.type === 'boolean') {
        // booleans always have a value (even "false"), so skip
        continue;
      }
      if (!v || !v.trim()) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['config', field.name],
          message: t('StorageLocationsPage.validation.fieldRequired', { field: storageFieldLabel(t, data.storage_type, field) }),
        });
      }
    }
  });
}

// ─── Main Page ──────────────────────────────────────────────────────────────

// Bind visible data and late callbacks to the current page identity. This is
// presentation isolation, not server authorization or cancellation of a write.
function storagePageIdentity() {
  const auth = useAuthStore.getState();
  const user = auth.user;
  if (!auth.isAuthenticated || !auth._isHydrated || !auth._isAuthInitialized
      || auth.isLoading || auth.mfaPending || !user?.is_active) return null;
  return JSON.stringify([user.id, user.organization_id, user.role, user.is_superuser,
    user.is_org_admin, user.mfa_enabled, [...user.permissions].sort(), [...user.roles].sort()]);
}

function createStoragePageObserver() {
  let snapshot = { identity: storagePageIdentity(), revision: 0 };
  const getSnapshot = () => {
    const identity = storagePageIdentity();
    if (identity !== snapshot.identity) snapshot = { identity, revision: snapshot.revision + 1 };
    return snapshot;
  };
  return {
    getSnapshot,
    subscribe: (notify: () => void) => useAuthStore.subscribe(() => {
      const previous = snapshot;
      // Observe every transition, including A -> B -> A within a React batch.
      if (getSnapshot() !== previous) notify();
    }),
  };
}

export default function StorageLocationsPage() {
  const [observer] = useState(createStoragePageObserver);
  const context = useSyncExternalStore(observer.subscribe, observer.getSnapshot, observer.getSnapshot);
  const instance = useId();
  if (context.identity === null) return null;
  return <StorageLocationsContent key={context.revision}
    cacheOwner={[instance, context.revision, context.identity]}
    contextCurrent={() => observer.getSnapshot() === context} />;
}

function StorageLocationsContent({ cacheOwner, contextCurrent }: {
  cacheOwner: readonly [string, number, string]; contextCurrent: () => boolean;
}) {
  const { t } = useTranslation('backup');
  const queryClient = useQueryClient();
  const { toast } = useToast();

  // ── State ───────────────────────────────────────────────────────────────
  const [search, setSearch] = useState('');
  const [filterType, setFilterType] = useRememberedState<string>('filterType', 'all');

  // Dialogs
  const [createOpen, setCreateOpen] = useState(false);
  const [createPrefilledType, setCreatePrefilledType] = useState<string>('');
  const [editOpen, setEditOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [testResultOpen, setTestResultOpen] = useState(false);

  // Selected item
  const [selectedLocation, setSelectedLocation] = useState<StorageLocation | null>(null);
  const [testResult, setTestResult] = useState<StorageLocationTestResult | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);

  // A probe owns its initiating identity until its visible result is closed.
  // Disposing the browser request never establishes remote rollback.
  const auth = useAuthStore();
  const canTest = auth.isAuthenticated && auth._isHydrated && auth._isAuthInitialized
    && !auth.isLoading && !auth.mfaPending && auth.user?.is_active === true
    && auth.user.is_org_admin === true
    && ['admin', 'org_admin', 'super_admin'].includes(auth.user.role);
  // The server takes these changes from an organization administrator only.
  const canManage = auth.user?.is_active === true && (auth.user.is_org_admin === true || auth.user.is_superuser === true);
  const probe = useRef<ReturnType<typeof beginStorageProbe> | null>(null);
  const probeLifetime = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const mounted = useRef(false);
  const pageCurrent = () => mounted.current && contextCurrent();
  const requirePageCurrent = () => {
    if (!pageCurrent()) throw new Error('Storage page context changed');
  };
  const locationsKey = ['storage-locations', ...cacheOwner];
  // By the first word only: the backups page keeps a copy of this list under a key of its own.
  const refreshLocations = () => void queryClient.invalidateQueries({ queryKey: ['storage-locations'] });
  const disposeProbe = useCallback(() => {
    const owned = probe.current;
    probe.current = null;
    owned?.dispose();
    if (probeLifetime.current !== undefined) clearTimeout(probeLifetime.current);
    probeLifetime.current = undefined;
  }, []);
  const clearProbe = useCallback(() => {
    disposeProbe();
    setTestingId(null);
    setTestResult(null);
    setTestResultOpen(false);
  }, [disposeProbe]);
  useEffect(() => {
    mounted.current = true;
    const unsubscribe = useAuthStore.subscribe(() => {
      const owned = probe.current;
      if (!owned) return;
      try { owned.assertCurrent(); } catch { clearProbe(); }
    });
    return () => {
      mounted.current = false;
      unsubscribe();
      disposeProbe();
    };
  }, [clearProbe, disposeProbe]);

  // ── Queries ─────────────────────────────────────────────────────────────
  const {
    data: locations = [],
    isLoading,
    isError,
    error,
    refetch,
  } = useQuery({
    queryKey: locationsKey,
    gcTime: 0,
    queryFn: async ({ signal }) => {
      // Query functions can start before passive effects set mounted.current.
      if (!contextCurrent()) throw new Error('Storage page context changed');
      const res = await storageLocationsApi.list(undefined, { signal });
      if (!contextCurrent()) throw new Error('Storage page context changed');
      return res.data;
    },
  });

  const { data: supportedTypes, isLoading: typesLoading, isError: typesError } = useQuery({
    queryKey: ['storage-types', ...cacheOwner],
    gcTime: 0,
    queryFn: async ({ signal }) => {
      if (!contextCurrent()) throw new Error('Storage page context changed');
      const res = await storageLocationsApi.getSupportedTypes({ signal });
      if (!contextCurrent()) throw new Error('Storage page context changed');
      return res.data;
    },
  });

  // Read when a delete is asked for: the schedules that would lose this location as their destination.
  const { data: usedBy, isError: usedByError } = useQuery({
    queryKey: ['backup-schedules', 'by-location', ...cacheOwner, selectedLocation?.id],
    enabled: deleteOpen && !!selectedLocation,
    gcTime: 0,
    queryFn: async ({ signal }) => {
      if (!contextCurrent()) throw new Error('Storage page context changed');
      const res = await api.get<{ name: string; storage_location_id?: string | null }[]>('/backups/schedules', { signal });
      if (!contextCurrent()) throw new Error('Storage page context changed');
      return res.data.filter((schedule) => schedule.storage_location_id === selectedLocation?.id).map((schedule) => schedule.name);
    },
  });

  // ── Mutations ───────────────────────────────────────────────────────────
  const createMutation = useMutation({
    mutationFn: async (data: StorageLocationCreate) => {
      requirePageCurrent();
      const res = await storageLocationsApi.create(data);
      return res.data;
    },
    onSuccess: () => {
      if (!pageCurrent()) return;
      refreshLocations();
      setCreateOpen(false);
      setCreatePrefilledType('');
      toast({ title: t('StorageLocationsPage.notifications.created.title'), description: t('StorageLocationsPage.notifications.created.message') });
    },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    onError: (err: any) => {
      if (!pageCurrent()) return;
      toast({ title: t('StorageLocationsPage.notifications.error'), description: getApiErrorMessage(err, t('StorageLocationsPage.notifications.createFailed')), variant: 'destructive' });
    },
  });

  const updateMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: StorageLocationUpdate }) => {
      requirePageCurrent();
      const res = await storageLocationsApi.update(id, data);
      return res.data;
    },
    onSuccess: () => {
      if (!pageCurrent()) return;
      refreshLocations();
      setEditOpen(false);
      setSelectedLocation(null);
      toast({ title: t('StorageLocationsPage.notifications.updated.title'), description: t('StorageLocationsPage.notifications.updated.message') });
    },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    onError: (err: any) => {
      if (!pageCurrent()) return;
      toast({ title: t('StorageLocationsPage.notifications.error'), description: getApiErrorMessage(err, t('StorageLocationsPage.notifications.updateFailed')), variant: 'destructive' });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      requirePageCurrent();
      await storageLocationsApi.delete(id);
    },
    onSuccess: () => {
      if (!pageCurrent()) return;
      refreshLocations();
      setDeleteOpen(false);
      setSelectedLocation(null);
      toast({ title: t('StorageLocationsPage.notifications.deleted.title'), description: t('StorageLocationsPage.notifications.deleted.message') });
    },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    onError: (err: any) => {
      if (!pageCurrent()) return;
      toast({ title: t('StorageLocationsPage.notifications.error'), description: getApiErrorMessage(err, t('StorageLocationsPage.notifications.deleteFailed')), variant: 'destructive' });
    },
  });

  // Do not put result details into the shared mutation cache. Keep only the
  // current page-owned result, and drop it on identity change or teardown.
  const testConnection = async (id: string) => {
    if (!canTest || probe.current) return;
    let owned: ReturnType<typeof beginStorageProbe>;
    try { owned = beginStorageProbe(id); }
    catch {
      toast({ title: t('StorageLocationsPage.notifications.testFailed.title'),
        description: t('StorageLocationsPage.notifications.testFailed.message'), variant: 'destructive' });
      return;
    }
    probe.current = owned;
    setTestResult(null);
    setTestResultOpen(false);
    setTestingId(id);
    // Match the transport's existing lifetime; never retain a result beyond it.
    probeLifetime.current = setTimeout(() => {
      if (probe.current === owned && mounted.current) clearProbe();
    }, 180000);
    try {
      const response = await owned.run();
      if (!mounted.current || probe.current !== owned) return;
      owned.assertCurrent();
      setTestResult(response.data);
      setTestResultOpen(true);
      setTestingId(null);
      refreshLocations();
    } catch (error: unknown) {
      if (!mounted.current || probe.current !== owned) return;
      clearProbe();
      toast({ title: t('StorageLocationsPage.notifications.testFailed.title'),
        description: error instanceof StorageProbeError
          ? t(`StorageLocationsPage.notifications.testFailed.${error.outcome === 'not-issued' ? 'notIssued' : 'unconfirmed'}`,
            { defaultValue: error.message })
          : t('StorageLocationsPage.notifications.testFailed.message'),
        variant: 'destructive' });
    }
  };

  // ── Helpers ─────────────────────────────────────────────────────────────
  const openCreate = (prefilledType?: string) => {
    setCreatePrefilledType(prefilledType ?? '');
    setCreateOpen(true);
  };

  const openEdit = (loc: StorageLocation) => {
    setSelectedLocation(loc);
    setEditOpen(true);
  };

  const openDelete = (loc: StorageLocation) => {
    setSelectedLocation(loc);
    setDeleteOpen(true);
  };

  const handleDelete = () => {
    if (!selectedLocation) return;
    deleteMutation.mutate(selectedLocation.id);
  };

  // Get type info for a storage type id
  const getTypeInfo = (typeId: string): StorageTypeInfo | undefined => {
    return supportedTypes?.types?.find((type: StorageTypeInfo) => type.id === typeId);
  };

  // Filtered locations
  const filteredLocations = useMemo(() => {
    let result = locations;
    if (filterType !== 'all') {
      result = result.filter((loc: StorageLocation) => loc.storage_type === filterType);
    }
    if (search.trim()) {
      const q = search.toLowerCase();
      result = result.filter(
        (loc: StorageLocation) =>
          loc.name.toLowerCase().includes(q) ||
          (loc.description || '').toLowerCase().includes(q) ||
          loc.storage_type.toLowerCase().includes(q)
      );
    }
    return result;
  }, [locations, filterType, search]);

  // ── Render ──────────────────────────────────────────────────────────────
  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={HardDrive}
        title={t('StorageLocationsPage.header.title')}
        subtitle={t('StorageLocationsPage.header.subtitle')}
        breadcrumbs={
          <Link to="/backups" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
            <ArrowLeft className="h-3.5 w-3.5" />
            {t('StorageLocationsPage.header.backToBackups')}
          </Link>
        }
        actions={
          <Button onClick={() => openCreate()} disabled={!canManage} className="gap-2">
            <Plus className="h-4 w-4" />
            {t('StorageLocationsPage.actions.add')}
          </Button>
        }
      />
      {!canManage && (
        <p role="note" className="text-sm text-muted-foreground">{t('StorageLocationsPage.adminOnly')}</p>
      )}

      {/* Filters bar */}
      <div className="flex flex-wrap items-center gap-3">
        <SearchBar
          value={search}
          resultCount={filteredLocations.length}
          onChange={setSearch}
          placeholder={t('StorageLocationsPage.filters.searchPlaceholder')}
        />
        <Select value={filterType} onValueChange={setFilterType}>
          <SelectTrigger aria-label={t('common:filterLabels.type')} className="w-auto min-w-[200px] max-w-[280px]">
            <SelectValue placeholder={t('StorageLocationsPage.filters.allTypes')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('StorageLocationsPage.filters.allTypes')}</SelectItem>
            {supportedTypes?.types?.map((type: StorageTypeInfo) => (
              <SelectItem key={type.id} value={type.id}>
                {storageTypeName(t, type.id, type)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button variant="outline" size="icon" onClick={() => refetch()} aria-label={t('StorageLocationsPage.filters.refresh')} title={t('StorageLocationsPage.filters.refresh')}>
          <RefreshCw className="h-4 w-4" />
        </Button>
      </div>

      {/* Storage locations grid */}
      {isLoading ? (
        <div className="grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
          <Skeleton className="h-48 w-full rounded-xl" />
          <Skeleton className="h-48 w-full rounded-xl" />
          <Skeleton className="h-48 w-full rounded-xl" />
        </div>
      ) : isError ? (
        <ErrorState error={error} onRetry={() => refetch()} />
      ) : filteredLocations.length === 0 ? (
        search.trim() ? (
          <SearchEmptyState query={search} onClear={() => setSearch('')} variant="card" />
        ) : locations.length > 0 ? (
          // The type filter hides them; it is remembered between visits.
          <NoResultsState onClear={() => setFilterType('all')} />
        ) : (
          <EmptyState
            icon={FolderSync}
            title={t('StorageLocationsPage.empty.title')}
            description={t('StorageLocationsPage.empty.description')}
            action={canManage ? { label: t('StorageLocationsPage.empty.action'), onClick: () => openCreate(), icon: Plus } : undefined}
            variant="card"
          />
        )
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {filteredLocations.map((loc: StorageLocation) => {
            const Icon = getStorageIcon(loc.storage_type);
            const typeInfo = getTypeInfo(loc.storage_type);
            const isTesting = testingId === loc.id;
            // Every backup and restore through such a location is refused until it is changed.
            const pathRefused = loc.local_path_review_required === true;
            const needsReview = loc.transport_security_review_required === true || pathRefused;

            return (
              <Card
                key={loc.id}
                className={cn(
                  'relative transition-all hover:shadow-md',
                  !loc.is_active && 'border-dashed bg-muted/30',
                  loc.is_default && 'ring-2 ring-primary/50'
                )}
              >
                <CardContent noOffset className="p-5">
                  {needsReview && (
                    <p role="status" className="mb-3 text-sm text-destructive">
                      {t(pathRefused ? 'StorageLocationsPage.pathReviewRequired' : 'StorageLocationsPage.transport.reviewRequired')}
                    </p>
                  )}
                  {/* Header row */}
                  <div className="flex items-start justify-between mb-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <div
                        className={cn(
                          'flex items-center justify-center h-10 w-10 rounded-lg shrink-0',
                          loc.is_active ? 'bg-primary/10 text-primary' : 'bg-muted text-muted-foreground'
                        )}
                      >
                        <Icon className="h-5 w-5" />
                      </div>
                      <div className="min-w-0">
                        <h2 title={loc.name} className="font-semibold line-clamp-2 [overflow-wrap:anywhere]">{loc.name}</h2>
                        <p className="text-sm text-muted-foreground">{storageTypeName(t, loc.storage_type, typeInfo)}</p>
                      </div>
                    </div>
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button aria-label={t('BackupsPage.actions.menuFor', { name: loc.name })} variant="ghost" size="icon" className="h-8 w-8 shrink-0">
                          <MoreHorizontal className="h-4 w-4" />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem onClick={() => { void testConnection(loc.id); }} disabled={!canTest || testingId !== null}>
                          <TestTube2 className="h-4 w-4 mr-2" />
                          {t('StorageLocationsPage.actions.testConnection')}
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => openEdit(loc)} disabled={!canManage}>
                          <Pencil className="h-4 w-4 mr-2" />
                          {t('StorageLocationsPage.actions.edit')}
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem onClick={() => openDelete(loc)} disabled={!canManage} className="text-destructive">
                          <Trash2 className="h-4 w-4 mr-2" />
                          {t('StorageLocationsPage.actions.delete')}
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </div>

                  {/* Description */}
                  {loc.description && (
                    <p title={loc.description} className="text-sm text-muted-foreground mb-3 line-clamp-2">{loc.description}</p>
                  )}

                  {/* Status badges */}
                  <div className="flex items-center gap-2 flex-wrap mb-3">
                    {loc.is_default && (
                      <Badge variant="outline" className="text-xs shrink-0 gap-1 border-warning text-warning">
                        <Star className="h-3 w-3" />
                        {t('StorageLocationsPage.badges.default')}
                      </Badge>
                    )}
                    <Badge variant={loc.is_active ? 'default' : 'secondary'} className="text-xs">
                      {loc.is_active ? t('StorageLocationsPage.status.active') : t('StorageLocationsPage.status.inactive')}
                    </Badge>
                    {loc.last_test_status === 'success' && !needsReview && (
                      <Badge variant="outline" className="text-xs gap-1 text-success border-success/30">
                        <CheckCircle2 className="h-3 w-3" />
                        {t('StorageLocationsPage.status.connected')}
                      </Badge>
                    )}
                    {loc.last_test_status === 'failed' && (
                      <Badge variant="outline" className="text-xs gap-1 text-destructive border-destructive/30">
                        <XCircle className="h-3 w-3" />
                        {t('StorageLocationsPage.status.failed')}
                      </Badge>
                    )}
                    {isTesting && (
                      <Badge variant="outline" className="text-xs gap-1">
                        <Loader2 className="h-3 w-3 animate-spin" />
                        {t('StorageLocationsPage.status.testing')}
                      </Badge>
                    )}
                  </div>

                  {loc.last_test_status === 'failed' && loc.last_test_message && (
                    <p className="mb-3 break-words text-xs text-destructive">{t('StorageLocationsPage.status.failedReason', { reason: loc.last_test_message })}</p>
                  )}

                  {/* Footer */}
                  <div className="flex items-center justify-between text-xs text-muted-foreground pt-3 border-t">
                    <span>
                      {loc.last_test_at ? (
                        <>{t('StorageLocationsPage.footer.lastTested', { date: formatDate(loc.last_test_at) })}</>
                      ) : (
                        <>{t('StorageLocationsPage.footer.neverTested')}</>
                      )}
                    </span>
                    <span>{t('StorageLocationsPage.footer.created', { date: formatDate(loc.created_at) })}</span>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      {/* Supported types cards (when empty, show what's available) */}
      {!isLoading && !isError && locations.length === 0 && supportedTypes?.types && (
        <div className="space-y-4 mt-4">
          <h2 className="text-lg font-semibold">{t('StorageLocationsPage.supportedBackends.heading')}</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
            {supportedTypes.types.map((type: StorageTypeInfo) => {
              const Icon = getStorageIcon(type.id);
              return (
                <div
                  key={type.id}
                  className={cn('border rounded-lg p-4', canManage && 'hover:bg-accent/50 cursor-pointer transition-colors', canManage && PRESSABLE_FOCUS)}
                  {...(canManage ? { onClick: () => openCreate(type.id), ...pressable(() => openCreate(type.id)) } : {})}
                >
                  <div className="flex items-center gap-3 mb-2">
                    <div className="flex items-center justify-center h-9 w-9 rounded-md bg-primary/10 text-primary">
                      <Icon className="h-5 w-5" />
                    </div>
                    <h3 className="font-medium text-sm">{storageTypeName(t, type.id, type)}</h3>
                  </div>
                  <p className="text-xs text-muted-foreground">{storageTypeDescription(t, type)}</p>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* ─── Create Dialog (FormDialog) ─────────────────────────────────── */}
      <StorageLocationFormDialog
        mode="create"
        open={createOpen}
        onOpenChange={(v) => {
          setCreateOpen(v);
          if (!v) setCreatePrefilledType('');
        }}
        prefilledType={createPrefilledType}
        supportedTypes={supportedTypes?.types ?? []}
        typesLoading={typesLoading}
        typesError={typesError}
        onSubmit={async (values) => {
          const fields =
            supportedTypes?.types?.find((ty) => ty.id === values.storage_type)?.fields ?? [];
          const split = splitStorageValues(values.config, fields);
          await createMutation.mutateAsync({
            name: values.name,
            description: values.description || undefined,
            storage_type: values.storage_type as BackupStorageType,
            is_default: values.is_default,
            config: split.config,
            ...(Object.keys(split.credentials).length > 0
              ? { credentials: split.credentials }
              : {}),
          });
        }}
      />

      {/* ─── Edit Dialog (FormDialog) ───────────────────────────────────── */}
      <StorageLocationFormDialog
        mode="edit"
        open={editOpen}
        onOpenChange={(v) => {
          setEditOpen(v);
          if (!v) setSelectedLocation(null);
        }}
        editingLocation={selectedLocation}
        supportedTypes={supportedTypes?.types ?? []}
        typesLoading={typesLoading}
        typesError={typesError}
        onSubmit={async (values) => {
          if (!selectedLocation) return;
          const updateData: StorageLocationUpdate = {
            name: values.name || undefined,
            // Sent when it changed, emptied included: the server keeps a field left out, so an emptied description
            // used to stay while the dialog said saved.
            description: changedDescription(values.description, selectedLocation.description),
            is_default: values.is_default,
          };
          // Only include what the operator actually filled in. Secrets go to
          // `credentials`; blank secret fields mean "keep the stored one", so
          // they must not be sent as empty strings (an empty credentials dict
          // CLEARS every stored credential server-side).
          const fields =
            supportedTypes?.types?.find((ty) => ty.id === selectedLocation.storage_type)
              ?.fields ?? [];
          const split = splitStorageValues(values.config, fields);
          const filledConfig = Object.fromEntries(
            Object.entries(split.config).filter(([, v]) => v && v.trim() !== ''),
          );
          const filledCredentials = Object.fromEntries(
            Object.entries(split.credentials).filter(([, v]) => v && v.trim() !== ''),
          );
          if (Object.keys(filledConfig).length > 0) {
            updateData.config = filledConfig;
          }
          if (Object.keys(filledCredentials).length > 0) {
            updateData.credentials = filledCredentials;
          }
          await updateMutation.mutateAsync({ id: selectedLocation.id, data: updateData });
        }}
      />

      {/* ─── Delete Confirmation Dialog ─────────────────────────────────── */}
      <Dialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle>{t('StorageLocationsPage.deleteDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('StorageLocationsPage.deleteDialog.confirmPrefix')} <strong>{selectedLocation?.name}</strong>{t('StorageLocationsPage.deleteDialog.confirmSuffix')}
            </DialogDescription>
          </DialogHeader>
          {usedByError ? (
            <p role="alert" className="text-sm text-destructive">{t('StorageLocationsPage.deleteDialog.usedByUnknown')}</p>
          ) : !usedBy ? (
            <p role="status" className="text-sm text-muted-foreground">{t('StorageLocationsPage.deleteDialog.usedByChecking')}</p>
          ) : usedBy.length > 0 && (
            <div role="alert" className="space-y-1 rounded-md border border-warning/40 p-3 text-sm">
              <p className="break-words">{t('StorageLocationsPage.deleteDialog.usedBy', { count: usedBy.length, names: usedBy.join(', ') })}</p>
              <p className="text-muted-foreground">{t('StorageLocationsPage.deleteDialog.usedByThen')}</p>
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteOpen(false)}>
              {t('StorageLocationsPage.actions.cancel')}
            </Button>
            <Button
              variant="destructive"
              onClick={handleDelete}
              // A schedule keeps its location, also one that is turned off. When that could not be read, the server decides.
              disabled={deleteMutation.isPending || (!usedByError && usedBy?.length !== 0)}
              className="gap-2"
            >
              {deleteMutation.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
              {t('StorageLocationsPage.actions.delete')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ─── Test Result Dialog ─────────────────────────────────────────── */}
      <Dialog open={testResultOpen} onOpenChange={(open) => { if (!open) clearProbe(); }}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              {testResult?.success ? (
                <CheckCircle2 className="h-5 w-5 text-success" />
              ) : (
                <XCircle className="h-5 w-5 text-destructive" />
              )}
              {testResult?.success
                ? t('StorageLocationsPage.testResult.titlePassed')
                : t('StorageLocationsPage.testResult.titleFailed')}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-3 py-2">
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">{t('StorageLocationsPage.testResult.status')}</span>
              <Badge variant={testResult?.success ? 'success' : 'destructive'}>
                {testResult?.success
                  ? t('StorageLocationsPage.testResult.success')
                  : t('StorageLocationsPage.testResult.failed')}
              </Badge>
            </div>
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">{t('StorageLocationsPage.testResult.message')}</span>
              <span className="text-right max-w-[60%]">{testResult?.message}</span>
            </div>
            {testResult?.latency_ms !== null && testResult?.latency_ms !== undefined && (
              <div className="flex items-center justify-between text-sm">
                <span className="text-muted-foreground">{t('StorageLocationsPage.testResult.latency')}</span>
                <span>{t('StorageLocationsPage.testResult.latencyValue', { ms: testResult.latency_ms.toFixed(0) })}</span>
              </div>
            )}
            {testResult?.details && Object.keys(testResult.details).length > 0 && (
              <div className="pt-2 border-t">
                <p className="text-sm font-medium mb-2">{t('StorageLocationsPage.testResult.details')}</p>
                <pre className="text-xs bg-muted p-3 rounded-md overflow-auto max-h-40">
                  {JSON.stringify(testResult.details, null, 2)}
                </pre>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button onClick={clearProbe}>{t('StorageLocationsPage.actions.close')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

// ─── StorageLocationFormDialog (shared Create + Edit) ───────────────────────

interface StorageLocationFormDialogProps {
  mode: 'create' | 'edit';
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Required in edit mode; ignored in create mode */
  editingLocation?: StorageLocation | null;
  /** Optional: prefill `storage_type` in create mode */
  prefilledType?: string;
  supportedTypes: StorageTypeInfo[];
  typesLoading: boolean;
  typesError: boolean;
  onSubmit: (values: StorageFormValues) => Promise<void>;
}

function StorageLocationFormDialog({
  mode,
  open,
  onOpenChange,
  editingLocation,
  prefilledType,
  supportedTypes,
  typesLoading,
  typesError,
  onSubmit,
}: StorageLocationFormDialogProps) {
  const { t } = useTranslation('backup');
  const [showSecrets, setShowSecrets] = useState(false);

  const handleOpenChange = (next: boolean) => {
    if (!next) setShowSecrets(false);
    onOpenChange(next);
  };

  const getTypeInfo = (typeId: string) => supportedTypes.find((type) => type.id === typeId);
  const fieldsOf = (typeId: string) => getTypeInfo(typeId)?.fields ?? [];

  // The API deliberately withholds connection config and secrets.
  // Leave dynamic fields blank on edit; the service merges only submitted fields.
  const defaultValues: StorageFormValues =
    mode === 'edit' && editingLocation
      ? {
          name: editingLocation.name,
          description: editingLocation.description || '',
          storage_type: editingLocation.storage_type,
          is_default: editingLocation.is_default,
          config: {},
        }
      : {
          ...emptyDefaults,
          storage_type: prefilledType || '',
          config: fieldDefaults(fieldsOf(prefilledType || '')),
        };

  return (
    <FormDialog<StorageFormValues>
      open={open}
      onOpenChange={handleOpenChange}
      title={mode === 'create' ? t('StorageLocationsPage.formDialog.createTitle') : t('StorageLocationsPage.formDialog.editTitle')}
      description={
        mode === 'create'
          ? t('StorageLocationsPage.formDialog.createDescription')
          : editingLocation
          ? t('StorageLocationsPage.formDialog.editDescriptionNamed', { name: editingLocation.name })
          : t('StorageLocationsPage.formDialog.editDescription')
      }
      schema={storageSchemaForMode(mode, fieldsOf, t)}
      defaultValues={defaultValues}
      submitLabel={mode === 'create' ? t('StorageLocationsPage.formDialog.submitCreate') : t('StorageLocationsPage.formDialog.submitSave')}
      contentClassName="max-w-lg max-h-[90vh] overflow-y-auto"
      onSubmit={onSubmit}
    >
      {(form) => {
        const storageType = form.watch('storage_type');
        const currentFields = fieldsOf(storageType);
        const idPrefix = mode === 'create' ? 'create' : 'edit';

        return (
          <>
            {/* Name */}
            <FormField
              control={form.control}
              name="name"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('StorageLocationsPage.form.name')} {mode === 'create' && '*'}</FormLabel>
                  <FormControl>
                    <Input aria-required={mode === 'create' || undefined} placeholder={t('StorageLocationsPage.form.namePlaceholder')} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />

            {/* Description */}
            <FormField
              control={form.control}
              name="description"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('StorageLocationsPage.form.description')}</FormLabel>
                  <FormControl>
                    <Input placeholder={t('StorageLocationsPage.form.descriptionPlaceholder')} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />

            {/* Storage type · selectable on create, read-only on edit */}
            {mode === 'create' ? (
              <FormField
                control={form.control}
                name="storage_type"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('StorageLocationsPage.form.storageType')} *</FormLabel>
                    <Select
                      value={field.value || undefined}
                      onValueChange={(v) => {
                        field.onChange(v);
                        // Another type has other fields: start from its own defaults.
                        form.setValue('config', fieldDefaults(fieldsOf(v)));
                      }}
                    >
                      <FormControl>
                        <SelectTrigger aria-required="true">
                          <SelectValue placeholder={t('StorageLocationsPage.form.storageTypePlaceholder')} />
                        </SelectTrigger>
                      </FormControl>
                      <SelectContent position="popper" className="z-[200]">
                        {typesLoading ? (
                          <div className="flex items-center gap-2 px-2 py-3 text-sm text-muted-foreground">
                            <Loader2 className="h-4 w-4 animate-spin" />
                            {t('StorageLocationsPage.form.loadingTypes')}
                          </div>
                        ) : typesError ? (
                          <div className="px-2 py-3 text-sm text-destructive">
                            {t('StorageLocationsPage.form.loadTypesFailed')}
                          </div>
                        ) : supportedTypes.length === 0 ? (
                          <div className="px-2 py-3 text-sm text-muted-foreground">
                            {t('StorageLocationsPage.form.noTypesAvailable')}
                          </div>
                        ) : (
                          supportedTypes.map((type) => {
                            const Icon = getStorageIcon(type.id);
                            return (
                              <SelectItem key={type.id} value={type.id}>
                                <span className="flex items-center gap-2">
                                  <Icon className="h-4 w-4" />
                                  {storageTypeName(t, type.id, type)}
                                </span>
                              </SelectItem>
                            );
                          })
                        )}
                      </SelectContent>
                    </Select>
                    <FormMessage />
                  </FormItem>
                )}
              />
            ) : (
              <div className="space-y-2">
                <Label>{t('StorageLocationsPage.form.storageType')}</Label>
                <div className="flex items-center gap-2 text-sm text-muted-foreground px-3 py-2 border rounded-md bg-muted/50">
                  {(() => {
                    const Icon = getStorageIcon(storageType);
                    return <Icon className="h-4 w-4" />;
                  })()}
                  {storageTypeName(t, storageType, getTypeInfo(storageType))}
                  <span className="text-xs">{t('StorageLocationsPage.form.cannotBeChanged')}</span>
                </div>
              </div>
            )}

            {(storageType === 'ftp' || storageType === 'sftp') && (
              <p className="text-sm text-muted-foreground">
                {t(`StorageLocationsPage.transport.${storageType}`)}
              </p>
            )}
            {/* Dynamic config fields */}
            {currentFields.length > 0 && (
              <div className="space-y-3 pt-2 border-t">
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="text-sm font-medium">
                      {mode === 'create'
                        ? t('StorageLocationsPage.form.connectionSettings')
                        : t('StorageLocationsPage.form.updateConnectionSettings')}
                    </h3>
                    {mode === 'edit' && (
                      <p className="text-xs text-muted-foreground">{t('StorageLocationsPage.form.leaveEmptyHint')}</p>
                    )}
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="gap-1 text-xs h-7"
                    onClick={() => setShowSecrets(!showSecrets)}
                  >
                    {showSecrets ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                    {showSecrets ? t('StorageLocationsPage.form.hideSecrets') : t('StorageLocationsPage.form.showSecrets')}
                  </Button>
                </div>
                {currentFields.map((field) => (
                  <DynamicConfigField
                    storageType={storageType}
                    key={field.name}
                    field={field}
                    mode={mode}
                    idPrefix={idPrefix}
                    showSecrets={showSecrets}
                    form={form}
                  />
                ))}
                {mode === 'edit' && needsLoginAgain(form.watch('config'), currentFields) && (
                  <p role="status" className="text-sm text-warning">{t('StorageLocationsPage.form.loginAgain')}</p>
                )}
              </div>
            )}

            {/* Default toggle */}
            <FormField
              control={form.control}
              name="is_default"
              render={({ field }) => (
                <FormItem>
                  <div className="flex items-center justify-between pt-2">
                    <div>
                      <FormLabel className="text-sm font-medium">{t('StorageLocationsPage.form.setAsDefault')}</FormLabel>
                      <FormDescription>{t('StorageLocationsPage.form.setAsDefaultHint')}</FormDescription>
                    </div>
                    <FormControl>
                      <Switch checked={field.value} onCheckedChange={field.onChange} />
                    </FormControl>
                  </div>
                  <FormMessage />
                </FormItem>
              )}
            />
          </>
        );
      }}
    </FormDialog>
  );
}

// ─── ControllerPicker · a field that names a controller FreeSDN already manages ───

/** Shows the controllers by name and stores the id. The remaining props come from FormControl. */
function ControllerPicker({ id, controllerType, placeholder, value, onChange, ...control }: {
  id: string; controllerType?: string; placeholder: string; value: string; onChange: (value: string) => void;
}) {
  const { t } = useTranslation('backup');
  const { data, isLoading, isError } = useQuery({
    queryKey: ['controllers', controllerType ?? 'all', 'backup-destination'],
    queryFn: async () => (await everyController(undefined, controllerType)).items,
  });
  return (
    <Select value={value || undefined} onValueChange={onChange}>
      <SelectTrigger {...control} id={id}>
        <SelectValue placeholder={placeholder} />
      </SelectTrigger>
      <SelectContent position="popper" className="z-[200]">
        {data?.length ? (
          data.map((controller) => <SelectItem key={controller.id} value={controller.id}>{controller.name}</SelectItem>)
        ) : (
          <div className={cn('px-2 py-3 text-sm', isError ? 'text-destructive' : 'text-muted-foreground')}>
            {t(isLoading ? 'StorageLocationsPage.form.loadingControllers' : isError ? 'StorageLocationsPage.form.loadControllersFailed' : 'StorageLocationsPage.form.noControllers')}
          </div>
        )}
      </SelectContent>
    </Select>
  );
}

// ─── DynamicConfigField · renders a single dynamic field bound to form.config ───

interface DynamicConfigFieldProps {
  field: StorageTypeField;
  storageType: string;
  mode: 'create' | 'edit';
  idPrefix: string;
  showSecrets: boolean;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  form: any;
}

function DynamicConfigField({ field, storageType, mode, idPrefix, showSecrets, form }: DynamicConfigFieldProps) {
  const { t } = useTranslation('backup');
  return (
    <FormField
      control={form.control}
      name={`config.${field.name}` as `config.${string}`}
      render={({ field: rhfField }) => {
        const value = (rhfField.value as string | undefined) ?? '';
        const example = storageFieldPlaceholder(t, field);
        const placeholder = mode === 'edit'
          ? (example || t('StorageLocationsPage.dynamicField.leaveEmptyPlaceholder'))
          : example;

        return (
          <FormItem>
            <FormLabel className="text-sm" htmlFor={`${idPrefix}-${field.name}`}>
              {storageFieldLabel(t, storageType, field)}
              {mode === 'create' && field.required && <span className="text-destructive ml-1">*</span>}
            </FormLabel>
            <FormControl>
              {field.type === 'textarea' ? (
                <Textarea
                  id={`${idPrefix}-${field.name}`}
                  placeholder={placeholder}
                  rows={3}
                  value={value}
                  onChange={(e) => rhfField.onChange(e.target.value)}
                  onBlur={rhfField.onBlur}
                />
              ) : field.type === 'controller' ? (
                <ControllerPicker
                  id={`${idPrefix}-${field.name}`}
                  controllerType={field.controller_type}
                  placeholder={placeholder}
                  value={value}
                  onChange={rhfField.onChange}
                />
              ) : field.type === 'boolean' ? (
                <div className="flex items-center gap-2">
                  <Switch
                    id={`${idPrefix}-${field.name}`}
                    checked={value === 'true'}
                    onCheckedChange={(v) => rhfField.onChange(String(v))}
                  />
                  {/* The server does not send the stored value, so an untouched switch in an edit is not "off". */}
                  <Label htmlFor={`${idPrefix}-${field.name}`} className="text-sm text-muted-foreground">
                    {mode === 'edit' && value === ''
                      ? t('StorageLocationsPage.dynamicField.kept')
                      : value === 'true' ? t('StorageLocationsPage.dynamicField.enabled') : t('StorageLocationsPage.dynamicField.disabled')}
                  </Label>
                </div>
              ) : (
                <Input
                  id={`${idPrefix}-${field.name}`}
                  type={
                    field.type === 'password' && !showSecrets
                      ? 'password'
                      : field.type === 'number'
                      ? 'number'
                      : 'text'
                  }
                  autoComplete="new-password"
                  placeholder={placeholder}
                  value={value}
                  onChange={(e) => rhfField.onChange(e.target.value)}
                  onBlur={rhfField.onBlur}
                />
              )}
            </FormControl>
            <FormMessage />
          </FormItem>
        );
      }}
    />
  );
}
