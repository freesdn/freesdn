// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
//
// Fabric cockpit, the visual builder for the universal app-interconnect.
// Browse the catalog (event sources + operation targets across every module)
// and author Connections (source event -> step chain) that fire on the live bus.
import { useMemo, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Trans, useTranslation } from 'react-i18next';
import {
  ArrowRight,
  ChevronDown,
  History,
  Loader2,
  Lock,
  Paperclip,
  Pencil,
  Play,
  Plus,
  Power,
  Radio,
  Search,
  ShieldAlert,
  Trash2,
  Workflow,
  Zap,
} from 'lucide-react';

import {
  fabricApi,
  type FabricCatalog,
  type FabricConnection,
  type FabricEvent,
  type FabricOperation,
  type FabricRun,
  type FabricSuggestedTarget,
} from '@/lib/api/fabric';
import { ViewOnlyNote } from '@/components/auth/writeAccess';
import { getApiErrorMessage } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { PageHeader } from '@/components/layout';
import { CapabilityMaturityBadge } from '@/components/ui/capability-maturity-badge';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { EmptyState, ErrorState, InlineErrorBanner } from '@/components/ui/empty-state';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { Tabs, TabsContent, TabsList, TabsTrigger, TabCount } from '@/components/ui/tabs';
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
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import {
  FabricFlowCanvas,
  LiveActionBadge,
  PermissionSummary,
  TargetPicker,
  TierBadge,
  filesBefore,
  fitsStep,
  handoff,
} from './fabricFlow';
import { sentences } from '@/lib/sentences';
import { useAuthStore } from '@/stores/authStore';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { pressable, PRESSABLE_FOCUS } from '@/lib/pressable';
import { cn } from '@/lib/utils';
import { formatElapsedMs } from '@/lib/duration';
import { CONDITIONS_EXAMPLE, isConditionGroup } from './conditionGroup';

interface DraftStep {
  operation_id: string;
  params: string; // JSON text the operator edits
  continue_on_error: boolean;
}

const EMPTY_STEP: DraftStep = { operation_id: '', params: '{}', continue_on_error: false };

export default function FabricPage() {
  const { t } = useTranslation('fabric');
  const { toast } = useToast();
  const queryClient = useQueryClient();
  // The tab lives in the address, so a reload or a shared link opens it.
  const navigate = useNavigate();
  const { tab: urlTab } = useParams<{ tab?: string }>();
  const tab = urlTab === 'catalog' ? 'catalog' : 'connections';
  // The server's own rule (fabric.py `_require_author`): creating, changing, testing and deleting take an organization admin.
  const mayAuthorHere = useAuthStore((s) => !s.user || s.user.is_superuser || s.user.is_org_admin);
  const setTab = (v: string) => navigate(v === 'connections' ? '/fabric' : `/fabric/${v}`, { replace: true });
  const [catalogSearch, setCatalogSearch] = useState('');
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<FabricConnection | null>(null);
  const [runsFor, setRunsFor] = useState<FabricConnection | null>(null);
  const [testFor, setTestFor] = useState<FabricConnection | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<FabricConnection | null>(null);

  // ── data ────────────────────────────────────────────────────────────────
  const catalogQ = useQuery<FabricCatalog>({
    queryKey: ['fabric-catalog'],
    queryFn: async () => (await fabricApi.getCatalog()).data,
  });
  const connectionsQ = useQuery<FabricConnection[]>({
    queryKey: ['fabric-connections'],
    queryFn: async () => (await fabricApi.listConnections()).data.connections ?? [],
    refetchInterval: 30_000,
  });

  const catalog = catalogQ.data;
  const connections = connectionsQ.data ?? [];

  // ── form state ──────────────────────────────────────────────────────────
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [sourceEvent, setSourceEvent] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [steps, setSteps] = useState<DraftStep[]>([{ ...EMPTY_STEP }]);
  const [conditions, setConditions] = useState(''); // optional JSON text
  const [cooldownSeconds, setCooldownSeconds] = useState(0);
  // Which step the visual canvas has focused (clicking a flow node selects it).
  const [selectedStepIndex, setSelectedStepIndex] = useState<number | null>(0);

  // Negotiator matchmaking: once a source event is chosen, fetch the operations
  // compatible with it so the step picker can recommend (and gate) targets. Falls
  // back to the full catalog before a source is picked / while loading.
  const suggestQ = useQuery({
    queryKey: ['fabric-suggest', sourceEvent],
    queryFn: async () => (await fabricApi.suggestTargets(sourceEvent)).data,
    enabled: dialogOpen && !!sourceEvent,
    staleTime: 60_000,
  });
  const suggestedTargets = suggestQ.data?.targets;
  const hasPermission = useAuthStore((s) => s.hasPermission);
  const myId = useAuthStore((s) => s.user?.id);
  // The server's own rule for a step (fabric.py suggest_targets `_allowed`), for the operations it did not list.
  const mayAuthor = (o: FabricOperation) =>
    o.permission === null ? o.tier === 'native' && !o.write : hasPermission(o.permission);

  // Lookups for the visual builder (canvas / target picker / permission summary).
  const opById = useMemo(() => {
    const m = new Map<string, FabricOperation>();
    for (const o of catalog?.operations ?? []) m.set(o.id, o);
    return m;
  }, [catalog]);
  const suggestById = useMemo(() => {
    const m = new Map<string, FabricSuggestedTarget>();
    for (const st of suggestedTargets ?? []) m.set(st.id, st);
    return m;
  }, [suggestedTargets]);
  // Resolve op metadata (prefer the negotiator-annotated suggestion).
  const resolveOp = (id: string) => suggestById.get(id) ?? opById.get(id) ?? null;
  // Whether the caller may author a step with this op. Unknown (no suggestion
  // loaded yet) is optimistically true, the backend re-gates on save.
  const isAllowed = (id: string) => {
    const st = suggestById.get(id);
    if (st) return st.allowed;
    const op = opById.get(id);
    return suggestedTargets && op ? mayAuthor(op) : true;
  };
  // The chosen source event's catalog descriptor (for the canvas trigger node).
  const eventForSource =
    suggestQ.data?.event ??
    (catalog?.events ?? []).find((e) => e.event_type === sourceEvent) ??
    null;

  // The operations a step can use: the negotiator's list for the chosen source event, which knows only the event, plus
  // those that work with what the steps before it hand on (store a file after a snapshot). Before a source event is
  // chosen / while suggestions load it is the full catalog, optimistically selectable.
  const targetsFor = (index: number): FabricSuggestedTarget[] => {
    const operations = catalog?.operations ?? [];
    const files = filesBefore(index, eventForSource, steps, resolveOp);
    const annotate = (o: FabricOperation, allowed: boolean): FabricSuggestedTarget => ({
      ...o,
      match: handoff(files, o.accepts).kind,
      allowed,
    });
    if (!suggestedTargets) return operations.map((o) => annotate(o, true));
    return [
      ...suggestedTargets.map((o) => annotate(o, o.allowed)),
      ...operations
        .filter((o) => !suggestById.has(o.id) && fitsStep(files, o.accepts))
        .map((o) => annotate(o, mayAuthor(o))),
    ].sort(
      // The server's order: what can be used, then what takes the file, then by name.
      (a, b) =>
        Number(!a.allowed) - Number(!b.allowed) ||
        Number(a.match !== 'artifact') - Number(b.match !== 'artifact') ||
        (a.id < b.id ? -1 : 1),
    );
  };
  /** The same, with the step's current selection always present, so editing never silently drops it. */
  const buildOpOptions = (index: number): FabricSuggestedTarget[] => {
    const targets = targetsFor(index);
    const current = opById.get(steps[index].operation_id);
    return current && !targets.some((o) => o.id === current.id)
      ? [{ ...current, match: 'data', allowed: true }, ...targets]
      : targets;
  };
  /** The step's operation needs a file, and nothing before it makes one: the server then fails the step. */
  const lacksFile = (index: number) => {
    if (!suggestedTargets) return false;
    const op = resolveOp(steps[index].operation_id);
    return !!op && !fitsStep(filesBefore(index, eventForSource, steps, resolveOp), op.accepts);
  };

  const firstStepTargets = targetsFor(0);

  const resetForm = () => {
    setName('');
    setDescription('');
    setSourceEvent('');
    setEnabled(true);
    setSteps([{ ...EMPTY_STEP }]);
    setConditions('');
    setCooldownSeconds(0);
    setSelectedStepIndex(0);
  };

  const openCreate = () => {
    setEditing(null);
    resetForm();
    setDialogOpen(true);
  };

  // A connection acts as whoever made it, and from the moment somebody else saves it switched on, as that person.
  const rightsNote = editing && editing.created_by !== myId ? 'FabricPage.dialog.rightsOther' : 'FabricPage.dialog.rightsYours';

  const openEdit = (c: FabricConnection) => {
    setEditing(c);
    setName(c.name);
    setDescription(c.description ?? '');
    setSourceEvent(c.source_event);
    setEnabled(c.enabled);
    const mappedSteps = (c.steps ?? []).map((s) => ({
      operation_id: s.operation_id,
      params: JSON.stringify(s.params ?? {}, null, 2),
      continue_on_error: s.continue_on_error ?? false,
    }));
    // `.map` always returns an array (never falsy), so guard on length to keep at
    // least one editable row for a connection that somehow has no steps.
    setSteps(mappedSteps.length ? mappedSteps : [{ ...EMPTY_STEP }]);
    setConditions(c.conditions ? JSON.stringify(c.conditions, null, 2) : '');
    setCooldownSeconds(c.cooldown_seconds ?? 0);
    setSelectedStepIndex(0);
    setDialogOpen(true);
  };

  // Add a step and focus it in the visual canvas.
  const addStep = () => {
    setSteps((prev) => {
      setSelectedStepIndex(prev.length);
      return [...prev, { ...EMPTY_STEP }];
    });
  };

  // ── mutations ───────────────────────────────────────────────────────────
  const createMut = useMutation({
    mutationFn: (body: Parameters<typeof fabricApi.createConnection>[0]) =>
      fabricApi.createConnection(body),
    onSuccess: (_res, body) => {
      queryClient.invalidateQueries({ queryKey: ['fabric-connections'] });
      toast({ title: t('FabricPage.toast.created'), description: body.enabled ? t('FabricPage.toast.createdDescription') : t('FabricPage.toast.savedDisabled') });
      setDialogOpen(false);
      resetForm();
    },
    onError: (err) =>
      toast({ title: t('FabricPage.toast.createFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const updateMut = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Partial<Parameters<typeof fabricApi.createConnection>[0]> }) =>
      fabricApi.updateConnection(id, body),
    onSuccess: (_res, { body }) => {
      queryClient.invalidateQueries({ queryKey: ['fabric-connections'] });
      toast({ title: t('FabricPage.toast.updated'), description: body.enabled ? t('FabricPage.toast.updatedDescription') : t('FabricPage.toast.savedDisabled') });
      setDialogOpen(false);
      setEditing(null);
      resetForm();
    },
    onError: (err) =>
      toast({ title: t('FabricPage.toast.updateFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const toggleMut = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      fabricApi.updateConnection(id, { enabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['fabric-connections'] }),
    onError: (err) =>
      toast({ title: t('FabricPage.toast.toggleFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => fabricApi.deleteConnection(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['fabric-connections'] });
      toast({ title: t('FabricPage.toast.deleted') });
      setDeleteTarget(null);
    },
    onError: (err) =>
      toast({ title: t('FabricPage.toast.deleteFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const testMut = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: Record<string, unknown> }) => fabricApi.testConnection(id, payload),
    onSuccess: (res, { id }) => {
      const run = res.data as { success?: boolean; error?: string; steps?: Array<Record<string, unknown>> };
      const ran = run.steps ?? [];
      const failed = ran.find((s) => s.error);
      const staged = ran.filter((s) => s.staged_change_id).length;
      toast({
        title: run.success ? t('FabricPage.toast.testSucceeded') : t('FabricPage.toast.testWithErrors'),
        description: failed
          ? `${String(failed.operation_id ?? '')}: ${String(failed.error)}`
          : run.error || [
              t('FabricPage.toast.testSteps', { count: ran.length }),
              staged > 0 && t('FabricPage.toast.testStaged', { count: staged }),
            ].filter(Boolean).join(' '),
        variant: run.success ? 'default' : 'destructive',
      });
      setTestFor(null);
      queryClient.invalidateQueries({ queryKey: ['fabric-connections'] });
      queryClient.invalidateQueries({ queryKey: ['fabric-runs', id] });
    },
    onError: (err) =>
      toast({ title: t('FabricPage.toast.testFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  // ── submit (create or edit) ───────────────────────────────────────────────
  const submitDialog = () => {
    if (!name.trim()) {
      toast({ title: t('FabricPage.toast.nameRequired'), variant: 'destructive' });
      return;
    }
    if (!sourceEvent) {
      toast({ title: t('FabricPage.toast.pickSource'), variant: 'destructive' });
      return;
    }
    const parsedSteps = [];
    for (let i = 0; i < steps.length; i++) {
      const s = steps[i];
      if (!s.operation_id) {
        toast({ title: t('FabricPage.toast.stepPickOperation', { n: i + 1 }), variant: 'destructive' });
        return;
      }
      let params: Record<string, unknown>;
      try {
        const parsed = s.params.trim() ? JSON.parse(s.params) : {};
        if (typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not an object');
        params = parsed;
      } catch {
        toast({ title: t('FabricPage.toast.stepParamsJson', { n: i + 1 }), variant: 'destructive' });
        return;
      }
      parsedSteps.push({ operation_id: s.operation_id, params, continue_on_error: s.continue_on_error });
    }

    let parsedConditions: Record<string, unknown> | null = null;
    if (conditions.trim()) {
      try {
        parsedConditions = JSON.parse(conditions);
        if (typeof parsedConditions !== 'object' || Array.isArray(parsedConditions)) {
          throw new Error('not an object');
        }
      } catch {
        toast({ title: t('FabricPage.toast.conditionsJson'), variant: 'destructive' });
        return;
      }
      if (!isConditionGroup(parsedConditions)) {
        toast({ title: t('FabricPage.toast.conditionsShape'), description: t('FabricPage.toast.conditionsShapeHint'), variant: 'destructive' });
        return;
      }
    }

    const body = {
      name: name.trim(),
      description: description.trim() || null,
      source_event: sourceEvent,
      enabled,
      steps: parsedSteps,
      conditions: parsedConditions,
      cooldown_seconds: Math.max(0, Math.floor(cooldownSeconds) || 0),
    };
    if (editing) {
      updateMut.mutate({ id: editing.id, body });
    } else {
      createMut.mutate(body);
    }
  };

  // ── columns ───────────────────────────────────────────────────────────────
  const columns: DataTableColumn<FabricConnection>[] = useMemo(
    () => [
      {
        id: 'name',
        header: t('FabricPage.columns.connection'),
        accessorFn: (c) => `${c.name} ${c.source_event}`,
        className: 'min-w-[260px]',
        cell: (c) => (
          <div>
            <div className="font-medium">{c.name}</div>
            {c.description && <div className="text-xs text-muted-foreground">{c.description}</div>}
          </div>
        ),
      },
      {
        id: 'wire',
        header: t('FabricPage.columns.wire'),
        sortable: false,
        cell: (c) => (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Badge variant="outline" className="font-mono">{c.source_event}</Badge>
            <ArrowRight className="h-3 w-3 text-muted-foreground" />
            <span className="text-muted-foreground">
              {c.steps.map((s) => s.operation_id).join(' → ') || '-'}
            </span>
          </div>
        ),
      },
      {
        id: 'enabled',
        header: t('FabricPage.columns.status'),
        accessorFn: (c) => (c.enabled ? 1 : 0),
        cell: (c) => (
          <Badge variant={c.enabled ? 'success' : 'muted'}>{c.enabled ? t('FabricPage.status.enabled') : t('FabricPage.status.disabled')}</Badge>
        ),
      },
      {
        id: 'runs',
        header: t('FabricPage.columns.runs'),
        accessorFn: (c) => c.run_count,
        cell: (c) => (
          <div className="text-xs whitespace-nowrap">
            <div>{t('FabricPage.runCount', { count: c.run_count, n: c.run_count.toLocaleString(formatLocale()) })}</div>
            {c.last_run_at && (
              <div className="text-muted-foreground">{formatDateTime(new Date(c.last_run_at))}</div>
            )}
          </div>
        ),
      },
      {
        id: 'actions',
        header: '',
        sortable: false,
        className: 'w-[200px] text-right',
        cell: (c) => (
          <div className="flex justify-end gap-1">
            {/* Icons only: with words this sticky column lay over the date of the last run. */}
            {[
              { label: t('FabricPage.actions.test'), icon: Play, onClick: () => setTestFor(c), disabled: !mayAuthorHere || !catalog },
              { label: t('FabricPage.actions.runs'), icon: History, onClick: () => setRunsFor(c) },
              { label: t('FabricPage.actions.edit'), icon: Pencil, onClick: () => openEdit(c), disabled: !mayAuthorHere || !catalog },
              {
                label: c.enabled ? t('FabricPage.actions.disable') : t('FabricPage.actions.enable'),
                icon: Power,
                onClick: () => toggleMut.mutate({ id: c.id, enabled: !c.enabled }),
                disabled: !mayAuthorHere || toggleMut.isPending,
              },
            ].map(({ label, icon: Icon, onClick, disabled }) => (
              <Button key={label} variant="ghost" size="icon" title={label} aria-label={t('FabricPage.actions.named', { action: label, name: c.name })} onClick={onClick} disabled={disabled}>
                <Icon className="h-4 w-4" />
              </Button>
            ))}
            <Button
              variant="ghost"
              size="icon"
              disabled={!mayAuthorHere}
              onClick={() => setDeleteTarget(c)}
              title={t('FabricPage.deleteDialog.confirm')}
              aria-label={t('FabricPage.actions.delete', { name: c.name })}
            >
              <Trash2 className="h-4 w-4 text-destructive" />
            </Button>
          </div>
        ),
      },
    ],
    [t, toggleMut, catalog, mayAuthorHere],
  );

  // ── catalog groupings ──────────────────────────────────────────────────────
  const catalogNeedle = catalogSearch.trim().toLowerCase();
  const catalogEmpty = !catalog
    ? t('FabricPage.catalog.notRead')
    : catalogNeedle ? t('FabricPage.catalog.noMatch') : t('FabricPage.catalog.none');
  const eventsByProvider = useMemo(
    () =>
      groupBy(
        (catalog?.events ?? []).filter(
          (e) =>
            !catalogNeedle ||
            e.event_type.toLowerCase().includes(catalogNeedle) ||
            e.title.toLowerCase().includes(catalogNeedle) ||
            e.provider_id.toLowerCase().includes(catalogNeedle),
        ),
        (e) => e.provider_id,
      ),
    [catalog, catalogNeedle],
  );
  const opsByProvider = useMemo(
    () =>
      groupBy(
        (catalog?.operations ?? []).filter(
          (o) =>
            !catalogNeedle ||
            o.id.toLowerCase().includes(catalogNeedle) ||
            o.title.toLowerCase().includes(catalogNeedle) ||
            o.provider_id.toLowerCase().includes(catalogNeedle),
        ),
        (o) => o.provider_id,
      ),
    [catalog, catalogNeedle],
  );

  if (connectionsQ.isError && !connectionsQ.data) {
    return (
      <div className="space-y-6">
        <PageHeader icon={Workflow} title={t('FabricPage.header.title')} />
        <ErrorState error={connectionsQ.error} message={t('FabricPage.errors.loadFailed')} onRetry={() => connectionsQ.refetch()} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Workflow}
        title={t('FabricPage.header.title')}
        titleBadge={<CapabilityMaturityBadge capabilityId="fabric" />}
        description={t('FabricPage.header.description')}
        onRefresh={() => Promise.all([connectionsQ.refetch(), catalogQ.refetch()])}
        refreshing={connectionsQ.isLoading || catalogQ.isFetching}
        actions={
          <Button onClick={openCreate} disabled={!mayAuthorHere || !catalog}>
            <Plus className="mr-2 h-4 w-4" /> {t('FabricPage.header.create')}
          </Button>
        }
      />

      <ViewOnlyNote show={!mayAuthorHere} />
      {catalogQ.isError && !catalog && (
        <InlineErrorBanner onRetry={() => void catalogQ.refetch()}>{t('FabricPage.errors.catalogFailed')}</InlineErrorBanner>
      )}

      <Tabs value={tab} onValueChange={setTab} className="space-y-6">
        <TabsList>
          <TabsTrigger value="connections">
            {t('FabricPage.tabs.connections')}
            {connections.length > 0 && <TabCount>{connections.length}</TabCount>}
          </TabsTrigger>
          <TabsTrigger value="catalog">
            {t('FabricPage.tabs.catalog')}{' '}
            {catalog && (
              <span className="ml-1 text-muted-foreground">
                ({t('FabricPage.tabs.catalogCounts', { sources: t('common:Counted.sources', { count: catalog.events.length }), ops: t('common:Counted.operations', { count: catalog.operations.length }) })})
              </span>
            )}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="connections" className="mt-0 space-y-4">
          {connections.length === 0 && !connectionsQ.isLoading ? (
            <EmptyState
              icon={Workflow}
              title={t('FabricPage.empty.title')}
              description={t('FabricPage.empty.description')}
              action={catalog && mayAuthorHere ? { label: t('FabricPage.header.create'), onClick: openCreate, icon: Plus } : undefined}
            />
          ) : (
            <DataTable
              data={connections}
              columns={columns}
              isLoading={connectionsQ.isLoading}
              searchable
              itemName={t('FabricPage.itemNamePlural')}
              paginated
              defaultPageSize={25}
              getRowId={(c) => c.id}
            />
          )}
        </TabsContent>

        <TabsContent value="catalog" className="mt-0 space-y-8">
          <div className="relative max-w-sm">
            <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              value={catalogSearch}
              onChange={(e) => setCatalogSearch(e.target.value)}
              placeholder={t('FabricPage.catalog.search')}
              aria-label={t('FabricPage.catalog.search')}
              className="pl-8"
            />
          </div>
          <CatalogSection
            icon={Radio}
            title={t('FabricPage.catalog.eventsTitle')}
            subtitle={t('FabricPage.catalog.eventsSubtitle')}
            loadingLabel={t('FabricPage.catalog.loading')}
            grouped={eventsByProvider}
            render={(e) => (
              <div key={e.event_type} className="flex items-start justify-between gap-3 rounded-md border border-border p-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <code className="text-xs font-medium">{e.event_type}</code>
                    <TierBadge tier={e.tier} />
                    {e.produces?.length > 0 && <Badge variant="outline" className="text-[10px]">{e.produces.join(', ')}</Badge>}
                  </div>
                  <div className="text-xs text-muted-foreground">{e.title}</div>
                </div>
              </div>
            )}
            loading={catalogQ.isLoading}
            emptyLabel={catalogEmpty}
          />
          <CatalogSection
            icon={Zap}
            title={t('FabricPage.catalog.opsTitle')}
            subtitle={t('FabricPage.catalog.opsSubtitle')}
            loadingLabel={t('FabricPage.catalog.loading')}
            grouped={opsByProvider}
            render={(o) => (
              <div key={o.id} className="flex items-start justify-between gap-3 rounded-md border border-border p-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="text-xs font-medium">{o.id}</code>
                    <TierBadge tier={o.tier} />
                    {o.write && (
                      <Badge variant="destructive" className="text-[10px]">
                        <ShieldAlert className="mr-1 h-3 w-3" /> {t('FabricPage.catalog.writesStaged')}
                      </Badge>
                    )}
                    {o.live_action && <LiveActionBadge />}
                    {o.permission && <Badge variant="muted" className="text-[10px]">{o.permission}</Badge>}
                  </div>
                  <div className="text-xs text-muted-foreground">{o.title}</div>
                </div>
              </div>
            )}
            loading={catalogQ.isLoading}
            emptyLabel={catalogEmpty}
          />
        </TabsContent>
      </Tabs>

      {/* Create / edit dialog */}
      <Dialog
        open={dialogOpen}
        onOpenChange={(o) => {
          setDialogOpen(o);
          if (!o) {
            setEditing(null);
            resetForm();
          }
        }}
      >
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-4xl">
          <DialogHeader>
            <DialogTitle>{editing ? t('FabricPage.dialog.editTitle') : t('FabricPage.dialog.createTitle')}</DialogTitle>
            <DialogDescription>{sentences(t('FabricPage.dialog.description'), t(rightsNote))}</DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); submitDialog(); }}>

          <div className="min-w-0 space-y-4">
            <div className="grid gap-2">
              <Label htmlFor="fabric-name">{t('FabricPage.dialog.name')}</Label>
              <Input
                id="fabric-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t('FabricPage.dialog.namePlaceholder')}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="fabric-description">{t('FabricPage.dialog.descriptionLabel')}</Label>
              <Input id="fabric-description" value={description} onChange={(e) => setDescription(e.target.value)} />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="fabric-source">{t('FabricPage.dialog.sourceEvent')}</Label>
              <Select value={sourceEvent} onValueChange={setSourceEvent}>
                <SelectTrigger id="fabric-source"><SelectValue placeholder={t('FabricPage.dialog.sourcePlaceholder')} /></SelectTrigger>
                <SelectContent>
                  {(catalog?.events ?? []).map((e) => (
                    <SelectItem key={e.event_type} value={e.event_type}>
                      {e.event_type}, {e.title}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {sourceEvent && suggestQ.data && (
                <p className="text-xs text-muted-foreground">
                  {t('FabricPage.dialog.compatible', {
                    count: firstStepTargets.length,
                    allowed: firstStepTargets.filter((o) => o.allowed).length,
                  })}
                  {suggestQ.data.event?.produces?.length ? (
                    <>
                      {' '}
                      <Trans
                        i18nKey="FabricPage.dialog.produces"
                        t={t}
                        values={{ media: suggestQ.data.event.produces.join(', ') }}
                        components={{ code: <code /> }}
                      />
                    </>
                  ) : null}
                </p>
              )}
            </div>

            {/* Visual flow: trigger → step chain, with artifact/data hand-off */}
            <div className="grid gap-2">
              <Label>{t('FabricPage.dialog.flow')}</Label>
              <FabricFlowCanvas
                sourceEvent={sourceEvent}
                event={eventForSource}
                steps={steps}
                resolveOp={resolveOp}
                isAllowed={isAllowed}
                selectedIndex={selectedStepIndex}
                onSelectStep={setSelectedStepIndex}
                onAddStep={addStep}
              />
              <p className="text-xs text-muted-foreground">
                <Trans
                  i18nKey="FabricPage.dialog.flowHelp"
                  t={t}
                  components={{
                    strong: <span className="font-medium" />,
                    clip: <Paperclip className="inline h-3 w-3 text-info" aria-hidden="true" />,
                  }}
                />
              </p>
            </div>

            <PermissionSummary steps={steps} resolveOp={resolveOp} isAllowed={isAllowed} />

            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <Label>{t('FabricPage.dialog.steps')}</Label>
                <Button type="button" variant="outline" size="sm" onClick={addStep}>
                  <Plus className="mr-1 h-3.5 w-3.5" /> {t('FabricPage.dialog.addStep')}
                </Button>
              </div>
              {steps.map((s, i) => {
                const options = buildOpOptions(i);
                const isSel = selectedStepIndex === i;
                return (
                  <div
                    key={i}
                    onClick={() => setSelectedStepIndex(i)} {...pressable(() => setSelectedStepIndex(i), { role: null })}
                    className={cn(`space-y-2 rounded-md border p-3 ${
                      isSel ? 'border-primary ring-2 ring-primary/30' : 'border-border'
                    }`, PRESSABLE_FOCUS)}
                  >
                    <div className="flex items-center gap-2">
                      <span className="text-xs text-muted-foreground">#{i + 1}</span>
                      <Select
                        value={s.operation_id}
                        onValueChange={(v) => setSteps(steps.map((x, j) => (j === i ? { ...x, operation_id: v } : x)))}
                      >
                        <SelectTrigger className="min-w-0 flex-1" aria-label={t('FabricPage.dialog.stepNumber', { n: i + 1 })}>
                          <SelectValue placeholder={t('FabricPage.dialog.pickOperation')} />
                        </SelectTrigger>
                        <SelectContent>
                          {options.map((o) => (
                            <SelectItem key={o.id} value={o.id} disabled={!o.allowed}>
                              <span className="flex items-center gap-1.5">
                                {o.match === 'artifact' && <Paperclip className="h-3 w-3 text-info" />}
                                {!o.allowed && <Lock className="h-3 w-3 text-muted-foreground" />}
                                <span className="font-mono text-xs">{o.id}</span>
                                <TierBadge tier={o.tier} />
                                {o.write && <span className="text-[10px] text-destructive">{t('FabricPage.dialog.writes')}</span>}
                                {o.live_action && <span className="text-[10px] text-warning">{t('FabricPage.flow.actsAtOnce')}</span>}
                                {!o.allowed && (
                                  <span className="text-[10px] text-muted-foreground">
                                    {o.permission
                                      ? t('FabricPage.dialog.needsPermission', { permission: o.permission })
                                      : t('FabricPage.dialog.notWirable')}
                                  </span>
                                )}
                              </span>
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                      {steps.length > 1 && (
                        <Button type="button"
                          variant="ghost"
                          size="icon"
                          aria-label={t('FabricPage.dialog.removeStep', { n: i + 1 })}
                          onClick={() => {
                            setSteps(steps.filter((_, j) => j !== i));
                            setSelectedStepIndex((cur) =>
                              cur === null ? null : Math.max(0, Math.min(cur, steps.length - 2)),
                            );
                          }}
                        >
                          <Trash2 className="h-4 w-4 text-destructive" />
                        </Button>
                      )}
                    </div>

                    {lacksFile(i) && (
                      <p role="status" className="text-xs text-warning">{t('FabricPage.dialog.noFile')}</p>
                    )}

                    <Collapsible open={isSel} onOpenChange={(o) => setSelectedStepIndex(o ? i : null)}>
                      <CollapsibleTrigger className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
                        <ChevronDown className="h-3 w-3" /> {t('FabricPage.dialog.browseCompatible')}
                      </CollapsibleTrigger>
                      <CollapsibleContent className="pt-2">
                        <TargetPicker
                          targets={options}
                          value={s.operation_id}
                          onPick={(id) =>
                            setSteps(steps.map((x, j) => (j === i ? { ...x, operation_id: id } : x)))
                          }
                        />
                      </CollapsibleContent>
                    </Collapsible>

                    <Textarea spellCheck={false}
                      rows={3}
                      className="font-mono text-xs"
                      aria-label={t('FabricPage.dialog.stepParams', { n: i + 1 })}
                      value={s.params}
                      onChange={(e) => setSteps(steps.map((x, j) => (j === i ? { ...x, params: e.target.value } : x)))}
                      placeholder='{"camera_id": "{{trigger.camera_id}}"}'
                    />
                    <label className="flex items-center gap-2 text-xs text-muted-foreground">
                      <input
                        type="checkbox"
                        checked={s.continue_on_error}
                        onChange={(e) => setSteps(steps.map((x, j) => (j === i ? { ...x, continue_on_error: e.target.checked } : x)))}
                      />
                      {t('FabricPage.dialog.continueOnError')}
                    </label>
                  </div>
                );
              })}
              <p className="text-xs text-muted-foreground">
                <Trans
                  i18nKey="FabricPage.dialog.paramsHelp"
                  t={t}
                  values={{ trigger: '{{trigger.<field>}}', steps: '{{steps.0.output.<field>}}' }}
                  components={{
                    clip: <Paperclip className="mr-1 inline h-3 w-3 text-info" aria-hidden="true" />,
                    code: <code />,
                  }}
                />
              </p>
            </div>

            <div className="grid gap-2">
              <Label htmlFor="fabric-conditions">{t('FabricPage.dialog.conditions')}</Label>
              <Textarea spellCheck={false}
                id="fabric-conditions"
                rows={3}
                className="font-mono text-xs"
                value={conditions}
                onChange={(e) => setConditions(e.target.value)}
                placeholder={CONDITIONS_EXAMPLE}
              />
              <p className="text-xs text-muted-foreground">
                {t('FabricPage.dialog.conditionsHelp')}
              </p>
            </div>

            <div className="grid gap-2">
              <Label htmlFor="fabric-cooldown">{t('FabricPage.dialog.cooldown')}</Label>
              <IntegerInput
                id="fabric-cooldown"
                min={0}
                max={86_400}
                value={cooldownSeconds}
                onValueChange={(n) => setCooldownSeconds(n)}
                className="w-40"
              />
              <p className="text-xs text-muted-foreground">
                {t('FabricPage.dialog.cooldownHelp')}
              </p>
            </div>

            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
              {editing ? t('FabricPage.dialog.enabled') : t('FabricPage.dialog.enableNow')}
            </label>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setDialogOpen(false)}>{t('FabricPage.dialog.cancel')}</Button>
            <Button type="submit" disabled={createMut.isPending || updateMut.isPending}>
              {(createMut.isPending || updateMut.isPending) && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              {editing ? t('FabricPage.dialog.save') : t('FabricPage.dialog.create')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {testFor && (
        <TestDialog
          key={testFor.id}
          connection={testFor}
          event={(catalog?.events ?? []).find((e) => e.event_type === testFor.source_event)}
          operations={opById}
          pending={testMut.isPending}
          onRun={(payload) => testMut.mutate({ id: testFor.id, payload })}
          onClose={() => setTestFor(null)}
        />
      )}

      {/* Runs dialog */}
      <RunsDialog connection={runsFor} onClose={() => setRunsFor(null)} />

      {/* Delete confirm */}
      <AlertDialog open={!!deleteTarget} pending={deleteMut.isPending} onOpenChange={(o) => !o && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('FabricPage.deleteDialog.title')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('FabricPage.deleteDialog.description', { name: deleteTarget?.name ?? '' })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('FabricPage.deleteDialog.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              disabled={deleteMut.isPending}
              onClick={(e) => {
                e.preventDefault();
                if (deleteTarget) deleteMut.mutate(deleteTarget.id);
              }}
            >
              {t('FabricPage.deleteDialog.confirm')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

function groupBy<T>(items: T[], key: (t: T) => string): Record<string, T[]> {
  const out: Record<string, T[]> = {};
  for (const it of items) {
    const k = key(it) || 'other';
    (out[k] ||= []).push(it);
  }
  return out;
}

function CatalogSection<T>({
  icon: Icon,
  title,
  subtitle,
  grouped,
  render,
  loading,
  loadingLabel,
  emptyLabel,
}: {
  icon: typeof Workflow;
  title: string;
  subtitle: string;
  loadingLabel: string;
  /** Said when there is nothing to list. */
  emptyLabel: string;
  grouped: Record<string, T[]>;
  render: (item: T) => React.ReactNode;
  loading: boolean;
}) {
  const providers = Object.keys(grouped).sort();
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2">
        <Icon className="h-4 w-4 text-muted-foreground" />
        <h2 className="text-sm font-semibold">{title}</h2>
        <span className="text-xs text-muted-foreground">{subtitle}</span>
      </div>
      {loading ? (
        <div className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> {loadingLabel}</div>
      ) : providers.length === 0 ? (
        <p className="text-sm text-muted-foreground">{emptyLabel}</p>
      ) : (
        <div className="space-y-4">
          {providers.map((p) => (
            <div key={p} className="space-y-2">
              <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{p}</div>
              <div className="grid gap-2 md:grid-cols-2">{grouped[p].map(render)}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/** The fields the event declares, empty, so the person testing sees what a step can read from {{trigger.…}}. */
function emptyPayload(event: FabricEvent | undefined): Record<string, unknown> {
  const fields = (event?.payload_schema as { properties?: Record<string, { type?: string }> } | undefined)?.properties ?? {};
  const blank: Record<string, unknown> = { number: 0, integer: 0, boolean: false, array: [], object: {} };
  return Object.fromEntries(Object.entries(fields).map(([name, field]) => [name, blank[field?.type ?? ''] ?? '']));
}

/** A test is a real run: it says so, takes the trigger data, and names the steps that act at once. */
function TestDialog({ connection, event, operations, pending, onRun, onClose }: {
  connection: FabricConnection;
  event: FabricEvent | undefined;
  operations: Map<string, FabricOperation>;
  pending: boolean;
  onRun: (payload: Record<string, unknown>) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation('fabric');
  const [text, setText] = useState(() => JSON.stringify(emptyPayload(event), null, 2));
  const [invalid, setInvalid] = useState(false);
  const live = connection.steps.map((s) => s.operation_id).filter((id) => operations.get(id)?.live_action);
  const run = () => {
    try {
      const payload = text.trim() ? JSON.parse(text) : {};
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('not an object');
      onRun(payload);
    } catch {
      setInvalid(true);
    }
  };
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="pr-8">{t('FabricPage.testDialog.title', { name: connection.name })}</DialogTitle>
          <DialogDescription>{t('FabricPage.testDialog.description')}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); run(); }}>
          <div className="min-w-0 space-y-4">
            {live.length > 0 && (
              <p className="rounded-md border border-warning/30 bg-warning/10 p-3 text-sm">
                {t('FabricPage.testDialog.live')} <code className="wrap-anywhere text-xs">{[...new Set(live)].join(', ')}</code>
              </p>
            )}
            <div className="grid gap-2">
              <Label htmlFor="fabric-test-data">{t('FabricPage.testDialog.data')}</Label>
              <Textarea
                id="fabric-test-data"
                spellCheck={false}
                rows={6}
                className="font-mono text-xs"
                value={text}
                aria-invalid={invalid}
                aria-describedby="fabric-test-data-help"
                onChange={(e) => { setText(e.target.value); setInvalid(false); }}
              />
              <p id="fabric-test-data-help" className={cn('text-xs', invalid ? 'text-destructive' : 'text-muted-foreground')}>
                {invalid ? t('FabricPage.testDialog.invalid') : t('FabricPage.testDialog.dataHelp')}
              </p>
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>{t('FabricPage.dialog.cancel')}</Button>
            <Button type="submit" disabled={pending}>
              {pending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              {t('FabricPage.testDialog.run')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function RunsDialog({ connection, onClose }: { connection: FabricConnection | null; onClose: () => void }) {
  const { t } = useTranslation('fabric');
  const runsQ = useQuery<FabricRun[]>({
    queryKey: ['fabric-runs', connection?.id],
    queryFn: async () => (await fabricApi.listRuns(connection!.id)).data.runs ?? [],
    enabled: !!connection,
  });
  return (
    <Dialog open={!!connection} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[80vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="pr-8">{t('FabricPage.runsDialog.title', { name: connection?.name ?? '' })}</DialogTitle>
          <DialogDescription>{t('FabricPage.runsDialog.description')}</DialogDescription>
        </DialogHeader>
        {runsQ.isLoading ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> {t('FabricPage.runsDialog.loading')}</div>
        ) : runsQ.isError && !runsQ.data ? (
          <ErrorState error={runsQ.error} onRetry={() => void runsQ.refetch()} variant="compact" />
        ) : (runsQ.data ?? []).length === 0 ? (
          <p className="text-sm text-muted-foreground">{t('FabricPage.runsDialog.empty')}</p>
        ) : (
          <div className="space-y-2">
            {runsQ.data?.some((r) => r.trigger_payload === '[redacted]') && (
              <p className="text-sm text-muted-foreground">{t('FabricPage.runsDialog.detailsHidden')}</p>
            )}
            {(runsQ.data ?? []).map((r) => (
              <div key={r.id} className="rounded-md border border-border p-3 text-xs">
                <div className="flex items-center justify-between">
                  <Badge variant={r.success ? 'success' : 'destructive'}>{r.success ? t('FabricPage.runsDialog.success') : t('FabricPage.runsDialog.failed')}</Badge>
                  <span className="text-muted-foreground">
                    {[r.created_at ? formatDateTime(new Date(r.created_at)) : '', formatElapsedMs(r.duration_ms)].filter(Boolean).join(' · ')}
                  </span>
                </div>
                <div className="mt-1 text-muted-foreground">
                  {t('FabricPage.runsDialog.trigger')}: <code>{r.source_event_type}</code>
                </div>
                {r.error && <div className="mt-1 text-destructive">{r.error}</div>}
                {r.steps?.length > 0 && (
                  <div className="mt-1 space-y-0.5">
                    {r.steps.map((s, i) => (
                      <div key={i} className="flex items-center gap-2">
                        <Badge variant={s.success ? 'success' : 'destructive'} className="text-[10px]">
                          {String(s.operation_id ?? t('FabricPage.runsDialog.step', { n: i + 1 }))}
                        </Badge>
                        {!!s.error && <span className="text-destructive">{String(s.error)}</span>}
                        {!!s.staged_change_id && <span className="text-warning">{t('FabricPage.runsDialog.staged', { id: String(s.staged_change_id) })}</span>}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
