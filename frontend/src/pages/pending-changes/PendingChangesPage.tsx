// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Pending Changes, cross-feature staging review.
 *
 * Aggregates the staged changes of every gateway tool page (Omada) into one
 * queue, and shows the queue of any other controller or firewall. Operators
 * discard or apply; an apply is refused while read-only mode is on, and a
 * destructive one asks for a typed word. The single dashboard for "what writes are queued for the live controllers".
 */

import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { canResolveUnknownOutcome, payloadForDisplay, stagedOperationKind } from '@/lib/stagedOperation';
import { olderChangeFirst } from '@/lib/applyOrder';
import { relativeTime } from '@/lib/relativeTime';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { statusText } from '@/lib/statusText';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Inbox,
  Loader2,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  CheckCircle,
  Trash2,
} from 'lucide-react';
import { PageHeader } from '@/components/layout';
import { useMayWriteAt, ViewOnlyNote } from '@/components/auth/writeAccess';
import { APPLY_PERMISSIONS, applyPermission } from '@/lib/applyPermission';
import { Button } from '@/components/ui/button';
import { Badge, type BadgeProps } from '@/components/ui/badge';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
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
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { useConfirm } from '@/hooks';
import { Skeleton } from '@/components/ui/skeleton';
import { useToast } from '@/hooks/use-toast';
import { useSiteStore } from '@/stores/siteStore';
import { gatewayApi } from '@/lib/api/gateway';
import { checkedOnTheRouter, listDeviceChanges, type GatewayVendor } from '@/lib/api/pendingChanges';
import { isOutcomeUnknown } from '@/lib/api/errors';
import { gatewayVpnApi } from '@/lib/api/gatewayVpn';
import { gatewayFirmwareApi } from '@/lib/api/gatewayFirmware';
import { gatewayProfilesApi } from '@/lib/api/gatewayProfiles';
import { gatewayFirewallApi } from '@/lib/api/gatewayFirewall';
import { gatewayWifiApi } from '@/lib/api/gatewayWifi';
import { gatewayBulkApi } from '@/lib/api/gatewayBulk';
import { gatewayHotspotApi } from '@/lib/api/gatewayHotspot';
import { gatewayRoutingApi } from '@/lib/api/gatewayRouting';
import { gatewaySwitchAdvancedApi } from '@/lib/api/gatewaySwitchAdvanced';
import { gatewaySystemApi } from '@/lib/api/gatewaySystem';
import { describeApplyError, discardPendingChange, getApiErrorMessage } from '@/lib/api';
import type { ChangeStatus, PendingChangeResponse } from '@/lib/api/gatewayCommon';
import { everyController } from '@/lib/api/everyRow';
// Canonical "is this op destructive?" classifier (any delete + device
// restart/disable/upgrade + client forget) — shared with the drawer so both
// apply paths pass the apply-time ``confirmed`` flag the backend gate requires.
import {
  isCatastrophic,
  noteOf,
  NothingChanged,
  ServerQuestion,
  StagedChangeSummary,
  TYPED_APPLY,
  TypedApplyConfirm,
} from '@/components/gateways/PendingChangesDrawer';
import { disksErasedBy, ErasedDisks } from '@/components/gateways/ErasedDisks';
import { ProviderTaskDetailText } from '@/components/gateways/ProviderTaskDetailText';
import { GatewayControllerSitePicker } from '@/pages/gateway-firmware/GatewayControllerSitePicker';
import { formatDateTime } from '@/lib/formatLocale';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useGatewayScope } from '@/hooks/useGatewayScope';

/** One list, no tabs: only the controller and site go in the address (see useGatewayScope). */
const NO_TABS = ['changes'] as const;

const STATUSES = [
  'pending',
  'applying',
  'reconciliation_required',
  'failed',
  'applied',
  'discarded',
] as const satisfies readonly ChangeStatus[];

const STATUS_BADGE: Partial<Record<string, BadgeProps['variant']>> = {
  failed: 'destructive', applied: 'default', applying: 'outline', reconciliation_required: 'warning',
};

/** An "applied" Proxmox change is one Proxmox accepted: its task says how it ended. */
const TASK_BADGE: Record<NonNullable<PendingChangeResponse['provider_task']>['status'], BadgeProps['variant']> = {
  pending: 'outline', running: 'outline', succeeded: 'default', warnings: 'warning', failed: 'destructive', unknown: 'warning',
};

/**
 * Controllers whose changes are in one list of their own, by controller type. Omada has the lists of the gateway tool
 * pages instead (readSources). A type in neither (a recorder, a phone) queues nothing here, and a PBX is keyed by its
 * own record, on its own page: neither is offered, because "Inbox zero" would say something this page does not know.
 */
const OWN_QUEUE: Partial<Record<string, GatewayVendor>> = {
  unifi: 'unifi',
  proxmox: 'proxmox',
  truenas: 'storage',
  opnsense: 'opnsense',
  pfsense: 'pfsense',
  mikrotik: 'mikrotik',
  openwrt: 'openwrt',
};

interface QueueDevice { id: string; name: string; controller_type?: string }

/** Rows asked of each source, newest first: the most every one of the list endpoints gives. */
const SOURCE_LIMIT = 500;

/**
 * One list per kind of change. ``bulk`` holds ``bulk.*`` and ``site.*``; the system list is the controller's and
 * takes one prefix, so the site's own ``monitoring.*`` (SNMP, syslog) is asked for on its own.
 */
function readSources(controllerId: string, siteId: string | null, status: ChangeStatus) {
  const params = { status, limit: SOURCE_LIMIT };
  const system = () => gatewaySystemApi.listPending(controllerId, { ...params, feature_prefix: 'system.' });
  if (!siteId) return [system()];
  return [
    gatewayVpnApi.listPendingChanges(controllerId, siteId, params),
    gatewayFirmwareApi.listPendingChanges(controllerId, siteId, params),
    gatewayProfilesApi.listPending(controllerId, siteId, params),
    gatewayFirewallApi.listPending(controllerId, siteId, params),
    gatewayWifiApi.listPending(controllerId, siteId, params),
    gatewayBulkApi.listPending(controllerId, siteId, params),
    gatewayHotspotApi.listPending(controllerId, siteId, params),
    gatewayRoutingApi.listPending(controllerId, siteId, params),
    gatewaySwitchAdvancedApi.listPending(controllerId, siteId, params),
    system(),
    gatewaySystemApi.listPending(controllerId, { ...params, feature_prefix: 'monitoring.' }),
  ];
}

export default function PendingChangesPage() {
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  // The server's own rule (adapter_omada_vpn.py): what the change is about decides the permission.
  const mayWriteAt = useMayWriteAt();
  const mayChange = (change: PendingChangeResponse) => mayWriteAt(applyPermission(change.feature), change.site_id);
  const { controllerId, setControllerId, siteId, setSiteId } = useGatewayScope(NO_TABS);
  // The note under the header covers an account that can change nothing here; else a row says why its buttons are off.
  const viewOnly = !APPLY_PERMISSIONS.some((p) => mayWriteAt(p, siteId));
  const [statusFilter, setStatusFilter] = useRememberedState<ChangeStatus>('statusFilter', 'pending');
  const [confirmApply, setConfirmApply] = useState<PendingChangeResponse | null>(
    null,
  );
  const [confirmText, setConfirmText] = useState('');
  // What the server asked about a change it did not apply, by change id.
  const [asked, setAsked] = useState<Record<string, string>>({});
  // The question the server asked, with the change it is about: only the dialog of that very change shows it, and
  // only that one goes out ``confirmed`` for it. An earlier one is not answered with ``confirmed``.
  const [askedNow, setAskedNow] = useState<{ id: string; question: string } | null>(null);
  const question = askedNow !== null && askedNow.id === confirmApply?.id ? askedNow.question : null;
  // The device was busy (503): what the server said, with the change it is about, until the next try.
  const [notSent, setNotSent] = useState<{ id: string; text: string } | null>(null);
  const [resolveTarget, setResolveTarget] = useState<PendingChangeResponse | null>(null);
  const { toast } = useToast();
  const qc = useQueryClient();
  const { t } = useTranslation('pendingChanges');
  const confirm = useConfirm();
  useMinuteTick(); // "held: made 10 minutes ago" keeps up with the clock

  const {
    data: controllersResp,
    isLoading: controllersLoading,
    error: controllersError,
    refetch: refetchControllers,
  } = useQuery({
    queryKey: ['controllers', 'for-pending', selectedSiteId],
    queryFn: async () => ({ data: await everyController(selectedSiteId ?? undefined) }),
  });
  // The firewalls are kept apart from the controllers, and stage changes of their own.
  const {
    data: gatewaysResp,
    isLoading: gatewaysLoading,
    error: gatewaysError,
    refetch: refetchGateways,
  } = useQuery({
    queryKey: ['fw-gateways', 'for-pending', selectedSiteId],
    queryFn: () => gatewayApi.getAll({ site_id: selectedSiteId ?? undefined, limit: 200 }),
  });
  const controllers = (controllersResp?.data as { items?: QueueDevice[] })?.items ?? [];
  const devices: QueueDevice[] = [
    ...controllers.filter((c) => !c.controller_type || c.controller_type === 'omada' || OWN_QUEUE[c.controller_type]),
    ...(gatewaysResp?.data?.items ?? [])
      .filter((g) => OWN_QUEUE[g.vendor] && !controllers.some((c) => c.id === g.id))
      .map((g) => ({ id: g.id, name: g.name, controller_type: g.vendor })),
  ];
  const devicesLoading = controllersLoading || gatewaysLoading;
  // 403: this user has no firewalls to see, which is no failure.
  const firewallsFailed = !!gatewaysError && (gatewaysError as { response?: { status?: number } }).response?.status !== 403;
  const device = devices.find((d) => d.id === controllerId);
  const queueVendor = OWN_QUEUE[device?.controller_type ?? ''];
  // Without a site, an Omada controller still has changes of its own (Gateway System: SMTP, certificate, admins). Its
  // link here carries no site, and the page asked for one instead of showing them.
  const controllerOnly = !!controllerId && !queueVendor && !siteId;
  const ready = !!controllerId;

  // Aggregate from every feature endpoint
  const aggregateQuery = useQuery({
    queryKey: ['pending-changes-all', controllerId, queueVendor ?? siteId, statusFilter],
    queryFn: async () => {
      if (queueVendor) {
        const read = async (status: ChangeStatus) =>
          (await listDeviceChanges(queueVendor, controllerId!, { status, limit: SOURCE_LIMIT })).data ?? [];
        const own = await read(statusFilter);
        // A change whose Proxmox task has no known result stays "applied", and holds later ones back until a person has
        // checked it: it waits for that here too.
        const applied = queueVendor === 'proxmox' && statusFilter === 'reconciliation_required' ? await read('applied') : [];
        return {
          items: [...own, ...applied.filter(canResolveUnknownOutcome)],
          unread: 0, forbidden: 0, answered: 1, sources: 1,
          cut: own.length >= SOURCE_LIMIT || applied.length >= SOURCE_LIMIT,
        };
      }
      // allSettled (not all): one feature scope returning 403 (e.g. the
      // operator lacks firewall rights) must not blank the whole queue, so
      // the fulfilled scopes are merged and a 403 is dropped silently. Any
      // other failure is counted and shown (release gate 16): the page said
      // "Inbox zero" while every source was failing. When no scope answers,
      // the query fails and the page shows its error state.
      const settled = await Promise.allSettled(readSources(controllerId!, siteId, statusFilter));
      const rejected = settled.filter(
        (r): r is PromiseRejectedResult => r.status === 'rejected',
      );
      // The controller's own changes may be closed to this role; with no site picked there is nothing else to read yet.
      const closed = controllerOnly && (rejected[0]?.reason as { response?: { status?: number } } | undefined)?.response?.status === 403;
      if (rejected.length === settled.length && !closed) throw rejected[0].reason;
      const lists = settled.map((r) =>
        r.status === 'fulfilled' ? ((r.value.data as PendingChangeResponse[]) ?? []) : [],
      );
      // Two sources may answer the same change, and the system lists hold every site's.
      const byId = new Map(lists.flat().map((c) => [c.id, c]));
      const items = [...byId.values()]
        .filter((c) => !c.site_id || c.site_id === siteId)
        .sort(
          (a, b) =>
            new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
        );
      const forbidden = rejected.filter(
        (r) => (r.reason as { response?: { status?: number } })?.response?.status === 403,
      ).length;
      const unread = rejected.length - forbidden;
      return {
        items,
        unread,
        // A source the caller may not read (403) is not an error, but its changes are not in this list either.
        forbidden,
        answered: settled.length - rejected.length,
        sources: settled.length,
        cut: lists.some((l) => l.length >= SOURCE_LIMIT),
      };
    },
    // Which list to ask depends on what the device is.
    enabled: !!ready && !devicesLoading,
    refetchInterval: 15_000,
  });

  // Invalidate every per-feature pending-list query as well,
  // operators flipping between this page and a feature page
  // shouldn't see a "pending" badge that's actually been
  // discarded already.
  const invalidateLists = () =>
    qc.invalidateQueries({
      predicate: (q) =>
        typeof q.queryKey[0] === 'string' &&
        (q.queryKey[0] === 'pending-changes-all' ||
          q.queryKey[0].includes('-pending')),
    });

  const discardMut = useMutation({
    mutationFn: (id: string) => gatewayVpnApi.discardChange(id),
    onSuccess: () => {
      toast({
        title: t('PendingChangesPage.toasts.discarded.title'),
        variant: 'default',
      });
      invalidateLists();
    },
    onError: (e) =>
      toast({
        title: t('PendingChangesPage.toasts.discardFailed.title'),
        description: getApiErrorMessage(e),
        variant: 'destructive',
      }),
  });

  // A forced discard: it clears a change whose outcome is unknown once the operator has checked the device.
  const resolveMut = useMutation({
    mutationFn: (id: string) => discardPendingChange(id, { force: true }),
    onSuccess: () => {
      toast({ title: t('PendingChangesPage.toasts.resolved.title') });
      invalidateLists();
    },
    onError: (e) =>
      toast({
        title: t('PendingChangesPage.toasts.resolveFailed.title'),
        description: getApiErrorMessage(e),
        variant: 'destructive',
      }),
  });

  // An answer ends the dialog of its own change, never the one of another.
  const closeDialogOf = (change: PendingChangeResponse) =>
    setConfirmApply((shown) => (shown?.id === change.id ? null : shown));

  // A second press before the button is off sends nothing.
  const sending = useRef(false);
  const applyMut = useMutation({
    mutationFn: ({ change, confirmed }: { change: PendingChangeResponse; confirmed: boolean }) =>
      gatewayVpnApi.applyChange(change.id, {
        force: true,
        // Destructive ops, and those the server asked about, need the operator's
        // apply-time sign-off; the typed word in the dialog below is that.
        confirmed,
        // Sent explicitly, matching the backend default. openapi-typescript
        // runs with --default-non-nullable (its default), which marks any
        // schema field carrying a `default` as required -- correct for
        // responses, where the value is always present, and over-strict for
        // request bodies, where it may be omitted. Sending it is cheaper than
        // weakening response typing across all 674 schemas to fix one call.
        //
        // False is the safe two-step behaviour: apply now, operator reloads
        // Asterisk when there are no active calls.
        auto_reload: false,
      }),
    onSuccess: (res, { change }) => {
      // Proxmox accepting a request is not its end, and the server may add what it could not check afterwards.
      const accepted = !!res.data.provider_task;
      const note = noteOf(res.data);
      toast({
        variant: note ? 'warning' : 'default',
        title: t(accepted ? 'common:PendingChangesDrawer.provider.acceptedTitle' : 'PendingChangesPage.toasts.applied.title'),
        description: note ?? (accepted
          ? t('common:PendingChangesDrawer.provider.acceptedDescription', { gatewayName: device?.name ?? '' })
          : t('PendingChangesPage.toasts.applied.description')),
      });
      closeDialogOf(change);
      invalidateLists();
    },
    onError: (e, { change, confirmed }) => {
      const { asks, status, message } = describeApplyError(e);
      if (asks && !confirmed) {
        // Not applied and not failed: the dialog stays open with the question.
        setAsked((all) => ({ ...all, [change.id]: asks }));
        setAskedNow({ id: change.id, question: asks });
        setConfirmText('');
        return;
      }
      const checked = checkedOnTheRouter(change) && !isOutcomeUnknown(e);
      if (checked && status === 503) {
        setNotSent({ id: change.id, text: message });
        invalidateLists();
        return;
      }
      closeDialogOf(change);
      invalidateLists(); // the change may be failed or waiting for verification now
      toast({
        // Unconfirmed, the server never carries out such a delete, whatever it answers.
        title: t(checked && !confirmed ? 'CheckFirst.nothingChanged' : 'PendingChangesPage.toasts.applyRefused.title'),
        description: getApiErrorMessage(
          e,
          t('PendingChangesPage.toasts.applyRefused.title'),
        ),
        variant: 'destructive',
      });
    },
    onSettled: () => { sending.current = false; },
  });

  // The first request only has the server look at the router (see checkedOnTheRouter).
  const checksFirst = confirmApply !== null && question === null && checkedOnTheRouter(confirmApply);
  const needsTypedConfirm = confirmApply !== null && (question !== null || (isCatastrophic(confirmApply) && !checksFirst));
  const items = aggregateQuery.data?.items ?? [];
  const unreadSources = aggregateQuery.data?.unread ?? 0;
  const forbiddenSources = aggregateQuery.data?.forbidden ?? 0;
  // "Inbox zero" only when every source answered: one the caller may not read (a 403)
  // is not warned about, but it may hold changes all the same.
  const everySourceAnswered =
    aggregateQuery.data !== undefined &&
    aggregateQuery.data.answered === aggregateQuery.data.sources;

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('PendingChangesPage.header.title')}
        description={t('PendingChangesPage.header.description')}
        icon={Inbox}
      />

      <ViewOnlyNote show={viewOnly} />

      <Card>
        <CardHeader>
          <CardTitle className="text-base">
            {t('PendingChangesPage.filter.title')}
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div className="sm:col-span-2">
            <GatewayControllerSitePicker
              controllers={devices}
              controllerId={controllerId}
              onControllerChange={setControllerId}
              siteId={siteId}
              onSiteChange={setSiteId}
              loading={devicesLoading}
              error={controllersError ?? (firewallsFailed ? gatewaysError : null)}
              onRetry={() => { void refetchControllers(); void refetchGateways(); }}
              showSite={!queueVendor}
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-muted-foreground">
              {t('PendingChangesPage.filter.status')}
            </label>
            <Select value={statusFilter} onValueChange={(v) => setStatusFilter(v as ChangeStatus)}>
              <SelectTrigger aria-label={t('PendingChangesPage.filter.status')}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {STATUSES.map((s) => (
                  <SelectItem key={s} value={s}>
                    {t(`PendingChangesPage.status.${s}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          {firewallsFailed && controllers.length > 0 ? (
            <div className="sm:col-span-3">
              <ErrorState variant="compact" error={gatewaysError} message={t('PendingChangesPage.errors.firewallsFailed')} onRetry={() => refetchGateways()} />
            </div>
          ) : null}
        </CardContent>
      </Card>

      {!ready ? (
        <EmptyState
          icon={Inbox}
          title={t('PendingChangesPage.empty.pickControllerSite')}
        />
      ) : (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle className="text-base">
                {/* A count only for a list that loaded: not the last one's after a
                    failed refresh, nor a 0 before any answer. */}
                {!aggregateQuery.isSuccess
                  ? t('PendingChangesPage.header.title')
                  : items.length === 1
                    ? t('PendingChangesPage.list.countOne', {
                        count: items.length,
                      })
                    : t('PendingChangesPage.list.countOther', {
                        count: items.length,
                      })}
              </CardTitle>
              <CardDescription>
                {t('PendingChangesPage.list.gateNote')}
              </CardDescription>
            </div>
            <Button aria-label={t('common:refresh')}
              variant="ghost"
              size="sm"
              onClick={() => aggregateQuery.refetch()}
            >
              <RefreshCw className="h-4 w-4" />
            </Button>
          </CardHeader>
          <CardContent>
            {controllerOnly ? (
              <p role="status" className="mb-3 text-sm text-muted-foreground">{t('PendingChangesPage.list.noSite')}</p>
            ) : null}
            {unreadSources > 0 && !aggregateQuery.isError ? (
              <p role="alert" className="mb-3 text-sm text-warning">
                {t('PendingChangesPage.errors.someSourcesFailed', {
                  failed: unreadSources,
                  total: aggregateQuery.data?.sources ?? unreadSources,
                  count: aggregateQuery.data?.sources ?? unreadSources,
                })}
              </p>
            ) : null}
            {forbiddenSources > 0 && !aggregateQuery.isError ? (
              <p role="status" className="mb-3 text-sm text-muted-foreground">
                {t('PendingChangesPage.errors.someSourcesForbidden', {
                  count: forbiddenSources,
                  total: aggregateQuery.data?.sources ?? forbiddenSources,
                })}
              </p>
            ) : null}
            {aggregateQuery.data?.cut && !aggregateQuery.isError ? (
              <p role="status" className="mb-3 text-sm text-muted-foreground">
                {t('PendingChangesPage.list.cut', { limit: SOURCE_LIMIT })}
              </p>
            ) : null}
            {statusFilter === 'reconciliation_required' && items.length > 0 ? (
              <p className="mb-3 text-sm text-muted-foreground">
                {t('common:PendingChangesDrawer.sections.reconciliation.description')}
              </p>
            ) : null}
            {aggregateQuery.isPending ? (
              // Paused (offline) before its first answer, the query is neither loading
              // nor failed: it has no answer, so the page claims nothing.
              aggregateQuery.fetchStatus === 'paused' ? (
                <EmptyState icon={Inbox} title={t('PendingChangesPage.empty.offline')} />
              ) : (
                <Skeleton className="h-32 w-full" />
              )
            ) : aggregateQuery.isError ? (
              <ErrorState
                error={aggregateQuery.error}
                message={t('PendingChangesPage.errors.loadFailed')}
                onRetry={() => aggregateQuery.refetch()}
              />
            ) : items.length === 0 && controllerOnly ? (
              <EmptyState icon={Inbox} title={t('PendingChangesPage.empty.pickControllerSite')} />
            ) : items.length === 0 && !everySourceAnswered ? (
              // Not "Inbox zero": a source that could not be read may hold changes.
              <EmptyState
                icon={Inbox}
                title={t('PendingChangesPage.empty.noneInReadSources')}
              />
            ) : items.length === 0 ? (
              <EmptyState
                icon={CheckCircle}
                title={
                  statusFilter === 'pending'
                    ? t('PendingChangesPage.empty.inboxZero')
                    : t(`PendingChangesPage.empty.none.${statusFilter}`)
                }
                description={
                  statusFilter === 'pending'
                    ? t('PendingChangesPage.empty.noneWaiting')
                    : ''
                }
              />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('PendingChangesPage.table.feature')}</TableHead>
                    <TableHead>{t('PendingChangesPage.table.op')}</TableHead>
                    <TableHead>{t('PendingChangesPage.table.target')}</TableHead>
                    <TableHead>{t('PendingChangesPage.table.notes')}</TableHead>
                    <TableHead>{t('PendingChangesPage.table.created')}</TableHead>
                    <TableHead>{t('PendingChangesPage.table.status')}</TableHead>
                    <TableHead className="text-right">
                      {t('PendingChangesPage.table.actions')}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((it) => {
                    const task = it.status === 'applied' ? it.provider_task : null;
                    const note = it.status === 'applied' ? noteOf(it) : undefined;
                    const name = [it.feature, it.target_id].filter(Boolean).join(' ');
                    const open = it.status === 'pending' || it.status === 'reconciliation_required' || canResolveUnknownOutcome(it);
                    const refused = open && !mayChange(it) ? t('PendingChangesPage.actions.notAllowed') : undefined;
                    return (
                    <TableRow key={it.id}>
                      <TableCell className="font-mono text-xs">
                        {it.feature}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className="whitespace-nowrap">
                          {t(`common:PendingChangesDrawer.operations.${stagedOperationKind(it.feature, it.operation)}`, { defaultValue: it.operation })}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-[160px] whitespace-normal wrap-anywhere font-mono text-xs">
                        {it.target_id ?? '-'}
                      </TableCell>
                      <TableCell className="min-w-[160px] max-w-[280px] whitespace-normal break-words text-xs text-muted-foreground">
                        {it.notes ?? ''}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {formatDateTime(new Date(it.created_at))}
                      </TableCell>
                      <TableCell>
                        <Badge variant={task ? TASK_BADGE[task.status] : STATUS_BADGE[it.status] ?? 'secondary'}>
                          {task
                            ? t(`common:PendingChangesDrawer.provider.status.${task.status}`)
                            : t(`PendingChangesPage.status.${it.status}`, { defaultValue: statusText(t, it.status) })}
                        </Badge>
                        {task ? <ProviderTaskDetailText detail={task.detail} className="mt-1 max-w-[280px] text-xs" /> : null}
                        {note ? <p role="note" className="mt-1 max-w-[280px] break-words text-xs text-warning">{note}</p> : null}
                        {it.status === 'failed' && it.failure_reason ? (
                          // Whole, not cut to one line: it can list what to put back by hand.
                          <p className="mt-1 max-h-60 max-w-[280px] overflow-y-auto break-words text-xs text-destructive">
                            {it.failure_reason}
                          </p>
                        ) : null}
                        {it.status === 'pending' && asked[it.id] ? (
                          <p className="mt-1 max-w-[280px] text-xs text-warning">
                            {t('common:PendingChangesDrawer.change.asked', { question: asked[it.id] })}
                          </p>
                        ) : null}
                        {it.status === 'reconciliation_required' ? (
                          // Whole, not cut to one line: it says what to check on the device.
                          <p className="mt-1 max-w-[280px] text-xs text-warning">
                            {it.failure_reason ||
                              t('common:PendingChangesDrawer.sections.reconciliation.unknownOutcome')}
                          </p>
                        ) : null}
                        {refused && !viewOnly ? <p className="mt-1 max-w-[280px] text-xs text-muted-foreground">{refused}</p> : null}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-right space-x-1">
                        {it.status === 'pending' && (
                          <>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={async () => {
                                // The staged work is lost with one press; the drawer for the same changes asks too.
                                const ok = await confirm({
                                  title: t('common:PendingChangesDrawer.confirmDiscard.title'),
                                  description: `${t('common:PendingChangesDrawer.confirmDiscard.body')} ${it.feature}${it.target_id ? ` (${it.target_id})` : ''}`,
                                  confirmLabel: t('common:PendingChangesDrawer.actions.discard'),
                                  destructive: true,
                                });
                                if (ok) discardMut.mutate(it.id);
                              }}
                              disabled={!mayChange(it) || discardMut.isPending}
                              aria-label={t('PendingChangesPage.actions.discardNamed', { name })}
                              title={refused ?? t('PendingChangesPage.actions.discardTooltip')}
                              aria-description={refused}
                            >
                              <Trash2 className="h-4 w-4" />
                            </Button>
                            {(() => {
                              // The backend refuses this apply while an older change to the same object waits.
                              const heldBy = olderChangeFirst(it, items);
                              const held = heldBy
                                ? t('common:PendingChangesDrawer.change.heldBy', { when: relativeTime(new Date(heldBy.created_at), { style: 'long' }) })
                                : null;
                              return (
                                <Button
                                  size="sm"
                                  variant="default"
                                  onClick={() => {
                                    setConfirmText('');
                                    setAskedNow(null);
                                    setNotSent(null);
                                    setConfirmApply(it);
                                  }}
                                  disabled={!mayChange(it) || heldBy !== null}
                                  aria-label={t('PendingChangesPage.actions.applyNamed', { name })}
                                  title={refused ?? held ?? t('PendingChangesPage.actions.applyTooltip')}
                                  aria-description={refused ?? held ?? undefined}
                                >
                                  <ShieldCheck className="mr-1 h-4 w-4" />
                                  {t('PendingChangesPage.actions.apply')}
                                </Button>
                              );
                            })()}
                          </>
                        )}
                        {(it.status === 'reconciliation_required' || canResolveUnknownOutcome(it)) && (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => setResolveTarget(it)}
                            disabled={!mayChange(it) || resolveMut.isPending}
                            aria-label={t('PendingChangesPage.actions.resolveNamed', { name })}
                            title={refused}
                            aria-description={refused}
                          >
                            {t('common:PendingChangesDrawer.actions.resolve')}
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      )}

      <AlertDialog
        open={!!confirmApply}
        pending={applyMut.isPending}
        onOpenChange={(o) => !o && setConfirmApply(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle className="flex items-center gap-2">
              <ShieldOff className="h-5 w-5 text-destructive" />
              {t(checksFirst ? 'CheckFirst.title' : 'PendingChangesPage.confirmApply.title')}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t(checksFirst ? 'CheckFirst.body' : 'PendingChangesPage.confirmApply.description')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {confirmApply && <StagedChangeSummary change={confirmApply} />}
          {confirmApply && <ErasedDisks names={disksErasedBy(confirmApply)} />}
          {confirmApply && (
            <pre className="max-h-48 overflow-auto rounded-md border bg-muted p-3 text-xs">
              {JSON.stringify(payloadForDisplay(confirmApply.payload), null, 2)}
            </pre>
          )}
          {question && <ServerQuestion text={question} />}
          {notSent && notSent.id === confirmApply?.id && <NothingChanged text={notSent.text} />}
          {needsTypedConfirm && (
            <TypedApplyConfirm
              value={confirmText}
              onChange={setConfirmText}
              asked={question !== null}
            />
          )}
          {checksFirst && <p role="status" className="sr-only">{applyMut.isPending ? t('CheckFirst.working') : ''}</p>}
          <AlertDialogFooter>
            <AlertDialogCancel>
              {t('PendingChangesPage.confirmApply.cancel')}
            </AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                // Stays open until the answer: the server may ask for the typed confirmation first.
                e.preventDefault();
                if (!confirmApply || sending.current) return;
                sending.current = true;
                setNotSent(null);
                applyMut.mutate({ change: confirmApply, confirmed: needsTypedConfirm });
              }}
              disabled={applyMut.isPending || (needsTypedConfirm && confirmText !== TYPED_APPLY)}
            >
              {checksFirst && applyMut.isPending ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : null}
              {checksFirst ? t(applyMut.isPending ? 'CheckFirst.working' : 'CheckFirst.action') : t('PendingChangesPage.confirmApply.apply')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Not an undo: the change may already be live on the device (the drawer's wording). */}
      <AlertDialog
        open={!!resolveTarget}
        onOpenChange={(o) => !o && setResolveTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('common:PendingChangesDrawer.confirmResolve.title')}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t('common:PendingChangesDrawer.confirmResolve.body')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {resolveTarget && <StagedChangeSummary change={resolveTarget} />}
          <AlertDialogFooter>
            <AlertDialogCancel>
              {t('PendingChangesPage.confirmApply.cancel')}
            </AlertDialogCancel>
            <AlertDialogAction
              onClick={() => resolveTarget && resolveMut.mutate(resolveTarget.id)}
              disabled={resolveMut.isPending}
            >
              {t('common:PendingChangesDrawer.actions.resolve')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
