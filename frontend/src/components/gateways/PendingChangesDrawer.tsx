// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * PendingChangesDrawer, closure.
 *
 * Every "save" button in the gateway tabs stages a row in
 * ``adapter_pending_changes`` and shows a toast saying "the change
 * applies via the Pending Changes panel". This component IS that
 * panel, without it, operators had no way to push staged writes
 * to the live device short of curl-ing the apply endpoint.
 *
 * UX:
 *   - Pending section (expanded): per-row Apply + Discard buttons
 *     and a "Apply all" bulk action at the top.
 *   - Recently applied (collapsed): last ~20 applied rows.
 *   - Failed (only shown if non-empty): shows failure_reason.
 *
 * Safety:
 *   - Apply always sends ``{force: true}``. That does not lift read-only
 *     mode (the switch in Settings, or ``ADAPTER_READ_ONLY=true`` in the
 *     server environment): the server refuses, and a banner says so.
 *   - Catastrophic features (reboot, backup restore, firmware install,
 *     destructive deletes) require a typed ``APPLY`` confirmation.
 *   - A change the server asks about (409 confirmation_required) stays
 *     pending: the dialog shows its question and takes the same typed
 *     confirmation.
 *   - Some deletes on a MikroTik router (``checkedOnTheRouter``) are sent
 *     without it first: the server then reads the router, changes nothing
 *     and asks with what the delete may cut off.
 *   - Bulk apply requires ``APPLY ALL`` typed, then runs sequentially
 *     and stops on first error so the operator sees exactly where it
 *     broke. A change the server asks about is no error: it is left
 *     pending and named at the end.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { useMayRead, useMayWriteAt } from '@/components/auth/writeAccess';
import { olderChangeFirst } from '@/lib/applyOrder';
import {
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardList,
  Loader2,
  RefreshCw,
  ShieldAlert,
  Trash2,
  XCircle,
} from 'lucide-react';

import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { EmptyState } from '@/components/ui/empty-state';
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
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import {
  applyPendingChange,
  describeApplyError,
  discardPendingChange,
  listChangesForGateway,
  type GatewayVendor,
  type PendingChangeResponse,
} from '@/lib/api';
import { cn } from '@/lib/utils';
import { canResolveUnknownOutcome, payloadForDisplay, stagedOperationKind } from '@/lib/stagedOperation';
import { formatDateTime } from '@/lib/formatLocale';
import { relativeTime } from '@/lib/relativeTime';
import { getApiErrorMessage, isOutcomeUnknown } from '@/lib/api/errors';
import { checkedOnTheRouter } from '@/lib/api/pendingChanges';
import { applyPermission } from '@/lib/applyPermission';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { disksErasedBy, ErasedDisks } from './ErasedDisks';
import { ProviderTaskDetailText } from './ProviderTaskDetailText';

// ── Catastrophic feature prefixes ─────────────────────────────────────
//
// What the backend calls catastrophic: the vendor pre-flights
// (``adapter_*_preflight.py``) refuse these with a 409 unless the apply
// carries ``confirmed``, and the apply endpoint's
// ``_CATASTROPHIC_FEATURE_PREFIXES`` keeps them to admins. Every one of them
// is listed, whether or not a page stages it: the API and the Fabric stage
// changes too, and one missing here had an Apply that could never work.
// ``catastrophicParity.test.ts`` compares the list with both backend sources.
//
// Used to gate apply behind a typed-confirm dialog regardless of the
// operation column: a delete is caught below, but a reboot, a restore or a
// firmware upgrade is staged as "create".

const CATASTROPHIC_FEATURE_PREFIXES: readonly string[] = [
  // Proxmox
  'proxmox.vm.destroy',
  'proxmox.vm.convert_to_template',
  'proxmox.vm.guest_agent_exec',
  'proxmox.vm.guest_agent_file_write',
  'proxmox.vm.remote_migrate',
  'proxmox.vm.cloudinit',
  'proxmox.container.destroy',
  'proxmox.container.remote_migrate',
  'proxmox.snapshot.rollback',
  'proxmox.snapshot.delete',
  'proxmox.backup.restore',
  'proxmox.backup.prune',
  'proxmox.backup.job',
  'proxmox.cluster.task_stop',
  'proxmox.firewall.operation',
  'proxmox.storage.upload',
  'proxmox.storage.delete_volume',
  'proxmox.node.certificate_upload',
  'proxmox.node.certificate_delete',
  'proxmox.node.acme_renew',
  'proxmox.node.reboot',
  'proxmox.node.shutdown',
  'proxmox.ha.resource',
  'proxmox.ha.group',
  'proxmox.ha.rule',
  // MikroTik
  'mikrotik.system.reboot',
  'mikrotik.system.shutdown',
  'mikrotik.system.backup_load',
  'mikrotik.system.tool_fetch',
  'mikrotik.system.export_config',
  'mikrotik.system.firmware.install',
  'mikrotik.system.package.uninstall',
  'mikrotik.system.backup.restore',
  'mikrotik.system.backup.upload',
  'mikrotik.security.certificate_revoke',
  // OPNsense / pfSense
  'opnsense.system.reboot',
  'opnsense.system.halt',
  'opnsense.system.firmware_update',
  'opnsense.system.firmware_upgrade',
  'opnsense.system.backup_restore',
  'opnsense.system.backup_delete',
  'opnsense.system.config_restore',
  'pfsense.system.reboot',
  'pfsense.system.halt',
  'pfsense.system.firmware_update',
  'pfsense.system.firmware_upgrade',
  'pfsense.system.backup_restore',
  'pfsense.system.config_restore',
  // UniFi: a restart cycles the AP or switch for 60-90 s, a disable leaves it
  // offline, an upgrade flashes firmware and reboots, a forget is not undoable.
  'unifi.devices.restart',
  'unifi.devices.disable',
  'unifi.devices.upgrade',
  'unifi.clients.forget',
  // Omada (the gateway tool pages; ``firmware.upgrade`` covers the batch too)
  'firmware.upgrade',
  'bulk.device.factory_reset',
  'bulk.device.reboot',
  'site.reboot_schedule',
  'bulk.device.forget',
  'system.admin',
  'system.backup.restore',
  'system.ssl_cert',
  'system.controller_factory_reset',
];

/**
 * Stopping or restarting one of these can break the quorum of a Proxmox cluster, so the server refuses it without
 * ``confirmed`` (``adapter_proxmox_node.py``). Starting and reloading go through, and so do the other services.
 */
const CLUSTER_CRITICAL_SERVICES: readonly string[] = ['corosync', 'pve-cluster', 'pve-ha-crm', 'pve-ha-lrm'];

/**
 * What the server adds to a change that was made: "FreeSDN could not look at the rule afterwards: check on the router
 * that ...". Such an answer holds the device's reply and the note, nothing else; every other answer has more in it.
 */
export function noteOf(change: PendingChangeResponse): string | undefined {
  const answer = change.applied_response;
  if (!answer || Object.keys(answer).sort().join() !== 'data,message') return undefined;
  return typeof answer.message === 'string' && answer.message ? answer.message : undefined;
}

export function isCatastrophic(change: PendingChangeResponse): boolean {
  // Since 27.01 the server says it on every change, from the same rules its apply step asks. The lists above are only
  // for an older one. Should its "no" be wrong, the apply is refused with a question and the dialog asks then.
  if (typeof change.requires_confirmation === 'boolean') return change.requires_confirmation;
  if (change.feature === 'proxmox.node.service_action' && CLUSTER_CRITICAL_SERVICES.includes(change.target_id ?? '')) {
    // An action that cannot be read is asked about, too.
    return !['start', 'reload'].includes(String(change.payload?.action));
  }
  // A new TrueNAS pool erases its disks. No prefix: `storage.pool.scrub` erases nothing.
  if (change.feature === 'storage.pool' || change.feature === 'truenas.storage.pool') return true;
  if (CATASTROPHIC_FEATURE_PREFIXES.some((p) => change.feature.startsWith(p))) {
    return true;
  }
  // Any delete is at least "destructive enough" to deserve the typed
  // confirm. create/update can land via the simpler confirm.
  return change.operation === 'delete';
}

// ── Query keys ─────────────────────────────────────────────────────────

export const pendingChangesQueryKey = (
  vendor: GatewayVendor,
  gatewayId: string,
) => ['pending-changes', vendor, gatewayId] as const;

// ── Public props ───────────────────────────────────────────────────────

export interface PendingChangesDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  vendor: GatewayVendor;
  gatewayId: string;
  gatewayName: string;
  /**
   * Fired after a change is successfully applied (single or bulk). The parent
   * uses this to refresh its own device-state views — an apply mutates the
   * live device, so any cached entity lists (extensions, DIDs, …) are now
   * stale and should be refetched.
   */
  onApplied?: () => void;
}

// ── Component ──────────────────────────────────────────────────────────

export function PendingChangesDrawer({
  open,
  onOpenChange,
  vendor,
  gatewayId,
  gatewayName,
  onApplied,
}: PendingChangesDrawerProps) {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  // The second namespace is read in the background: a page with this drawer must not wait for it.
  const { t } = useTranslation(['common', 'pendingChanges'], { useSuspense: false });
  const queryClient = useQueryClient();
  const { toast } = useToast();

  // We pull every status in one call. Service caps each domain at 200,
  // and the badge polls only pending so the count stays cheap.
  const query = useQuery({
    queryKey: pendingChangesQueryKey(vendor, gatewayId),
    queryFn: () => listChangesForGateway(vendor, gatewayId, { status: 'all' }),
    enabled: open && !!gatewayId,
    // Drawer is the operator's "what just happened?" view, refresh
    // often while open so an apply elsewhere shows up immediately.
    refetchInterval: open ? 5_000 : false,
    refetchOnWindowFocus: true,
    staleTime: 1_000,
  });

  const changes = useMemo(() => query.data ?? [], [query.data]);
  const pending = useMemo(
    () => changes.filter((c) => c.status === 'pending'),
    [changes],
  );
  const applying = useMemo(
    () => changes.filter((c) => c.status === 'applying'),
    [changes],
  );
  const applied = useMemo(
    () => changes.filter((c) => c.status === 'applied' &&
      (!c.provider_task || c.provider_task.status === 'succeeded')).slice(0, 20),
    [changes],
  );
  const providerTasks = useMemo(
    () => changes.filter((c) => c.status === 'applied' && c.provider_task &&
      c.provider_task.status !== 'succeeded'),
    [changes],
  );
  const providerBusy = providerTasks.some((c) =>
    ['pending', 'running', 'unknown'].includes(c.provider_task!.status));
  const failed = useMemo(
    () => changes.filter((c) => c.status === 'failed'),
    [changes],
  );
  // ``reconciliation_required`` is NOT ``failed``. The backend moves a row
  // here when it was stranded in ``applying`` past the TTL, typically a
  // worker killed between the device write and the terminal commit. The
  // controller may well have accepted the write. Without this filter the
  // row matches no section and is invisible, which is worse than mislabelled:
  // the operator re-stages a non-idempotent create/delete/reboot that already
  // took effect.
  const reconciliation = useMemo(
    () => changes.filter((c) => c.status === 'reconciliation_required'),
    [changes],
  );

  // CRIT-2: "Apply all" is sequential
  // and treats a 200 from a reboot/firmware-install as success, but the
  // router is then mid-reboot/upgrade for 60-90s. Subsequent applies in
  // the loop fire against a router that can't answer, the loop bails on
  // the first 502, and the operator is left with a half-applied bulk
  // and no clean way to resume. Disable the bulk path entirely if any
  // catastrophic change is in the queue; force the operator to apply
  // those one-by-one (with the per-row typed-APPLY confirm) so the
  // ordering and timing decisions are explicit.
  // The server's own rule (adapter_omada_vpn.py): what the change is about decides the permission.
  const mayWriteAt = useMayWriteAt();
  const maySeeSettings = useMayRead('settings:read');
  const mayChange = (change: PendingChangeResponse) => mayWriteAt(applyPermission(change.feature), change.site_id);

  const bulkHasCatastrophic = useMemo(
    () => pending.some(isCatastrophic),
    [pending],
  );

  // ── Banner: 403 read-only ───────────────────────────────────────────
  const [readOnlyBanner, setReadOnlyBanner] = useState<string | null>(null);

  // ── Confirm dialog state (per-row apply) ────────────────────────────
  const [confirmTarget, setConfirmTarget] =
    useState<PendingChangeResponse | null>(null);
  const [confirmText, setConfirmText] = useState('');
  // What the server asked about a change it did not apply, by change id.
  const [asked, setAsked] = useState<Record<string, string>>({});
  // The question the open dialog got for its own request. Only that one is answered with ``confirmed: true``: an
  // earlier one may ask about a state of the device that is gone, so the server is asked again first.
  const [question, setQuestion] = useState<string | null>(null);
  // The device was busy (503): what the server said, until the next try.
  const [notSent, setNotSent] = useState<string | null>(null);
  // The first request only has the server look at the router (see checkedOnTheRouter).
  const checksFirst = confirmTarget !== null && question === null && checkedOnTheRouter(confirmTarget);
  const confirmRequiresTyped = confirmTarget
    ? question !== null || (isCatastrophic(confirmTarget) && !checksFirst)
    : false;
  const confirmReady = confirmRequiresTyped
    ? confirmText === TYPED_APPLY
    : true;

  // ── Discard dialog state ────────────────────────────────────────────
  const [resolveTarget, setResolveTarget] = useState<PendingChangeResponse | null>(null);
  const [discardTarget, setDiscardTarget] =
    useState<PendingChangeResponse | null>(null);

  // ── Bulk-apply dialog state ─────────────────────────────────────────
  const [bulkOpen, setBulkOpen] = useState(false);
  const [bulkConfirmText, setBulkConfirmText] = useState('');
  const [bulkProgress, setBulkProgress] = useState<{
    current: number;
    total: number;
    error?: string;
    /** The run is over, and these were left pending because the server asks about them. */
    waiting?: { change: PendingChangeResponse; asks: string }[];
  } | null>(null);
  const bulkOver = !!bulkProgress && (!!bulkProgress.error || !!bulkProgress.waiting);

  // ── Recently-applied collapsibles ───────────────────────────────────
  const [appliedOpen, setAppliedOpen] = useState(false);
  const [failedOpen, setFailedOpen] = useState(true);
  const [reconciliationOpen, setReconciliationOpen] = useState(true);

  const invalidate = useCallback(() => {
    queryClient.invalidateQueries({
      queryKey: pendingChangesQueryKey(vendor, gatewayId),
    });
  }, [queryClient, vendor, gatewayId]);

  // ── Apply ──────────────────────────────────────────────────────────

  // A second press before the button is off sends nothing.
  const sending = useRef(false);
  const applyMutation = useMutation({
    // Destructive/catastrophic changes (any delete + device restart/disable/
    // upgrade + client forget) and those the server asked about ride the
    // typed-APPLY confirm above; passing ``confirmed: true`` for exactly those
    // is the operator's apply-time sign-off the backend requires.
    // Non-destructive applies omit it.
    mutationFn: ({ change, confirmed }: { change: PendingChangeResponse; confirmed: boolean }) =>
      applyPendingChange(change.id, { confirmed }),
    onSuccess: (res) => {
      const accepted = !!res.data.provider_task;
      const note = noteOf(res.data);
      if (note) setAppliedOpen(true);
      toast({
        variant: note ? 'warning' : 'default',
        title: t(accepted ? 'PendingChangesDrawer.provider.acceptedTitle' : 'PendingChangesDrawer.toasts.applied.title'),
        description: note ?? t(accepted ? 'PendingChangesDrawer.provider.acceptedDescription' : 'PendingChangesDrawer.toasts.applied.description', {
          gatewayName,
        }),
      });
      invalidate();
      onApplied?.();
      setConfirmTarget(null);
      setConfirmText('');
      setReadOnlyBanner(null);
    },
    onError: (err, { change, confirmed }) => {
      const info = describeApplyError(err);
      if (info.asks && !confirmed) {
        // Not applied and not failed: the dialog stays open with the question.
        setAsked((all) => ({ ...all, [change.id]: info.asks! }));
        setQuestion(info.asks);
        setConfirmText('');
        return;
      }
      const checked = checkedOnTheRouter(change) && !isOutcomeUnknown(err);
      if (checked && info.status === 503) {
        setNotSent(info.message);
        invalidate();
        return;
      }
      if (info.isReadOnly) {
        setReadOnlyBanner(info.message);
      }
      toast({
        // Unconfirmed, the server never carries out such a delete, whatever it answers.
        title: checked && !confirmed ? t('pendingChanges:CheckFirst.nothingChanged') : t('PendingChangesDrawer.toasts.applyFailed.title'),
        description: info.vendorError || info.message,
        variant: 'destructive',
      });
      invalidate(); // pull the failed row's status from the server
      setConfirmTarget(null);
      setConfirmText('');
    },
    onSettled: () => { sending.current = false; },
  });

  // ── Discard ────────────────────────────────────────────────────────

  const discardMutation = useMutation({
    mutationFn: ({ changeId, force }: { changeId: string; force?: boolean }) =>
      discardPendingChange(changeId, force ? { force: true } : undefined),
    onSuccess: () => {
      toast({ title: t('PendingChangesDrawer.toasts.discarded.title') });
      invalidate();
      setDiscardTarget(null);
    },
    onError: (err) => {
      const info = describeApplyError(err);
      toast({
        title: t('PendingChangesDrawer.toasts.discardFailed.title'),
        description: info.message,
        variant: 'destructive',
      });
      setDiscardTarget(null);
    },
  });

  // ── Bulk apply ──────────────────────────────────────────────────────
  //
  // Sequential, stops on first error. We update progress state inline
  // so the dialog can show "Applying 2 / 5..." and the user can decide
  // whether to retry the rest after a fix.
  //
  // Oldest first, the order they were staged in. The list shows the newest
  // first, and applying it in that order let an older edit of the same rule
  // overwrite a newer one (a broader source range undid the restriction).

  const runBulkApply = useCallback(async () => {
    const ordered = [...pending]
      .reverse()
      .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at));
    const waiting: { change: PendingChangeResponse; asks: string }[] = [];
    setBulkProgress({ current: 0, total: ordered.length });
    for (let i = 0; i < ordered.length; i++) {
      const change = ordered[i];
      setBulkProgress({ current: i + 1, total: pending.length });
      // The server refuses a change while an older one to the same object waits, and that one waits for an answer.
      if (olderChangeFirst(change, waiting.map((w) => w.change))) {
        waiting.push({ change, asks: t('PendingChangesDrawer.bulkApply.behindAsked') });
        continue;
      }
      try {
        // Bulk is disabled when any catastrophic change is queued, so these are
        // all non-destructive; pass confirmed for parity with the per-row path.
        // One staged while this dialog was open can still be among them: a
        // delete the router is looked at for is asked about, not confirmed.
        const response = await applyPendingChange(change.id, { confirmed: isCatastrophic(change) && !checkedOnTheRouter(change) });
        // The section with what was applied shows the note on its change.
        if (noteOf(response.data)) setAppliedOpen(true);
        if (response.data.provider_task && response.data.provider_task.status !== 'succeeded') {
          setBulkProgress({ current: i + 1, total: pending.length,
            error: t('PendingChangesDrawer.provider.bulkPaused') });
          invalidate();
          onApplied?.();
          return;
        }
      } catch (err) {
        const info = describeApplyError(err);
        if (info.asks) {
          waiting.push({ change, asks: info.asks });
          setAsked((all) => ({ ...all, [change.id]: info.asks! }));
          continue;
        }
        if (info.isReadOnly) setReadOnlyBanner(info.message);
        setBulkProgress({
          current: i + 1,
          total: pending.length,
          error: info.vendorError || info.message,
        });
        invalidate();
        // Changes before the failure index did apply to the device — refresh.
        if (i > 0) onApplied?.();
        return;
      }
    }
    if (waiting.length > 0) {
      setBulkProgress({ current: ordered.length, total: ordered.length, waiting });
      invalidate();
      if (waiting.length < ordered.length) onApplied?.();
      return;
    }
    setBulkProgress(null);
    setBulkOpen(false);
    setBulkConfirmText('');
    toast({
      title: t('PendingChangesDrawer.toasts.allApplied.title'),
      description: t('PendingChangesDrawer.toasts.allApplied.description', {
        count: pending.length,
        gatewayName,
      }),
    });
    invalidate();
    onApplied?.();
  }, [pending, invalidate, onApplied, toast, gatewayName, t]);

  // ── Render helpers ──────────────────────────────────────────────────

  function renderChange(
    change: PendingChangeResponse,
    kind: 'pending' | 'applied' | 'failed' | 'applying' | 'reconciliation',
  ) {
    // The backend refuses this apply while an older change to the same object waits (7d2738acb).
    const heldBy = kind === 'pending' ? olderChangeFirst(change, changes) : null;
    return (
      <li
        key={change.id}
        className="border border-border rounded-lg p-3 space-y-2"
      >
        <div className="flex items-start justify-between gap-2">
          <div className="space-y-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <OperationBadge operation={change.operation} feature={change.feature} />
              <code className="text-xs font-mono text-foreground wrap-anywhere">
                {change.feature}
              </code>
            </div>
            <div className="text-xs text-muted-foreground">
              {change.target_id ? (
                <span>
                  {t('PendingChangesDrawer.change.targetLabel')}{' '}
                  <code className="font-mono wrap-anywhere">{change.target_id}</code>
                </span>
              ) : (
                <span>{t('PendingChangesDrawer.change.noTargetId')}</span>
              )}
              {' · '}
              <span title={change.created_at}>
                {relativeTime(new Date(change.created_at), { style: 'long' })}
              </span>
            </div>
          </div>
          {kind === 'pending' && (
            <div className="flex items-center gap-1 shrink-0">
              <Button
                size="sm"
                variant="default"
                onClick={() => {
                  setConfirmTarget(change);
                  setConfirmText('');
                  setQuestion(null);
                  setNotSent(null);
                }}
                aria-label={t('PendingChangesDrawer.change.applyAria', {
                  feature: change.feature,
                })}
                disabled={!mayChange(change) || applyMutation.isPending || heldBy !== null}
              >
                {t('PendingChangesDrawer.actions.apply')}
              </Button>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => setDiscardTarget(change)}
                aria-label={t('PendingChangesDrawer.change.discardAria', {
                  feature: change.feature,
                })}
                disabled={!mayChange(change) || discardMutation.isPending}
              >
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            </div>
          )}
        </div>

        {heldBy && (
          <p className="text-xs text-muted-foreground" role="note">
            {t('PendingChangesDrawer.change.heldBy', {
              when: relativeTime(new Date(heldBy.created_at), { style: 'long' }),
            })}
          </p>
        )}

        {kind === 'pending' && asked[change.id] && (
          <p className="text-xs text-warning break-words" role="note">
            <AlertTriangle className="inline h-3 w-3 mr-1" />
            {t('PendingChangesDrawer.change.asked', { question: asked[change.id] })}
          </p>
        )}

        {change.provider_task && (
          <div className="text-xs space-y-1" role="status">
            <Badge variant={change.provider_task.status === 'succeeded' ? 'success' : 'secondary'}>
              {t(`PendingChangesDrawer.provider.status.${change.provider_task.status}`)}
            </Badge>
            {change.provider_task.id && <p className="font-mono wrap-anywhere">{change.provider_task.id}</p>}
            {change.provider_task.checked_at && <p>
              {t('PendingChangesDrawer.provider.checked', { when: formatDateTime(new Date(change.provider_task.checked_at)) })}
            </p>}
            <ProviderTaskDetailText detail={change.provider_task.detail} />
          </div>
        )}
        <details className="text-xs">
          <summary className="cursor-pointer text-muted-foreground hover:text-foreground">
            {t('PendingChangesDrawer.change.payload')}
          </summary>
          <pre className="mt-2 p-2 rounded bg-muted text-xs overflow-x-auto whitespace-pre-wrap wrap-anywhere">
            {JSON.stringify(payloadForDisplay(change.payload), null, 2)}
          </pre>
        </details>

        {kind === 'failed' && change.failure_reason && (
          <p className="text-xs text-destructive">
            <ShieldAlert className="inline h-3 w-3 mr-1" />
            {change.failure_reason}
          </p>
        )}

        {(kind === 'reconciliation' || canResolveUnknownOutcome(change)) && (
          <div className="mt-2 flex justify-end">
            {/* The operator's escape hatch. Without it a row whose outcome is
                unknown sits in the drawer forever: the ordinary apply and
                discard guards both refuse any non-``pending`` status, which is
                exactly what stops a possibly-already-applied change being run
                twice. Resolving forces the discard, so the copy makes clear it
                is an acknowledgement, not an undo. */}
            <Button
              size="sm"
              variant="outline"
              disabled={!mayChange(change)}
              onClick={() => setResolveTarget(change)}
            >
              {t('PendingChangesDrawer.actions.resolve')}
            </Button>
          </div>
        )}
        {kind === 'reconciliation' && (
          <p className="text-xs text-warning">
            <AlertTriangle className="inline h-3 w-3 mr-1" />
            {change.failure_reason ||
              t('PendingChangesDrawer.sections.reconciliation.unknownOutcome')}
          </p>
        )}

        {kind === 'applied' && noteOf(change) && (
          <p className="text-xs text-warning break-words" role="note">
            <AlertTriangle className="inline h-3 w-3 mr-1" />
            {noteOf(change)}
          </p>
        )}

        {kind === 'applied' && change.applied_response && (
          <details className="text-xs">
            <summary className="cursor-pointer text-muted-foreground hover:text-foreground">
              {t('PendingChangesDrawer.change.applyResponse')}
            </summary>
            <pre className="mt-2 p-2 rounded bg-muted text-xs overflow-x-auto whitespace-pre-wrap wrap-anywhere">
              {JSON.stringify(change.applied_response, null, 2)}
            </pre>
          </details>
        )}
      </li>
    );
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        className="w-[90vw] sm:max-w-xl flex flex-col gap-4"
        aria-describedby="pending-changes-description"
      >
        <SheetHeader className="border-b border-border pb-3">
          {/* pr-10: the sheet's own close button sits in this corner, over the refresh button. */}
          <div className="flex items-center justify-between gap-2 pr-10">
            <SheetTitle className="flex items-center gap-2">
              <ClipboardList className="h-5 w-5" />
              {t('PendingChangesDrawer.title')}
            </SheetTitle>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => query.refetch()}
              busy={query.isFetching}
              aria-label={t('PendingChangesDrawer.refreshAria')}
            >
              <RefreshCw
                className={cn(
                  'h-4 w-4',
                  query.isFetching && 'animate-spin',
                )}
              />
            </Button>
          </div>
          <SheetDescription id="pending-changes-description">
            {t('PendingChangesDrawer.description.before')}{' '}
            <span className="font-medium">{gatewayName}</span>
            {t('PendingChangesDrawer.description.after')}
          </SheetDescription>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto space-y-4 pr-1">
          {readOnlyBanner && (
            <Alert variant="destructive">
              <ShieldAlert className="h-4 w-4" />
              <AlertTitle>{t('PendingChangesDrawer.readOnly.title')}</AlertTitle>
              <AlertDescription className="space-y-1">
                <p>{readOnlyBanner}</p>
                <p className="text-xs">
                  {t('PendingChangesDrawer.readOnly.hint')}{' '}
                  {maySeeSettings && (
                    <Link to="/settings/access" className="font-semibold underline underline-offset-2">
                      {t('PendingChangesDrawer.readOnly.openSettings')}
                    </Link>
                  )}
                </p>
              </AlertDescription>
            </Alert>
          )}

          {query.isError && (
            <Alert variant="destructive">
              <AlertTriangle className="h-4 w-4" />
              <AlertTitle>{t('PendingChangesDrawer.loadError.title')}</AlertTitle>
              <AlertDescription>
                {getApiErrorMessage(query.error, t('PendingChangesDrawer.loadError.unknown'))}
              </AlertDescription>
            </Alert>
          )}

          {query.isLoading ? (
            <div className="flex items-center gap-2 text-muted-foreground py-8 justify-center">
              <Loader2 className="h-4 w-4 animate-spin" />
              <span>{t('PendingChangesDrawer.loading')}</span>
            </div>
          ) : pending.length === 0 &&
            applied.length === 0 &&
            failed.length === 0 &&
            reconciliation.length === 0 && applying.length === 0 && providerTasks.length === 0 ? (
            <EmptyState
              icon={ClipboardList}
              title={t('PendingChangesDrawer.empty.title')}
              description={t('PendingChangesDrawer.empty.description')}
              variant="compact"
            />
          ) : (
            <>
              {/* Pending */}
              <section aria-label={t('PendingChangesDrawer.sections.pending.aria')}>
                <header className="flex items-center justify-between mb-2">
                  <h3 className="text-sm font-semibold flex items-center gap-2">
                    {t('PendingChangesDrawer.sections.pending.heading')}
                    <Badge variant="default">{pending.length}</Badge>
                  </h3>
                  {pending.length > 1 && (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        setBulkOpen(true);
                        setBulkConfirmText('');
                        setBulkProgress(null);
                      }}
                      disabled={
                        applyMutation.isPending || bulkHasCatastrophic || providerBusy || !pending.every(mayChange)
                      }
                      title={
                        bulkHasCatastrophic
                          ? t('PendingChangesDrawer.sections.pending.bulkDisabledTooltip')
                          : providerBusy ? t('PendingChangesDrawer.provider.bulkPaused') : undefined
                      }
                    >
                      {t('PendingChangesDrawer.actions.applyAll')}
                    </Button>
                  )}
                </header>
                {pending.length === 0 ? (
                  <p className="text-xs text-muted-foreground italic">
                    {t('PendingChangesDrawer.sections.pending.nothingStaged')}
                  </p>
                ) : (
                  <ul className="space-y-2">
                    {pending.map((c) => renderChange(c, 'pending'))}
                  </ul>
                )}
              </section>

              {/* Applying (transient, shows the row mid-apply) */}
              {applying.length > 0 && (
                <section aria-label={t('PendingChangesDrawer.sections.applying.aria')}>
                  <header className="flex items-center gap-2 mb-2">
                    <h3 className="text-sm font-semibold flex items-center gap-2">
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      {t('PendingChangesDrawer.sections.applying.heading')}
                      <Badge variant="default">{applying.length}</Badge>
                    </h3>
                  </header>
                  <ul className="space-y-2">
                    {applying.map((c) => renderChange(c, 'applying'))}
                  </ul>
                </section>
              )}

              {/* Needs verification (outcome unknown). Deliberately above
                  Failed: it is the more urgent of the two because it is the
                  only state that requires the operator to go look at the
                  device. Warning treatment, not destructive, nothing is
                  known to have gone wrong. */}
              {reconciliation.length > 0 && (
                <section
                  aria-label={t('PendingChangesDrawer.sections.reconciliation.aria')}
                >
                  <header
                    className="flex items-center gap-1 mb-2 cursor-pointer select-none"
                    onClick={() => setReconciliationOpen((v) => !v)}
                    role="button"
                    aria-expanded={reconciliationOpen}
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setReconciliationOpen((v) => !v);
                      }
                    }}
                  >
                    {reconciliationOpen ? (
                      <ChevronDown className="h-3.5 w-3.5" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5" />
                    )}
                    <h3 className="text-sm font-semibold flex items-center gap-2 text-warning">
                      <AlertTriangle className="h-4 w-4" />
                      {t('PendingChangesDrawer.sections.reconciliation.heading')}
                      <Badge variant="warning">{reconciliation.length}</Badge>
                    </h3>
                  </header>
                  {reconciliationOpen && (
                    <>
                      <p className="text-xs text-muted-foreground mb-2">
                        {t('PendingChangesDrawer.sections.reconciliation.description')}
                      </p>
                      <ul className="space-y-2">
                        {reconciliation.map((c) => renderChange(c, 'reconciliation'))}
                      </ul>
                    </>
                  )}
                </section>
              )}

              {/* Failed */}
              {failed.length > 0 && (
                <section aria-label={t('PendingChangesDrawer.sections.failed.aria')}>
                  <header
                    className="flex items-center gap-1 mb-2 cursor-pointer select-none"
                    onClick={() => setFailedOpen((v) => !v)}
                    role="button"
                    aria-expanded={failedOpen}
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setFailedOpen((v) => !v);
                      }
                    }}
                  >
                    {failedOpen ? (
                      <ChevronDown className="h-3.5 w-3.5" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5" />
                    )}
                    <h3 className="text-sm font-semibold flex items-center gap-2 text-destructive">
                      <XCircle className="h-4 w-4" />
                      {t('PendingChangesDrawer.sections.failed.heading')}
                      <Badge variant="destructive">{failed.length}</Badge>
                    </h3>
                  </header>
                  {failedOpen && (
                    <ul className="space-y-2">
                      {failed.map((c) => renderChange(c, 'failed'))}
                    </ul>
                  )}
                </section>
              )}

              {providerTasks.length > 0 && (
                <section aria-label={t('PendingChangesDrawer.provider.heading')}>
                  <h3 className="text-sm font-semibold mb-2">{t('PendingChangesDrawer.provider.heading')}</h3>
                  <p className="text-xs text-muted-foreground mb-2">{t('PendingChangesDrawer.provider.description')}</p>
                  <ul className="space-y-2">{providerTasks.map((c) => renderChange(c, 'applied'))}</ul>
                </section>
              )}
              {/* Recently applied (collapsed by default) */}
              {applied.length > 0 && (
                <section aria-label={t('PendingChangesDrawer.sections.recentlyApplied.aria')}>
                  <header
                    className="flex items-center gap-1 mb-2 cursor-pointer select-none"
                    onClick={() => setAppliedOpen((v) => !v)}
                    role="button"
                    aria-expanded={appliedOpen}
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setAppliedOpen((v) => !v);
                      }
                    }}
                  >
                    {appliedOpen ? (
                      <ChevronDown className="h-3.5 w-3.5" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5" />
                    )}
                    <h3 className="text-sm font-semibold flex items-center gap-2">
                      <CheckCircle2 className="h-4 w-4 text-success" />
                      {t('PendingChangesDrawer.sections.recentlyApplied.heading')}
                      <Badge variant="success">{applied.length}</Badge>
                    </h3>
                  </header>
                  {appliedOpen && (
                    <ul className="space-y-2">
                      {applied.map((c) => renderChange(c, 'applied'))}
                    </ul>
                  )}
                </section>
              )}
            </>
          )}
        </div>
      </SheetContent>

      {/* ── Per-row apply confirmation ───────────────────────────────── */}
      <AlertDialog
        open={confirmTarget !== null}
        pending={applyMutation.isPending}
        onOpenChange={(o) => {
          if (!o) {
            setConfirmTarget(null);
            setConfirmText('');
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle className="flex items-center gap-2">
              {confirmRequiresTyped && (
                <AlertTriangle className="h-4 w-4 text-destructive" />
              )}
              {t(checksFirst ? 'pendingChanges:CheckFirst.title' : 'PendingChangesDrawer.confirmApply.title')}
            </AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-2">
                {checksFirst ? <p>{t('pendingChanges:CheckFirst.body')}</p> : (
                  <p>
                    {t('PendingChangesDrawer.confirmApply.bodyBefore')}{' '}
                    <span className="font-medium">{gatewayName}</span>
                    {t('PendingChangesDrawer.confirmApply.bodyAfter')}
                  </p>
                )}
                {confirmTarget && <StagedChangeSummary change={confirmTarget} />}
                {confirmTarget && <ErasedDisks names={disksErasedBy(confirmTarget)} />}
                {question && <ServerQuestion text={question} />}
                {notSent && <NothingChanged text={notSent} />}
                {confirmRequiresTyped && (
                  <TypedApplyConfirm
                    value={confirmText}
                    onChange={setConfirmText}
                    asked={question !== null}
                  />
                )}
                {checksFirst && (
                  <p role="status" className="sr-only">
                    {applyMutation.isPending ? t('pendingChanges:CheckFirst.working') : ''}
                  </p>
                )}
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel
              onClick={() => {
                setConfirmTarget(null);
                setConfirmText('');
              }}
            >
              {t('PendingChangesDrawer.actions.cancel')}
            </AlertDialogCancel>
            <AlertDialogAction
              disabled={!confirmReady || applyMutation.isPending}
              onClick={(e) => {
                // Stays open until the answer: the server may ask for the typed confirmation first.
                e.preventDefault();
                if (confirmTarget && confirmReady && !sending.current) {
                  sending.current = true;
                  setNotSent(null);
                  applyMutation.mutate({ change: confirmTarget, confirmed: confirmRequiresTyped });
                }
              }}
            >
              {applyMutation.isPending ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin mr-1" />
              ) : null}
              {checksFirst
                ? t(applyMutation.isPending ? 'pendingChanges:CheckFirst.working' : 'pendingChanges:CheckFirst.action')
                : t('PendingChangesDrawer.actions.apply')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* ── Discard confirmation ─────────────────────────────────────── */}
      <AlertDialog
        open={discardTarget !== null}
        onOpenChange={(o) => {
          if (!o) setDiscardTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('PendingChangesDrawer.confirmDiscard.title')}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t('PendingChangesDrawer.confirmDiscard.body')}{' '}
              {discardTarget && (
                <code className="font-mono text-xs block mt-2">
                  {discardTarget.feature}
                </code>
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel onClick={() => setDiscardTarget(null)}>
              {t('PendingChangesDrawer.actions.cancel')}
            </AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (discardTarget) discardMutation.mutate({ changeId: discardTarget.id });
              }}
              disabled={discardMutation.isPending}
            >
              {discardMutation.isPending ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin mr-1" />
              ) : null}
              {t('PendingChangesDrawer.actions.discard')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* ── Resolve (force-discard) confirmation ─────────────────────── */}
      {/* Distinct from Discard on purpose: this row's change may ALREADY be
          live on the device. Clearing it is an acknowledgement that the
          operator has checked, not an undo -- so the copy says so and the
          request carries force=true, which is what the backend guard requires
          for a non-``pending`` row. */}
      <AlertDialog
        open={resolveTarget !== null}
        onOpenChange={(open) => {
          if (!open) setResolveTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('PendingChangesDrawer.confirmResolve.title')}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t('PendingChangesDrawer.confirmResolve.body')}{' '}
              {resolveTarget && (
                <code className="font-mono text-xs block mt-2">
                  {resolveTarget.feature}
                </code>
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel onClick={() => setResolveTarget(null)}>
              {t('PendingChangesDrawer.actions.cancel')}
            </AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (resolveTarget) {
                  discardMutation.mutate({ changeId: resolveTarget.id, force: true });
                  setResolveTarget(null);
                }
              }}
              disabled={discardMutation.isPending}
            >
              {discardMutation.isPending ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin mr-1" />
              ) : null}
              {t('PendingChangesDrawer.actions.resolve')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* ── Bulk-apply confirmation ─────────────────────────────────── */}
      <AlertDialog
        open={bulkOpen}
        onOpenChange={(o) => {
          if (!o && !bulkProgress) {
            setBulkOpen(false);
            setBulkConfirmText('');
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-destructive" />
              {t('PendingChangesDrawer.bulkApply.title')}
            </AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-2">
                <p>
                  {t('PendingChangesDrawer.bulkApply.bodyBefore', {
                    count: pending.length,
                  })}{' '}
                  <span className="font-medium">{gatewayName}</span>
                  {t('PendingChangesDrawer.bulkApply.bodyAfter')}
                </p>
                <ul
                  className="max-h-40 overflow-y-auto rounded border border-border bg-muted p-2 space-y-1 text-xs"
                  aria-label={t('PendingChangesDrawer.bulkApply.summaryAria')}
                >
                  {pending.map((c) => (
                    <li key={c.id} className="flex items-center gap-2">
                      <OperationBadge operation={c.operation} feature={c.feature} />
                      <code title={c.feature} className="font-mono truncate">{c.feature}</code>
                    </li>
                  ))}
                </ul>
                {bulkProgress?.waiting ? (
                  <div role="status" className="space-y-2 rounded border border-warning/40 bg-warning/10 p-2 text-xs text-foreground">
                    <p>
                      {t('PendingChangesDrawer.bulkApply.asked', {
                        applied: bulkProgress.total - bulkProgress.waiting.length,
                        count: bulkProgress.waiting.length,
                      })}
                    </p>
                    <ul className="max-h-40 space-y-1 overflow-y-auto">
                      {bulkProgress.waiting.map(({ change, asks }) => (
                        <li key={change.id} className="break-words">
                          <code className="font-mono">{change.feature}</code>: {asks}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : bulkProgress ? (
                  <div className="rounded border border-border p-2 bg-muted text-xs">
                    {bulkProgress.error ? (
                      <p className="text-destructive">
                        {t('PendingChangesDrawer.bulkApply.stopped', {
                          current: bulkProgress.current,
                          total: bulkProgress.total,
                          error: bulkProgress.error,
                        })}
                      </p>
                    ) : (
                      <p>
                        {t('PendingChangesDrawer.bulkApply.progress', {
                          current: bulkProgress.current,
                          total: bulkProgress.total,
                        })}
                      </p>
                    )}
                  </div>
                ) : (
                  <div className="space-y-1">
                    <Label htmlFor="bulk-apply-confirm-text">
                      {t('PendingChangesDrawer.bulkApply.typedBefore')}{' '}
                      <code className="font-mono">APPLY ALL</code>
                      {t('PendingChangesDrawer.bulkApply.typedAfter')}
                    </Label>
                    <Input
                      id="bulk-apply-confirm-text"
                      autoComplete="off"
                      spellCheck={false}
                      value={bulkConfirmText}
                      onChange={(e) => setBulkConfirmText(e.target.value)}
                      placeholder="APPLY ALL"
                    />
                  </div>
                )}
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel
              onClick={() => {
                if (bulkOver) {
                  // After an error or a question, "Close" exits and leaves the rest pending.
                  setBulkOpen(false);
                  setBulkProgress(null);
                  setBulkConfirmText('');
                } else if (!bulkProgress) {
                  setBulkOpen(false);
                  setBulkConfirmText('');
                }
              }}
              disabled={!!bulkProgress && !bulkOver}
            >
              {bulkOver
                ? t('PendingChangesDrawer.actions.close')
                : t('PendingChangesDrawer.actions.cancel')}
            </AlertDialogCancel>
            <AlertDialogAction
              disabled={
                bulkConfirmText !== 'APPLY ALL' ||
                !!bulkProgress ||
                pending.length === 0
              }
              onClick={(e) => {
                e.preventDefault();
                void runBulkApply();
              }}
            >
              {bulkProgress && !bulkOver ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin mr-1" />
              ) : null}
              {t('PendingChangesDrawer.bulkApply.applyCount', {
                count: pending.length,
              })}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Sheet>
  );
}

// ── Small helpers ──────────────────────────────────────────────────────

/** What a staged change is, for a confirm dialog: its operation, feature and target. */
export function StagedChangeSummary({ change }: { change: PendingChangeResponse }) {
  const { t } = useTranslation('common');
  return (
    <div className="rounded border border-border p-2 bg-muted">
      <div className="flex items-center gap-2 mb-1">
        <OperationBadge operation={change.operation} feature={change.feature} />
        <code className="text-xs font-mono wrap-anywhere">{change.feature}</code>
      </div>
      {change.target_id && (
        <p className="text-xs text-muted-foreground">
          {t('PendingChangesDrawer.change.targetLabel')}{' '}
          <code className="font-mono wrap-anywhere">{change.target_id}</code>
        </p>
      )}
    </div>
  );
}

/** An answer that came while the dialog was open: read out, and it takes the focus, so it is read before going on. */
function ServerAnswer({ id, title, text }: { id?: string; title: string; text: string }) {
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => { box.current?.focus(); }, []);
  return (
    <div id={id} ref={box} tabIndex={-1} role="alert" className="rounded border border-warning/40 bg-warning/10 p-2 text-sm text-foreground">
      <p className="font-medium">{title}</p>
      <p className="break-words">{text}</p>
    </div>
  );
}

const QUESTION_ID = 'apply-question';

/** What the server asks before it applies a change (``ApplyErrorInfo.asks``), in its own words. */
export function ServerQuestion({ text }: { text: string }) {
  const { t } = useTranslation('common');
  return <ServerAnswer id={QUESTION_ID} title={t('PendingChangesDrawer.confirmApply.askedTitle')} text={text} />;
}

/** The device was busy and nothing was sent to it, in the server's words: the dialog stays open for another try. */
export function NothingChanged({ text }: { text: string }) {
  const { t } = useTranslation('pendingChanges', { useSuspense: false });
  return <ServerAnswer title={t('CheckFirst.nothingChanged')} text={text} />;
}

/** The word a destructive change asks for; the dialog enables Apply when it is typed. */
export const TYPED_APPLY = 'APPLY';

/** The typed confirmation of a destructive change (see ``isCatastrophic``). */
export function TypedApplyConfirm({
  value,
  onChange,
  asked = false,
}: {
  value: string;
  onChange: (value: string) => void;
  /** The server asked about this change: its question is shown, and the change need not be destructive. */
  asked?: boolean;
}) {
  const { t } = useTranslation('common');
  return (
    <div className="space-y-1">
      <Label htmlFor="apply-confirm-text">
        {t(asked ? 'PendingChangesDrawer.confirmApply.askedTypedBefore' : 'PendingChangesDrawer.confirmApply.typedBefore')}{' '}
        <code className="font-mono">{TYPED_APPLY}</code>
        {t('PendingChangesDrawer.confirmApply.typedAfter')}
      </Label>
      <Input verbatim
        id="apply-confirm-text"
        aria-describedby={asked ? QUESTION_ID : undefined}
        autoComplete="off"
        spellCheck={false}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={TYPED_APPLY}
      />
    </div>
  );
}

function OperationBadge({
  operation,
  feature,
}: {
  operation: PendingChangeResponse['operation'];
  feature: string;
}) {
  const { t } = useTranslation('common');
  switch (stagedOperationKind(feature, operation)) {
    case 'run':
      return (
        <Badge variant="secondary">
          {t('PendingChangesDrawer.operations.run')}
        </Badge>
      );
    case 'create':
      return (
        <Badge variant="success">
          {t('PendingChangesDrawer.operations.create')}
        </Badge>
      );
    case 'update':
      return (
        <Badge variant="default">
          {t('PendingChangesDrawer.operations.update')}
        </Badge>
      );
    case 'delete':
      return (
        <Badge variant="destructive">
          {t('PendingChangesDrawer.operations.delete')}
        </Badge>
      );
  }
}
