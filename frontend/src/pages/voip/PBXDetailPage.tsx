// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · PBX Detail Page
 *
 * Enterprise-grade PBX management dashboard with tabbed sections.
 * Visual design: V1 enterprise aesthetic · bottom-border tab navigation,
 * semantic StatsCards with sub-values, trunk status panels with registration
 * dot indicators, queue metric cards, and native HTML extension tables.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useConfigValueFormatter } from '@/lib/format-value';
import { hostUrl } from '@/lib/hostUrl';
import { useState, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { useParams, useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Server, ArrowLeft,
  Users, PhoneCall, GitBranch, Layers, Voicemail,
  Settings, Activity, Plus, Trash2, Plug, ExternalLink,
  Phone, Hash,
  Play, Square, ListOrdered, Save, Eye,
  Loader2, Headphones,
  Shield, ClipboardList, AlertTriangle,
  // Interactive sync progress icons.
  CheckCircle, XCircle, RefreshCw,
} from 'lucide-react';
import { useMayWrite, usePageSite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { refreshPbxLists } from './refreshAfterPbxSync';
import { countSyncGaps, groupSyncGaps, joinLabels } from './pbxSyncGaps';
import { SectionBoundary } from '@/components/SectionBoundary';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { CheckedInput } from '@/components/ui/checked-input';
import { netProblem } from '@/lib/netInput';
import { Label, RequiredMark } from '@/components/ui/label';
import { type DataTableColumn } from '@/components/ui/data-table';
import { ErrorState, InlineErrorBanner, StaleReadBanner } from '@/components/ui/empty-state';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { isNotFoundError } from '@/lib/api/errors';
import { useTimeoutSlot } from '@/hooks/use-timeout-slot';
import { PageHeader } from '@/components/layout';
import { PendingChangesDrawer } from '@/components/gateways/PendingChangesDrawer';
import { Breadcrumb } from '@/components/ui/breadcrumb';
import { StatusBadge, type StatusVariant } from '@/components/ui/status-indicator';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter,
  DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  Sheet, SheetContent, SheetHeader, SheetTitle, SheetDescription,
} from '@/components/ui/sheet';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import { Separator } from '@/components/ui/separator';
import { vendorLabel } from '@/components/ui/type-badge';
import { voipApi, stagePbxChange } from '@/lib/api';
import { pendingChangesQueryKey } from '@/components/gateways/PendingChangesDrawer';
import { cn, trimFormText } from '@/lib/utils';
import { PBXTypeBadge } from './components';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { useAskedRequest } from '@/hooks/useAskedRequest';
import type {
  PBXSystem, PBXDashboard, Extension, RingGroup,
  Trunk, Queue, IVR, ActiveCall, VoicemailBox,
} from './types';
import { PBXDidsTab } from './pbx-tabs/PBXDidsTab';
import { PBXVoicemailTab } from './pbx-tabs/PBXVoicemailTab';
import { PBXExtensionsTab } from './pbx-tabs/PBXExtensionsTab';
import { PBXTrunksTab } from './pbx-tabs/PBXTrunksTab';
import { PBXRingGroupsTab } from './pbx-tabs/PBXRingGroupsTab';
import { PBXQueuesTab } from './pbx-tabs/PBXQueuesTab';
import { PBXIvrTab } from './pbx-tabs/PBXIvrTab';
import { PBXActiveCallsTab } from './pbx-tabs/PBXActiveCallsTab';
import { PBXConfigTab } from './pbx-tabs/PBXConfigTab';
import { PBXOverviewTab } from './pbx-tabs/PBXOverviewTab';
import { PBX_TAB_PANEL_ID, PBXTabBar, pbxTabId } from './pbx-tabs/PBXTabBar';
import { PBXSettingsTab } from './pbx-tabs/PBXSettingsTab';
import { getApiErrorMessage, parseApiError } from '@/lib/api/errors';
import { formatClock, formatUnit } from '@/lib/duration';
import { humanizeValue, keyLabel } from '@/lib/statusText';
import { formatPercent } from '@/lib/number';
import { useUIStore } from '@/stores';
import { FREEPBX_RING_GROUP_STRATEGIES, ringStrategyLabel } from './ringStrategy';
import { trunkChannels, trunkStatus } from './trunkStatus';
import { isPhoneOnline } from './phoneOnline';


import { pollUntilFinal } from '@/lib/api/liveRead';
// =============================================================================
// Main Page
// =============================================================================

// FreePBX exposes no write mutation for trunks (the live GraphQL schema has
// only removeSipStationKeyAndDeleteTrunk, not add/update), so the trunk
// create/edit/delete UI would always fail at the transport. Keep trunks
// read-only until a real write path exists; flip to true if one is added.
const TRUNK_WRITE_SUPPORTED = false;

// Each create opens clean: a Cancel used to keep what was typed for the next one.
const EMPTY_RG_FORM = { groupNumber: '', description: '', strategy: 'ringall', extensionList: '' };
const EMPTY_DID_FORM = { extension: '', cidnum: '', description: '', destination: '' };

// FreePBX reads an extension's outbound caller ID back as `"Name" <number>`, or `<number>` alone; a name needs its
// number and may not hold `"`, `<` or `>` (SORT E100, the backend builds and refuses the same).
const CALLER_ID_NAME_FORBIDDEN = /["<>]/;
function extOutboundCid(name: string, number: string): string {
  if (!number) return '';
  return name ? `"${name}" <${number}>` : `<${number}>`;
}

// The edit forms open with what the last sync read, and only a field with new text in it is staged: the PBX side
// drops a blank one, so staging it changed nothing and still read "applied".
const extensionForm = (ext: Extension) => {
  const s = (ext.settings || {}) as Record<string, any>;
  return { name: String(s.name || ext.display_name || ''), outboundcid: String(s.outboundcid || '') };
};
const typedOver = (now: string, was: string) => now.trim() !== '' && now.trim() !== was.trim();
// Not the group's name: without a description the sync makes one up ("Ring Group 600").
const ringGroupDescription = (rg: RingGroup) => rg.description || rg.settings?.synced_data?.description || '';

export default function PBXDetailPage() {
  const { t } = useTranslation('voip');
  const formatValue = useConfigValueFormatter();
  // The server's own rule for every change here (modules/voip/api.py).
  const mayWrite = useMayWrite('voip.manage_phones');
  const { id: pbxId, tab: urlTab } = useParams<{ id: string; tab?: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const VALID_TABS = ['overview', 'extensions', 'trunks', 'ring-groups', 'queues', 'ivr', 'dids', 'active-calls', 'voicemail', 'config', 'settings'] as const;
  const activeTab = VALID_TABS.includes(urlTab as any) ? urlTab! : 'overview';
  const setActiveTab = (tab: string) => navigate(`/voip/pbx/${pbxId}/${tab}`, { replace: true });

  const { toast } = useToast();
  const confirm = useConfirm();

  // Every extension delete on this page is staged for review, so the dialog
  // says so and its button names the staging rather than an immediate delete.
  const confirmStagedExtensionDelete = (ext: Extension) =>
    confirm({
      title: t('PBXDetailPage.confirm.deleteExtension', { number: ext.extension_number }),
      description: t('PBXDetailPage.editExt.description'),
      items: [ext.display_name ? `${ext.extension_number} (${ext.display_name})` : ext.extension_number],
      confirmLabel: t('PBXDetailPage.confirm.stageDelete'),
      destructive: true,
    });

  useEffect(() => {
    // Guard: only redirect if we are still on a PBX-detail route. Without this,
    // an exiting page kept alive by <AnimatePresence mode="wait"> can fire this
    // effect with a stale-empty pbxId and trap the user.
    if (!window.location.pathname.startsWith('/voip/pbx/')) return;
    if (!pbxId) navigate('/voip/pbx', { replace: true });
  }, [pbxId, navigate]);

  // ── Queries ──

  const { data: pbxRes, isError: pbxError, error: pbxLoadError, refetch: refetchPbx } = useQuery({
    queryKey: ['pbx', pbxId],
    queryFn: () => voipApi.getPBXById(pbxId!),
    enabled: !!pbxId,
  });
  const pbx: PBXSystem | null = pbxRes?.data ?? null;
  usePageSite(pbx?.site_id);

  const { data: dashRes, isError: dashError, error: dashLoadError, refetch: refetchDash, dataUpdatedAt: dashUpdatedAt } = useQuery({
    queryKey: ['pbx-dashboard', pbxId],
    queryFn: () => voipApi.getPBXDashboard(pbxId!),
    refetchInterval: pollUntilFinal(30_000),
    enabled: !!pbxId,
  });
  const dash: PBXDashboard | null = dashRes?.data ?? null;

  const { data: extRes, isLoading: extLoading, isError: extError, error: extLoadError, refetch: refetchExt } = useQuery({
    queryKey: ['pbx-extensions', pbxId],
    queryFn: () => voipApi.getExtensions(pbxId!, { limit: 500 }),
    enabled: !!pbxId && (activeTab === 'extensions' || activeTab === 'overview'),
  });
  const extensions: Extension[] = extRes?.data?.items ?? [];

  const { data: trunkRes, isLoading: trunkLoading, isError: trunkError, error: trunkLoadError, refetch: refetchTrunks } = useQuery({
    queryKey: ['pbx-trunks', pbxId],
    queryFn: () => voipApi.getPBXTrunks(pbxId!),
    enabled: !!pbxId && (activeTab === 'trunks' || activeTab === 'overview'),
  });
  const trunks: Trunk[] = trunkRes?.data?.items ?? [];

  const { data: rgRes, isLoading: rgLoading, isError: rgError, error: rgLoadError, refetch: refetchRg } = useQuery({
    queryKey: ['pbx-ring-groups', pbxId],
    queryFn: () => voipApi.getPBXRingGroups(pbxId!, { limit: 500 }),
    enabled: !!pbxId && activeTab === 'ring-groups',
  });
  const ringGroups: RingGroup[] = rgRes?.data?.items ?? [];

  const { data: queueRes, isLoading: queueLoading, isError: queueError, error: queueLoadError, refetch: refetchQueues } = useQuery({
    queryKey: ['pbx-queues', pbxId],
    queryFn: () => voipApi.getPBXQueues(pbxId!),
    enabled: !!pbxId && (activeTab === 'queues' || activeTab === 'overview'),
  });
  const queues: Queue[] = queueRes?.data?.items ?? [];

  const { data: ivrRes, isLoading: ivrLoading, isError: ivrError, error: ivrLoadError, refetch: refetchIvr } = useQuery({
    queryKey: ['pbx-ivrs', pbxId],
    queryFn: () => voipApi.getPBXIVRs(pbxId!),
    enabled: !!pbxId && activeTab === 'ivr',
  });
  const ivrs: IVR[] = ivrRes?.data?.items ?? [];

  const { data: callsRes, isLoading: callsLoading, isError: callsError, error: callsLoadError, refetch: refetchCalls } = useQuery({
    queryKey: ['pbx-active-calls', pbxId],
    queryFn: () => voipApi.getPBXActiveCalls(pbxId!),
    enabled: !!pbxId && activeTab === 'active-calls',
    refetchInterval: activeTab === 'active-calls' ? 5_000 : false,
  });
  // Without the AMI the server cannot see calls. Calls read before it went are not shown as still running.
  const callsUnseen = dash?.ami_connected === false || (callsError && parseApiError(callsLoadError).type === 'ami_not_connected');
  const activeCalls: ActiveCall[] = callsUnseen && callsError ? [] : callsRes?.data?.items ?? [];

  const { data: vmRes, isLoading: vmLoading, isError: vmError, error: vmLoadError, refetch: refetchVm } = useQuery({
    queryKey: ['pbx-voicemail-boxes', pbxId],
    queryFn: () => voipApi.getPBXVoicemailBoxes(pbxId!),
    enabled: !!pbxId && activeTab === 'voicemail',
  });
  const voicemailBoxes: VoicemailBox[] = vmRes?.data?.items ?? [];

  const { data: didRes, isLoading: didLoading, isError: didError, error: didLoadError, refetch: refetchDids } = useQuery({
    queryKey: ['pbx-dids', pbxId],
    queryFn: () => voipApi.getPBXDids(pbxId!),
    enabled: !!pbxId && activeTab === 'dids',
  });
  const dids: any[] = didRes?.data?.items ?? [];

  // ── Full Config query (config tab) ──
  const { data: configRes, isLoading: configLoading, isError: configError } = useQuery({
    queryKey: ['pbx-full-config', pbxId],
    queryFn: () => voipApi.getPBXFullConfig(pbxId!),
    enabled: !!pbxId && activeTab === 'config',
  });
  const fullConfig = configRes?.data ?? null;

  // ── Mutations ──

  // ── Background sync state (canonical pattern) ──
  // The POST /voip/pbx/{id}/sync endpoint returns 202 with task_id
  // and dispatches a Celery task. The worker emits pbx.sync.*
  // events through publish_adapter_event → WebSocket → useWebSocket
  // dispatches the CustomEvent we listen for below.
  type SyncProgress = {
    stage: string;
    current: number;
    total: number;
    percent: number;
    message: string | null;
    data: Record<string, unknown>;
  } | null;
  const [syncProgress, setSyncProgress] = useState<SyncProgress>(null);
  const [syncStatus, setSyncStatus] = useState<'idle' | 'running' | 'completed' | 'failed'>('idle');
  // The finished-sync card closes itself after 5 s; a newer sync cancels that.
  const settleSync = useTimeoutSlot();
  // Staged-write review/apply drawer (FreePBX config CRUD flows through it).
  const [pendingOpen, setPendingOpen] = useState(false);
  // Extension edit -> stages a pbx.extension.update change (never live-writes).
  const [editExt, setEditExt] = useState<Extension | null>(null);
  const [editExtForm, setEditExtForm] = useState<{ name: string; outboundcid: string }>({
    name: '',
    outboundcid: '',
  });
  // Ring-group edit -> stages a pbx.ring_group.update change.
  const [editRg, setEditRg] = useState<RingGroup | null>(null);
  const [editRgDesc, setEditRgDesc] = useState('');
  // Ring-group create -> stages a pbx.ring_group.create change.
  const [createRgOpen, setCreateRgOpen] = useState(false);
  const [createRgForm, setCreateRgForm] = useState(EMPTY_RG_FORM);
  // Inbound-route (DID) create -> stages a pbx.inbound_route.create change.
  const [createDidOpen, setCreateDidOpen] = useState(false);
  const [createDidForm, setCreateDidForm] = useState(EMPTY_DID_FORM);

  const syncMutation = useMutation({
    mutationFn: () => voipApi.syncPBX(pbxId!),
    onSuccess: (res) => {
      const d = res?.data;
      // 202 Accepted, task queued. Real progress arrives via WS.
      settleSync.cancel();
      setSyncStatus('running');
      setSyncProgress({
        stage: 'queued',
        current: 0,
        total: 6,
        percent: 0,
        message: d?.message ?? t('PBXDetailPage.sync.queuedConnecting'),
        data: {},
      });
      toast({ title: t('PBXDetailPage.sync.started'), description: d?.message ?? t('PBXDetailPage.sync.watchingProgress') });
    },
    onError: (err: unknown) => {
      settleSync.cancel();
      setSyncStatus('failed');
      toast({ title: t('PBXDetailPage.sync.failed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  // Listen for pbx.sync.* events scoped to THIS PBX.
  useEffect(() => {
    if (!pbxId) return;
    const handler = (e: Event) => {
      const ce = e as CustomEvent<{ type: string; data: Record<string, unknown> }>;
      const data = ce.detail?.data || {};
      // Filter to this PBX only, events carry pbx_id in the payload.
      if (String(data.pbx_id) !== String(pbxId)) return;

      const type = ce.detail.type;
      // Any news of a sync drops the last one's pending auto-close.
      settleSync.cancel();
      if (type === 'pbx.sync.started') {
        setSyncStatus('running');
        setSyncProgress({
          stage: 'connecting', current: 0, total: 6, percent: 0,
          message: t('PBXDetailPage.sync.connecting'), data: {},
        });
      } else if (type === 'pbx.sync.progress') {
        setSyncProgress({
          stage: String(data.stage ?? ''),
          current: Number(data.current ?? 0),
          total: Number(data.total ?? 6),
          percent: Number(data.percent ?? 0),
          message: (data.message as string) ?? null,
          data: (data.data as Record<string, unknown>) ?? {},
        });
      } else if (type === 'pbx.sync.completed') {
        const result = (data.result as Record<string, unknown>) ?? {};
        // Reads the sync could not make (db506d619): the card stays until it is closed, so they can be read, and the
        // toast does not claim everything is up to date.
        const gaps = countSyncGaps(result.errors);
        setSyncStatus('completed');
        setSyncProgress({
          stage: 'done', current: 6, total: 6, percent: 100,
          message: gaps ? t('PBXDetailPage.sync.gaps.message', { count: gaps }) : t('PBXDetailPage.sync.complete'),
          data: result,
        });
        if (gaps) {
          toast({ title: t('PBXDetailPage.sync.gaps.title'), description: t('PBXDetailPage.sync.gaps.message', { count: gaps }) });
        } else {
          toast({ title: t('PBXDetailPage.sync.complete'), description: t('PBXDetailPage.sync.completeDescription') });
          // Auto-dismiss progress card after 5s.
          settleSync.schedule(() => { setSyncStatus('idle'); setSyncProgress(null); }, 5000);
        }
        // Refresh all PBX-scoped queries.
        queryClient.invalidateQueries({ queryKey: ['pbx-dashboard', pbxId] });
        queryClient.invalidateQueries({ queryKey: ['pbx-extensions', pbxId] });
        queryClient.invalidateQueries({ queryKey: ['pbx-ring-groups', pbxId] });
        queryClient.invalidateQueries({ queryKey: ['pbx-trunks', pbxId] });
        queryClient.invalidateQueries({ queryKey: ['pbx-queues', pbxId] });
        queryClient.invalidateQueries({ queryKey: ['pbx-ivrs', pbxId] });
        queryClient.invalidateQueries({ queryKey: ['pbx-dids', pbxId] });
        queryClient.invalidateQueries({ queryKey: ['pbx-voicemail-boxes', pbxId] });
        queryClient.invalidateQueries({ queryKey: ['pbx-full-config', pbxId] });
      } else if (type === 'pbx.sync.failed') {
        setSyncStatus('failed');
        // A failed sync sends what it could not read at the top level (data.errors), not under result.
        setSyncProgress((prev) => prev ? { ...prev, stage: 'failed',
          message: (data.error as string) ?? t('PBXDetailPage.sync.failed'),
          data: { ...prev.data, errors: data.errors } } : null);
        toast({ title: t('PBXDetailPage.sync.failed'), description: (data.error as string) ?? t('PBXDetailPage.sync.unknownError'),
                variant: 'destructive' });
      }
    };
    window.addEventListener('freesdn:pbx-sync', handler);
    return () => window.removeEventListener('freesdn:pbx-sync', handler);
  }, [pbxId, queryClient, toast, t, settleSync]);

  const connectMutation = useMutation({
    mutationFn: () => voipApi.connectPBX(pbxId!),
    onSuccess: (res) => {
      const d = res?.data;
      if (d?.status === 'connected') {
        toast({ title: t('PBXDetailPage.toast.pbxConnected') });
      } else {
        toast({ title: d?.message || t('PBXDetailPage.toast.connectionFailed'), variant: 'destructive' });
      }
      queryClient.invalidateQueries({ queryKey: ['pbx-dashboard', pbxId] });
    },
    onError: (err: unknown) => toast({ title: t('PBXDetailPage.toast.connectionTestFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const reloadMutation = useMutation({
    mutationFn: () => voipApi.reloadPBXConfig(pbxId!),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.toast.configReloaded') });
      // Reload clears the server-side needs_reload flag; refetch so the
      // "Apply Config to activate" banner disappears.
      queryClient.invalidateQueries({ queryKey: ['pbx-dashboard', pbxId] });
    },
    onError: (err: unknown) => toast({ title: t('PBXDetailPage.toast.reloadFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const hangupMutation = useMutation({
    mutationFn: (channel: string) => voipApi.hangupCall(pbxId!, channel),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.toast.callTerminated') });
      refetchCalls();
    },
    onError: (err: unknown) => toast({ title: t('PBXDetailPage.toast.hangupFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const deletePBXMutation = useMutation({
    mutationFn: () => voipApi.deletePBX(pbxId!),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.toast.pbxDeleted') });
      // The list it returns to is cached for 5 minutes; without this it still showed the deleted PBX.
      void refreshPbxLists(queryClient);
      navigate('/voip/pbx');
    },
    onError: (err: unknown) =>
      toast({ title: t('PBXDetailPage.toast.pbxDeleteFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const ask = useAskedRequest();
  const updatePBXMutation = useMutation({
    mutationFn: (data: any) => ask((confirmed) => voipApi.updatePBX(pbxId!, data, confirmed)),
    onSuccess: (saved) => {
      if (!saved) return;
      toast({ title: t('PBXDetailPage.toast.settingsSaved') });
      // The header's name and address come from the dashboard read, and the PBX lists are cached for 5 minutes:
      // refresh all three so a rename shows at once.
      queryClient.invalidateQueries({ queryKey: ['pbx', pbxId] });
      queryClient.invalidateQueries({ queryKey: ['pbx-dashboard', pbxId] });
      queryClient.invalidateQueries({ queryKey: ['voip-pbx'] });
    },
    onError: (err: unknown) => toast({ title: t('PBXDetailPage.toast.settingsSaveFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  // ── Detail Sheet State ──
  const [selectedExtension, setSelectedExtension] = useState<Extension | null>(null);
  const [selectedTrunk, setSelectedTrunk] = useState<Trunk | null>(null);
  const [selectedQueue, setSelectedQueue] = useState<Queue | null>(null);
  const [selectedRingGroup, setSelectedRingGroup] = useState<RingGroup | null>(null);
  const [selectedIVR, setSelectedIVR] = useState<IVR | null>(null);
  const [selectedVoicemail, setSelectedVoicemail] = useState<VoicemailBox | null>(null);

  // Fetch live extension detail when selected
  const { data: extDetailRes, isError: extDetailError, error: extDetailLoadError, refetch: refetchExtDetail } = useQuery({
    queryKey: ['pbx-extension-detail', pbxId, selectedExtension?.extension_number],
    queryFn: () => voipApi.getPBXExtensionDetail(pbxId!, selectedExtension!.extension_number),
    enabled: !!pbxId && !!selectedExtension,
  });
  const extensionDetail = extDetailRes?.data ?? null;

  // ── Extension Dialog State ──
  const [showExtDialog, setShowExtDialog] = useState(false);
  const [extForm, setExtForm] = useState({
    extension_number: '', display_name: '', caller_id_name: '',
    caller_id_number: '', voicemail_enabled: false, voicemail_pin: '',
  });

  const createExtMutation = useMutation({
    // Stage a pbx.extension.create (reviewed + applied via the drawer) rather
    // than writing the live PBX directly — uniform with every other write.
    mutationFn: (data: any) =>
      stagePbxChange({
        pbxId: pbxId!,
        domain: 'extensions',
        feature: 'pbx.extension.create',
        operation: 'create',
        targetId: String(data.extension_number),
        payload: {
          name: data.display_name || undefined,
          // callerID is a different FreePBX field that its extension read never returns; outboundcid reads back.
          outboundcid: extOutboundCid(data.caller_id_name, data.caller_id_number) || undefined,
          // Voicemail is sent only when asked for, always with its PIN (FreePBX ignores voicemail without one).
          ...(data.voicemail_enabled ? { vmEnable: true, vmPassword: data.voicemail_pin } : {}),
        },
        notes: 'Created via PBX UI',
      }),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.editExt.staged') });
      setShowExtDialog(false);
      setExtForm({ extension_number: '', display_name: '', caller_id_name: '', caller_id_number: '', voicemail_enabled: false, voicemail_pin: '' });
      queryClient.invalidateQueries({ queryKey: pendingChangesQueryKey('freepbx', pbxId!) });
      setPendingOpen(true);
    },
    onError: (err: any) => toast({ title: getApiErrorMessage(err, t('PBXDetailPage.toast.extensionCreateFailed')), variant: 'destructive' }),
  });

  const deleteExtMutation = useMutation({
    // Stage a pbx.extension.delete for review rather than deleting the live
    // extension immediately.
    mutationFn: (extNumber: string) =>
      stagePbxChange({
        pbxId: pbxId!,
        domain: 'extensions',
        feature: 'pbx.extension.delete',
        operation: 'delete',
        targetId: extNumber,
        notes: 'Deleted via PBX UI',
      }),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.editExt.staged') });
      queryClient.invalidateQueries({ queryKey: pendingChangesQueryKey('freepbx', pbxId!) });
      setPendingOpen(true);
    },
    onError: (err: any) => toast({ title: getApiErrorMessage(err, t('PBXDetailPage.toast.extensionDeleteFailed')), variant: 'destructive' }),
  });

  // Stage an extension UPDATE through the staged-write pipeline. This records
  // a pending change (reviewed + applied via the Pending Changes drawer under
  // the ADAPTER_READ_ONLY + force dual-gate) — it NEVER live-writes the PBX.
  const extFormWas = editExt && extensionForm(editExt);
  const extEdits = {
    ...(extFormWas && typedOver(editExtForm.name, extFormWas.name) ? { name: editExtForm.name.trim() } : {}),
    ...(extFormWas && typedOver(editExtForm.outboundcid, extFormWas.outboundcid) ? { outboundcid: editExtForm.outboundcid.trim() } : {}),
  };
  const stageExtUpdate = useMutation({
    mutationFn: () =>
      stagePbxChange({
        pbxId: pbxId!,
        domain: 'extensions',
        feature: 'pbx.extension.update',
        operation: 'update',
        targetId: editExt!.extension_number,
        payload: extEdits,
        notes: 'Edited via PBX UI',
      }),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.editExt.staged') });
      queryClient.invalidateQueries({
        queryKey: pendingChangesQueryKey('freepbx', pbxId!),
      });
      setEditExt(null);
      setPendingOpen(true);
    },
    onError: (err: any) =>
      toast({
        title: t('PBXDetailPage.editExt.stageFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  // Stage a ring-group UPDATE (description only — members/strategy untouched).
  const stageRgUpdate = useMutation({
    mutationFn: () =>
      stagePbxChange({
        pbxId: pbxId!,
        domain: 'ring-groups',
        feature: 'pbx.ring_group.update',
        operation: 'update',
        targetId: String(editRg!.group_number || editRg!.extension_number || ''),
        payload: { description: editRgDesc.trim() },
        notes: 'Edited via PBX UI',
      }),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.editExt.staged') });
      queryClient.invalidateQueries({
        queryKey: pendingChangesQueryKey('freepbx', pbxId!),
      });
      setEditRg(null);
      setPendingOpen(true);
    },
    onError: (err: any) =>
      toast({
        title: t('PBXDetailPage.editExt.stageFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  // Stage a ring-group CREATE.
  const stageRgCreate = useMutation({
    mutationFn: () =>
      stagePbxChange({
        pbxId: pbxId!,
        domain: 'ring-groups',
        feature: 'pbx.ring_group.create',
        operation: 'create',
        targetId: createRgForm.groupNumber,
        payload: {
          grpnum: createRgForm.groupNumber,
          description: createRgForm.description,
          strategy: createRgForm.strategy,
          extensionList: createRgForm.extensionList,
        },
        notes: 'Created via PBX UI',
      }),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.editExt.staged') });
      queryClient.invalidateQueries({ queryKey: pendingChangesQueryKey('freepbx', pbxId!) });
      setCreateRgOpen(false);
      setCreateRgForm(EMPTY_RG_FORM);
      setPendingOpen(true);
    },
    onError: (err: any) =>
      toast({
        title: t('PBXDetailPage.editExt.stageFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  // Stage a ring-group DELETE.
  const stageRgDelete = useMutation({
    mutationFn: (grpnum: string) =>
      stagePbxChange({
        pbxId: pbxId!,
        domain: 'ring-groups',
        feature: 'pbx.ring_group.delete',
        operation: 'delete',
        targetId: grpnum,
        notes: 'Deleted via PBX UI',
      }),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.editExt.staged') });
      queryClient.invalidateQueries({ queryKey: pendingChangesQueryKey('freepbx', pbxId!) });
      setPendingOpen(true);
    },
    onError: (err: any) =>
      toast({
        title: t('PBXDetailPage.editExt.stageFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  // Stage an inbound-route (DID) CREATE.
  const stageDidCreate = useMutation({
    mutationFn: () => {
      const did = trimFormText(createDidForm);
      return stagePbxChange({
        pbxId: pbxId!,
        domain: 'inbound-routes',
        feature: 'pbx.inbound_route.create',
        operation: 'create',
        targetId: did.extension || undefined,
        payload: {
          extension: did.extension || undefined,
          cidnum: did.cidnum || undefined,
          description: did.description || undefined,
          destination: did.destination,
        },
        notes: 'Created via PBX UI',
      });
    },
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.editExt.staged') });
      queryClient.invalidateQueries({ queryKey: pendingChangesQueryKey('freepbx', pbxId!) });
      setCreateDidOpen(false);
      setCreateDidForm(EMPTY_DID_FORM);
      setPendingOpen(true);
    },
    onError: (err: any) =>
      toast({
        title: t('PBXDetailPage.editExt.stageFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  // Stage an inbound-route (DID) DELETE. FreePBX keys routes by
  // (extension, cidnum); we stage the slash-free extension as the target and
  // carry cidnum in the payload so the apply path can rebuild the composite id
  // (the raw "ext/cid" id contains a "/", which the staging id-validator
  // rejects).
  const stageDidDelete = useMutation({
    mutationFn: (route: { extension: string; cidnum?: string }) =>
      stagePbxChange({
        pbxId: pbxId!,
        domain: 'inbound-routes',
        feature: 'pbx.inbound_route.delete',
        operation: 'delete',
        // A route without a DID number has no id to name: the server knows it by its empty number and its caller ID.
        targetId: route.extension || undefined,
        payload: !route.extension
          ? { extension: '', cidnum: route.cidnum ?? '' }
          : route.cidnum ? { cidnum: route.cidnum } : undefined,
        notes: 'Deleted via PBX UI',
      }),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.editExt.staged') });
      queryClient.invalidateQueries({ queryKey: pendingChangesQueryKey('freepbx', pbxId!) });
      setPendingOpen(true);
    },
    onError: (err: any) =>
      toast({
        title: t('PBXDetailPage.editExt.stageFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  // ── Trunk Detail / Edit State ──
  const trunkId = selectedTrunk?.trunkid ?? selectedTrunk?.trunk_id ?? selectedTrunk?.channelid;
  const { data: trunkDetailRes, isError: trunkDetailError, error: trunkDetailLoadError, refetch: refetchTrunkDetail } = useQuery({
    queryKey: ['pbx-trunk-detail', pbxId, trunkId],
    queryFn: () => voipApi.getPBXTrunkDetail(pbxId!, String(trunkId)),
    enabled: !!pbxId && !!trunkId,
  });
  const trunkDetail: Trunk | null = trunkDetailRes?.data ?? null;

  const [trunkEditMode, setTrunkEditMode] = useState(false);
  const [trunkEditForm, setTrunkEditForm] = useState<Record<string, any>>({});
  // What the form held when the trunk loaded: Save waits until the form differs (it rewrote the trunk unchanged).
  const [trunkSavedForm, setTrunkSavedForm] = useState<Record<string, any>>({});

  // Populate edit form when trunk detail loads
  useEffect(() => {
    if (trunkDetail && trunkEditMode) return; // don't overwrite while editing
    if (trunkDetail) {
      const form = {
        name: trunkDetail.name || '',
        outcid: trunkDetail.outcid || '',
        maxchans: trunkDetail.maxchans ?? trunkDetail.max_channels ?? '',
        keepcid: trunkDetail.keepcid || 'off',
        disabled: trunkDetail.disabled || 'off',
        failover: trunkDetail.failover || '',
        dialoutprefix: trunkDetail.dialoutprefix || '',
        host: trunkDetail.host || '',
        port: trunkDetail.port || trunkDetail.sip_server_port || '',
        username: trunkDetail.username || '',
        secret: trunkDetail.secret || '',
        registration: trunkDetail.registration || '',
        aor_contact: trunkDetail.aor_contact || '',
        match: trunkDetail.match || '',
        transport: trunkDetail.transport || '',
        contact_user: trunkDetail.contact_user || '',
        codecs: trunkDetail.codecs || '',
        sip_server: trunkDetail.sip_server || '',
        sip_server_port: trunkDetail.sip_server_port || '',
        provider: trunkDetail.provider || '',
      };
      setTrunkEditForm(form);
      setTrunkSavedForm(form);
    }
  }, [trunkDetail, trunkEditMode]);
  const trunkUnchanged = JSON.stringify(trunkEditForm) === JSON.stringify(trunkSavedForm);

  const updateTrunkMutation = useMutation({
    mutationFn: (data: Record<string, any>) => voipApi.updatePBXTrunk(pbxId!, String(trunkId), data),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.toast.trunkSettingsSaved') });
      setTrunkEditMode(false);
      refetchTrunks();
      queryClient.invalidateQueries({ queryKey: ['pbx-trunk-detail', pbxId, trunkId] });
      queryClient.invalidateQueries({ queryKey: ['pbx-dashboard', pbxId] });
    },
    onError: (err: any) => toast({
      title: getApiErrorMessage(err, t('PBXDetailPage.toast.trunkUpdateFailed')),
      variant: 'destructive',
    }),
  });

  const deleteTrunkMutation = useMutation({
    mutationFn: (id: string) => voipApi.deletePBXTrunk(pbxId!, id),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.toast.trunkDeleted') });
      setSelectedTrunk(null);
      refetchTrunks();
      queryClient.invalidateQueries({ queryKey: ['pbx-dashboard', pbxId] });
    },
    onError: (err: any) => toast({
      title: getApiErrorMessage(err, t('PBXDetailPage.toast.trunkDeleteFailed')),
      variant: 'destructive',
    }),
  });

  // ── Trunk Create Dialog ──
  const [showTrunkDialog, setShowTrunkDialog] = useState(false);
  const defaultTrunkForm = {
    name: '', technology: 'pjsip', host: '', port: '5060',
    username: '', secret: '', outcid: '', maxchans: '',
    provider: '', codecs: 'ulaw,alaw', transport: '',
  };
  const [trunkForm, setTrunkForm] = useState(defaultTrunkForm);

  const createTrunkMutation = useMutation({
    mutationFn: (data: Record<string, any>) => voipApi.createPBXTrunk(pbxId!, data),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.toast.trunkCreated') });
      setShowTrunkDialog(false);
      setTrunkForm(defaultTrunkForm);
      refetchTrunks();
      queryClient.invalidateQueries({ queryKey: ['pbx-dashboard', pbxId] });
    },
    onError: (err: any) => toast({
      title: getApiErrorMessage(err, t('PBXDetailPage.toast.trunkCreateFailed')),
      variant: 'destructive',
    }),
  });

  // ── Originate Call Dialog ──
  const [showCallDialog, setShowCallDialog] = useState(false);
  const [callForm, setCallForm] = useState({ extension: '', destination: '' });

  // Read-only mode refuses placing and hanging up calls (decided 2026-12-12, S6): they act on the PBX at once.
  const callsBlocked = useUIStore((s) => s.readOnlyMode) ? t('PBXDetailPage.readOnlyCalls') : undefined;
  // Applying the configuration reloads Asterisk, so read-only mode refuses it too.
  const reloadBlocked = useUIStore((s) => s.readOnlyMode) ? t('PBXDetailPage.readOnlyReload') : undefined;
  const originateMutation = useMutation({
    mutationFn: (data: { extension: string; destination: string }) =>
      voipApi.originateCall(pbxId!, data),
    onSuccess: () => {
      toast({ title: t('PBXDetailPage.toast.callOriginated') });
      setShowCallDialog(false);
      setCallForm({ extension: '', destination: '' });
    },
    onError: (err: any) => toast({ title: getApiErrorMessage(err, t('PBXDetailPage.toast.callOriginateFailed')), variant: 'destructive' }),
  });

  // ── Early return (after all hooks) ──
  if (!pbxId) return null;

  // A 404 means the PBX is gone (deleted, or a stale link): say so, with the way back, not an endless retry.
  if (!pbx && !dash && pbxError && isNotFoundError(pbxLoadError)) {
    return (
      <div className="flex flex-col items-center justify-center h-64 gap-4">
        <h1 className="text-muted-foreground">{t('PBXDetailPage.notFound.title')}</h1>
        <Button variant="outline" onClick={() => navigate('/voip/pbx')}>
          <ArrowLeft className="h-4 w-4 mr-2" /> {t('PBXDetailPage.notFound.back')}
        </Button>
      </div>
    );
  }

  if (!pbx && !dash && pbxError && dashError) {
    return (
      <ErrorState
        error={pbxLoadError}
        onRetry={() => {
          void refetchPbx();
          void refetchDash();
        }}
        back={{ label: t('PBXDetailPage.notFound.back'), to: '/voip/pbx' }}
      />
    );
  }

  if (!pbx && !dash) {
    return (
      <div className="flex items-center justify-center h-64">
        <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
      </div>
    );
  }

  const pbxName = dash?.name || pbx?.name || t('PBXDetailPage.pbxFallbackName');
  const pbxStatus = dash?.status || 'unknown';
  // The status badge comes from the 30 s dashboard read: when a refresh fails after it loaded, say how old it is.
  const dashStale = dashError && !!dash;
  const hasQueryError = pbxError || (dashError && !dashStale) || extError || trunkError || rgError || queueError || ivrError || (callsError && !callsUnseen) || vmError || didError || configError;

  // ── Column Definitions ──

  const extensionColumns: DataTableColumn<Extension>[] = [
    {
      id: 'extension_number',
      header: t('PBXDetailPage.columns.extension'),
      accessorFn: (row) => parseInt(row.extension_number) || 0,
      cell: (row) => (
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded bg-primary/10">
            <Hash className="h-3.5 w-3.5 text-primary" />
          </div>
          <span className="font-mono font-medium">{row.extension_number}</span>
        </div>
      ),
      sortable: true,
    },
    {
      id: 'display_name',
      header: t('PBXDetailPage.columns.name'),
      accessorFn: (row) => (row.display_name || '').toLowerCase(),
      cell: (row) => <span className="font-medium">{row.display_name || '-'}</span>,
      sortable: true,
    },
    {
      id: 'caller_id',
      header: t('PBXDetailPage.columns.callerId'),
      cell: (row) => (
        <span className="text-sm text-muted-foreground">
          {row.caller_id_name ? `${row.caller_id_name} <${row.caller_id_number || row.extension_number}>` : '-'}
        </span>
      ),
    },
    {
      id: 'voicemail',
      header: t('PBXDetailPage.columns.voicemail'),
      cell: (row) => (
        row.voicemail_enabled
          ? <StatusBadge variant="success" hideIcon size="sm">{t('PBXDetailPage.common.enabled')}</StatusBadge>
          : <StatusBadge variant="neutral" hideIcon size="sm">{t('PBXDetailPage.common.disabled')}</StatusBadge>
      ),
    },
    {
      id: 'bound_phone',
      header: t('PBXDetailPage.columns.phone'),
      // Populated by /voip/pbx/{id}/extensions when the extension is
      // linked to a discovered phone (via auto-link or manual onboard).
      // Click cell to jump to the phone detail page so the operator
      // can drive directly from extension → device.
      cell: (row) => {
        const bound = row.bound_phones?.[0];
        if (!bound) return <span className="text-xs text-muted-foreground">-</span>;
        const isOnline = isPhoneOnline(bound.status);
        return (
          <button
            type="button"
            onClick={(e) => { e.stopPropagation(); navigate(`/voip/phones/${bound.id}`); }}
            className="flex flex-col items-start gap-0.5 text-left hover:underline"
          >
            <div className="flex items-center gap-1.5">
              <span className={cn(
                'h-1.5 w-1.5 rounded-full',
                isOnline ? 'bg-success' : 'bg-muted-foreground/40',
              )} title={t(isOnline ? 'common:statusValues.online' : 'common:statusValues.offline')} />
              <span className="sr-only">{t(isOnline ? 'common:statusValues.online' : 'common:statusValues.offline')}</span>
              <span className="font-mono text-xs">{bound.ip_address}</span>
            </div>
            <span className="text-[10px] text-muted-foreground">
              {bound.model || vendorLabel(bound.vendor) || bound.mac_address}
            </span>
          </button>
        );
      },
    },
    {
      id: 'tech',
      header: t('PBXDetailPage.columns.tech'),
      cell: (row) => {
        const tech = (row.settings as any)?.tech;
        return tech ? <Badge variant="outline" className="text-[10px]">{tech}</Badge> : <span className="text-muted-foreground text-xs">-</span>;
      },
    },
    {
      id: 'recording',
      header: t('PBXDetailPage.columns.recording'),
      cell: (row) => {
        const rec = (row.settings as any)?.recording;
        return rec && rec !== 'dontcare'
          ? <Badge variant="secondary" className="text-[10px]">{rec}</Badge>
          : <span className="text-muted-foreground text-xs">-</span>;
      },
    },
    {
      id: 'status',
      header: t('PBXDetailPage.columns.status'),
      cell: (row) => (
        row.is_active
          ? <StatusBadge variant="success" hideIcon size="sm">{t('PBXDetailPage.common.active')}</StatusBadge>
          : <StatusBadge variant="error" hideIcon size="sm">{t('PBXDetailPage.common.inactive')}</StatusBadge>
      ),
    },
    {
      id: 'actions',
      header: '',
      cell: (row) => (
        <Button disabled={!mayWrite || deleteExtMutation.isPending} aria-label={t('common:deleteNamed', { name: row.extension_number })} title={t('common:deleteNamed', { name: row.extension_number })}
          variant="ghost" size="icon" className="h-8 w-8 text-destructive hover:text-destructive"
          onClick={async () => {
            if (await confirmStagedExtensionDelete(row)) {
              deleteExtMutation.mutate(row.extension_number);
            }
          }}
        >
          <Trash2 className="h-4 w-4" />
        </Button>
      ),
    },
  ];

  const trunkColumns: DataTableColumn<Trunk>[] = [
    {
      id: 'name',
      header: t('PBXDetailPage.columns.trunk'),
      accessorFn: (row) => (row.name || '').toLowerCase(),
      cell: (row) => (
        <div className="flex items-center gap-3">
          <div className={cn('w-3 h-3 shrink-0 rounded-full', trunkStatus(t, row.status).dot)} />
          <div>
            <p className="font-medium">{row.name}</p>
            <p className="text-xs text-muted-foreground">{row.tech || row.technology || row.trunk_type || 'SIP'}</p>
          </div>
        </div>
      ),
      sortable: true,
    },
    { id: 'sip_server', header: t('PBXDetailPage.columns.sipServer'), cell: (row) => <span title={(row as any).sip_server || (row as any).host || '-'} className="font-mono text-sm truncate max-w-[200px] block">{(row as any).sip_server || (row as any).host || '-'}</span> },
    { id: 'outcid', header: t('PBXDetailPage.columns.outboundCid'), cell: (row) => <span className="font-mono text-sm">{(row as any).outcid || '-'}</span> },
    {
      id: 'status',
      header: t('PBXDetailPage.columns.status'),
      cell: (row) => {
        const status = trunkStatus(t, row.status);
        return <span className={cn('px-2 py-0.5 text-xs font-medium rounded-full bg-muted', status.text)}>{status.label}</span>;
      },
    },
    {
      id: 'channels',
      header: t('PBXDetailPage.columns.channels'),
      cell: (row) => {
        const channels = trunkChannels(row);
        return <span className="text-sm font-mono">{`${channels.used} / ${channels.limit}`}</span>;
      },
    },
  ];

  // A number the PBX did not send is "-": the sync does not read these yet, and 0 would be a claim.
  const queueColumns: DataTableColumn<Queue>[] = [
    {
      id: 'name',
      header: t('PBXDetailPage.columns.queue'),
      accessorFn: (row) => (row.display_name || row.name || '').toLowerCase(),
      cell: (row) => (
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded bg-cyan-100 dark:bg-cyan-900/30">
            <ListOrdered className="h-3.5 w-3.5 text-cyan-600" />
          </div>
          <div>
            <p className="font-medium">{row.display_name || row.name || '-'}</p>
            {row.strategy && <p className="text-xs text-muted-foreground">{ringStrategyLabel(t, row.strategy)}</p>}
          </div>
        </div>
      ),
      sortable: true,
    },
    { id: 'members', header: t('PBXDetailPage.columns.members'), cell: (row) => <Badge variant="outline">{row.member_count ?? row.members?.length ?? '-'}</Badge> },
    {
      id: 'waiting',
      header: t('PBXDetailPage.columns.waiting'),
      cell: (row) => (
        <span className={cn('font-medium', (row.callers_waiting ?? 0) > 0 ? 'text-warning' : 'text-muted-foreground')}>
          {row.callers_waiting ?? '-'}
        </span>
      ),
    },
    { id: 'completed', header: t('PBXDetailPage.columns.completed'), cell: (row) => <span className="text-sm">{row.completed ?? '-'}</span> },
    { id: 'abandoned', header: t('PBXDetailPage.columns.abandoned'), cell: (row) => <span className={cn('text-sm', !!row.abandoned && 'text-destructive')}>{row.abandoned ?? '-'}</span> },
    {
      id: 'service_level',
      header: t('PBXDetailPage.columns.serviceLevel'),
      cell: (row) => <span className="text-sm">{row.service_level != null ? `${Math.round(row.service_level)}%` : '-'}</span>,
    },
  ];

  const ivrColumns: DataTableColumn<IVR>[] = [
    {
      id: 'name',
      header: t('PBXDetailPage.columns.ivrMenu'),
      accessorFn: (row) => (row.name || '').toLowerCase(),
      cell: (row) => (
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded bg-primary/10">
            <Layers className="h-3.5 w-3.5 text-primary" />
          </div>
          <div>
            <p className="font-medium">{row.name}</p>
            {row.description && <p className="text-xs text-muted-foreground">{row.description}</p>}
          </div>
        </div>
      ),
      sortable: true,
    },
    // The server reads a menu's name and description only. The rest is a column when a row has it (an older server).
    ...(ivrs.some((row) => row.timeout != null) ? [{ id: 'timeout', header: t('PBXDetailPage.columns.timeout'), cell: (row: IVR) => <span className="text-sm">{row.timeout != null ? formatUnit(row.timeout, 'second') : '-'}</span> }] : []),
    ...(ivrs.some((row) => row.direct_dial != null) ? [{
      id: 'direct_dial',
      header: t('PBXDetailPage.columns.directDial'),
      cell: (row: IVR) => row.direct_dial == null
        ? <span className="text-sm">-</span>
        : row.direct_dial
        ? <span className="px-2 py-0.5 text-xs font-medium rounded-full bg-success/10 text-success">{t('PBXDetailPage.common.yes')}</span>
        : <span className="px-2 py-0.5 text-xs font-medium rounded-full bg-muted text-muted-foreground">{t('PBXDetailPage.common.no')}</span>,
    }] : []),
    ...(ivrs.some((row) => row.entries) ? [{
      id: 'entries',
      header: t('PBXDetailPage.columns.options'),
      cell: (row: IVR) => <Badge variant="outline">{row.entries?.length ?? '-'}</Badge>,
    }] : []),
  ];

  /** Both ends of a call: what tells one call from another. */
  const callName = (row: ActiveCall) => `${row.caller_id_name || row.caller_id_num || '-'} / ${row.connected_line_name || row.connected_line_num || '-'}`;

  const callColumns: DataTableColumn<ActiveCall>[] = [
    {
      id: 'channel',
      header: t('PBXDetailPage.columns.channel'),
      cell: (row) => <span className="font-mono text-xs">{row.channel}</span>,
    },
    {
      id: 'caller',
      header: t('PBXDetailPage.columns.caller'),
      cell: (row) => (
        <div>
          <p className="font-medium text-sm">{row.caller_id_name || row.caller_id_num || '-'}</p>
          {row.caller_id_num && row.caller_id_name && (
            <p className="text-xs text-muted-foreground">{row.caller_id_num}</p>
          )}
        </div>
      ),
    },
    {
      id: 'connected',
      header: t('PBXDetailPage.columns.connectedTo'),
      cell: (row) => (
        <div>
          <p className="font-medium text-sm">{row.connected_line_name || row.connected_line_num || '-'}</p>
          {row.connected_line_num && row.connected_line_name && (
            <p className="text-xs text-muted-foreground">{row.connected_line_num}</p>
          )}
        </div>
      ),
    },
    {
      id: 'state',
      header: t('PBXDetailPage.columns.state'),
      cell: (row) => {
        // Every state Asterisk gives a channel (freepbx/constants.py): only two had a word, the rest showed the code.
        const s = (row.state || '').toLowerCase();
        const tone = s === 'up' ? 'bg-success/10 text-success' : s === 'ringing' ? 'bg-warning/10 text-warning' : 'bg-muted text-muted-foreground';
        return (
          <span className={cn('px-2 py-0.5 text-xs font-medium rounded-full', tone)}>
            {s ? t(`PBXDetailPage.callState.${s}`, { defaultValue: humanizeValue(row.state ?? '') }) : '-'}
          </span>
        );
      },
    },
    {
      id: 'duration',
      header: t('PBXDetailPage.columns.duration'),
      cell: (row) => <span className="font-mono text-sm">{formatClock(row.duration)}</span>,
    },
    {
      id: 'actions',
      header: '',
      cell: (row) => (
        <Button aria-label={t('rowAction', { action: t('common:hangUp'), row: callName(row) })} title={callsBlocked ?? t('common:hangUp')}
          variant="ghost" size="icon" className="h-8 w-8 text-destructive hover:text-destructive"
          onClick={async () => {
            // Hanging up ends a live call on the PBX at once and cannot be undone, so it asks first.
            const ok = await confirm({
              title: t('PBXDetailPage.confirm.hangUpTitle'),
              description: t('PBXDetailPage.confirm.hangUpBody'),
              items: [callName(row), row.channel],
              confirmLabel: t('common:hangUp'),
              destructive: true,
            });
            if (ok) hangupMutation.mutate(row.channel);
          }}
          disabled={!mayWrite || hangupMutation.isPending || !!callsBlocked}
        >
          <Square className="h-4 w-4" />
        </Button>
      ),
    },
  ];

  const vmColumns: DataTableColumn<VoicemailBox>[] = [
    {
      id: 'mailbox',
      header: t('PBXDetailPage.columns.mailbox'),
      accessorFn: (row) => parseInt(row.mailbox) || 0,
      cell: (row) => (
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded bg-primary/10">
            <Voicemail className="h-3.5 w-3.5 text-primary" />
          </div>
          <span className="font-mono font-medium">{row.mailbox}</span>
        </div>
      ),
      sortable: true,
    },
    { id: 'name', header: t('PBXDetailPage.columns.name'), cell: (row) => <span className="font-medium">{row.name || '-'}</span> },
    { id: 'email', header: t('PBXDetailPage.columns.email'), cell: (row) => <span className="text-sm text-muted-foreground">{row.email || '-'}</span> },
    {
      id: 'new',
      header: t('PBXDetailPage.columns.new'),
      cell: (row) => (
        <span className={cn('font-medium', (row.new_messages ?? 0) > 0 ? 'text-destructive' : 'text-muted-foreground')}>
          {row.new_messages ?? '-'}
        </span>
      ),
    },
    { id: 'old', header: t('PBXDetailPage.columns.old'), cell: (row) => <span className="text-sm">{row.old_messages ?? '-'}</span> },
  ];

  // FreePBX's API answers true or false, its web pages "1" or "0"; a bare true showed an empty badge.
  const privacyManager = (value: unknown) =>
    value == null || value === '' ? '-'
      : [true, 1, '1', 'on', 'yes', 'true'].includes(value as never) ? t('PBXDetailPage.common.yes') : t('PBXDetailPage.common.no');

  const routeName = (row: any) => String(row.extension || row.description || row.cidnum || t('PBXDetailPage.common.any'));

  const didColumns: DataTableColumn<any>[] = [
    {
      id: 'extension',
      header: t('PBXDetailPage.columns.didRoute'),
      accessorFn: (row) => (row.extension || row.did || '').toLowerCase(),
      cell: (row) => (
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded bg-purple-100 dark:bg-purple-900/30">
            <Phone className="h-3.5 w-3.5 text-purple-600" />
          </div>
          <div>
            <p className="font-mono font-medium">{row.extension || row.did || '-'}</p>
            {row.description && <p className="text-xs text-muted-foreground">{row.description}</p>}
          </div>
        </div>
      ),
      sortable: true,
    },
    { id: 'cidnum', header: t('PBXDetailPage.columns.cidMatch'), cell: (row) => <span className="font-mono text-sm">{row.cidnum || t('PBXDetailPage.common.any')}</span> },
    {
      id: 'destination',
      header: t('PBXDetailPage.columns.destination'),
      // Absent means today's read does not ask FreePBX for it, not that the route has none.
      cell: (row) => row.destination == null
        ? <span className="text-xs text-muted-foreground">{t('PBXDetailPage.common.notRead')}</span>
        : <span title={row.destination || '-'} className="text-sm truncate max-w-[180px] block">{row.destination || '-'}</span>,
    },
    { id: 'grppre', header: t('PBXDetailPage.columns.cidPrefix'), cell: (row) => row.grppre ? <Badge variant="outline" className="text-xs font-mono">{row.grppre}</Badge> : <span className="text-muted-foreground text-xs">{row.grppre == null ? t('PBXDetailPage.common.notRead') : '-'}</span> },
    { id: 'alertinfo', header: t('PBXDetailPage.columns.alertInfo'), cell: (row) => <span className="text-xs">{row.alertinfo || '-'}</span> },
    { id: 'mohclass', header: t('PBXDetailPage.columns.moh'), cell: (row) => <span className="text-xs">{row.mohclass || t('PBXDetailPage.common.default')}</span> },
    { id: 'privacyman', header: t('PBXDetailPage.columns.privacy'), cell: (row) => <Badge variant="outline" className="text-xs">{privacyManager(row.privacyman)}</Badge> },
    {
      id: 'actions',
      header: '',
      cell: (row) => (
        <Button disabled={!mayWrite || stageDidDelete.isPending}
          variant="ghost"
          size="sm"
          className="h-7 w-7 p-0 text-destructive"
          aria-label={t('common:deleteNamed', { name: routeName(row) })} title={t('common:deleteNamed', { name: routeName(row) })}
          onClick={async () => {
            const ext = String(row.extension ?? '');
            const route = routeName(row);
            const ok = await confirm({
              title: t('PBXDetailPage.confirm.deleteInboundRouteTitle', { route }),
              description: t('PBXDetailPage.editExt.description'),
              items: [row.description ? `${route} (${row.description})` : route],
              confirmLabel: t('PBXDetailPage.confirm.stageDelete'),
              destructive: true,
            });
            if (ok) {
              stageDidDelete.mutate({ extension: ext, cidnum: row.cidnum });
            }
          }}
        >
          <Trash2 className="h-3.5 w-3.5" />
        </Button>
      ),
    },
  ];

  const rgColumns: DataTableColumn<RingGroup>[] = [
    {
      id: 'name',
      header: t('PBXDetailPage.columns.ringGroup'),
      accessorFn: (row) => (row.name || '').toLowerCase(),
      cell: (row) => (
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded bg-primary/10">
            <Users className="h-3.5 w-3.5 text-primary" />
          </div>
          <div>
            <p className="font-medium">{row.name}</p>
            <p className="text-xs text-muted-foreground font-mono">#{row.group_number || row.extension_number}</p>
          </div>
        </div>
      ),
      sortable: true,
    },
    {
      id: 'strategy',
      header: t('PBXDetailPage.columns.strategy'),
      cell: (row) => <Badge variant="outline" className="text-xs whitespace-nowrap">{row.ring_strategy ? ringStrategyLabel(t, row.ring_strategy) : '-'}</Badge>,
    },
    { id: 'ring_time', header: t('PBXDetailPage.columns.ringTime'), cell: (row) => <span className="text-sm">{formatUnit(row.ring_time, 'second')}</span> },
    { id: 'members', header: t('PBXDetailPage.columns.members'), cell: (row) => <Badge variant="outline">{row.members?.length ?? 0}</Badge> },
    {
      id: 'status',
      header: t('PBXDetailPage.columns.status'),
      cell: (row) => (
        row.is_active
          ? <StatusBadge variant="success" hideIcon size="sm">{t('PBXDetailPage.common.active')}</StatusBadge>
          : <StatusBadge variant="error" hideIcon size="sm">{t('PBXDetailPage.common.inactive')}</StatusBadge>
      ),
    },
  ];

  // ── Tab configuration ──
  const tabConfig = [
    { id: 'overview', label: t('PBXDetailPage.tabs.overview'), icon: Server },
    { id: 'extensions', label: t('PBXDetailPage.tabs.extensions'), icon: Hash },
    { id: 'trunks', label: t('PBXDetailPage.tabs.trunks'), icon: GitBranch },
    { id: 'ring-groups', label: t('PBXDetailPage.tabs.ringGroups'), icon: Users },
    { id: 'queues', label: t('PBXDetailPage.tabs.queues'), icon: ListOrdered },
    { id: 'ivr', label: t('PBXDetailPage.tabs.ivr'), icon: Layers },
    { id: 'dids', label: t('PBXDetailPage.tabs.dids'), icon: Phone },
    { id: 'active-calls', label: t('PBXDetailPage.tabs.activeCalls'), icon: PhoneCall },
    { id: 'voicemail', label: t('PBXDetailPage.tabs.voicemail'), icon: Voicemail },
    { id: 'config', label: t('PBXDetailPage.tabs.config'), icon: Shield },
    { id: 'settings', label: t('PBXDetailPage.tabs.settings'), icon: Settings },
  ] as const;

  const pbxStatusVariant: StatusVariant =
    pbxStatus === 'online' ? 'online' : pbxStatus === 'offline' ? 'offline' : 'unknown';

  const headerHost = `${dash?.ip_address || pbx?.ip_address}:${dash?.api_port || pbx?.api_port}`;
  const headerDescription = dash?.asterisk_version
    ? t('PBXDetailPage.header.withAsterisk', { host: headerHost, version: dash.asterisk_version })
    : headerHost;

  return (
    <div className="space-y-6">
      {/* Live sync progress card, reference async pattern. Mounts
          when a sync is queued or in flight and unmounts itself ~5s
          after completion. Per-stage WebSocket events drive the bar.

          Stage indicator + animated bar + streaming per-resource tiles
          are the reference UX every long-running adapter sync should
          mirror (Omada full sync, Proxmox cluster scan, NVR import,
          etc.). Keep the SYNC_STAGES list in lock-step with the
          ``_emit("<stage>", ...)`` calls in service.sync_pbx. */}
      {syncProgress && (() => {
        const SYNC_STAGES = [
          { key: 'connecting',  label: t('PBXDetailPage.syncStages.connect') },
          { key: 'extensions',  label: t('PBXDetailPage.syncStages.extensions') },
          { key: 'ring_groups', label: t('PBXDetailPage.syncStages.ringGroups') },
          { key: 'live_data',   label: t('PBXDetailPage.syncStages.liveData') },
          { key: 'persisting',  label: t('PBXDetailPage.syncStages.save') },
          { key: 'done',        label: t('PBXDetailPage.syncStages.done') },
        ] as const;
        const currentIdx = Math.max(0, SYNC_STAGES.findIndex(s => s.key === syncProgress.stage));
        const accent =
          syncStatus === 'failed'    ? 'destructive' :
          syncStatus === 'completed' ? 'success'     :
          'primary';
        const gapGroups = syncStatus === 'completed' || syncStatus === 'failed' ? groupSyncGaps(syncProgress.data?.errors) : [];
        const headerLabel =
          syncStatus === 'completed' && gapGroups.length ? t('PBXDetailPage.sync.gaps.title')       :
          syncStatus === 'completed' ? t('PBXDetailPage.sync.complete')                             :
          syncStatus === 'failed'    ? t('PBXDetailPage.sync.failed')                               :
          syncProgress.stage === 'queued' ? t('PBXDetailPage.sync.queuedWaiting')                    :
          t('PBXDetailPage.sync.syncingStep', { current: currentIdx + 1, total: SYNC_STAGES.length });

        // Pull tiles from either the per-stage ``count`` emit or the
        // final ``summary`` dict on the ``done`` event. We render
        // tiles in a stable order so the layout doesn't shuffle as
        // events stream in. Unknown keys (future-proof) fall through
        // and render at the end.
        const TILE_ORDER = [
          'extensions', 'ring_groups', 'trunks', 'queues', 'ivrs', 'dids',
          'voicemail_boxes', 'followme', 'announcements', 'paging_groups',
          'blacklist', 'certificates', 'admin_users', 'modules',
        ] as const;
        const tiles: Array<{ label: string; value: number | string }> = [];
        const summary = (syncProgress.data?.summary as Record<string, unknown> | undefined);
        if (summary && typeof summary === 'object') {
          const seen = new Set<string>();
          for (const key of TILE_ORDER) {
            if (key in summary) {
              tiles.push({
                label: t(`PBXDetailPage.syncTiles.${key}`, { defaultValue: keyLabel(key) }),
                value: Number(summary[key] ?? 0),
              });
              seen.add(key);
            }
          }
          for (const [k, v] of Object.entries(summary)) {
            if (!seen.has(k)) tiles.push({ label: t(`PBXDetailPage.syncTiles.${k}`, { defaultValue: keyLabel(k) }), value: String(v) });
          }
        } else if ('count' in (syncProgress.data ?? {})) {
          tiles.push({
            label: t(`PBXDetailPage.syncTiles.${syncProgress.stage}`, { defaultValue: keyLabel(syncProgress.stage) }),
            value: Number(syncProgress.data.count ?? 0),
          });
        }

        return (
          <div className={cn(
            'rounded-lg border p-4 transition-all duration-300',
            accent === 'destructive' ? 'border-destructive/40 bg-destructive/5'
              : accent === 'success' ? 'border-success/40 bg-success/5'
              : 'border-primary/30 bg-primary/5',
          )}>
            {/* Header row: icon, title + message, percent */}
            <div className="flex items-center gap-3 mb-3">
              {syncStatus === 'completed'
                ? <CheckCircle className="h-5 w-5 text-success shrink-0" />
                : syncStatus === 'failed'
                  ? <XCircle className="h-5 w-5 text-destructive shrink-0" />
                  : <RefreshCw className="h-5 w-5 text-primary animate-spin shrink-0" />}
              <div className="flex-1 min-w-0">
                <div title={headerLabel} className="text-sm font-medium truncate">{headerLabel}</div>
                <div className="text-xs text-muted-foreground truncate" title={syncProgress.message ?? syncProgress.stage}>
                  {syncProgress.message ?? syncProgress.stage}
                </div>
              </div>
              <div className={cn(
                'text-sm font-mono tabular-nums',
                accent === 'destructive' ? 'text-destructive'
                  : accent === 'success' ? 'text-success'
                  : 'text-primary',
              )}>
                {formatPercent(syncProgress.percent)}
              </div>
            </div>

            {/* Stepper, 6 named stages with a visual dot per stage.
                Active stage is filled + ring; completed stages are
                solid; future stages are muted. This is the part that
                turns a generic progress bar into a "you are here"
                story. */}
            <div className="flex items-center gap-1 mb-2">
              {SYNC_STAGES.map((s, i) => {
                const isDone     = syncStatus === 'completed' || i < currentIdx;
                const isCurrent  = syncStatus !== 'completed' && syncStatus !== 'failed' && i === currentIdx;
                const isFailed   = syncStatus === 'failed' && i === currentIdx;
                return (
                  <div key={s.key} className="flex-1 flex flex-col items-center gap-1 min-w-0">
                    <div className={cn(
                      'h-2 w-2 rounded-full transition-all',
                      isFailed ? 'bg-destructive ring-2 ring-destructive/30'
                        : isCurrent ? 'bg-primary ring-2 ring-primary/30 animate-pulse'
                        : isDone ? (accent === 'success' ? 'bg-success' : 'bg-primary')
                        : 'bg-muted-foreground/30',
                    )} />
                    <div className={cn(
                      'text-[10px] leading-none truncate w-full text-center',
                      isCurrent ? 'text-primary font-medium'
                        : isDone ? 'text-foreground'
                        : 'text-muted-foreground',
                    )}>
                      {s.label}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Animated progress bar */}
            <div className="h-2 w-full rounded-full bg-muted overflow-hidden">
              <div
                className={cn(
                  'h-full transition-all duration-500 ease-out',
                  accent === 'destructive' ? 'bg-destructive'
                    : accent === 'success' ? 'bg-success'
                    : 'bg-primary',
                )}
                style={{ width: `${Math.max(syncProgress.percent, syncStatus === 'running' ? 4 : 0)}%` }}
              />
            </div>

            {/* Live resource tiles, counts stream in as the sync
                progresses. The final ``done`` event carries the full
                summary; intermediate emits surface the current
                stage's count so the operator sees momentum. */}
            {tiles.length > 0 && (
              <div className="mt-3 grid grid-cols-3 sm:grid-cols-4 lg:grid-cols-7 gap-2 text-xs">
                {tiles.map((t) => (
                  <div key={t.label} className="rounded border bg-background/60 px-2 py-1.5 text-center">
                    <div className="text-base font-semibold tabular-nums">{t.value}</div>
                    <div className="text-[10px] text-muted-foreground truncate" title={t.label}>
                      {t.label}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* What the sync could not read, one reason with the parts it covers (a PBX with only the API
                application gets about sixteen entries with the same reason). */}
            {gapGroups.length > 0 && (
              <section className="mt-3 rounded border border-warning/40 bg-warning/5 p-3 text-xs space-y-2" aria-label={t('PBXDetailPage.sync.gaps.heading')}>
                <p className="flex items-center gap-1.5 text-sm font-medium">
                  <AlertTriangle className="h-4 w-4 text-warning shrink-0" aria-hidden="true" />
                  {t('PBXDetailPage.sync.gaps.heading')}
                </p>
                <ul className="space-y-2">
                  {gapGroups.map((g) => (
                    <li key={g.reason}>
                      {g.labels.length > 0 && <p className="font-medium">{joinLabels(g.labels)}</p>}
                      <p className="text-muted-foreground whitespace-pre-wrap break-words">{g.reason}</p>
                    </li>
                  ))}
                </ul>
                <Button size="sm" variant="outline" onClick={() => { settleSync.cancel(); setSyncStatus('idle'); setSyncProgress(null); }}>
                  {t('PBXDetailPage.sync.gaps.dismiss')}
                </Button>
              </section>
            )}
          </div>
        );
      })()}

      <PageHeader
        icon={Server}
        title={pbxName}
        description={headerDescription}
        breadcrumbs={
          <Breadcrumb
            items={[
              { label: t('PBXDetailPage.breadcrumb.pbxSystems'), href: '/voip/pbx' },
              { label: pbxName },
            ]}
          />
        }
        // A sync asks for the change permission: an account without it reads the page again instead.
        onRefresh={() => { if (mayWrite) syncMutation.mutate(); else void refetchDash(); }}
        refreshing={syncMutation.isPending}
        actions={
          <>
            <PBXTypeBadge type={(pbx?.pbx_type || dash?.pbx_type || 'freepbx') as any} />
            <StatusBadge variant={pbxStatusVariant} />
            {reloadBlocked && (
              <DisabledReason reason={reloadBlocked}>
                <Button variant="outline" disabled>
                  <Activity className="h-4 w-4 mr-2" /> {t('PBXDetailPage.actions.applyConfig')}
                </Button>
              </DisabledReason>
            )}
          </>
        }
        secondaryActions={[
          {
            label: t('PBXDetailPage.actions.pendingChanges'),
            icon: ClipboardList,
            onClick: () => setPendingOpen(true),
          },
          {
            label: t('PBXDetailPage.actions.testConnection'),
            icon: connectMutation.isPending ? Loader2 : Plug,
            loading: connectMutation.isPending,
            disabled: !mayWrite,
            onClick: () => connectMutation.mutate(),
          },
          {
            label: t('PBXDetailPage.actions.applyConfig'),
            icon: Activity,
            loading: reloadMutation.isPending,
            // In read-only mode the disabled button above says why.
            hidden: !!reloadBlocked,
            disabled: !mayWrite,
            onClick: () => reloadMutation.mutate(),
          },
          {
            label: t('PBXDetailPage.actions.webUi'),
            icon: ExternalLink,
            disabled: !pbx?.ip_address && !dash?.ip_address,
            onClick: () => {
              const host = pbx?.ip_address || dash?.ip_address;
              const port = pbx?.api_port || dash?.api_port;
              const url = hostUrl('https', host, port);
              if (url) window.open(url, '_blank', 'noopener,noreferrer');
            },
          },
        ]}
        primaryAction={{
          label: t('PBXDetailPage.actions.backToPbx'),
          icon: ArrowLeft,
          variant: 'outline',
          onClick: () => navigate('/voip/pbx'),
        }}
      />
      <ViewOnlyNote show={!mayWrite} />
      <StaleReadBanner show={dashStale} updatedAt={dashUpdatedAt} onRetry={() => void refetchDash()} />

      {/* Staged config changes: stage -> review -> apply (dual-gated). */}
      {pbxId && (
        <PendingChangesDrawer
          open={pendingOpen}
          onOpenChange={setPendingOpen}
          vendor="freepbx"
          gatewayId={pbxId}
          gatewayName={pbxName}
          // An apply mutates the live PBX; the backend refreshes that entity's
          // synced snapshot, so refetch the device-state lists to show it
          // immediately (no manual re-sync needed).
          onApplied={() => {
            for (const key of [
              'pbx-extensions',
              'pbx-ring-groups',
              'pbx-trunks',
              'pbx-queues',
              'pbx-ivrs',
              'pbx-dids',
              'pbx-voicemail-boxes',
              'pbx-dashboard',
              'pbx-full-config',
            ]) {
              queryClient.invalidateQueries({ queryKey: [key, pbxId] });
            }
          }}
        />
      )}

      {/* Edit extension -> stage a pbx.extension.update (review + apply later). */}
      <Dialog open={!!editExt} onOpenChange={(v) => { if (!v) setEditExt(null); }}>
        <DialogContent className="sm:max-w-[440px]">
          <DialogHeader>
            <DialogTitle>
              {t('PBXDetailPage.editExt.title', { number: editExt?.extension_number })}
            </DialogTitle>
            <DialogDescription>{t('PBXDetailPage.editExt.description')}</DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); stageExtUpdate.mutate(); }}>
          <div className="space-y-3 py-1">
            <div className="space-y-1.5">
              <Label htmlFor="edit-ext-name">{t('PBXDetailPage.fields.displayName')}</Label>
              <Input
                id="edit-ext-name"
                value={editExtForm.name}
                onChange={(e) => setEditExtForm((f) => ({ ...f, name: e.target.value }))}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="edit-ext-cid">{t('PBXDetailPage.editExt.outboundCid')}</Label>
              <Input
                id="edit-ext-cid"
                value={editExtForm.outboundcid}
                onChange={(e) => setEditExtForm((f) => ({ ...f, outboundcid: e.target.value }))}
                placeholder={t('PBXDetailPage.editExt.outboundCidPlaceholder')}
                aria-describedby="edit-ext-cid-hint"
              />
              <p id="edit-ext-cid-hint" className="text-xs text-muted-foreground">{t('PBXDetailPage.editExt.outboundCidHint')}</p>
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setEditExt(null)}>
              {t('PBXDetailPage.common.cancel')}
            </Button>
            <Button type="submit" disabled={stageExtUpdate.isPending || Object.keys(extEdits).length === 0}>
              {stageExtUpdate.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : null}
              {t('PBXDetailPage.editExt.stageButton')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Edit ring group -> stage a pbx.ring_group.update (description). */}
      <Dialog open={!!editRg} onOpenChange={(v) => { if (!v) setEditRg(null); }}>
        <DialogContent className="sm:max-w-[440px]">
          <DialogHeader>
            <DialogTitle>
              {t('PBXDetailPage.editRg.title', {
                number: editRg?.group_number || editRg?.extension_number,
              })}
            </DialogTitle>
            <DialogDescription>{t('PBXDetailPage.editExt.description')}</DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); stageRgUpdate.mutate(); }}>
          <div className="space-y-3 py-1">
            <div className="space-y-1.5">
              <Label htmlFor="edit-rg-desc">{t('PBXDetailPage.editRg.descLabel')}</Label>
              <Input
                id="edit-rg-desc"
                value={editRgDesc}
                onChange={(e) => setEditRgDesc(e.target.value)}
                aria-describedby="edit-rg-desc-hint"
              />
              <p id="edit-rg-desc-hint" className="text-xs text-muted-foreground">{t('PBXDetailPage.editRg.blankHint')}</p>
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setEditRg(null)}>
              {t('PBXDetailPage.common.cancel')}
            </Button>
            <Button type="submit" disabled={stageRgUpdate.isPending || !editRg || !typedOver(editRgDesc, ringGroupDescription(editRg))}>
              {stageRgUpdate.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : null}
              {t('PBXDetailPage.editExt.stageButton')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Create ring group -> stage a pbx.ring_group.create. */}
      <Dialog open={createRgOpen} onOpenChange={(o) => { if (!stageRgCreate.isPending) setCreateRgOpen(o); }}>
        <DialogContent className="sm:max-w-[460px]">
          <DialogHeader>
            <DialogTitle>{t('PBXDetailPage.createRg.title')}</DialogTitle>
            <DialogDescription>{t('PBXDetailPage.editExt.description')}</DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); stageRgCreate.mutate(); }}>
          <div className="space-y-3 py-1">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="rg-num">{t('PBXDetailPage.createRg.groupNumber')}<RequiredMark /></Label>
                <CheckedInput check="dialNumber" required inputMode="numeric"
                  id="rg-num"
                  value={createRgForm.groupNumber}
                  onChange={(e) => setCreateRgForm((f) => ({ ...f, groupNumber: e.target.value }))}
                  placeholder="600"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rg-strat">{t('PBXDetailPage.columns.strategy')}</Label>
                <Select value={createRgForm.strategy} onValueChange={(v) => setCreateRgForm((f) => ({ ...f, strategy: v }))}>
                  <SelectTrigger id="rg-strat">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {FREEPBX_RING_GROUP_STRATEGIES.map((s) => (
                      <SelectItem key={s} value={s}>{ringStrategyLabel(t, s)}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="rg-desc">{t('PBXDetailPage.editRg.descLabel')}</Label>
              <Input
                id="rg-desc"
                value={createRgForm.description}
                onChange={(e) => setCreateRgForm((f) => ({ ...f, description: e.target.value }))}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="rg-list">{t('PBXDetailPage.createRg.members')}</Label>
              <Input verbatim
                id="rg-list"
                value={createRgForm.extensionList}
                onChange={(e) => setCreateRgForm((f) => ({ ...f, extensionList: e.target.value }))}
                placeholder="200-201-202"
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setCreateRgOpen(false)}>
              {t('PBXDetailPage.common.cancel')}
            </Button>
            <Button
              type="submit"
              disabled={stageRgCreate.isPending || !createRgForm.groupNumber || netProblem('dialNumber', createRgForm.groupNumber)}
            >
              {stageRgCreate.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : null}
              {t('PBXDetailPage.editExt.stageButton')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Create inbound route (DID) -> stage a pbx.inbound_route.create. */}
      <Dialog open={createDidOpen} onOpenChange={(o) => { if (!stageDidCreate.isPending) setCreateDidOpen(o); }}>
        <DialogContent className="sm:max-w-[460px]">
          <DialogHeader>
            <DialogTitle>{t('PBXDetailPage.createDid.title')}</DialogTitle>
            <DialogDescription>{t('PBXDetailPage.editExt.description')}</DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); stageDidCreate.mutate(); }}>
          <div className="space-y-3 py-1">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="did-ext">{t('PBXDetailPage.createDid.did')}</Label>
                <Input inputMode="tel" verbatim
                  id="did-ext"
                  value={createDidForm.extension}
                  onChange={(e) => setCreateDidForm((f) => ({ ...f, extension: e.target.value }))}
                  placeholder="15551234567"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="did-cid">{t('PBXDetailPage.createDid.cid')}</Label>
                <Input inputMode="tel"
                  id="did-cid"
                  value={createDidForm.cidnum}
                  onChange={(e) => setCreateDidForm((f) => ({ ...f, cidnum: e.target.value }))}
                  placeholder={t('PBXDetailPage.common.any')}
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="did-desc">{t('PBXDetailPage.editRg.descLabel')}</Label>
              <Input
                id="did-desc"
                value={createDidForm.description}
                onChange={(e) => setCreateDidForm((f) => ({ ...f, description: e.target.value }))}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="did-dest">{t('PBXDetailPage.createDid.destination')}<RequiredMark /></Label>
              <Input required
                id="did-dest"
                value={createDidForm.destination}
                onChange={(e) => setCreateDidForm((f) => ({ ...f, destination: e.target.value }))}
                placeholder="from-did-direct,200,1"
              />
              <p className="text-xs text-muted-foreground">
                {t('PBXDetailPage.createDid.destinationHint')}
              </p>
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setCreateDidOpen(false)}>
              {t('PBXDetailPage.common.cancel')}
            </Button>
            <Button
              type="submit"
              disabled={stageDidCreate.isPending || !createDidForm.destination.trim()}
            >
              {stageDidCreate.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : null}
              {t('PBXDetailPage.editExt.stageButton')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {hasQueryError && (
        <InlineErrorBanner>
          {t('PBXDetailPage.errors.partialLoad')}
        </InlineErrorBanner>
      )}

      {/* Pending-reload banner: a staged change applied to the FreePBX DB but
          not yet reloaded into the running Asterisk. Mirrors FreePBX's own
          "Apply Config" bar so the change isn't silently inert. */}
      {dash?.needs_reload && (
        <div className="flex items-center justify-between gap-3 rounded-md border border-warning/40 bg-warning/10 px-4 py-3">
          <div className="flex items-center gap-2.5">
            <AlertTriangle className="h-4 w-4 text-warning shrink-0" />
            <div>
              <p className="text-sm text-foreground">{t('PBXDetailPage.reloadBanner.message')}</p>
              {reloadBlocked && <p className="text-sm text-muted-foreground">{reloadBlocked}</p>}
            </div>
          </div>
          <Button
            size="sm"
            onClick={() => reloadMutation.mutate()}
            disabled={!mayWrite || reloadMutation.isPending || !!reloadBlocked}
          >
            {reloadMutation.isPending ? (
              <RefreshCw className="h-3.5 w-3.5 mr-1.5 animate-spin" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5 mr-1.5" />
            )}
            {t('PBXDetailPage.actions.applyConfig')}
          </Button>
        </div>
      )}

      <PBXTabBar
        tabs={tabConfig.map((tab) => ({ ...tab, badge: tab.id === 'active-calls' ? dash?.active_calls : undefined }))}
        active={activeTab}
        onChange={setActiveTab}
      />

      {/* ── Tab Content ── */}
      <SectionBoundary resetKeys={[activeTab]}>
      <div role="tabpanel" id={PBX_TAB_PANEL_ID} aria-labelledby={pbxTabId(activeTab)}>
        {/* ──────────── Overview ──────────── */}
        {activeTab === 'overview' && (
          <PBXOverviewTab
            pbx={pbx}
            dash={dash}
            extensions={extensions}
            trunks={trunks}
            queues={queues}
            reads={{
              dashboard: { isLoading: !dash && !dashError, error: dashLoadError, onRetry: () => void refetchDash() },
              extensions: { isLoading: extLoading, error: extLoadError, onRetry: () => void refetchExt() },
              trunks: { isLoading: trunkLoading, error: trunkLoadError, onRetry: () => void refetchTrunks() },
              queues: { isLoading: queueLoading, error: queueLoadError, onRetry: () => void refetchQueues() },
            }}
            onSync={() => syncMutation.mutate()}
            onNavigateToExtensions={() => setActiveTab('extensions')}
          />
        )}

        {/* ──────────── Extensions ──────────── */}
        {activeTab === 'extensions' && <ListCapNote shown={extensions.length} total={extRes?.data?.total} className="mb-3" />}
        {activeTab === 'extensions' && (
          <PBXExtensionsTab
            extensions={extensions}
            extensionColumns={extensionColumns}
            extLoading={extLoading}
            loadError={extError ? extLoadError : undefined}
            onRetryLoad={() => void refetchExt()}
            onRefresh={() => refetchExt()}
            onCreate={() => setShowExtDialog(true)}
            onSelectExtension={setSelectedExtension}
            onSync={() => syncMutation.mutate()}
          />
        )}

        {/* ──────────── Trunks ──────────── */}
        {activeTab === 'trunks' && (
          <PBXTrunksTab
            trunks={trunks}
            trunkColumns={trunkColumns}
            trunkLoading={trunkLoading}
            loadError={trunkError ? trunkLoadError : undefined}
            onRetryLoad={() => void refetchTrunks()}
            onRefresh={() => refetchTrunks()}
            onCreate={TRUNK_WRITE_SUPPORTED ? () => setShowTrunkDialog(true) : undefined}
            onSelectTrunk={setSelectedTrunk}
          />
        )}

        {/* ──────────── Ring Groups ──────────── */}
        {activeTab === 'ring-groups' && <ListCapNote shown={ringGroups.length} total={rgRes?.data?.total} className="mb-3" />}
        {activeTab === 'ring-groups' && (
          <PBXRingGroupsTab
            ringGroups={ringGroups}
            rgColumns={rgColumns}
            rgLoading={rgLoading}
            loadError={rgError ? rgLoadError : undefined}
            onRetryLoad={() => void refetchRg()}
            onSelectRingGroup={setSelectedRingGroup}
            onCreate={() => { setCreateRgForm(EMPTY_RG_FORM); setCreateRgOpen(true); }}
          />
        )}

        {/* ──────────── Queues ──────────── */}
        {activeTab === 'queues' && (
          <PBXQueuesTab
            queues={queues}
            queueColumns={queueColumns}
            queueLoading={queueLoading}
            loadError={queueError ? queueLoadError : undefined}
            onRetryLoad={() => void refetchQueues()}
            onSelectQueue={setSelectedQueue}
          />
        )}

        {/* ──────────── IVR ──────────── */}
        {activeTab === 'ivr' && (
          <PBXIvrTab
            ivrs={ivrs}
            ivrColumns={ivrColumns}
            ivrLoading={ivrLoading}
            loadError={ivrError ? ivrLoadError : undefined}
            onRetryLoad={() => void refetchIvr()}
            onSelectIVR={setSelectedIVR}
          />
        )}

        {/* ──────────── DIDs ──────────── */}
        {activeTab === 'dids' && (
          <PBXDidsTab
            dids={dids}
            didColumns={didColumns}
            didLoading={didLoading}
            loadError={didError ? didLoadError : undefined}
            onRetryLoad={() => void refetchDids()}
            onSync={() => syncMutation.mutate()}
            onCreate={() => { setCreateDidForm(EMPTY_DID_FORM); setCreateDidOpen(true); }}
          />
        )}

        {/* ──────────── Active Calls ──────────── */}
        {activeTab === 'active-calls' && (
          <PBXActiveCallsTab
            activeCalls={activeCalls}
            callColumns={callColumns}
            callsLoading={callsLoading}
            loadError={callsError ? callsLoadError : undefined}
            onRetryLoad={() => void refetchCalls()}
            onRefresh={() => refetchCalls()}
            onOriginate={() => setShowCallDialog(true)}
            originateBlocked={callsBlocked}
            amiDown={callsUnseen}
          />
        )}

        {/* ──────────── Voicemail ──────────── */}
        {activeTab === 'voicemail' && (
          <PBXVoicemailTab
            voicemailBoxes={voicemailBoxes}
            vmColumns={vmColumns}
            vmLoading={vmLoading}
            loadError={vmError ? vmLoadError : undefined}
            onRetryLoad={() => void refetchVm()}
            onSelectVoicemail={setSelectedVoicemail}
          />
        )}

        {/* ──────────── PBX Config ──────────── */}
        {activeTab === 'config' && (
          <PBXConfigTab
            fullConfig={fullConfig}
            configLoading={configLoading}
            isSyncing={syncMutation.isPending}
            onSync={() => syncMutation.mutate()}
          />
        )}

        {/* ──────────── Settings ──────────── */}
        {activeTab === 'settings' && (
          <PBXSettingsTab
            pbx={pbx}
            pbxName={pbxName}
            updatePBXMutation={updatePBXMutation}
            connectMutation={connectMutation}
            deletePBXMutation={deletePBXMutation}
          />
        )}
      </div>
      </SectionBoundary>

      {/* ── Create Extension Dialog ── */}
      <Dialog open={showExtDialog} onOpenChange={(v) => { setShowExtDialog(v); if (!v) setExtForm({ extension_number: '', display_name: '', caller_id_name: '', caller_id_number: '', voicemail_enabled: false, voicemail_pin: '' }); }}>
        <DialogContent className="sm:max-w-[480px]">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Hash className="h-5 w-5" /> {t('PBXDetailPage.extDialog.title')}
            </DialogTitle>
            <DialogDescription>
              {t('PBXDetailPage.extDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); createExtMutation.mutate(trimFormText(extForm)); }}>
          <div className="grid gap-4 py-2">
            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.extDialog.extensionNumber')}<RequiredMark /></Label>
                <CheckedInput check="dialNumber" required inputMode="numeric" aria-label={t('PBXDetailPage.extDialog.extensionNumber')} placeholder="100" value={extForm.extension_number}
                  onChange={(e) => setExtForm({ ...extForm, extension_number: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.extDialog.displayName')}<RequiredMark /></Label>
                <Input required aria-label={t('PBXDetailPage.extDialog.displayName')} placeholder={t('PBXDetailPage.extDialog.namePlaceholder')} value={extForm.display_name}
                  onChange={(e) => setExtForm({ ...extForm, display_name: e.target.value })} />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.extDialog.callerIdName')}</Label>
                <Input aria-label={t('PBXDetailPage.extDialog.callerIdName')} placeholder={t('PBXDetailPage.extDialog.namePlaceholder')} value={extForm.caller_id_name}
                  onChange={(e) => setExtForm({ ...extForm, caller_id_name: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.extDialog.callerIdNumber')}</Label>
                <CheckedInput check="callerIdNumber" inputMode="tel" aria-label={t('PBXDetailPage.extDialog.callerIdNumber')} placeholder="100" value={extForm.caller_id_number}
                  onChange={(e) => setExtForm({ ...extForm, caller_id_number: e.target.value })} />
              </div>
            </div>
            {CALLER_ID_NAME_FORBIDDEN.test(extForm.caller_id_name) ? (
              <p role="alert" className="text-sm text-destructive">{t('PBXDetailPage.extDialog.callerIdNameChars')}</p>
            ) : extForm.caller_id_name.trim() !== '' && extForm.caller_id_number.trim() === '' ? (
              <p role="alert" className="text-sm text-destructive">{t('PBXDetailPage.extDialog.callerIdNeedsNumber')}</p>
            ) : null}
            {/* FreePBX 17's API cannot set an extension's SIP secret (addExtensionInput has no extPassword; the main
                agent proved it on the lab PBX), and this field was never sent: a typed secret was silently dropped.
                FreePBX makes the secret itself, so say that instead of asking for one. */}
            <p className="text-sm text-muted-foreground">{t('PBXDetailPage.extDialog.secretByPbx')}</p>
            <div className="flex items-center justify-between gap-4 rounded-md border p-3">
              <div className="space-y-0.5">
                <Label htmlFor="ext-create-voicemail">{t('PBXDetailPage.extDialog.voicemail')}</Label>
                <p className="text-xs text-muted-foreground">{t('PBXDetailPage.extDialog.voicemailHint')}</p>
              </div>
              <Switch id="ext-create-voicemail" checked={extForm.voicemail_enabled}
                onCheckedChange={(v) => setExtForm({ ...extForm, voicemail_enabled: v, voicemail_pin: v ? extForm.voicemail_pin : '' })} />
            </div>
            {extForm.voicemail_enabled && (
              <div className="grid grid-cols-2 gap-4">
                <div className="grid gap-2">
                  <Label>{t('PBXDetailPage.extDialog.voicemailPin')}<RequiredMark /></Label>
                  <CheckedInput check="pin" required inputMode="numeric" aria-label={t('PBXDetailPage.extDialog.voicemailPin')} placeholder="1234" value={extForm.voicemail_pin}
                    onChange={(e) => setExtForm({ ...extForm, voicemail_pin: e.target.value })} />
                </div>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setShowExtDialog(false)}>{t('PBXDetailPage.common.cancel')}</Button>
            <Button type="submit"
              disabled={!extForm.extension_number.trim() || !extForm.display_name.trim() || netProblem('dialNumber', extForm.extension_number) || netProblem('callerIdNumber', extForm.caller_id_number) || netProblem('pin', extForm.voicemail_pin) || (extForm.voicemail_enabled && !extForm.voicemail_pin.trim()) || (extForm.caller_id_name.trim() !== '' && !extForm.caller_id_number.trim()) || CALLER_ID_NAME_FORBIDDEN.test(extForm.caller_id_name) || createExtMutation.isPending}
            >
              {createExtMutation.isPending
                ? <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                : <Plus className="h-4 w-4 mr-2" />}
              {t('PBXDetailPage.common.create')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ── Create Trunk Dialog ── */}
      <Dialog open={showTrunkDialog} onOpenChange={(v) => { setShowTrunkDialog(v); if (!v) setTrunkForm(defaultTrunkForm); }}>
        <DialogContent className="sm:max-w-[540px]">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <GitBranch className="h-5 w-5" /> {t('PBXDetailPage.trunkDialog.title')}
            </DialogTitle>
            <DialogDescription>
              {t('PBXDetailPage.trunkDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); createTrunkMutation.mutate(trimFormText(trunkForm)); }}>
          <div className="grid gap-4 py-2">
            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.trunkDialog.trunkName')}<RequiredMark /></Label>
                <Input required aria-label={t('PBXDetailPage.trunkDialog.trunkName')} placeholder={t('PBXDetailPage.trunkDialog.trunkNamePlaceholder')} value={trunkForm.name}
                  onChange={(e) => setTrunkForm({ ...trunkForm, name: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.trunkDialog.technology')}</Label>
                <Select value={trunkForm.technology} onValueChange={(v) => setTrunkForm({ ...trunkForm, technology: v })}>
                  <SelectTrigger aria-label={t('PBXDetailPage.trunkDialog.technology')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="pjsip">PJSIP</SelectItem>
                    <SelectItem value="sip">{t('PBXDetailPage.trunkDialog.sipLegacy')}</SelectItem>
                    <SelectItem value="iax2">IAX2</SelectItem>
                    <SelectItem value="dahdi">DAHDI</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-4">
              <div className="grid gap-2 col-span-2">
                <Label>{t('PBXDetailPage.trunkDialog.hostSipServer')}<RequiredMark /></Label>
                <Input required verbatim aria-label={t('PBXDetailPage.trunkDialog.hostSipServer')} placeholder="sip.example.com" value={trunkForm.host}
                  onChange={(e) => setTrunkForm({ ...trunkForm, host: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.trunkDialog.port')}</Label>
                <CheckedInput check="singlePort" inputMode="numeric" aria-label={t('PBXDetailPage.trunkDialog.port')} placeholder="5060" value={trunkForm.port}
                  onChange={(e) => setTrunkForm({ ...trunkForm, port: e.target.value })} />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.trunkDialog.username')}</Label>
                <Input verbatim aria-label={t('PBXDetailPage.trunkDialog.username')} placeholder="sip_user" value={trunkForm.username}
                  onChange={(e) => setTrunkForm({ ...trunkForm, username: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.trunkDialog.secretPassword')}</Label>
                <Input aria-label={t('PBXDetailPage.trunkDialog.secretPassword')} type="password" autoComplete="new-password" placeholder="••••••••" value={trunkForm.secret}
                  onChange={(e) => setTrunkForm({ ...trunkForm, secret: e.target.value })} />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.trunkDialog.outboundCid')}</Label>
                <Input aria-label={t('PBXDetailPage.trunkDialog.outboundCid')} placeholder='"Name" <number>' value={trunkForm.outcid}
                  onChange={(e) => setTrunkForm({ ...trunkForm, outcid: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.trunkDialog.maxChannels')}</Label>
                <Input aria-label={t('PBXDetailPage.trunkDialog.maxChannels')} type="number" min={1} placeholder={t('PBXDetailPage.common.unlimited')} value={trunkForm.maxchans}
                  onChange={(e) => setTrunkForm({ ...trunkForm, maxchans: e.target.value })} />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.trunkDialog.codecs')}</Label>
                <Input aria-label={t('PBXDetailPage.trunkDialog.codecs')} placeholder="ulaw,alaw,g729" value={trunkForm.codecs}
                  onChange={(e) => setTrunkForm({ ...trunkForm, codecs: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t('PBXDetailPage.trunkDialog.transport')}</Label>
                <Select value={trunkForm.transport || 'auto'} onValueChange={(v) => setTrunkForm({ ...trunkForm, transport: v === 'auto' ? '' : v })}>
                  <SelectTrigger aria-label={t('PBXDetailPage.trunkDialog.transport')}><SelectValue placeholder={t('PBXDetailPage.common.auto')} /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="auto">{t('PBXDetailPage.common.auto')}</SelectItem>
                    <SelectItem value="udp">UDP</SelectItem>
                    <SelectItem value="tcp">TCP</SelectItem>
                    <SelectItem value="tls">TLS</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="grid gap-2">
              <Label>{t('PBXDetailPage.trunkDialog.provider')}</Label>
              <Input aria-label={t('PBXDetailPage.trunkDialog.provider')} placeholder={t('PBXDetailPage.trunkDialog.providerPlaceholder')} value={trunkForm.provider}
                onChange={(e) => setTrunkForm({ ...trunkForm, provider: e.target.value })} />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setShowTrunkDialog(false)}>{t('PBXDetailPage.common.cancel')}</Button>
            <Button
              type="submit"
              disabled={!trunkForm.name.trim() || !trunkForm.host.trim() || netProblem('singlePort', trunkForm.port) || createTrunkMutation.isPending}
            >
              {createTrunkMutation.isPending
                ? <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                : <Plus className="h-4 w-4 mr-2" />}
              {t('PBXDetailPage.trunkDialog.createTrunk')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ── Originate Call Dialog ── */}
      <Dialog open={showCallDialog} onOpenChange={(v) => { setShowCallDialog(v); if (!v) setCallForm({ extension: '', destination: '' }); }}>
        <DialogContent className="sm:max-w-[400px]">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Phone className="h-5 w-5" /> {t('PBXDetailPage.callDialog.title')}
            </DialogTitle>
            <DialogDescription>
              {t('PBXDetailPage.callDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); originateMutation.mutate(trimFormText(callForm)); }}>
          <div className="grid gap-4 py-2">
            <div className="grid gap-2">
              <Label>{t('PBXDetailPage.callDialog.fromExtension')}<RequiredMark /></Label>
              <CheckedInput check="callFrom" required inputMode="numeric" aria-label={t('PBXDetailPage.callDialog.fromExtension')} placeholder="100" value={callForm.extension}
                onChange={(e) => setCallForm({ ...callForm, extension: e.target.value })} />
            </div>
            <div className="grid gap-2">
              <Label>{t('PBXDetailPage.callDialog.destination')}<RequiredMark /></Label>
              <CheckedInput check="callTo" required inputMode="tel" aria-label={t('PBXDetailPage.callDialog.destination')} placeholder={t('PBXDetailPage.callDialog.destinationPlaceholder')} value={callForm.destination}
                onChange={(e) => setCallForm({ ...callForm, destination: e.target.value })} />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setShowCallDialog(false)}>{t('PBXDetailPage.common.cancel')}</Button>
            <Button type="submit"
              disabled={!!callsBlocked || !callForm.extension.trim() || !callForm.destination.trim() || netProblem('callFrom', callForm.extension) || netProblem('callTo', callForm.destination) || originateMutation.isPending}
            >
              {originateMutation.isPending
                ? <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                : <Play className="h-4 w-4 mr-2" />}
              {t('PBXDetailPage.callDialog.callButton')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ════════════════════════════════════════════════════════════════════
           DETAIL SHEET DRAWERS · Enterprise-grade entity inspection panels
         ════════════════════════════════════════════════════════════════════ */}

      {/* ── Extension Detail Sheet ── */}
      <Sheet open={!!selectedExtension} onOpenChange={(open) => !open && setSelectedExtension(null)}>
        <SheetContent className="sm:max-w-[560px] overflow-y-auto">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-primary/10">
                <Hash className="h-5 w-5 text-primary" />
              </div>
              <div>
                <span className="font-mono">{t('PBXDetailPage.extSheet.extPrefix')} {selectedExtension?.extension_number}</span>
                <p className="text-sm font-normal text-muted-foreground mt-0.5">
                  {selectedExtension?.display_name || t('PBXDetailPage.extSheet.unnamed')}
                </p>
              </div>
            </SheetTitle>
            <SheetDescription>
              {t('PBXDetailPage.extSheet.description')}
            </SheetDescription>
          </SheetHeader>

          {selectedExtension && (() => {
            const s = (selectedExtension.settings || {}) as Record<string, any>;
            return (
            <div className="space-y-6 mt-6">
              {/* Status Banner */}
              <div className={cn(
                'flex items-center gap-3 p-3 rounded-lg border',
                selectedExtension.is_active
                  ? 'bg-success/5 border-success/20'
                  : 'bg-destructive/5 border-destructive/20',
              )}>
                <div className={cn(
                  'w-3 h-3 rounded-full',
                  selectedExtension.is_active ? 'bg-success' : 'bg-destructive',
                )} />
                <span className={cn(
                  'text-sm font-medium',
                  selectedExtension.is_active ? 'text-success' : 'text-destructive',
                )}>
                  {selectedExtension.is_active ? t('PBXDetailPage.common.active') : t('PBXDetailPage.common.inactive')}
                </span>
                {(s.tech || selectedExtension.ext_type) && (
                  <Badge variant="outline" className="ml-auto text-xs">
                    {s.tech || selectedExtension.ext_type}
                  </Badge>
                )}
                {s.devicetype && (
                  <Badge variant="secondary" className="text-xs">{s.devicetype}</Badge>
                )}
              </div>

              {/* Identity */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.identity')}</h3>
                <div className="grid grid-cols-2 gap-y-3 gap-x-4 break-words">
                  <DetailRow label={t('PBXDetailPage.fields.extension')} value={s.extension || selectedExtension.extension_number} mono />
                  <DetailRow label={t('PBXDetailPage.fields.displayName')} value={s.name || selectedExtension.display_name} />
                  <DetailRow label={t('PBXDetailPage.fields.sipName')} value={s.sipname} />
                  <DetailRow label={t('PBXDetailPage.fields.description')} value={s.description} />
                  <DetailRow label={t('PBXDetailPage.fields.user')} value={s.user} mono />
                  <DetailRow label={t('PBXDetailPage.fields.technology')} value={s.tech} />
                  <DetailRow label={t('PBXDetailPage.fields.dialString')} value={s.dial} mono />
                </div>
              </div>

              <Separator />

              {/* Credentials */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.credentials')}</h3>
                <div className="grid grid-cols-2 gap-y-3 gap-x-4">
                  <DetailRow label={t('PBXDetailPage.fields.sipPassword')} value={s.password ? '••••••••' : '-'} />
                  <DetailRow label={t('PBXDetailPage.fields.voicemail')} value={s.voicemail || (selectedExtension.voicemail_enabled ? t('PBXDetailPage.common.enabled') : t('PBXDetailPage.common.disabled'))} />
                </div>
              </div>

              <Separator />

              {/* Caller ID */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.callerId')}</h3>
                <div className="grid grid-cols-2 gap-y-3 gap-x-4">
                  <DetailRow label={t('PBXDetailPage.fields.outboundCid')} value={s.outboundcid} mono />
                  <DetailRow label={t('PBXDetailPage.fields.emergencyCid')} value={s.emergency_cid} mono />
                  <DetailRow label={t('PBXDetailPage.fields.noAnswerCid')} value={s.noanswer_cid} mono />
                  <DetailRow label={t('PBXDetailPage.fields.busyCid')} value={s.busy_cid} mono />
                  <DetailRow label={t('PBXDetailPage.fields.unavailableCid')} value={s.chanunavail_cid} mono />
                </div>
              </div>

              <Separator />

              {/* Call Routing */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.callRouting')}</h3>
                <div className="grid grid-cols-2 gap-y-3 gap-x-4 break-words">
                  <DetailRow label={t('PBXDetailPage.fields.ringTimer')} value={s.ringtimer ? formatUnit(s.ringtimer, 'second') : undefined} />
                  <DetailRow label={t('PBXDetailPage.fields.noAnswerDest')} value={s.noanswer_dest} mono />
                  <DetailRow label={t('PBXDetailPage.fields.busyDest')} value={s.busy_dest} mono />
                  <DetailRow label={t('PBXDetailPage.fields.unavailDest')} value={s.chanunavail_dest} mono />
                  <DetailRow label={t('PBXDetailPage.fields.noAnswerAction')} value={s.noanswer} />
                  <DetailRow label={t('PBXDetailPage.fields.mohClass')} value={s.mohclass} />
                </div>
              </div>

              <Separator />

              {/* Recording */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.recording')}</h3>
                <div className="grid grid-cols-2 gap-y-3 gap-x-4">
                  <DetailRow label={t('PBXDetailPage.fields.policy')} value={s.recording} />
                  <DetailRow label={t('PBXDetailPage.fields.onDemand')} value={s.recording_ondemand} />
                  <DetailRow label={t('PBXDetailPage.fields.priority')} value={s.recording_priority} />
                  <DetailRow label={t('PBXDetailPage.fields.inboundExternal')} value={s.recording_in_external} />
                  <DetailRow label={t('PBXDetailPage.fields.outboundExternal')} value={s.recording_out_external} />
                  <DetailRow label={t('PBXDetailPage.fields.inboundInternal')} value={s.recording_in_internal} />
                  <DetailRow label={t('PBXDetailPage.fields.outboundInternal')} value={s.recording_out_internal} />
                </div>
              </div>

              <Separator />

              {/* Features */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.features')}</h3>
                <div className="grid grid-cols-2 gap-y-3 gap-x-4">
                  <DetailRow label={t('PBXDetailPage.fields.answerMode')} value={s.answermode} />
                  <DetailRow label={t('PBXDetailPage.fields.intercom')} value={s.intercom} />
                  <DetailRow label={t('PBXDetailPage.fields.cwTone')} value={s.cwtone} />
                  <DetailRow label={t('PBXDetailPage.fields.hintOverride')} value={s.hint_override} />
                </div>
                {/* Feature flags from nested settings */}
                {s.settings && typeof s.settings === 'object' && (
                  <div className="flex flex-wrap gap-2 mt-2">
                    {Object.entries(s.settings as Record<string, string>).map(([k, v]) => (
                      <Badge key={k} variant={v === 'ENABLED' || v === 'enabled' ? 'default' : 'outline'} className="text-[10px]">
                        {k.toUpperCase()}: {v}
                      </Badge>
                    ))}
                  </div>
                )}
              </div>

              <Separator />

              {/* Live Data from Adapter (a read that failed says so, instead of leaving the section out) */}
              {extDetailError && (
                <InlineErrorBanner onRetry={() => void refetchExtDetail()}>
                  {t('PBXDetailPage.readFailed.extensionLive')} {getApiErrorMessage(extDetailLoadError)}
                </InlineErrorBanner>
              )}
              {/* The reply leaves the live part out when the PBX did not answer; other PBX types have none. */}
              {extensionDetail && !extensionDetail.live && ['freepbx', 'asterisk'].includes(String(pbx?.pbx_type ?? dash?.pbx_type)) && (
                <InlineErrorBanner onRetry={() => void refetchExtDetail()}>
                  {t('PBXDetailPage.readFailed.extensionLiveMissing')}
                </InlineErrorBanner>
              )}
              {extensionDetail?.live && (
                <>
                  <div className="space-y-3">
                    <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">
                      {t('PBXDetailPage.sections.liveFreepbxData')}
                    </h3>
                    <div className="bg-muted/50 rounded-lg p-3 space-y-2 text-sm">
                      {Object.entries(extensionDetail.live as Record<string, unknown>).map(([key, val]) => (
                        <div key={key} className="flex justify-between">
                          <span className="text-muted-foreground">{keyLabel(key)}</span>
                          <span title={formatValue(val)} className="font-mono text-xs truncate max-w-[200px]">{formatValue(val)}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                  <Separator />
                </>
              )}

              {/* Actions */}
              <div className="flex gap-2 pt-2">
                <Button
                  variant="outline"
                  size="sm"
                  className="flex-1"
                  disabled={!mayWrite || !!callsBlocked}
                  onClick={() => {
                    setCallForm({ extension: selectedExtension.extension_number, destination: '' });
                    setShowCallDialog(true);
                    setSelectedExtension(null);
                  }}
                >
                  <Phone className="h-4 w-4 mr-2" /> {t('PBXDetailPage.callDialog.callButton')}
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  className="flex-1"
                  disabled={!mayWrite}
                  onClick={() => {
                    setEditExtForm(extensionForm(selectedExtension));
                    setEditExt(selectedExtension);
                    setSelectedExtension(null);
                  }}
                >
                  <Settings className="h-4 w-4 mr-2" /> {t('PBXDetailPage.editExt.button')}
                </Button>
                <Button disabled={!mayWrite || deleteExtMutation.isPending}
                  variant="destructive"
                  size="sm"
                  onClick={async () => {
                    const ext = selectedExtension;
                    if (await confirmStagedExtensionDelete(ext)) {
                      deleteExtMutation.mutate(ext.extension_number);
                      setSelectedExtension(null);
                    }
                  }}
                >
                  {deleteExtMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Trash2 className="h-4 w-4 mr-2" />} {t('PBXDetailPage.common.delete')}
                </Button>
              </div>
              {mayWrite && callsBlocked && <p className="text-xs text-muted-foreground">{callsBlocked}</p>}
            </div>
            );
          })()}
        </SheetContent>
      </Sheet>

      {/* ── Trunk Detail Sheet ── */}
      <Sheet open={!!selectedTrunk} onOpenChange={(open) => {
        if (!open) { setSelectedTrunk(null); setTrunkEditMode(false); }
      }}>
        <SheetContent className="sm:max-w-[560px] overflow-y-auto">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-purple-100 dark:bg-purple-900/30">
                <GitBranch className="h-5 w-5 text-purple-600" />
              </div>
              <div className="flex-1 min-w-0">
                <span>{(trunkDetail ?? selectedTrunk)?.name}</span>
                <p className="text-sm font-normal text-muted-foreground mt-0.5">
                  {t('PBXDetailPage.trunkSheet.techTrunk', { tech: (trunkDetail ?? selectedTrunk)?.technology || (trunkDetail ?? selectedTrunk)?.tech || (trunkDetail ?? selectedTrunk)?.trunk_type || 'SIP' })}
                </p>
              </div>
              {TRUNK_WRITE_SUPPORTED && (
                <Button
                  variant={trunkEditMode ? 'default' : 'outline'}
                  size="sm"
                  disabled={!mayWrite}
                  onClick={() => setTrunkEditMode(!trunkEditMode)}
                >
                  {trunkEditMode
                    ? <><Eye className="h-4 w-4 mr-1" /> {t('PBXDetailPage.common.view')}</>
                    : <><Settings className="h-4 w-4 mr-1" /> {t('PBXDetailPage.common.edit')}</>}
                </Button>
              )}
            </SheetTitle>
            <SheetDescription>
              {trunkEditMode ? t('PBXDetailPage.trunkSheet.editDescription') : t('PBXDetailPage.trunkSheet.viewDescription')}
              {(trunkDetail as any)?._source && (
                <Badge variant="outline" className="ml-2 text-[10px]">
                  {(trunkDetail as any)._source === 'live' ? t('PBXDetailPage.common.live') : t('PBXDetailPage.common.cached')}
                </Badge>
              )}
            </SheetDescription>
          </SheetHeader>

          {/* The sheet falls back to the list's row when the trunk's own read failed: say so. */}
          {selectedTrunk && trunkDetailError && (
            <InlineErrorBanner onRetry={() => void refetchTrunkDetail()} className="mt-4">
              {t('PBXDetailPage.readFailed.trunkDetail')} {getApiErrorMessage(trunkDetailLoadError)}
            </InlineErrorBanner>
          )}
          {selectedTrunk && (() => {
            const trunkObj = trunkDetail ?? selectedTrunk;
            const status = trunkStatus(t, trunkObj.status);
            const channels = trunkChannels(trunkObj);
            const tech = trunkObj.technology || trunkObj.tech || trunkObj.trunk_type || 'SIP';

            // ── VIEW MODE ──
            if (!trunkEditMode) {
              return (
                <div className="space-y-6 mt-6">
                  {/* Status Banner */}
                  <div className="flex items-center gap-3 p-3 rounded-lg border bg-muted border-border">
                    <div className={cn('w-3 h-3 shrink-0 rounded-full', status.dot)} />
                    <span className={cn('text-sm font-medium', status.text)}>
                      {status.label}
                    </span>
                    <Badge variant="outline" className="ml-auto text-xs">{tech}</Badge>
                  </div>

                  {/* Identity */}
                  <div className="space-y-3">
                    <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.identity')}</h3>
                    <div className="grid grid-cols-2 gap-y-3 gap-x-4">
                      <DetailRow label={t('PBXDetailPage.fields.trunkName')} value={trunkObj.name} />
                      <DetailRow label={t('PBXDetailPage.fields.trunkId')} value={String(trunkObj.trunkid ?? trunkObj.trunk_id ?? trunkObj.channelid ?? '-')} mono />
                      <DetailRow label={t('PBXDetailPage.fields.technology')} value={tech} />
                      <DetailRow label={t('PBXDetailPage.fields.provider')} value={trunkObj.provider} />
                      <DetailRow label={t('PBXDetailPage.fields.outboundCid')} value={trunkObj.outcid} mono />
                      <DetailRow label={t('PBXDetailPage.fields.keepCid')} value={trunkObj.keepcid === 'on' ? t('PBXDetailPage.common.yes') : trunkObj.keepcid === 'off' ? t('PBXDetailPage.common.no') : trunkObj.keepcid} />
                      <DetailRow label={t('PBXDetailPage.fields.disabled')} value={trunkObj.disabled === 'on' ? t('PBXDetailPage.common.yes') : t('PBXDetailPage.common.no')} />
                      <DetailRow label={t('PBXDetailPage.fields.failoverTrunk')} value={trunkObj.failover} />
                      <DetailRow label={t('PBXDetailPage.fields.dialOutPrefix')} value={trunkObj.dialoutprefix} mono />
                    </div>
                  </div>

                  <Separator />

                  {/* Connection */}
                  <div className="space-y-3">
                    <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.connection')}</h3>
                    <div className="grid grid-cols-2 gap-y-3 gap-x-4 break-words">
                      <DetailRow label={t('PBXDetailPage.fields.sipServer')} value={trunkObj.sip_server || trunkObj.host} mono />
                      <DetailRow label={t('PBXDetailPage.fields.port')} value={String(trunkObj.sip_server_port || trunkObj.port || '5060')} mono />
                      <DetailRow label={t('PBXDetailPage.fields.username')} value={trunkObj.username} mono />
                      <DetailRow label={t('PBXDetailPage.fields.secret')} value={trunkObj.secret ? '••••••••' : undefined} />
                      <DetailRow label={t('PBXDetailPage.fields.transport')} value={trunkObj.transport} />
                      <DetailRow label={t('PBXDetailPage.fields.context')} value={trunkObj.context} mono />
                      <DetailRow label={t('PBXDetailPage.fields.fromDomain')} value={trunkObj.from_domain} mono />
                      <DetailRow label={t('PBXDetailPage.fields.fromUser')} value={trunkObj.from_user} mono />
                    </div>
                  </div>

                  <Separator />

                  {/* Authentication & Registration */}
                  <div className="space-y-3">
                    <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.authentication')}</h3>
                    <div className="grid grid-cols-2 gap-y-3 gap-x-4">
                      <DetailRow label={t('PBXDetailPage.fields.authentication')} value={trunkObj.authentication} />
                      <DetailRow label={t('PBXDetailPage.fields.registration')} value={trunkObj.registration} />
                      <DetailRow label={t('PBXDetailPage.fields.pjsipLine')} value={trunkObj.pjsip_line === 'true' ? t('PBXDetailPage.common.yes') : trunkObj.pjsip_line === 'false' ? t('PBXDetailPage.common.no') : trunkObj.pjsip_line} />
                      <DetailRow label={t('PBXDetailPage.fields.authRejectionPermanent')} value={trunkObj.auth_rejection_permanent} />
                      <DetailRow label={t('PBXDetailPage.fields.expiration')} value={trunkObj.expiration ? formatUnit(Number(trunkObj.expiration), 'second') : undefined} />
                      <DetailRow label={t('PBXDetailPage.fields.identifyBy')} value={trunkObj.identify_by} />
                    </div>
                  </div>

                  <Separator />

                  {/* Media & Codecs */}
                  <div className="space-y-3">
                    <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.mediaCodecs')}</h3>
                    <div className="grid grid-cols-2 gap-y-3 gap-x-4">
                      <DetailRow label={t('PBXDetailPage.fields.codecs')} value={trunkObj.codecs} mono />
                      <DetailRow label={t('PBXDetailPage.fields.dtmfMode')} value={trunkObj.dtmfmode} />
                      <DetailRow label={t('PBXDetailPage.fields.mediaEncryption')} value={trunkObj.media_encryption} />
                      <DetailRow label={t('PBXDetailPage.fields.rtpSymmetric')} value={trunkObj.rtp_symmetric} />
                      <DetailRow label={t('PBXDetailPage.fields.forceRport')} value={trunkObj.force_rport} />
                      <DetailRow label={t('PBXDetailPage.fields.t38Udptl')} value={trunkObj.t38_udptl} />
                    </div>
                  </div>

                  <Separator />

                  {/* Advanced */}
                  <div className="space-y-3">
                    <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.advanced')}</h3>
                    <div className="grid grid-cols-2 gap-y-3 gap-x-4">
                      <DetailRow label={t('PBXDetailPage.fields.qualifyFrequency')} value={trunkObj.qualify_frequency ? formatUnit(Number(trunkObj.qualify_frequency), 'second') : undefined} />
                      <DetailRow label={t('PBXDetailPage.fields.sendConnectedLine')} value={trunkObj.send_connected_line} />
                      <DetailRow label={t('PBXDetailPage.fields.trustRpid')} value={trunkObj.trust_rpid} />
                      <DetailRow label={t('PBXDetailPage.fields.sendRpid')} value={trunkObj.sendrpid} />
                      <DetailRow label={t('PBXDetailPage.fields.faxDetect')} value={trunkObj.fax_detect} />
                      <DetailRow label={t('PBXDetailPage.fields.allowUnauthOptions')} value={trunkObj.allow_unauthenticated_options} />
                      <DetailRow label={t('PBXDetailPage.fields.maxRetries')} value={trunkObj.max_retries != null ? String(trunkObj.max_retries) : undefined} />
                      <DetailRow label={t('PBXDetailPage.fields.retryInterval')} value={trunkObj.retry_interval ? formatUnit(Number(trunkObj.retry_interval), 'second') : undefined} />
                    </div>
                  </div>

                  <Separator />

                  {/* Channel Usage */}
                  <div className="space-y-3">
                    <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.channels')}</h3>
                    <div className="p-4 bg-muted rounded-lg">
                      <div className="flex items-end gap-3">
                        <p className="text-3xl font-bold">{channels.used}</p>
                        <p className="text-lg text-muted-foreground mb-0.5">/ {channels.limit}</p>
                      </div>
                      <p className="text-sm text-muted-foreground mt-1">
                        {channels.used === '-' ? t('PBXDetailPage.trunkSheet.channelsNotRead') : t('PBXDetailPage.trunkSheet.activeChannels')}
                      </p>
                      {channels.used !== '-' && Number(channels.limit) > 0 && (
                        <div className="mt-3 h-2 bg-background rounded-full overflow-hidden">
                          <div
                            className={cn(
                              'h-full rounded-full transition-all',
                              channels.used / Number(channels.limit) > 0.8 ? 'bg-destructive' : 'bg-success',
                            )}
                            style={{ width: `${Math.min(100, (channels.used / Number(channels.limit)) * 100)}%` }}
                          />
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Raw Settings */}
                  {trunkObj.settings && Object.keys(trunkObj.settings).length > 0 && (
                    <>
                      <Separator />
                      <div className="space-y-3">
                        <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.rawSettings')}</h3>
                        <div className="bg-muted/50 rounded-lg p-3 space-y-2 text-sm max-h-[300px] overflow-y-auto">
                          {Object.entries(trunkObj.settings).map(([key, val]) => (
                            <div key={key} className="flex justify-between">
                              <span className="text-muted-foreground">{keyLabel(key)}</span>
                              <span title={formatValue(val)} className="font-mono text-xs truncate max-w-[200px]">{formatValue(val)}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    </>
                  )}

                  {/* Actions — trunks are read-only unless the PBX exposes a
                      trunk write API (FreePBX currently does not). */}
                  {TRUNK_WRITE_SUPPORTED ? (
                    <div className="flex gap-2 pt-2">
                      <Button
                        variant="outline"
                        size="sm"
                        className="flex-1"
                        disabled={!mayWrite}
                        onClick={() => setTrunkEditMode(true)}
                      >
                        <Settings className="h-4 w-4 mr-2" /> {t('PBXDetailPage.trunkSheet.editSettings')}
                      </Button>
                      <Button
                        variant="destructive"
                        size="sm"
                        onClick={async () => {
                          const trunkId = String(trunkObj.trunkid ?? trunkObj.trunk_id ?? trunkObj.channelid);
                          const ok = await confirm({
                            title: t('PBXDetailPage.confirm.deleteTrunkTitle', { name: trunkObj.name }),
                            description: t('PBXDetailPage.confirm.deleteTrunkBody'),
                            items: [trunkObj.name],
                            confirmLabel: t('PBXDetailPage.confirm.deleteTrunkAction'),
                            destructive: true,
                          });
                          if (ok) {
                            deleteTrunkMutation.mutate(trunkId);
                          }
                        }}
                        disabled={!mayWrite || deleteTrunkMutation.isPending}
                      >
                        {deleteTrunkMutation.isPending
                          ? <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                          : <Trash2 className="h-4 w-4 mr-2" />}
                        {t('PBXDetailPage.common.delete')}
                      </Button>
                    </div>
                  ) : (
                    <div className="flex items-start gap-2 pt-2 text-xs text-muted-foreground">
                      <Eye className="h-3.5 w-3.5 mt-0.5 shrink-0" />
                      <p>{t('PBXDetailPage.trunkSheet.readOnlyNote')}</p>
                    </div>
                  )}
                </div>
              );
            }

            // ── EDIT MODE ──
            return (
              <div className="space-y-5 mt-6">
                {/* General */}
                <div className="space-y-3">
                  <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.general')}</h3>
                  <div className="grid gap-3">
                    <div className="grid gap-1.5">
                      <Label className="text-xs">{t('PBXDetailPage.fields.trunkName')}<RequiredMark /></Label>
                      <Input required aria-label={t('PBXDetailPage.fields.trunkName')} value={trunkEditForm.name} onChange={(e) => setTrunkEditForm({ ...trunkEditForm, name: e.target.value })} />
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.fields.outboundCid')}</Label>
                        <Input aria-label={t('PBXDetailPage.fields.outboundCid')} placeholder='"Name" <number>' value={trunkEditForm.outcid}
                          onChange={(e) => setTrunkEditForm({ ...trunkEditForm, outcid: e.target.value })} />
                      </div>
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.trunkDialog.maxChannels')}</Label>
                        <Input aria-label={t('PBXDetailPage.trunkDialog.maxChannels')} type="number" min={1} placeholder={t('PBXDetailPage.common.unlimited')} value={trunkEditForm.maxchans}
                          onChange={(e) => setTrunkEditForm({ ...trunkEditForm, maxchans: e.target.value })} />
                      </div>
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.fields.keepCid')}</Label>
                        <Select value={trunkEditForm.keepcid} onValueChange={(v) => setTrunkEditForm({ ...trunkEditForm, keepcid: v })}>
                          <SelectTrigger aria-label={t('PBXDetailPage.fields.keepCid')}><SelectValue /></SelectTrigger>
                          <SelectContent>
                            <SelectItem value="off">{t('PBXDetailPage.common.no')}</SelectItem>
                            <SelectItem value="on">{t('PBXDetailPage.common.yes')}</SelectItem>
                            <SelectItem value="cnum">{t('PBXDetailPage.trunkEdit.callerIdNumberOnly')}</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.fields.disabled')}</Label>
                        <Select value={trunkEditForm.disabled} onValueChange={(v) => setTrunkEditForm({ ...trunkEditForm, disabled: v })}>
                          <SelectTrigger aria-label={t('PBXDetailPage.fields.disabled')}><SelectValue /></SelectTrigger>
                          <SelectContent>
                            <SelectItem value="off">{t('PBXDetailPage.common.no')}</SelectItem>
                            <SelectItem value="on">{t('PBXDetailPage.trunkEdit.yesDisabled')}</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.fields.dialOutPrefix')}</Label>
                        <Input aria-label={t('PBXDetailPage.fields.dialOutPrefix')} placeholder={t('PBXDetailPage.trunkEdit.dialOutPrefixPlaceholder')} value={trunkEditForm.dialoutprefix}
                          onChange={(e) => setTrunkEditForm({ ...trunkEditForm, dialoutprefix: e.target.value })} />
                      </div>
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.fields.provider')}</Label>
                        <Input aria-label={t('PBXDetailPage.fields.provider')} placeholder={t('PBXDetailPage.trunkEdit.providerNamePlaceholder')} value={trunkEditForm.provider}
                          onChange={(e) => setTrunkEditForm({ ...trunkEditForm, provider: e.target.value })} />
                      </div>
                    </div>
                    <div className="grid gap-1.5">
                      <Label className="text-xs">{t('PBXDetailPage.fields.failoverTrunk')}</Label>
                      <Input aria-label={t('PBXDetailPage.fields.failoverTrunk')} placeholder={t('PBXDetailPage.trunkEdit.failoverPlaceholder')} value={trunkEditForm.failover}
                        onChange={(e) => setTrunkEditForm({ ...trunkEditForm, failover: e.target.value })} />
                    </div>
                  </div>
                </div>

                <Separator />

                {/* Connection / SIP */}
                <div className="space-y-3">
                  <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.connectionSip')}</h3>
                  <div className="grid gap-3">
                    <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
                      <div className="grid gap-1.5 col-span-2">
                        <Label className="text-xs">{t('PBXDetailPage.trunkDialog.hostSipServer')}<RequiredMark /></Label>
                        <Input required verbatim aria-label={t('PBXDetailPage.trunkDialog.hostSipServer')} placeholder="sip.example.com" value={trunkEditForm.host || trunkEditForm.sip_server}
                          onChange={(e) => setTrunkEditForm({ ...trunkEditForm, host: e.target.value, sip_server: e.target.value })} />
                      </div>
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.fields.port')}</Label>
                        <CheckedInput check="singlePort" inputMode="numeric" aria-label={t('PBXDetailPage.fields.port')} placeholder="5060" value={trunkEditForm.port || trunkEditForm.sip_server_port}
                          onChange={(e) => setTrunkEditForm({ ...trunkEditForm, port: e.target.value, sip_server_port: e.target.value })} />
                      </div>
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.fields.username')}</Label>
                        <Input aria-label={t('PBXDetailPage.fields.username')} value={trunkEditForm.username}
                          onChange={(e) => setTrunkEditForm({ ...trunkEditForm, username: e.target.value })} />
                      </div>
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.trunkDialog.secretPassword')}</Label>
                        <Input aria-label={t('PBXDetailPage.trunkDialog.secretPassword')} type="password" autoComplete="new-password" placeholder="••••••••" value={trunkEditForm.secret}
                          onChange={(e) => setTrunkEditForm({ ...trunkEditForm, secret: e.target.value })} />
                      </div>
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.fields.transport')}</Label>
                        <Select value={trunkEditForm.transport || 'auto'} onValueChange={(v) => setTrunkEditForm({ ...trunkEditForm, transport: v === 'auto' ? '' : v })}>
                          <SelectTrigger aria-label={t('PBXDetailPage.fields.transport')}><SelectValue placeholder={t('PBXDetailPage.common.auto')} /></SelectTrigger>
                          <SelectContent>
                            <SelectItem value="auto">{t('PBXDetailPage.common.auto')}</SelectItem>
                            <SelectItem value="udp">UDP</SelectItem>
                            <SelectItem value="tcp">TCP</SelectItem>
                            <SelectItem value="tls">TLS</SelectItem>
                            <SelectItem value="ws">WS</SelectItem>
                            <SelectItem value="wss">WSS</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.fields.codecs')}</Label>
                        <Input aria-label={t('PBXDetailPage.fields.codecs')} placeholder="ulaw,alaw,g729" value={trunkEditForm.codecs}
                          onChange={(e) => setTrunkEditForm({ ...trunkEditForm, codecs: e.target.value })} />
                      </div>
                    </div>
                  </div>
                </div>

                <Separator />

                {/* PJSIP / Registration */}
                <div className="space-y-3">
                  <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.pjsipRegistration')}</h3>
                  <div className="grid gap-3">
                    <div className="grid gap-1.5">
                      <Label className="text-xs">{t('PBXDetailPage.fields.registrationString')}</Label>
                      <Input aria-label={t('PBXDetailPage.fields.registrationString')} placeholder="user:pass@host/ext" value={trunkEditForm.registration}
                        onChange={(e) => setTrunkEditForm({ ...trunkEditForm, registration: e.target.value })} />
                    </div>
                    <div className="grid gap-1.5">
                      <Label className="text-xs">{t('PBXDetailPage.fields.aorContact')}</Label>
                      <Input aria-label={t('PBXDetailPage.fields.aorContact')} placeholder="sip:user@host:port" value={trunkEditForm.aor_contact}
                        onChange={(e) => setTrunkEditForm({ ...trunkEditForm, aor_contact: e.target.value })} />
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.fields.matchIpCidr')}</Label>
                        <CheckedInput check="addressList" aria-label={t('PBXDetailPage.fields.matchIpCidr')} placeholder="203.0.113.0/24" value={trunkEditForm.match}
                          onChange={(e) => setTrunkEditForm({ ...trunkEditForm, match: e.target.value })} />
                      </div>
                      <div className="grid gap-1.5">
                        <Label className="text-xs">{t('PBXDetailPage.fields.contactUser')}</Label>
                        <Input aria-label={t('PBXDetailPage.fields.contactUser')} value={trunkEditForm.contact_user}
                          onChange={(e) => setTrunkEditForm({ ...trunkEditForm, contact_user: e.target.value })} />
                      </div>
                    </div>
                  </div>
                </div>

                {/* Save / Cancel */}
                <div className="flex gap-2 pt-3 sticky bottom-0 bg-background pb-4">
                  <Button
                    variant="outline"
                    size="sm"
                    className="flex-1"
                    onClick={() => setTrunkEditMode(false)}
                  >
                    {t('PBXDetailPage.common.cancel')}
                  </Button>
                  <Button
                    size="sm"
                    className="flex-1"
                    disabled={updateTrunkMutation.isPending || trunkUnchanged || !String(trunkEditForm.name ?? '').trim() || !String(trunkEditForm.host || trunkEditForm.sip_server || '').trim() || netProblem('addressList', trunkEditForm.match) || netProblem('singlePort', trunkEditForm.port || trunkEditForm.sip_server_port)}
                    onClick={() => updateTrunkMutation.mutate(trunkEditForm)}
                  >
                    {updateTrunkMutation.isPending
                      ? <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                      : <Save className="h-4 w-4 mr-2" />}
                    {t('PBXDetailPage.common.saveChanges')}
                  </Button>
                </div>
              </div>
            );
          })()}
        </SheetContent>
      </Sheet>

      {/* ── Queue Detail Sheet ── */}
      <Sheet open={!!selectedQueue} onOpenChange={(open) => !open && setSelectedQueue(null)}>
        <SheetContent className="sm:max-w-[520px] overflow-y-auto">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-cyan-100 dark:bg-cyan-900/30">
                <ListOrdered className="h-5 w-5 text-cyan-600" />
              </div>
              <div>
                <span>{selectedQueue?.display_name || selectedQueue?.name || '-'}</span>
                {selectedQueue?.strategy && (
                  <p className="text-sm font-normal text-muted-foreground mt-0.5">
                    {t('PBXDetailPage.queueSheet.strategyLabel', { strategy: ringStrategyLabel(t, selectedQueue.strategy) })}
                  </p>
                )}
              </div>
            </SheetTitle>
            <SheetDescription>{t('PBXDetailPage.queueSheet.description')}</SheetDescription>
          </SheetHeader>

          {selectedQueue && (
            <div className="space-y-6 mt-6">
              {/* Real-time Metrics */}
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
                <div className="p-3 bg-muted rounded-lg text-center">
                  <p className="text-2xl font-bold text-primary">
                    {selectedQueue.member_count ?? selectedQueue.members?.length ?? '-'}
                  </p>
                  <p className="text-xs text-muted-foreground">{t('PBXDetailPage.queueSheet.agents')}</p>
                </div>
                <div className="p-3 bg-muted rounded-lg text-center">
                  <p className={cn(
                    'text-2xl font-bold',
                    (selectedQueue.callers_waiting ?? 0) > 0 ? 'text-warning' : 'text-muted-foreground',
                  )}>
                    {selectedQueue.callers_waiting ?? '-'}
                  </p>
                  <p className="text-xs text-muted-foreground">{t('PBXDetailPage.columns.waiting')}</p>
                </div>
                <div className="p-3 bg-muted rounded-lg text-center">
                  <p className="text-2xl font-bold text-success">
                    {selectedQueue.service_level != null ? `${Math.round(selectedQueue.service_level)}%` : '-'}
                  </p>
                  <p className="text-xs text-muted-foreground">{t('PBXDetailPage.columns.serviceLevel')}</p>
                </div>
              </div>

              <Separator />

              {/* Performance Stats */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.performance')}</h3>
                <div className="grid grid-cols-2 gap-y-3 gap-x-4">
                  <DetailRow label={t('PBXDetailPage.columns.completed')} value={String(selectedQueue.completed ?? '-')} />
                  <DetailRow label={t('PBXDetailPage.columns.abandoned')} value={String(selectedQueue.abandoned ?? '-')} />
                  <DetailRow label={t('PBXDetailPage.fields.avgHoldTime')} value={selectedQueue.holdtime != null ? formatUnit(selectedQueue.holdtime, 'second') : '-'} />
                  <DetailRow label={t('PBXDetailPage.fields.avgTalkTime')} value={selectedQueue.talk_time != null ? formatUnit(selectedQueue.talk_time, 'second') : '-'} />
                  <DetailRow label={t('PBXDetailPage.fields.callsTaken')} value={String(selectedQueue.calls_taken ?? '-')} />
                  <DetailRow label={t('PBXDetailPage.columns.strategy')} value={selectedQueue.strategy && ringStrategyLabel(t, selectedQueue.strategy)} />
                </div>
              </div>

              <Separator />

              {/* Members List */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">
                  {selectedQueue.members
                    ? t('PBXDetailPage.queueSheet.queueMembers', { count: selectedQueue.members.length })
                    : t('PBXDetailPage.queueSheet.membersHeading')}
                </h3>
                {selectedQueue.members && selectedQueue.members.length > 0 ? (
                  <div className="space-y-2">
                    {selectedQueue.members.map((member: any, i: number) => {
                      const memberStr = typeof member === 'string' ? member : (member?.interface || member?.name || JSON.stringify(member));
                      return (
                        <div key={i} className="flex items-center gap-3 p-2 bg-muted rounded-lg">
                          <Headphones className="h-4 w-4 text-muted-foreground" />
                          <span className="text-sm font-mono">{memberStr}</span>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <p className="text-sm text-muted-foreground py-2">{selectedQueue.members ? t('PBXDetailPage.queueSheet.noMembers') : t('PBXDetailPage.queueSheet.membersNotRead')}</p>
                )}
              </div>

              {/* Settings */}
              {selectedQueue.settings && Object.keys(selectedQueue.settings).length > 0 && (
                <>
                  <Separator />
                  <div className="space-y-3">
                    <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.settings')}</h3>
                    <div className="bg-muted/50 rounded-lg p-3 space-y-2 text-sm">
                      {Object.entries(selectedQueue.settings).map(([key, val]) => (
                        <div key={key} className="flex justify-between">
                          <span className="text-muted-foreground">{keyLabel(key)}</span>
                          <span title={formatValue(val)} className="font-mono text-xs truncate max-w-[200px]">{formatValue(val)}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              )}
            </div>
          )}
        </SheetContent>
      </Sheet>

      {/* ── Ring Group Detail Sheet ── */}
      <Sheet open={!!selectedRingGroup} onOpenChange={(open) => !open && setSelectedRingGroup(null)}>
        <SheetContent className="sm:max-w-[520px] overflow-y-auto">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-primary/10">
                <Users className="h-5 w-5 text-primary" />
              </div>
              <div>
                <span>{selectedRingGroup?.name}</span>
                <p className="text-sm font-normal text-muted-foreground mt-0.5">
                  #{selectedRingGroup?.group_number || selectedRingGroup?.extension_number}
                </p>
              </div>
            </SheetTitle>
            <SheetDescription>{t('PBXDetailPage.ringGroupSheet.description')}</SheetDescription>
          </SheetHeader>

          {selectedRingGroup && (
            <div className="space-y-6 mt-6">
              {/* Status */}
              <div className={cn(
                'flex items-center gap-3 p-3 rounded-lg border',
                selectedRingGroup.is_active
                  ? 'bg-success/5 border-success/20'
                  : 'bg-destructive/5 border-destructive/20',
              )}>
                <div className={cn(
                  'w-3 h-3 rounded-full',
                  selectedRingGroup.is_active ? 'bg-success' : 'bg-destructive',
                )} />
                <span className={cn(
                  'text-sm font-medium',
                  selectedRingGroup.is_active ? 'text-success' : 'text-destructive',
                )}>
                  {selectedRingGroup.is_active ? t('PBXDetailPage.common.active') : t('PBXDetailPage.common.inactive')}
                </span>
              </div>

              {/* Configuration */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.configuration')}</h3>
                <div className="grid grid-cols-2 gap-y-3 gap-x-4">
                  <DetailRow label={t('PBXDetailPage.fields.groupNumber')} value={selectedRingGroup.group_number} mono />
                  <DetailRow label={t('PBXDetailPage.fields.extension')} value={selectedRingGroup.extension_number} mono />
                  <DetailRow label={t('PBXDetailPage.columns.strategy')} value={ringStrategyLabel(t, selectedRingGroup.ring_strategy)} />
                  <DetailRow label={t('PBXDetailPage.columns.ringTime')} value={formatUnit(selectedRingGroup.ring_time, 'second')} />
                </div>
              </div>

              {ringGroupDescription(selectedRingGroup) && (
                <>
                  <Separator />
                  <div className="space-y-2">
                    <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.description')}</h3>
                    <p className="text-sm">{ringGroupDescription(selectedRingGroup)}</p>
                  </div>
                </>
              )}

              <Separator />

              {/* Members */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">
                  {t('PBXDetailPage.ringGroupSheet.membersCount', { count: selectedRingGroup.members?.length ?? 0 })}
                </h3>
                {selectedRingGroup.members && selectedRingGroup.members.length > 0 ? (
                  <div className="space-y-2">
                    {selectedRingGroup.members.map((member, i) => {
                      const memberStr = typeof member === 'string' ? member : String(member);
                      // Try to find matching extension name
                      const ext = extensions.find(e => e.extension_number === memberStr);
                      return (
                        <div key={i} className="flex items-center justify-between p-2 bg-muted rounded-lg">
                          <div className="flex items-center gap-3">
                            <Hash className="h-4 w-4 text-muted-foreground" />
                            <span className="text-sm font-mono">{memberStr}</span>
                          </div>
                          {ext && (
                            <span className="text-sm text-muted-foreground">{ext.display_name}</span>
                          )}
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <p className="text-sm text-muted-foreground py-2">{t('PBXDetailPage.ringGroupSheet.noMembers')}</p>
                )}
              </div>

              {/* Actions */}
              <div className="flex gap-2 pt-2">
                <Button
                  variant="outline"
                  size="sm"
                  className="flex-1"
                  disabled={!mayWrite}
                  onClick={() => {
                    setEditRgDesc(ringGroupDescription(selectedRingGroup));
                    setEditRg(selectedRingGroup);
                    setSelectedRingGroup(null);
                  }}
                >
                  <Settings className="h-4 w-4 mr-2" /> {t('PBXDetailPage.editExt.button')}
                </Button>
                <Button disabled={!mayWrite || stageRgDelete.isPending}
                  variant="destructive"
                  size="sm"
                  onClick={async () => {
                    const grp = String(
                      selectedRingGroup.group_number || selectedRingGroup.extension_number || '',
                    );
                    const ok = await confirm({
                      title: t('PBXDetailPage.confirm.deleteRingGroupTitle', { number: grp }),
                      description: t('PBXDetailPage.editExt.description'),
                      items: [selectedRingGroup.name ? `${grp} (${selectedRingGroup.name})` : grp],
                      confirmLabel: t('PBXDetailPage.confirm.stageDelete'),
                      destructive: true,
                    });
                    if (ok) {
                      stageRgDelete.mutate(grp);
                      setSelectedRingGroup(null);
                    }
                  }}
                >
                  {stageRgDelete.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Trash2 className="h-4 w-4 mr-2" />} {t('PBXDetailPage.common.delete')}
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>

      {/* ── IVR Detail Sheet ── */}
      <Sheet open={!!selectedIVR} onOpenChange={(open) => !open && setSelectedIVR(null)}>
        <SheetContent className="sm:max-w-[520px] overflow-y-auto">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-primary/10">
                <Layers className="h-5 w-5 text-primary" />
              </div>
              <div>
                <span>{selectedIVR?.name}</span>
                {selectedIVR?.description && (
                  <p className="text-sm font-normal text-muted-foreground mt-0.5">
                    {selectedIVR.description}
                  </p>
                )}
              </div>
            </SheetTitle>
            <SheetDescription>{t('PBXDetailPage.ivrSheet.description')}</SheetDescription>
          </SheetHeader>

          {selectedIVR && (
            <div className="space-y-6 mt-6">
              {/* Configuration, when the server read any of it */}
              {(selectedIVR.timeout != null || selectedIVR.direct_dial != null || selectedIVR.announcement) && (<>
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.configuration')}</h3>
                <div className="grid grid-cols-2 gap-y-3 gap-x-4">
                  <DetailRow label={t('PBXDetailPage.columns.timeout')} value={selectedIVR.timeout != null ? formatUnit(selectedIVR.timeout, 'second') : undefined} />
                  <DetailRow
                    label={t('PBXDetailPage.columns.directDial')}
                    value={selectedIVR.direct_dial == null ? undefined : selectedIVR.direct_dial ? t('PBXDetailPage.common.enabled') : t('PBXDetailPage.common.disabled')}
                  />
                  {selectedIVR.announcement && (
                    <DetailRow label={t('PBXDetailPage.fields.announcement')} value={selectedIVR.announcement} />
                  )}
                </div>
              </div>

              <Separator />
              </>)}

              {/* Menu Options */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">
                  {selectedIVR.entries
                    ? t('PBXDetailPage.ivrSheet.menuOptions', { count: selectedIVR.entries.length })
                    : t('PBXDetailPage.ivrSheet.optionsHeading')}
                </h3>
                {selectedIVR.entries && selectedIVR.entries.length > 0 ? (
                  <div className="space-y-2">
                    {selectedIVR.entries.map((entry: any, i: number) => (
                      <div key={i} className="flex items-center gap-3 p-3 bg-muted rounded-lg">
                        <div className="flex items-center justify-center w-8 h-8 rounded-full bg-primary/10 text-primary font-bold text-sm">
                          {entry.selection ?? entry.digit ?? i}
                        </div>
                        <div className="flex-1">
                          <p className="text-sm font-medium">
                            {entry.dest || entry.destination || t('PBXDetailPage.ivrSheet.noDestination')}
                          </p>
                          {entry.ivr_ret && (
                            <p className="text-xs text-muted-foreground">{t('PBXDetailPage.ivrSheet.returnLabel', { value: entry.ivr_ret })}</p>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-sm text-muted-foreground py-2">{selectedIVR.entries ? t('PBXDetailPage.ivrSheet.noMenuOptions') : t('PBXDetailPage.ivrSheet.optionsNotRead')}</p>
                )}
              </div>

              {/* Settings */}
              {selectedIVR.settings && Object.keys(selectedIVR.settings).length > 0 && (
                <>
                  <Separator />
                  <div className="space-y-3">
                    <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.settings')}</h3>
                    <div className="bg-muted/50 rounded-lg p-3 space-y-2 text-sm">
                      {Object.entries(selectedIVR.settings).map(([key, val]) => (
                        <div key={key} className="flex justify-between">
                          <span className="text-muted-foreground">{keyLabel(key)}</span>
                          <span title={formatValue(val)} className="font-mono text-xs truncate max-w-[200px]">{formatValue(val)}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              )}
            </div>
          )}
        </SheetContent>
      </Sheet>

      {/* ── Voicemail Detail Sheet ── */}
      <Sheet open={!!selectedVoicemail} onOpenChange={(open) => !open && setSelectedVoicemail(null)}>
        <SheetContent className="sm:max-w-[520px] overflow-y-auto">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-primary/10">
                <Voicemail className="h-5 w-5 text-primary" />
              </div>
              <div>
                <span className="font-mono">{t('PBXDetailPage.columns.mailbox')} {selectedVoicemail?.mailbox}</span>
                <p className="text-sm font-normal text-muted-foreground mt-0.5">
                  {selectedVoicemail?.name || t('PBXDetailPage.common.unnamed')}
                </p>
              </div>
            </SheetTitle>
            <SheetDescription>{t('PBXDetailPage.voicemailSheet.description')}</SheetDescription>
          </SheetHeader>

          {selectedVoicemail && (
            <div className="space-y-6 mt-6">
              {/* Message Counts */}
              <div className="grid grid-cols-2 gap-3">
                <div className="p-4 bg-muted rounded-lg text-center">
                  <p className={cn(
                    'text-3xl font-bold',
                    (selectedVoicemail.new_messages ?? 0) > 0 ? 'text-destructive' : 'text-muted-foreground',
                  )}>
                    {selectedVoicemail.new_messages ?? '-'}
                  </p>
                  <p className="text-sm text-muted-foreground">{t('PBXDetailPage.voicemailSheet.newMessages')}</p>
                </div>
                <div className="p-4 bg-muted rounded-lg text-center">
                  <p className="text-3xl font-bold text-muted-foreground">
                    {selectedVoicemail.old_messages ?? '-'}
                  </p>
                  <p className="text-sm text-muted-foreground">{t('PBXDetailPage.voicemailSheet.oldMessages')}</p>
                </div>
              </div>

              <Separator />

              {/* Details */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.details')}</h3>
                <div className="grid grid-cols-2 gap-y-3 gap-x-4">
                  <DetailRow label={t('PBXDetailPage.columns.mailbox')} value={selectedVoicemail.mailbox} mono />
                  <DetailRow label={t('PBXDetailPage.fields.context')} value={selectedVoicemail.context || t('PBXDetailPage.common.default')} />
                  <DetailRow label={t('PBXDetailPage.columns.name')} value={selectedVoicemail.name} />
                  <DetailRow label={t('PBXDetailPage.columns.email')} value={selectedVoicemail.email} />
                </div>
              </div>

              {/* Settings */}
              {selectedVoicemail.settings && Object.keys(selectedVoicemail.settings).length > 0 && (
                <>
                  <Separator />
                  <div className="space-y-3">
                    <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('PBXDetailPage.sections.settings')}</h3>
                    <div className="bg-muted/50 rounded-lg p-3 space-y-2 text-sm">
                      {Object.entries(selectedVoicemail.settings).map(([key, val]) => (
                        <div key={key} className="flex justify-between">
                          <span className="text-muted-foreground">{keyLabel(key)}</span>
                          <span title={formatValue(val)} className="font-mono text-xs truncate max-w-[200px]">{formatValue(val)}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              )}
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}

// =============================================================================
// Shared Detail Row Component
// =============================================================================

function DetailRow({ label, value, mono }: { label: string; value?: string | null; mono?: boolean }) {
  return (
    <div>
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className={cn('text-sm font-medium mt-0.5', mono && 'font-mono')}>
        {value || '-'}
      </p>
    </div>
  );
}
