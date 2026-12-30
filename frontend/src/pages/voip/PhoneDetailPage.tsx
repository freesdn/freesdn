// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Phone Detail Page
 *
 * Single-device view with:
 *  - Overview, Config, Provisioning, Network, Actions tabs
 *  - Lifecycle controls (onboard / decommission / maintenance)
 *  - Config template assignment & XML preview
 *  - Health metrics (CPU, memory, uptime)
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { refreshPhones } from './refreshPhones';
import { useCallback, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { humanizeValue, keyLabel } from '@/lib/statusText';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft, RefreshCw, Settings, Upload,
  Wrench, XCircle, CheckCircle, AlertTriangle,
  Activity, HardDrive, Cpu, Clock, FileText,
  Shield, Code, Link2, Unlock, Eye, EyeOff,
  Phone as PhoneIcon,
  Power, RotateCcw, Send, Loader2, MapPin,
} from 'lucide-react';
import { useMayWrite, usePageSite, useWritableSites, ViewOnlyNote } from '@/components/auth/writeAccess';
import { PageHeader } from '@/components/layout';
import { Button } from '@/components/ui/button';
import { ErrorState, InlineErrorBanner, FailedRead } from '@/components/ui/empty-state';
import { CopyButton } from '@/components/ui/copy-button';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Separator } from '@/components/ui/separator';
import { Progress } from '@/components/ui/progress';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter,
  DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { voipApi, sitesApi } from '@/lib/api';
import { cn } from '@/lib/utils';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import {
  PhoneStatusBadge, LifecycleBadge, ProvisionBadge, SIPIndicator,
  formatTimeAgo, formatUptime,
} from './components';
import type { VoIPPhone, PhoneConnectionTestResult } from './types';
import { isOutcomeUnknownError } from '@/lib/queryClient';
import { rebootOutcomeKey } from './rebootOutcome';
import { getApiErrorMessage, isNotFoundError } from '@/lib/api/errors';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { formatPercent } from '@/lib/number';
import { vendorLabel } from '@/components/ui/type-badge';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useTestResult } from '@/hooks/useTestResult';
import { useAskedRequest } from '@/hooks/useAskedRequest';
import { NativeSelect } from '@/components/ui/native-select';
import { Checkbox } from '@/components/ui/checkbox';

import { pollUntilFinal } from '@/lib/api/liveRead';
import { readAllPages } from '@/lib/api/readAllPages';
import { runningFigure } from '@/lib/runningFigure';
import { everyPhoneTemplate } from './voipQueries';
function InfoRow({ label, value, mono }: { label: string; value?: string | number | null; mono?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-4 py-2 border-b last:border-0">
      <span className="text-sm text-muted-foreground shrink-0">{label}</span>
      <span className={cn('min-w-0 text-sm text-right wrap-anywhere', mono && 'font-mono')}>{value === '' || value == null ? '-' : value}</span>
    </div>
  );
}

const VALID_PHONE_TABS = new Set(['overview', 'config', 'provisioning', 'network', 'actions']);

export default function PhoneDetailPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('voip');
  // The server's own rule for every change here (modules/voip/api.py).
  const mayWrite = useMayWrite('voip.manage_phones');
  const { id, tab } = useParams<{ id: string; tab?: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();

  const activeTab = tab && VALID_PHONE_TABS.has(tab) ? tab : 'overview';
  const setActiveTab = useCallback((value: string) => {
    navigate(
      value === 'overview' ? `/voip/phones/${id}` : `/voip/phones/${id}/${value}`,
      { replace: true },
    );
  }, [id, navigate]);

  const [showOnboardDialog, setShowOnboardDialog] = useState(false);
  const [onboardData, setOnboardData] = useState({ name: '', config_template_id: '', location: '' });

  // Connection test state
  const [connUsername, setConnUsername] = useState('admin');
  const [connPassword, setConnPassword] = useState('');
  // A different address to test (a phone that moved); empty = the recorded one.
  const [connAddress, setConnAddress] = useState('');
  const [showConnPassword, setShowConnPassword] = useState(false);
  const [saveCredsOnSuccess, setSaveCredsOnSuccess] = useState(true);
  const [connTestResult, setConnTestResult] = useState<PhoneConnectionTestResult | null>(null);

  // ── Queries ──

  const { data: phoneRes, isLoading, isError: phoneError, error: phoneLoadError, refetch } = useQuery({
    queryKey: ['voip-phone', id],
    queryFn: () => voipApi.getPhoneById(id!),
    enabled: !!id,
    refetchInterval: pollUntilFinal(15_000),
  });

  const phone: VoIPPhone | undefined = phoneRes?.data;
  usePageSite(phone?.site_id);
  // Where discovery last saw this phone when that differs from its recorded
  // address (it never moves a known phone by itself).
  // Discovery records it as { ip, at }.
  const discoveredRaw = (phone?.settings as Record<string, unknown> | undefined)?.discovered_address;
  const discoveredIp =
    discoveredRaw && typeof discoveredRaw === 'object'
      ? (discoveredRaw as { ip?: unknown }).ip
      : discoveredRaw;
  const discoveredAddress = typeof discoveredIp === 'string' ? discoveredIp : '';

  const { data: configPreviewRes, isLoading: configPreviewLoading, isError: configPreviewError, error: configPreviewErr, refetch: refetchPreview } = useQuery({
    queryKey: ['voip-phone-config-preview', id],
    queryFn: () => voipApi.previewPhoneConfig(id!),
    enabled: !!id && activeTab === 'config',
    staleTime: 30_000,
  });

  // The preview needs permission to manage phones (it holds every P-value);
  // for anyone else the API answers 403, which is expected, not a fault.
  const previewForbidden = (configPreviewErr as any)?.response?.status === 403;

  const configPreview = typeof configPreviewRes?.data === 'string'
    ? configPreviewRes.data
    : (configPreviewRes?.data?.config ?? '');

  const { data: templatesRes, isError: templatesError } = useQuery({
    queryKey: ['voip-templates', 'names'],
    queryFn: () => everyPhoneTemplate(),
    staleTime: 60_000,
  });
  const templates = templatesRes?.data?.items ?? [];
  // A template that is not in the loaded list keeps its id: better than nothing.
  const templateName = phone?.config_template_id
    ? templates.find((tpl: any) => tpl.id === phone.config_template_id)?.name ?? phone.config_template_id
    : t('PhoneDetailPage.values.none');

  // ── Mutations ──

  const invalidatePhone = () => {
    queryClient.invalidateQueries({ queryKey: ['voip-phone', id] });
    refreshPhones(queryClient);
  };

  const onboardMutation = useMutation({
    mutationFn: (data: any) => voipApi.onboardPhone(id!, data),
    onSuccess: () => { invalidatePhone(); setShowOnboardDialog(false); },
    onError: (err: any) => toast({ title: t('PhoneDetailPage.toasts.onboardFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const decommissionMutation = useMutation({
    mutationFn: () => voipApi.decommissionPhone(id!),
    onSuccess: invalidatePhone,
    onError: (err: any) => toast({ title: t('PhoneDetailPage.toasts.decommissionFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const maintenanceMutation = useMutation({
    mutationFn: (enabled: boolean) => voipApi.toggleMaintenance(id!, enabled),
    onSuccess: invalidatePhone,
    onError: (err: any) => toast({ title: t('PhoneDetailPage.toasts.maintenanceFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const zeroTouchQuery = useQuery({
    queryKey: ['voip-site-zero-touch', phone?.site_id],
    queryFn: () => voipApi.getZeroTouch(phone!.site_id!),
    enabled: !!phone?.site_id,
  });
  const zeroTouchRes = zeroTouchQuery.data;
  const zeroTouchOn = zeroTouchRes?.data?.enabled === true;
  const zeroTouchMutation = useMutation({
    mutationFn: (enabled: boolean) => voipApi.setZeroTouch(phone!.site_id!, enabled),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['voip-site-zero-touch', phone?.site_id] }),
    onError: (err: any) => toast({ title: t('PhoneDetailPage.toasts.zeroTouchFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  // Provisioning reboots the phone (the backend's default), so it asks first, as Reboot does.
  const provision = async () => {
    const ok = await confirm({
      title: t('PhoneDetailPage.confirmProvision.title', { name: phone?.name || phone?.mac_address || id }),
      description: t('PhoneDetailPage.confirmProvision.body'),
      confirmLabel: t('PhoneDetailPage.confirmProvision.action'),
    });
    if (ok) provisionMutation.mutate();
  };
  const provisionMutation = useMutation({
    mutationFn: () => voipApi.provisionPhone(id!, { force: true }),
    onSuccess: (res: any) => {
      invalidatePhone();
      // The config is written, but a phone that refused the reboot only
      // fetches it if it restarts inside the 15-minute provisioning window.
      if (res?.data?.rebooted === false) {
        toast({ title: t(rebootOutcomeKey(res.data.reboot_error)), variant: 'destructive' });
      }
      // The configuration was written, but without the password the phone registers with.
      if (res?.data?.sip_password_note) {
        toast({ title: t('PhoneDetailPage.toasts.noSipPassword'), description: res.data.sip_password_note, variant: 'destructive', duration: 15_000 });
      }
    },
    onError: (err: any) => toast({ title: t('PhoneDetailPage.toasts.provisionFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const ask = useAskedRequest();
  const connTestMutation = useMutation({
    mutationFn: (data: {
      username: string;
      password: string;
      save_credentials: boolean;
      ip_address?: string;
    }) => ask((confirmed) => voipApi.testPhoneConnection(id!, data, confirmed)),
    onSuccess: (res) => {
      if (!res) return;
      setConnTestResult(res.data);
      if (res.data?.authenticated) {
        invalidatePhone();
      }
    },
    onError: (err: any) => {
      setConnTestResult({
        success: false,
        status: 'error',
        ip_address: connAddress.trim() || phone?.ip_address || '',
        authenticated: false,
        sip_registered: false,
        error: getApiErrorMessage(err, t('PhoneDetailPage.connTest.testFailed')),
      });
    },
  });

  // ── Push SIP Config dialog state + mutation ─────────────────────
  const [showPushSipDialog, setShowPushSipDialog] = useState(false);
  const [pushSipPassword, setPushSipPassword] = useState('');
  // A preview speaks of what was asked for: typed or chosen anew, it is gone.
  const pushSipPreviews = useTestResult<any>();
  const pushSipPreview = pushSipPreviews.of(pushSipPassword);

  const pushSipDryRunMutation = useMutation({
    mutationFn: (password: string) => voipApi.pushSipConfigToPhone(id!, {
      ...(password ? { sip_password: password } : {}),
      dry_run: true,
    }),
    onSuccess: (res, password) => pushSipPreviews.set(password, res.data),
    onError: (err: any) => toast({
      title: t('PhoneDetailPage.toasts.previewFailed'),
      description: getApiErrorMessage(err),
      variant: 'destructive',
    }),
  });
  const pushSipMutation = useMutation({
    mutationFn: () => voipApi.pushSipConfigToPhone(id!, {
      ...(pushSipPassword ? { sip_password: pushSipPassword } : {}),
      dry_run: false,
    }),
    onSuccess: (res) => {
      toast({
        title: res.data?.status === 'success' ? t('PhoneDetailPage.toasts.sipConfigPushed') : t('PhoneDetailPage.toasts.pushFailed'),
        description: res.data?.message,
        variant: res.data?.status === 'success' ? 'default' : 'destructive',
      });
      if (res.data?.status === 'success') {
        setShowPushSipDialog(false);
        setPushSipPassword('');
        pushSipPreviews.clear();
        invalidatePhone();
      }
    },
    onError: (err: any) => toast({
      title: t('PhoneDetailPage.toasts.pushFailed'),
      description: getApiErrorMessage(err),
      variant: 'destructive',
    }),
  });

  // ── Migrate dialog state + mutation ─────────────────────────────
  // Moves the phone to a different site. ``follow_links`` tries to
  // rebind PBX/extension at the new site if equivalent resources
  // exist there; otherwise the operator runs auto-link after.
  const [showMigrateDialog, setShowMigrateDialog] = useState(false);
  const [migrateTargetSite, setMigrateTargetSite] = useState<string>('');
  const [migrateFollowLinks, setMigrateFollowLinks] = useState(false);
  const migrateTo = { target_site_id: migrateTargetSite, follow_links: migrateFollowLinks };
  const migratePreviews = useTestResult<any>();
  const migratePreview = migratePreviews.of(migrateTo);

  // Other sites in the user's org (everything except the phone's
  // current site). Pulled via the same site list the global picker uses.
  const sitesQuery = useQuery({
    queryKey: ['sites', 'for-migrate'],
    queryFn: () => readAllPages<{ id: string; name: string }>(100, (page) => sitesApi.getAll({ page, per_page: 100 })),
    enabled: showMigrateDialog,
    staleTime: 60_000,
  });
  const allSites = sitesQuery.data ?? [];
  const candidateSites = useWritableSites(allSites).filter((s) => s.id !== phone?.site_id);
  const currentSiteName = allSites.find((s) => s.id === phone?.site_id)?.name ?? phone?.site_id ?? '-';

  const migrateDryRunMutation = useMutation({
    mutationFn: (to: typeof migrateTo) => voipApi.migratePhone(id!, { ...to, dry_run: true }),
    onSuccess: (res, to) => migratePreviews.set(to, res.data),
    onError: (err: any) => toast({
      title: t('PhoneDetailPage.toasts.migrationPreviewFailed'),
      description: getApiErrorMessage(err),
      variant: 'destructive',
    }),
  });
  const migrateMutation = useMutation({
    mutationFn: () => voipApi.migratePhone(id!, {
      target_site_id: migrateTargetSite,
      follow_links: migrateFollowLinks,
      dry_run: false,
    }),
    onSuccess: (res) => {
      toast({
        title: t('PhoneDetailPage.toasts.phoneMigrated'),
        description: res.data?.message,
      });
      setShowMigrateDialog(false);
      setMigrateTargetSite('');
      migratePreviews.clear();
      invalidatePhone();
      // The phones-list query is keyed by site_id so invalidate it too
      refreshPhones(queryClient);
    },
    onError: (err: any) => toast({
      title: t('PhoneDetailPage.toasts.migrationFailed'),
      description: getApiErrorMessage(err),
      variant: 'destructive',
    }),
  });

  // ── Power action mutations ──────────────────────────────────────
  const [showRebootDialog, setShowRebootDialog] = useState(false);
  const [showFactoryResetDialog, setShowFactoryResetDialog] = useState(false);

  const rebootMutation = useMutation({
    mutationFn: () => voipApi.rebootPhone(id!),
    onSuccess: (res) => {
      // A phone that refuses it is a 200 too, with status "failed" and the reason.
      if (res.data?.status === 'failed') {
        toast({ title: t('PhoneDetailPage.toasts.rebootFailed'), description: res.data.message, variant: 'destructive' });
        return;
      }
      toast({ title: t('PhoneDetailPage.toasts.rebootSent'), description: res.data?.message });
      setShowRebootDialog(false);
      invalidatePhone();
    },
    onError: (err: any) => toast({
      title: t(isOutcomeUnknownError(err) ? 'PhoneDetailPage.toasts.outcomeUnknown' : 'PhoneDetailPage.toasts.rebootFailed'),
      description: getApiErrorMessage(err),
      variant: 'destructive',
    }),
  });
  const factoryResetMutation = useMutation({
    mutationFn: () => voipApi.factoryResetPhone(id!),
    onSuccess: (res) => {
      if (res.data?.status === 'failed') {
        toast({ title: t('PhoneDetailPage.toasts.factoryResetFailed'), description: res.data.message, variant: 'destructive' });
        return;
      }
      toast({ title: t('PhoneDetailPage.toasts.factoryResetSent'), description: res.data?.message });
      setShowFactoryResetDialog(false);
      invalidatePhone();
    },
    onError: (err: any) => toast({
      title: t(isOutcomeUnknownError(err) ? 'PhoneDetailPage.toasts.outcomeUnknown' : 'PhoneDetailPage.toasts.factoryResetFailed'),
      description: getApiErrorMessage(err),
      variant: 'destructive',
    }),
  });

  // ── Live status (5s polling) ────────────────────────────────────
  // Cheap probe of the phone's current line state, only enabled when
  // the phone has saved admin creds, otherwise we'd 400 every 5 s.
  const hasAdminCreds = !!(phone?.settings as any)?.web_password;
  const { data: liveStatusRes, isError: liveStatusError, error: liveStatusLoadError, refetch: refetchLiveStatus } = useQuery({
    queryKey: ['voip-phone-live', id],
    queryFn: () => voipApi.getPhoneLiveStatus(id!),
    enabled: !!id && !!phone && hasAdminCreds,
    refetchInterval: pollUntilFinal(5_000),
    staleTime: 2_000,
    retry: false, // surface 400/timeout immediately, don't pile up
  });
  const liveStatus: any = liveStatusRes?.data ?? null;
  const phoneStateText = (state: string) =>
    t(`PhoneDetailPage.phoneStates.${state.toLowerCase()}`, { defaultValue: humanizeValue(state) });

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <RefreshCw className="h-6 w-6 animate-spin text-muted-foreground" />
      </div>
    );
  }

  // Only a 404 means it does not exist; any other failure is a load error with a retry.
  if (phoneError && !phone && !isNotFoundError(phoneLoadError)) {
    return <ErrorState error={phoneLoadError} onRetry={() => void refetch()} back={{ label: t('PhoneDetailPage.notFound.back'), to: '/voip/phones' }} />;
  }

  if (!phone) {
    return (
      <div className="flex flex-col items-center justify-center h-64 gap-4">
        <h1 className="text-muted-foreground">{t('PhoneDetailPage.notFound.title')}</h1>
        <Button asChild variant="outline"><Link to="/voip/phones">
          <ArrowLeft className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.notFound.back')}
        </Link></Button>
      </div>
    );
  }

  const hasQueryError = phoneError || templatesError;

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={PhoneIcon}
        title={phone.name}
        description={[vendorLabel(phone.vendor), phone.model, phone.mac_address].filter(Boolean).join(' · ')}
        breadcrumbs={
          <Link to="/voip/phones" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
            <ArrowLeft className="h-3.5 w-3.5" /> {t('PhoneDetailPage.notFound.back')}
          </Link>
        }
        actions={
          <>
            <PhoneStatusBadge status={phone.status} />
            <LifecycleBadge state={phone.lifecycle_state} />
            <Button variant="outline" size="sm" onClick={() => refetch()}>
              <RefreshCw className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.actions.refresh')}
            </Button>
            {phone.lifecycle_state === 'discovered' && (
              <Button disabled={!mayWrite} size="sm" onClick={() => {
                setOnboardData({ name: phone.name || '', config_template_id: '', location: phone.location || '' });
                setShowOnboardDialog(true);
              }}>
                <Upload className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.actions.onboard')}
              </Button>
            )}
            {(phone.lifecycle_state === 'managed' || phone.lifecycle_state === 'onboarding') && (
              <Button disabled={!mayWrite || provisionMutation.isPending} size="sm" onClick={() => void provision()}>
                {provisionMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Settings className="h-4 w-4 mr-2" />} {t('PhoneDetailPage.actions.provision')}
              </Button>
            )}
          </>
        }
      />

      <ViewOnlyNote show={!mayWrite} />

      {hasQueryError && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('PhoneDetailPage.errorBanner')}</span>
          </CardContent>
        </Card>
      )}

      {/* Live state strip, only when we have creds + the probe came
          back. Auto-refreshes every 5 s via the useQuery refetch
          interval set up above. */}
      {/* The probe failed: say so, instead of leaving the strip out (or showing the last answer as current). */}
      {hasAdminCreds && liveStatusError && (
        <InlineErrorBanner onRetry={() => void refetchLiveStatus()}>
          {t('PhoneDetailPage.liveState.readFailed')} {getApiErrorMessage(liveStatusLoadError)}
        </InlineErrorBanner>
      )}
      {hasAdminCreds && liveStatus && !liveStatusError && (() => {
        const state = String(liveStatus.phone_state || 'unknown').toLowerCase();
        const lines: any[] = liveStatus.active_lines || [];
        const isBusy = state === 'in_call' || state === 'ringing' || lines.length > 0;
        const dotClass =
          state === 'in_call' ? 'bg-warning animate-pulse' :
          state === 'ringing' ? 'bg-primary animate-pulse' :
          state === 'available' ? 'bg-success' :
          'bg-muted-foreground/40';
        return (
          <Card className={cn('border-l-4', isBusy ? 'border-l-warning' : 'border-l-success')}>
            <CardContent noOffset className="p-3 flex items-center gap-4">
              <div className={cn('h-2.5 w-2.5 rounded-full shrink-0', dotClass)} />
              <div className="flex-1 flex items-center gap-6 flex-wrap text-sm">
                <div>
                  <span className="text-muted-foreground mr-2">{t('PhoneDetailPage.liveState.label')}</span>
                  <span className="font-medium">{phoneStateText(state)}</span>
                </div>
                <div>
                  <span className="text-muted-foreground mr-2">{t('PhoneDetailPage.liveState.lines')}</span>
                  <span className="font-mono">{liveStatus.total_lines
                      ? t('PhoneDetailPage.liveState.linesValue', { active: lines.length, total: liveStatus.total_lines })
                      : t('PhoneDetailPage.liveState.linesActive', { active: lines.length })}</span>
                </div>
                {liveStatus.lockout && liveStatus.lockout !== 'ok' && (
                  <div className="text-destructive font-medium">
                    {t('PhoneDetailPage.liveState.lockout', { lockout: liveStatus.lockout })}
                  </div>
                )}
                {lines.length > 0 && (
                  <div className="text-xs text-muted-foreground">
                    {lines.map((l: any) =>
                      `L${l.line}: ${phoneStateText(l.state)}${l.remote_number ? ` ↔ ${l.remote_number}` : ''}`
                    ).join('  ·  ')}
                  </div>
                )}
              </div>
              <span className="text-[10px] text-muted-foreground">{t('PhoneDetailPage.liveState.refresh')}</span>
            </CardContent>
          </Card>
        );
      })()}

      {/* Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="overview">{t('PhoneDetailPage.tabs.overview')}</TabsTrigger>
          <TabsTrigger value="config">{t('PhoneDetailPage.tabs.config')}</TabsTrigger>
          <TabsTrigger value="provisioning">{t('PhoneDetailPage.tabs.provisioning')}</TabsTrigger>
          <TabsTrigger value="network">{t('PhoneDetailPage.tabs.network')}</TabsTrigger>
          <TabsTrigger value="actions">{t('PhoneDetailPage.tabs.actions')}</TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Device Info */}
            <Card>
              <CardHeader><CardTitle className="text-base">{t('PhoneDetailPage.overview.deviceInfo')}</CardTitle></CardHeader>
              <CardContent>
                <InfoRow label={t('PhoneDetailPage.fields.name')} value={phone.name} />
                <InfoRow label={t('PhoneDetailPage.fields.vendor')} value={vendorLabel(phone.vendor)} />
                <InfoRow label={t('PhoneDetailPage.fields.model')} value={phone.model} />
                <InfoRow label={t('PhoneDetailPage.fields.macAddress')} value={phone.mac_address} mono />
                <InfoRow label={t('PhoneDetailPage.fields.serialNumber')} value={phone.serial_number} mono />
                <InfoRow label={t('PhoneDetailPage.fields.firmware')} value={phone.firmware_version} mono />
                <InfoRow label={t('PhoneDetailPage.fields.location')} value={phone.location} />
              </CardContent>
            </Card>

            {/* Status & Health */}
            <Card>
              <CardHeader><CardTitle className="text-base">{t('PhoneDetailPage.overview.statusHealth')}</CardTitle></CardHeader>
              <CardContent className="space-y-4">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-muted-foreground">{t('PhoneDetailPage.fields.status')}</span>
                  <PhoneStatusBadge status={phone.status} />
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-sm text-muted-foreground">{t('PhoneDetailPage.fields.lifecycle')}</span>
                  <LifecycleBadge state={phone.lifecycle_state} />
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-sm text-muted-foreground">{t('PhoneDetailPage.fields.sipRegistration')}</span>
                  <SIPIndicator registered={phone.sip_registered} />
                </div>
                <Separator />
                {runningFigure(phone, phone.uptime_seconds) != null && (
                  <div className="flex items-center justify-between">
                    <span className="text-sm text-muted-foreground flex items-center gap-1.5">
                      <Clock className="h-3.5 w-3.5" /> {t('PhoneDetailPage.fields.uptime')}
                    </span>
                    <span className="text-sm font-mono">{formatUptime(phone.uptime_seconds)}</span>
                  </div>
                )}
                {runningFigure(phone, phone.cpu_usage) != null && (
                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground flex items-center gap-1.5">
                        <Cpu className="h-3.5 w-3.5" /> {t('PhoneDetailPage.fields.cpu')}
                      </span>
                      <span>{formatPercent(phone.cpu_usage, 1)}</span>
                    </div>
                    <Progress value={phone.cpu_usage} />
                  </div>
                )}
                {runningFigure(phone, phone.memory_usage) != null && (
                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground flex items-center gap-1.5">
                        <HardDrive className="h-3.5 w-3.5" /> {t('PhoneDetailPage.fields.memory')}
                      </span>
                      <span>{formatPercent(phone.memory_usage, 1)}</span>
                    </div>
                    <Progress value={phone.memory_usage} />
                  </div>
                )}
                <InfoRow label={t('PhoneDetailPage.fields.lastSeen')} value={formatTimeAgo(phone.last_seen)} />
              </CardContent>
            </Card>

            {/* PBX Association */}
            <Card>
              <CardHeader><CardTitle className="text-base">{t('PhoneDetailPage.overview.pbxAssociation')}</CardTitle></CardHeader>
              <CardContent>
                <InfoRow label={t('PhoneDetailPage.fields.pbxSystem')} value={phone.pbx_system_name || phone.pbx_system_id} />
                <InfoRow label={t('PhoneDetailPage.fields.extension')} value={phone.extension} />
                <InfoRow label={t('PhoneDetailPage.fields.sipUser')} value={phone.sip_user} mono />
              </CardContent>
            </Card>

            {/* Tags & Metadata */}
            <Card>
              <CardHeader><CardTitle className="text-base">{t('PhoneDetailPage.overview.tagsMetadata')}</CardTitle></CardHeader>
              <CardContent className="space-y-3">
                <div className="flex flex-wrap gap-1.5">
                  {phone.tags && phone.tags.length > 0 ? (
                    phone.tags.map((tag: string) => (
                      <Badge key={tag} variant="secondary">{tag}</Badge>
                    ))
                  ) : (
                    <span className="text-sm text-muted-foreground">{t('PhoneDetailPage.overview.noTags')}</span>
                  )}
                </div>
                <Separator />
                <InfoRow label={t('PhoneDetailPage.fields.discoveryMethod')} value={phone.discovery_method ? t(`PhoneDetailPage.discoveryMethods.${phone.discovery_method}`, { defaultValue: humanizeValue(phone.discovery_method) }) : undefined} />
                <InfoRow label={t('PhoneDetailPage.fields.created')} value={phone.created_at ? formatDateTime(new Date(phone.created_at), 'date') : null} />
                <InfoRow label={t('PhoneDetailPage.fields.updated')} value={phone.updated_at ? formatDateTime(new Date(phone.updated_at), 'date') : null} />
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Config Tab */}
        <TabsContent value="config" className="space-y-6">
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
            <div className="space-y-4">
              <Card>
                <CardHeader><CardTitle className="text-base">{t('PhoneDetailPage.config.templateAssignment')}</CardTitle></CardHeader>
                <CardContent className="space-y-4">
                  <div className="grid gap-2">
                    <Label>{t('PhoneDetailPage.fields.configTemplate')}</Label>
                    <Select value={phone.config_template_id || ''} disabled>
                      <SelectTrigger aria-label={t('PhoneDetailPage.fields.configTemplate')}><SelectValue placeholder={t('PhoneDetailPage.config.noTemplateAssigned')} /></SelectTrigger>
                      <SelectContent>
                        {templates.map((tpl: any) => (
                          <SelectItem key={tpl.id} value={tpl.id}>{tpl.name}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <Button asChild variant="outline" className="w-full"><Link to="/voip/templates">
                    <FileText className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.config.manageTemplates')}
                  </Link></Button>
                </CardContent>
              </Card>

              <Card>
                <CardHeader><CardTitle className="text-base">{t('PhoneDetailPage.config.provisioningInfo')}</CardTitle></CardHeader>
                <CardContent>
                  <InfoRow label={t('PhoneDetailPage.fields.status')} value={phone.provision_status ? t(`components.provision.${phone.provision_status}`, { defaultValue: phone.provision_status }) : phone.provision_status} />
                  <InfoRow label={t('PhoneDetailPage.fields.configTemplate')} value={phone.config_template_id ? t('PhoneDetailPage.values.assigned') : t('PhoneDetailPage.values.none')} />
                  <InfoRow label={t('PhoneDetailPage.fields.vendor')} value={vendorLabel(phone.vendor)} />
                  <InfoRow label={t('PhoneDetailPage.fields.model')} value={phone.model} />
                </CardContent>
              </Card>
            </div>

            <div className="xl:col-span-2">
              <Card>
                <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3 space-y-0">
                  <div>
                    <CardTitle className="text-base">{t('PhoneDetailPage.config.configPreview')}</CardTitle>
                    <CardDescription>{t('PhoneDetailPage.config.configPreviewDesc')}</CardDescription>
                  </div>
                  <div className="flex gap-2">
                    <Button variant="outline" size="sm" onClick={() => refetchPreview()}>
                      <RefreshCw className="h-3.5 w-3.5 mr-1" /> {t('PhoneDetailPage.actions.refresh')}
                    </Button>
                    <CopyButton
                      value={configPreview}
                      label={t('PhoneDetailPage.actions.copy')}
                      variant="outline"
                      size="sm"
                      disabled={!configPreview}
                    />
                  </div>
                </CardHeader>
                <CardContent>
                  {configPreviewLoading ? (
                    <div className="flex items-center justify-center h-48">
                      <RefreshCw className="h-5 w-5 animate-spin text-muted-foreground" />
                    </div>
                  ) : previewForbidden ? (
                    <div className="text-center text-muted-foreground py-12">
                      <Code className="h-8 w-8 mx-auto mb-2 opacity-50" />
                      <p>{t('PhoneDetailPage.config.previewNeedsManage')}</p>
                    </div>
                  ) : configPreviewError ? (
                    <ErrorState variant="compact" error={configPreviewErr} onRetry={() => void refetchPreview()} />
                  ) : configPreview ? (
                    <pre className="p-4 bg-muted rounded-lg text-xs font-mono overflow-auto max-h-[500px] whitespace-pre-wrap">
                      {configPreview}
                    </pre>
                  ) : (
                    <div className="text-center text-muted-foreground py-12">
                      <Code className="h-8 w-8 mx-auto mb-2 opacity-50" />
                      <p>{t('PhoneDetailPage.config.previewEmpty')}</p>
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          </div>
        </TabsContent>

        {/* Provisioning Tab */}
        <TabsContent value="provisioning" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">{t('PhoneDetailPage.provisioning.statusTitle')}</CardTitle>
                <CardDescription>{t('PhoneDetailPage.provisioning.statusDesc')}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex items-center justify-between">
                  <span className="text-sm">{t('PhoneDetailPage.fields.currentStatus')}</span>
                  <ProvisionBadge status={phone.provision_status} />
                </div>
                <Separator />
                <InfoRow label={t('PhoneDetailPage.fields.autoProvisionUrl')} value={phone.mac_address ? `/api/v1/voip/provisioning/cfg${phone.mac_address?.replace(/:/g, '')}.xml` : null} mono />
                <InfoRow label={t('PhoneDetailPage.fields.template')} value={templateName} />
                <Separator />
                <Button className="w-full" onClick={() => void provision()} disabled={!mayWrite || provisionMutation.isPending}>
                  <Settings className="h-4 w-4 mr-2" />
                  {provisionMutation.isPending ? t('PhoneDetailPage.provisioning.provisioning') : t('PhoneDetailPage.provisioning.provisionNow')}
                </Button>
                <p className="text-xs text-muted-foreground">{t('PhoneDetailPage.provisioning.windowHint')}</p>
                {provisionMutation.data?.data?.sip_password_note && (
                  <p role="status" className="text-xs text-warning break-words">
                    {t('PhoneDetailPage.toasts.noSipPassword')} {provisionMutation.data.data.sip_password_note}
                  </p>
                )}
                <Separator />
                <div className="flex items-center justify-between gap-3">
                  <div className="space-y-1">
                    <p className="text-sm font-medium">{t('PhoneDetailPage.provisioning.zeroTouchTitle')}</p>
                    <p className="text-xs text-muted-foreground">{t('PhoneDetailPage.provisioning.zeroTouchHint')}</p>
                  </div>
                  {/* "Turn on" would say that it is off, and it lets phones fetch their password. */}
                  {!zeroTouchQuery.isError || zeroTouchRes ? (
                    <Button
                      size="sm"
                      variant={zeroTouchOn ? 'outline' : 'default'}
                      disabled={!mayWrite || !zeroTouchRes || zeroTouchMutation.isPending}
                      onClick={() => zeroTouchMutation.mutate(!zeroTouchOn)}
                    >
                      {zeroTouchMutation.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}{zeroTouchOn ? t('PhoneDetailPage.provisioning.zeroTouchTurnOff') : t('PhoneDetailPage.provisioning.zeroTouchTurnOn')}
                    </Button>
                  ) : null}
                </div>
                <FailedRead read={zeroTouchQuery} />
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">{t('PhoneDetailPage.provisioning.firmware')}</CardTitle>
                <CardDescription>{t('PhoneDetailPage.provisioning.firmwareDesc')}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <InfoRow label={t('PhoneDetailPage.fields.currentVersion')} value={phone.firmware_version} mono />
                <InfoRow label={t('PhoneDetailPage.fields.vendor')} value={vendorLabel(phone.vendor)} />
                <InfoRow label={t('PhoneDetailPage.fields.model')} value={phone.model} />
                <Separator />
                <Button asChild variant="outline" className="w-full"><Link to="/voip/firmware">
                  <Shield className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.actions.firmwareManagement')}
                </Link></Button>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Network Tab */}
        <TabsContent value="network" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader><CardTitle className="text-base">{t('PhoneDetailPage.network.detailsTitle')}</CardTitle></CardHeader>
              <CardContent>
                <InfoRow label={t('PhoneDetailPage.fields.ipAddress')} value={phone.ip_address} mono />
                <InfoRow label={t('PhoneDetailPage.fields.macAddress')} value={phone.mac_address} mono />
                <InfoRow label={t('PhoneDetailPage.fields.subnet')} value={phone.subnet} mono />
                <InfoRow label={t('PhoneDetailPage.fields.vlan')} value={phone.vlan_id} />
              </CardContent>
            </Card>

            <Card>
              <CardHeader><CardTitle className="text-base">{t('PhoneDetailPage.fields.sipRegistration')}</CardTitle></CardHeader>
              <CardContent className="space-y-4">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-muted-foreground">{t('PhoneDetailPage.fields.status')}</span>
                  <SIPIndicator registered={phone.sip_registered} />
                </div>
                <InfoRow label={t('PhoneDetailPage.fields.sipUser')} value={phone.sip_user || (phone.settings as any)?.sip_user_id} mono />
                <InfoRow label={t('PhoneDetailPage.fields.extension')} value={phone.extension} />
                <InfoRow label={t('PhoneDetailPage.fields.sipRegistrar')} value={(phone.settings as any)?.sip_registrar} mono />
                <InfoRow label={t('PhoneDetailPage.fields.pbx')} value={phone.pbx_system_name || phone.pbx_system_id} />
              </CardContent>
            </Card>
          </div>

          {/* Connection Test */}
          <Card>
            <CardHeader>
              <CardTitle className="text-base flex items-center gap-2">
                <Link2 className="h-4 w-4" /> {t('PhoneDetailPage.connTest.title')}
              </CardTitle>
              <CardDescription>
                {t('PhoneDetailPage.connTest.description')}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="grid gap-2">
                  <Label className="text-sm">{t('PhoneDetailPage.connTest.username')}</Label>
                  <Input verbatim aria-label={t('PhoneDetailPage.connTest.username')}
                    value={connUsername}
                    onChange={(e) => setConnUsername(e.target.value)}
                    placeholder="admin"
                    autoComplete="off"
                  />
                </div>
                <div className="grid gap-2">
                  <Label className="text-sm">{t('PhoneDetailPage.connTest.password')}</Label>
                  <div className="relative">
                    <Input verbatim aria-label={t('PhoneDetailPage.connTest.password')}
                      type={showConnPassword ? 'text' : 'password'}
                      value={connPassword}
                      onChange={(e) => setConnPassword(e.target.value)}
                      placeholder="admin"
                      autoComplete="new-password"
                    />
                    <Button aria-label={showConnPassword ? t('common:hideSecret') : t('common:showSecret')} aria-pressed={showConnPassword}
                      variant="ghost" size="icon"
                      className="absolute right-1 top-1/2 -translate-y-1/2 h-7 w-7"
                      onClick={() => setShowConnPassword(!showConnPassword)}
                    >
                      {showConnPassword ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                    </Button>
                  </div>
                </div>
              </div>
              <div className="grid gap-2">
                <Label className="text-sm" htmlFor="conn-address">
                  {t('PhoneDetailPage.connTest.address')}
                </Label>
                <Input
                  id="conn-address"
                  value={connAddress}
                  onChange={(e) => setConnAddress(e.target.value)}
                  placeholder={phone.ip_address || ''}
                  autoComplete="off"
                />
                <p className="text-xs text-muted-foreground">
                  {t('PhoneDetailPage.connTest.addressHint', { ip: phone.ip_address || '-' })}
                  {discoveredAddress && discoveredAddress !== phone.ip_address && (
                    <>
                      {' '}
                      {t('PhoneDetailPage.connTest.discoveredAt', { address: discoveredAddress })}{' '}
                      <button
                        type="button"
                        className="underline text-primary"
                        onClick={() => setConnAddress(discoveredAddress)}
                      >
                        {t('PhoneDetailPage.connTest.useDiscovered')}
                      </button>
                    </>
                  )}
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <Switch
                    id="save-creds"
                    checked={saveCredsOnSuccess}
                    onCheckedChange={setSaveCredsOnSuccess}
                  />
                  <Label htmlFor="save-creds" className="text-sm cursor-pointer">
                    {t('PhoneDetailPage.connTest.saveCreds')}
                  </Label>
                </div>
                <Button
                  onClick={() => connTestMutation.mutate({
                    username: connUsername,
                    password: connPassword,
                    save_credentials: saveCredsOnSuccess,
                    ...(connAddress.trim() ? { ip_address: connAddress.trim() } : {}),
                  })}
                  disabled={!mayWrite || connTestMutation.isPending || !(phone.ip_address || connAddress.trim())}
                >
                  {connTestMutation.isPending ? (
                    <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                  ) : (
                    <Link2 className="h-4 w-4 mr-2" />
                  )}
                  {connTestMutation.isPending ? t('PhoneDetailPage.connTest.testing') : t('PhoneDetailPage.connTest.testConnection')}
                </Button>
              </div>

              {/* Connection Test Result */}
              {connTestResult && (
                <div role="status" className="space-y-3 pt-2">
                  <Card className={cn(
                    'border',
                    connTestResult.authenticated
                      ? 'border-success/30 bg-success/5'
                      : connTestResult.api_accessible
                        ? 'border-info/30 bg-info/5'
                        : connTestResult.success
                          ? 'border-warning/30 bg-warning/5'
                          : 'border-destructive/30 bg-destructive/5'
                  )}>
                    <CardContent noOffset className="py-3">
                      <div className="flex items-center gap-3 mb-3">
                        {connTestResult.authenticated ? (
                          <CheckCircle className="h-5 w-5 text-success shrink-0" />
                        ) : connTestResult.api_accessible ? (
                          <CheckCircle className="h-5 w-5 text-info shrink-0" />
                        ) : connTestResult.success ? (
                          <Unlock className="h-5 w-5 text-warning shrink-0" />
                        ) : (
                          <XCircle className="h-5 w-5 text-destructive shrink-0" />
                        )}
                        <div>
                          <p className="text-sm font-medium">
                            {connTestResult.authenticated
                              ? t('PhoneDetailPage.connTest.result.authenticated')
                              : connTestResult.status === 'identified' && connTestResult.api_accessible
                                ? t('PhoneDetailPage.connTest.result.configReadable')
                                : connTestResult.status === 'identified'
                                  ? t('PhoneDetailPage.connTest.result.identified')
                                  : connTestResult.status === 'reachable'
                                    ? t('PhoneDetailPage.connTest.result.reachable')
                                    : connTestResult.status === 'locked_out'
                                      ? t('PhoneDetailPage.connTest.result.lockedOut')
                                      : connTestResult.status === 'unreachable'
                                        ? t('PhoneDetailPage.connTest.result.unreachable')
                                        : t('PhoneDetailPage.connTest.result.error', { error: connTestResult.error || t('PhoneDetailPage.values.unknown') })}
                          </p>
                          <p className="text-xs text-muted-foreground">
                            {t('PhoneDetailPage.connTest.result.statusIp', {
                              status: t(`PhoneDetailPage.connTest.status.${connTestResult.status}`, { defaultValue: humanizeValue(connTestResult.status || 'unknown') }),
                              ip: connTestResult.ip_address,
                            })}
                            {connTestResult.api_accessible && !connTestResult.authenticated && t('PhoneDetailPage.connTest.result.apiAccessibleSuffix')}
                          </p>
                          {connTestResult.auth_note && (
                            <p className="text-xs text-muted-foreground mt-0.5 italic">
                              {connTestResult.auth_note}
                            </p>
                          )}
                        </div>
                      </div>

                      {/* Device Info Grid */}
                      {(connTestResult.mac_address || connTestResult.model || connTestResult.firmware_version) && (
                        <>
                          <Separator className="my-2" />
                          <div className="grid grid-cols-2 gap-2 text-sm">
                            {connTestResult.vendor && (
                              <div>
                                <span className="text-muted-foreground">{t('PhoneDetailPage.connTest.result.vendor')}</span>{' '}
                                <span>{vendorLabel(connTestResult.vendor)}</span>
                              </div>
                            )}
                            {connTestResult.model && (
                              <div>
                                <span className="text-muted-foreground">{t('PhoneDetailPage.connTest.result.model')}</span>{' '}
                                <span className="font-mono">{connTestResult.model}</span>
                              </div>
                            )}
                            {connTestResult.mac_address && (
                              <div>
                                <span className="text-muted-foreground">{t('PhoneDetailPage.connTest.result.mac')}</span>{' '}
                                <span className="font-mono">{connTestResult.mac_address}</span>
                              </div>
                            )}
                            {connTestResult.firmware_version && (
                              <div>
                                <span className="text-muted-foreground">{t('PhoneDetailPage.connTest.result.firmware')}</span>{' '}
                                <span className="font-mono">{connTestResult.firmware_version}</span>
                              </div>
                            )}
                            {connTestResult.config_items != null && (
                              <div>
                                <span className="text-muted-foreground">{t('PhoneDetailPage.connTest.result.configItems')}</span>{' '}
                                <span>{connTestResult.config_items.toLocaleString(formatLocale())}</span>
                              </div>
                            )}
                            {connTestResult.lockout_status && (
                              <div>
                                <span className="text-muted-foreground">{t('PhoneDetailPage.connTest.result.lockout')}</span>{' '}
                                <Badge variant={connTestResult.lockout_status === 'ok' ? 'secondary' : 'destructive'} className="ml-1 text-xs">
                                  {connTestResult.lockout_status === 'ok' ? t('PhoneDetailPage.connTest.result.notLocked') : connTestResult.lockout_status}
                                </Badge>
                              </div>
                            )}
                          </div>
                        </>
                      )}

                      {/* Network Info */}
                      {connTestResult.network_info && Object.keys(connTestResult.network_info).length > 0 && (
                        <>
                          <Separator className="my-2" />
                          <div className="grid grid-cols-2 gap-2 text-sm">
                            {Object.entries(connTestResult.network_info).map(([key, value]) => (
                              <div key={key}>
                                <span className="text-muted-foreground">{keyLabel(key)}:</span>{' '}
                                <span className="font-mono">{value}</span>
                              </div>
                            ))}
                          </div>
                        </>
                      )}

                      {/* SIP Info */}
                      {(connTestResult.sip_account || connTestResult.sip_registered || (connTestResult.sip_accounts && connTestResult.sip_accounts.length > 0)) ? (
                        <>
                          <Separator className="my-2" />
                          <div className="space-y-1.5">
                            <div className="flex items-center gap-2 text-sm">
                              <PhoneIcon className="h-3.5 w-3.5 text-muted-foreground" />
                              <span className="text-muted-foreground">{t('PhoneDetailPage.connTest.result.sip')}</span>
                              {connTestResult.sip_registered ? (
                                <Badge className="bg-success/10 text-success text-xs">{t('PhoneDetailPage.connTest.result.registered')}</Badge>
                              ) : (
                                <Badge variant="secondary" className="text-xs">{t('PhoneDetailPage.connTest.result.notRegistered')}</Badge>
                              )}
                              {connTestResult.sip_account && (
                                <span className="font-mono text-sm">
                                  {connTestResult.sip_account}
                                  {connTestResult.sip_registrar ? ` @ ${connTestResult.sip_registrar}` : ''}
                                </span>
                              )}
                            </div>
                            {connTestResult.sip_accounts && connTestResult.sip_accounts.length > 0 && (
                              <div className="pl-5 space-y-1">
                                {connTestResult.sip_accounts.map((acct, i) => (
                                  <div key={i} className="text-xs text-muted-foreground">
                                    {t('PhoneDetailPage.connTest.result.account', { account: acct.account || i + 1 })}
                                    {acct.user_id && <span className="font-mono ml-1">{acct.user_id}</span>}
                                    {acct.server && <span className="ml-1">@ {acct.server}</span>}
                                    {acct.active === '1' && <Badge className="ml-1 bg-success/10 text-success text-[10px] py-0">{t('PhoneDetailPage.connTest.result.active')}</Badge>}
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        </>
                      ) : connTestResult.api_accessible && (
                        <>
                          <Separator className="my-2" />
                          <div className="flex items-center gap-2 text-sm">
                            <PhoneIcon className="h-3.5 w-3.5 text-muted-foreground" />
                            <span className="text-muted-foreground">{t('PhoneDetailPage.connTest.result.sip')}</span>
                            <Badge variant="outline" className="text-xs">{t('PhoneDetailPage.connTest.result.notConfigured')}</Badge>
                          </div>
                        </>
                      )}

                      {/* Raw data toggle */}
                      {connTestResult.raw_data && Object.keys(connTestResult.raw_data).length > 0 && (
                        <>
                          <Separator className="my-2" />
                          <details className="text-xs">
                            <summary className="cursor-pointer text-muted-foreground hover:text-foreground">
                              {t('PhoneDetailPage.connTest.result.rawPValues', { count: Object.keys(connTestResult.raw_data).length })}
                            </summary>
                            <pre className="mt-2 p-2 bg-muted/50 rounded text-xs font-mono overflow-x-auto max-h-40 overflow-y-auto">
                              {JSON.stringify(connTestResult.raw_data, null, 2)}
                            </pre>
                          </details>
                        </>
                      )}
                    </CardContent>
                  </Card>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Actions Tab */}
        <TabsContent value="actions" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Lifecycle */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base">{t('PhoneDetailPage.lifecycle.title')}</CardTitle>
                <CardDescription>{t('PhoneDetailPage.lifecycle.description')}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {phone.lifecycle_state === 'discovered' && (
                  <Button disabled={!mayWrite} className="w-full justify-start" onClick={() => {
                    setOnboardData({ name: phone.name || '', config_template_id: '', location: phone.location || '' });
                    setShowOnboardDialog(true);
                  }}>
                    <Upload className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.lifecycle.onboardDevice')}
                  </Button>
                )}
                {phone.lifecycle_state === 'managed' && (
                  <Button disabled={!mayWrite || maintenanceMutation.isPending} variant="outline" className="w-full justify-start"
                    onClick={() => maintenanceMutation.mutate(true)}>
                    {maintenanceMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Wrench className="h-4 w-4 mr-2" />} {t('PhoneDetailPage.lifecycle.enterMaintenance')}
                  </Button>
                )}
                {phone.lifecycle_state === 'maintenance' && (
                  <Button disabled={!mayWrite || maintenanceMutation.isPending} variant="outline" className="w-full justify-start"
                    onClick={() => maintenanceMutation.mutate(false)}>
                    {maintenanceMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <CheckCircle className="h-4 w-4 mr-2" />} {t('PhoneDetailPage.lifecycle.exitMaintenance')}
                  </Button>
                )}
                {phone.lifecycle_state !== 'decommissioned' && (
                  <Button disabled={!mayWrite || decommissionMutation.isPending} variant="destructive" className="w-full justify-start"
                    onClick={async () => {
                      const name = phone.name || phone.mac_address || phone.id;
                      const ok = await confirm({
                        title: t('PhonesListPage.confirm.decommission.title', { name }),
                        description: t('PhonesListPage.confirm.decommission.body'),
                        confirmLabel: t('PhonesListPage.confirm.decommission.action'),
                        destructive: true,
                      });
                      if (ok) decommissionMutation.mutate();
                    }}>
                    {decommissionMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <XCircle className="h-4 w-4 mr-2" />} {t('PhoneDetailPage.lifecycle.decommissionDevice')}
                  </Button>
                )}
              </CardContent>
            </Card>

            {/* Quick Actions */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base">{t('PhoneDetailPage.quickActions.title')}</CardTitle>
                <CardDescription>{t('PhoneDetailPage.quickActions.description')}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <Button variant="outline" className="w-full justify-start"
                  onClick={() => {
                    setActiveTab('network');
                    setConnTestResult(null);
                  }}>
                  <Link2 className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.quickActions.testConnection')}
                </Button>

                {/* Push SIP from PBX, only meaningful when the phone
                    is linked to an extension. The button is always
                    rendered (so the operator sees it exists) but
                    disabled when no link is present with a helpful
                    tooltip-friendly label. */}
                <Button
                  variant="outline"
                  className="w-full justify-start"
                  disabled={!mayWrite || !phone.extension_id || !phone.pbx_id}
                  title={
                    phone.extension_id
                      ? t('PhoneDetailPage.quickActions.pushSipTooltipLinked', { extension: phone.extension || '' })
                      : t('PhoneDetailPage.quickActions.pushSipTooltipUnlinked')
                  }
                  onClick={() => {
                    pushSipPreviews.clear();
                    setPushSipPassword('');
                    setShowPushSipDialog(true);
                  }}>
                  <Send className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.quickActions.pushSipConfig')}
                </Button>

                <Button disabled={!mayWrite || provisionMutation.isPending} variant="outline" className="w-full justify-start"
                  onClick={() => void provision()}>
                  {provisionMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Settings className="h-4 w-4 mr-2" />} {t('PhoneDetailPage.quickActions.reprovisionConfig')}
                </Button>

                {/* Power actions, destructive, guarded behind a
                    confirmation dialog. Reboot is fine to allow
                    without saved creds, but the actual REST call
                    will 400 with a helpful message in that case. */}
                <Button
                  variant="outline"
                  className="w-full justify-start"
                  disabled={!mayWrite}
                  onClick={() => setShowRebootDialog(true)}>
                  <Power className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.quickActions.rebootPhone')}
                </Button>
                <Button
                  variant="outline"
                  className="w-full justify-start"
                  disabled={!mayWrite}
                  onClick={() => {
                    migratePreviews.clear();
                    setMigrateTargetSite('');
                    setMigrateFollowLinks(false);
                    setShowMigrateDialog(true);
                  }}>
                  <MapPin className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.quickActions.moveToSite')}
                </Button>
                <Button
                  variant="outline"
                  className="w-full justify-start text-destructive hover:text-destructive"
                  disabled={!mayWrite}
                  onClick={() => setShowFactoryResetDialog(true)}>
                  <RotateCcw className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.quickActions.factoryReset')}
                </Button>

                <Button asChild variant="outline" className="w-full justify-start"
><Link to="/voip/discovery">
                  <Activity className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.quickActions.discoveryScans')}
                </Link></Button>
                <Button asChild variant="outline" className="w-full justify-start"
><Link to="/voip/templates">
                  <FileText className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.quickActions.configTemplates')}
                </Link></Button>
                <Button asChild variant="outline" className="w-full justify-start"
><Link to="/voip/firmware">
                  <Shield className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.actions.firmwareManagement')}
                </Link></Button>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>

      {/* ── Push SIP Config Dialog ─────────────────────────────────
           Pulls the bound extension's identity from FreePBX and pushes
           it to the phone as Account 1 P-values. The SIP password is
           NEVER stored in FreeSDN. Left empty, the server reads FreePBX's
           own secret for the extension for this push only (3ca79bad8);
           typed, it goes straight to the phone. Either way the answer's
           secret_source ("pbx" / "given") says which was used. */}
      <Dialog open={showPushSipDialog} onOpenChange={(o) => { if (!(pushSipDryRunMutation.isPending || pushSipMutation.isPending)) setShowPushSipDialog(o); }}>
        <DialogContent className="sm:max-w-[560px]">
          <DialogHeader>
            <DialogTitle>{t('PhoneDetailPage.pushSip.title')}</DialogTitle>
            <DialogDescription>
              {t('PhoneDetailPage.pushSip.descPrefix')}{' '}
              <span className="font-mono font-semibold">{phone.extension || '-'}</span>
              {phone.extension_display && (
                <> ({phone.extension_display})</>
              )}
              {' '}{t('PhoneDetailPage.pushSip.descFrom')}{' '}
              <span className="font-semibold">{phone.pbx_system_name || t('PhoneDetailPage.pushSip.linkedPbx')}</span>
              {' '}{t('PhoneDetailPage.pushSip.descSuffix')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); pushSipMutation.mutate(); }}>
          <div className="space-y-4 py-2">
            <div>
              <Label>{t('PhoneDetailPage.pushSip.passwordLabel')}</Label>
              <div className="relative">
                <Input aria-label={t('PhoneDetailPage.pushSip.passwordLabel')}
                  type="password"
                  autoComplete="new-password"
                  value={pushSipPassword}
                  onChange={(e) => setPushSipPassword(e.target.value)}
                  placeholder={t('PhoneDetailPage.pushSip.passwordPlaceholder')}
                  className="font-mono"
                />
              </div>
              <p className="text-xs text-muted-foreground mt-1">
                {t('PhoneDetailPage.pushSip.secretHint', { extension: phone.extension })}
              </p>
            </div>

            {pushSipPreview && (
              <div className="rounded border bg-muted/30 p-3 space-y-1">
                <div className="text-sm font-medium">{t('PhoneDetailPage.pushSip.plan')}</div>
                <pre className="text-xs font-mono whitespace-pre-wrap">
{JSON.stringify(pushSipPreview.plan, null, 2)}
                </pre>
                <div className="text-xs text-muted-foreground mt-2">
                  {pushSipPreview.message}
                </div>
                {(pushSipPreview.secret_source === 'pbx' || pushSipPreview.secret_source === 'given') && (
                  <div className="text-xs text-muted-foreground">
                    {pushSipPreview.secret_source === 'pbx'
                      ? t('PhoneDetailPage.pushSip.secretFromPbx')
                      : t('PhoneDetailPage.pushSip.secretGiven')}
                  </div>
                )}
              </div>
            )}
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => setShowPushSipDialog(false)}>
              {t('PhoneDetailPage.common.cancel')}
            </Button>
            <Button type="button"
              variant="outline"
              onClick={() => pushSipDryRunMutation.mutate(pushSipPassword)}
              disabled={pushSipDryRunMutation.isPending}>
              {pushSipDryRunMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              {t('PhoneDetailPage.common.previewPlan')}
            </Button>
            <Button
              type="submit"
              disabled={pushSipMutation.isPending}>
              {pushSipMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              <Send className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.pushSip.pushToPhone')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ── Migrate to Site dialog ──────────────────────────────────
           Moves the phone (and its shadow inventory row + firmware
           history) to a different site. Site-scoped FreePBX links
           are cleared by default, operator runs auto-link after
           migration to bind to the new site's PBX. */}
      <Dialog open={showMigrateDialog} onOpenChange={(o) => { if (!(migrateDryRunMutation.isPending || migrateMutation.isPending)) setShowMigrateDialog(o); }}>
        <DialogContent className="sm:max-w-[520px]">
          <DialogHeader>
            <DialogTitle>{t('PhoneDetailPage.migrate.title')}</DialogTitle>
            <DialogDescription>
              {t('PhoneDetailPage.migrate.description', { ip: phone.ip_address, model: phone.model || vendorLabel(phone.vendor) })}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div>
              <Label>{t('PhoneDetailPage.migrate.destinationSite')}</Label>
              <NativeSelect aria-label={t('PhoneDetailPage.migrate.destinationSite')}
                value={migrateTargetSite}
                onChange={(e) => setMigrateTargetSite(e.target.value)}
                className="w-full">
                <option value="">{t('PhoneDetailPage.migrate.pickSite')}</option>
                {candidateSites.map((s) => (
                  <option key={s.id} value={s.id}>{s.name}</option>
                ))}
              </NativeSelect>
              <FailedRead read={sitesQuery} className="mt-2" />
              {sitesQuery.data && candidateSites.length === 0 && (
                <p className="text-xs text-muted-foreground mt-1">
                  {t('PhoneDetailPage.migrate.noOtherSites')}
                </p>
              )}
            </div>

            <label className="flex items-start gap-2 cursor-pointer">
              <Checkbox
                checked={migrateFollowLinks}
                onCheckedChange={(v) => setMigrateFollowLinks(v === true)}
                className="mt-1"
              />
              <span className="text-sm">
                <span className="font-medium">{t('PhoneDetailPage.migrate.followLinks')}</span>
                <span className="block text-xs text-muted-foreground">
                  {t('PhoneDetailPage.migrate.followLinksHint')}
                </span>
              </span>
            </label>

            {migratePreview && (
              <div className="rounded border bg-muted/30 p-3 space-y-1 text-xs">
                <div className="font-medium text-sm">{t('PhoneDetailPage.migrate.planTitle')}</div>
                <div>{t('PhoneDetailPage.migrate.fromTo')} <span className="font-medium">{`${currentSiteName} → ${migratePreview.target_site_name}`}</span></div>
                <div>{t('PhoneDetailPage.migrate.shadowDeviceRow')} {migratePreview.shadow_device_updated ? t('PhoneDetailPage.migrate.willFollow') : t('PhoneDetailPage.migrate.notPresent')}</div>
                <div>{t('PhoneDetailPage.migrate.firmwareHistoryRows')} {migratePreview.firmware_records_updated}</div>
                <div>{t('PhoneDetailPage.migrate.pbxLink')} {migratePreview.pbx_rebound ? t('PhoneDetailPage.migrate.rebound') : (migratePreview.pbx_unlinked ? t('PhoneDetailPage.migrate.willBeCleared') : t('PhoneDetailPage.migrate.noneDash'))}</div>
                <div>{t('PhoneDetailPage.migrate.extensionLink')} {migratePreview.extension_rebound ? t('PhoneDetailPage.migrate.rebound') : (migratePreview.extension_unlinked ? t('PhoneDetailPage.migrate.willBeCleared') : t('PhoneDetailPage.migrate.noneDash'))}</div>
                <div>{t('PhoneDetailPage.migrate.configTemplate')} {migratePreview.template_unlinked ? t('PhoneDetailPage.migrate.willBeCleared') : t('PhoneDetailPage.migrate.noneDash')}</div>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setShowMigrateDialog(false)}>
              {t('PhoneDetailPage.common.cancel')}
            </Button>
            <Button
              variant="outline"
              onClick={() => migrateDryRunMutation.mutate(migrateTo)}
              disabled={!migrateTargetSite || migrateDryRunMutation.isPending}>
              {migrateDryRunMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              {t('PhoneDetailPage.common.previewPlan')}
            </Button>
            <Button
              onClick={() => migrateMutation.mutate()}
              disabled={!migrateTargetSite || migrateMutation.isPending}>
              {migrateMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              <MapPin className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.migrate.movePhone')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ── Reboot Confirmation ───────────────────────────────────── */}
      <Dialog open={showRebootDialog} onOpenChange={(o) => { if (!rebootMutation.isPending) setShowRebootDialog(o); }}>
        <DialogContent className="sm:max-w-[440px]">
          <DialogHeader>
            <DialogTitle>{t('PhoneDetailPage.reboot.title')}</DialogTitle>
            <DialogDescription>
              {t('PhoneDetailPage.reboot.description', { ip: phone.ip_address, model: phone.model || vendorLabel(phone.vendor) })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setShowRebootDialog(false)}>
              {t('PhoneDetailPage.common.cancel')}
            </Button>
            <Button
              onClick={() => rebootMutation.mutate()}
              disabled={rebootMutation.isPending}>
              {rebootMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              <Power className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.reboot.confirm')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ── Factory Reset Confirmation (destructive) ─────────────── */}
      <Dialog open={showFactoryResetDialog} onOpenChange={(o) => { if (!factoryResetMutation.isPending) setShowFactoryResetDialog(o); }}>
        <DialogContent className="sm:max-w-[460px]">
          <DialogHeader>
            <DialogTitle className="text-destructive">{t('PhoneDetailPage.factoryReset.title')}</DialogTitle>
            <DialogDescription>
              <strong className="text-destructive">{t('PhoneDetailPage.factoryReset.destructive')}</strong>{' '}
              {t('PhoneDetailPage.factoryReset.description', { ip: phone.ip_address })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setShowFactoryResetDialog(false)}>
              {t('PhoneDetailPage.common.cancel')}
            </Button>
            <Button
              variant="destructive"
              onClick={() => factoryResetMutation.mutate()}
              disabled={factoryResetMutation.isPending}>
              {factoryResetMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              <RotateCcw className="h-4 w-4 mr-2" /> {t('PhoneDetailPage.quickActions.factoryReset')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Onboard Dialog */}
      <Dialog open={showOnboardDialog} onOpenChange={(o) => { if (!onboardMutation.isPending) setShowOnboardDialog(o); }}>
        <DialogContent className="sm:max-w-[500px]">
          <DialogHeader>
            <DialogTitle>{t('PhoneDetailPage.onboard.title')}</DialogTitle>
            <DialogDescription>
              {t('PhoneDetailPage.onboard.description', { name: phone.name || phone.mac_address })}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); onboardMutation.mutate({
              // A blank template id is not a "no template": the backend refuses it.
              name: onboardData.name || undefined,
              config_template_id: onboardData.config_template_id || undefined,
              location: onboardData.location || undefined,
            }); }}>
          <div className="grid gap-4 py-4">
            <div className="grid gap-2">
              <Label>{t('PhoneDetailPage.onboard.deviceName')}</Label>
              <Input aria-label={t('PhoneDetailPage.onboard.deviceName')} value={onboardData.name}
                onChange={(e) => setOnboardData({ ...onboardData, name: e.target.value })} />
            </div>
            <div className="grid gap-2">
              <Label>{t('PhoneDetailPage.fields.configTemplate')}</Label>
              <Select value={onboardData.config_template_id}
                onValueChange={(v) => setOnboardData({ ...onboardData, config_template_id: v })}>
                <SelectTrigger aria-label={t('PhoneDetailPage.fields.configTemplate')}><SelectValue placeholder={t('PhoneDetailPage.onboard.selectTemplate')} /></SelectTrigger>
                <SelectContent>
                  {templates.map((tpl: any) => (
                    <SelectItem key={tpl.id} value={tpl.id}>{tpl.name}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-2">
              <Label>{t('PhoneDetailPage.fields.location')}</Label>
              <Input aria-label={t('PhoneDetailPage.fields.location')} value={onboardData.location}
                onChange={(e) => setOnboardData({ ...onboardData, location: e.target.value })} />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setShowOnboardDialog(false)}>{t('PhoneDetailPage.common.cancel')}</Button>
            <Button disabled={onboardMutation.isPending} type="submit">
              {onboardMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Upload className="h-4 w-4 mr-2" />} {t('PhoneDetailPage.onboard.title')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
