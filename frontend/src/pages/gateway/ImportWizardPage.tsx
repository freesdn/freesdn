// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Gateway Import Wizard
 *
 * 6-step brownfield import flow:
 *   1. Start / Discover  (automatic · creates session, discovers devices)
 *   2. Assign Roles       (user picks brain vs limb for each device)
 *   3. Scan               (automatic · pulls VLANs, interfaces, DHCP, DNS)
 *   4. Reconcile          (user reviews conflicts and decides per-resource)
 *   5. Apply              (automatic · creates canonical VLANs, distributes)
 *   6. Verify             (automatic · re-scans and confirms)
 *
 * Two user-input gates: step 2 and step 4.
 * One POST /start kicks off step 1→2; POST /step at step 2 runs 2+3;
 * POST /step at step 4 runs 4+5+6.
 */

import { useState, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { useSiteStore } from '@/stores/siteStore';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { useQuery, useMutation } from '@tanstack/react-query';
import {
  Router,
  Search,
  UserCheck,
  Scan,
  Scale,
  Rocket,
  CheckCircle2,
  ArrowLeft,
  ArrowRight,
  XCircle,
  Loader2,
  AlertTriangle,
  Info,
  Brain,
  Cpu,
} from 'lucide-react';
import { useMayWrite, useWritableSites, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  CardDescription,
} from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Badge } from '@/components/ui/badge';
import { Label } from '@/components/ui/label';
import { Skeleton } from '@/components/ui/skeleton';
import { ErrorState, FailedRead } from '@/components/ui/empty-state';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { cn } from '@/lib/utils';
import { PageHeader } from '@/components/layout';
import { typeLabel, vendorLabel } from '@/components/ui/type-badge';
import {
  gatewayOrchApi,
  sitePickerQuery,
  type ImportSessionResponse,
  type Site,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { getApiErrorMessage } from '@/lib/api/errors';

// =============================================================================
// Constants
// =============================================================================

const WIZARD_STEPS = [
  { num: 1, labelKey: 'discover', icon: Search, descriptionKey: 'discover' },
  { num: 2, labelKey: 'assignRoles', icon: UserCheck, descriptionKey: 'assignRoles' },
  { num: 3, labelKey: 'scan', icon: Scan, descriptionKey: 'scan' },
  { num: 4, labelKey: 'reconcile', icon: Scale, descriptionKey: 'reconcile' },
  { num: 5, labelKey: 'apply', icon: Rocket, descriptionKey: 'apply' },
  { num: 6, labelKey: 'verify', icon: CheckCircle2, descriptionKey: 'verify' },
] as const;

type RoleAssignment = Record<string, 'brain' | 'limb'>;
/** The API also takes adopt_brain (the same as import), keep_both (skipped without a word) and adopt_limb (always
 *  answered "Not applied"); only the two that do what they say are offered. */
type ReconcileDecision = Record<string, 'import' | 'ignore'>;

interface DiscoveredDevice {
  name: string;
  vendor: string;
  host: string;
  is_online: boolean;
  /** Null until the gateway has answered a version read. */
  detected_version: string | null;
}

/** A row of `conflicts` (import_service.py): a device the scan could not read, a VLAN with DHCP on two sides, or a
 *  VLAN tag the brain has twice (`duplicate_tag`, E528). */
interface ScanConflict {
  type: string;
  device_id?: string;
  error?: string;
  vlan_tag?: number;
  limb?: string;
  message?: string;
}

/** The roles as the session keeps them: `{assignments: [{gateway_id, role}]}`, empty before the roles step. */
function savedRoles(session: ImportSessionResponse): RoleAssignment {
  const rows = session.role_assignments.assignments;
  const roles: RoleAssignment = {};
  for (const row of Array.isArray(rows) ? (rows as Array<{ gateway_id?: string; role?: string }>) : []) {
    if (row.gateway_id && (row.role === 'brain' || row.role === 'limb')) roles[row.gateway_id] = row.role;
  }
  return roles;
}

// =============================================================================
// Page
// =============================================================================

/** One wizard per import: the roles and choices made for one never reach the next ("Retry" stays on this route). */
export default function ImportWizardPage() {
  const { sessionId } = useParams<{ sessionId?: string }>();
  return <ImportWizard key={sessionId ?? 'new'} sessionId={sessionId} />;
}

function ImportWizard({ sessionId }: { sessionId?: string }) {
  const { t } = useTranslation('gateway');
  // The server's own rule for every step of the wizard (modules/gateway/api/import_api.py).
  const mayWrite = useMayWrite('gateway.import');
  // Step 4 takes this one as well as soon as one VLAN is imported: it is written to the site's other gateways.
  const mayDistribute = useMayWrite('gateway.distribute');
  const { toast } = useToast();
  const navigate = useNavigate();

  // Selected site for starting a new import
  // Starts on the site picked in the header (All Sites leaves it to the user).
  const [selectedSiteId, setSelectedSiteId] = useState(() => useSiteStore.getState().selectedSiteId ?? '');
  // Role assignments (step 2 user input)
  const [roles, setRoles] = useState<RoleAssignment>({});
  // Reconcile decisions (step 4 user input)
  const [decisions, setDecisions] = useState<ReconcileDecision>({});
  // Processing state for auto-steps
  const [isProcessing, setIsProcessing] = useState(false);
  // Cancel confirm dialog
  const [showCancelDialog, setShowCancelDialog] = useState(false);

  // ── Sites ────────────────────────────────────────────────────────────
  // The shared site-list query: one key, one fetch, one page size (the bare ['sites'] key was
  // fetched at 20 here and at 100 on the VPN page, so the first page to load decided for all).
  const sitesQuery = useQuery(sitePickerQuery);
  const sites = useWritableSites<Site>(sitesQuery.data?.items ?? []);

  // ── Session ──────────────────────────────────────────────────────────
  const {
    data: sessionRes,
    isLoading: sessionLoading,
    error: sessionLoadError,
    refetch: refetchSession,
  } = useQuery({
    queryKey: ['gateway', 'import', sessionId],
    queryFn: () => gatewayOrchApi.getImportSession(sessionId!),
    enabled: !!sessionId,
    refetchInterval: (query) => {
      // Poll during auto-processing steps
      const s = query.state.data?.data;
      if (!s) return false;
      if (s.status === 'in_progress') return s.current_step === 3 || s.current_step === 5 ? 2000 : false;
      // Cancelled while it was applied: the VLAN on its way is finished, then the report says what was done.
      return s.status === 'cancelled' && s.current_step === 5 && !s.verification_report?.status ? 2000 : false;
    },
  });
  const session: ImportSessionResponse | null = sessionRes?.data ?? null;

  // Derive current step
  const currentStep = session?.current_step ?? 1;
  const isComplete = session?.status === 'completed';
  const isFailed = session?.status === 'failed';
  const isCancelled = session?.status === 'cancelled';
  // Cancelled during or after the apply step, what it had done until then stays. The decisions are stored as it starts.
  const cancelledApply = isCancelled && (currentStep >= 5 || Object.keys(session?.reconciliation_decisions ?? {}).length > 0);

  // Pre-populate roles from session when we navigate to an existing session at step 2
  useEffect(() => {
    if (session && currentStep >= 2 && Object.keys(roles).length === 0) {
      const discovered = session.discovered_devices as Record<string, DiscoveredDevice>;
      const saved = savedRoles(session);
      if (Object.keys(discovered).length > 0 && Object.keys(saved).length === 0) {
        // Default first device to brain, rest to limb
        const ids = Object.keys(discovered);
        const defaults: RoleAssignment = {};
        ids.forEach((id, idx) => {
          defaults[id] = idx === 0 ? 'brain' : 'limb';
        });
        setRoles(defaults);
      } else if (Object.keys(saved).length > 0) {
        // Session already has roles - show as-is
        setRoles(saved);
      }
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps -- roles excluded to avoid re-initialization fighting with user input
  }, [session, currentStep]);

  // Pre-populate reconcile decisions at step 4
  useEffect(() => {
    if (session && currentStep >= 4 && Object.keys(decisions).length === 0) {
      const existing = session.reconciliation_decisions as Record<string, string> | undefined;
      if (existing && Object.keys(existing).length > 0) {
        const d: ReconcileDecision = {};
        for (const [k, v] of Object.entries(existing)) {
          d[k] = v as ReconcileDecision[string];
        }
        setDecisions(d);
      } else {
        // Auto-default everything to "import"
        const scan = (session.scan_results ?? {}) as Record<string, unknown>;
        const brainVlans = (scan.brain_vlans ?? []) as Array<{ tag: number }>;
        const d: ReconcileDecision = {};
        brainVlans.forEach((v) => { d[`vlan:${v.tag}`] = 'import'; });
        setDecisions(d);
      }
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps -- decisions excluded to avoid re-initialization fighting with user input
  }, [session, currentStep]);

  // ── Start Import ─────────────────────────────────────────────────────
  const startMutation = useMutation({
    mutationFn: (data: { site_id: string; organization_id: string }) =>
      gatewayOrchApi.startImport(data),
    onSuccess: (res) => {
      const newSession = res.data;
      navigate(`/firewall/orchestration/import/${newSession.id}`, { replace: true });
    },
  });

  // ── Advance Step ─────────────────────────────────────────────────────
  const advanceMutation = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: Record<string, unknown> }) =>
      gatewayOrchApi.advanceImport(id, { payload }),
    onSuccess: () => {
      refetchSession();
      setIsProcessing(false);
    },
    onError: (err) => {
      setIsProcessing(false);
      // The step did not advance: say why instead of leaving the wizard where it was without a word.
      toast({ title: t('common:Toast.errorTitle'), description: getApiErrorMessage(err), variant: 'destructive' });
      // Somebody else may have cancelled it, or taken this step already.
      void refetchSession();
    },
  });

  // ── Cancel ───────────────────────────────────────────────────────────
  const cancelMutation = useMutation({
    mutationFn: (id: string) => gatewayOrchApi.cancelImport(id),
    onSuccess: () => {
      setShowCancelDialog(false);
      // While it is applied, some VLANs are already imported: stay and show which.
      if (currentStep === 5 || (currentStep === 4 && advanceMutation.isPending)) void refetchSession();
      else navigate('/firewall/orchestration');
    },
    onError: (err) => {
      toast({ title: t('common:Toast.errorTitle'), description: getApiErrorMessage(err), variant: 'destructive' });
      void refetchSession();
    },
  });

  // ── Handlers ─────────────────────────────────────────────────────────
  const handleStart = () => {
    if (!selectedSiteId) return;
    // organization_id is injected server-side from the auth context
    startMutation.mutate({ site_id: selectedSiteId, organization_id: '' });
  };

  const handleSubmitRoles = () => {
    if (!session) return;
    setIsProcessing(true);
    advanceMutation.mutate({
      id: session.id,
      payload: { roles },
    });
  };

  const handleSubmitReconciliation = () => {
    if (!session) return;
    setIsProcessing(true);
    advanceMutation.mutate({
      id: session.id,
      payload: { decisions },
    });
  };

  // =============================================================================
  // Render: Step Indicator
  // =============================================================================

  function renderStepIndicator() {
    return (
      <div className="flex items-start justify-between mb-8">
        {WIZARD_STEPS.map((step, idx) => {
          const isActive = currentStep === step.num;
          const isDone = currentStep > step.num || isComplete;
          const StepIcon = step.icon;

          return (
            <div key={step.num} className="flex items-start flex-1 last:flex-initial">
              {/* Step circle */}
              <div className="flex flex-col items-center">
                <div
                  className={cn(
                    'w-10 h-10 rounded-full flex items-center justify-center border-2 transition-colors',
                    isDone
                      ? 'bg-success/10 border-success text-success'
                      : isActive
                        ? 'bg-primary/10 border-primary text-primary'
                        : 'border-muted-foreground/30 text-muted-foreground/50',
                  )}
                >
                  {isDone ? (
                    <CheckCircle2 className="h-5 w-5" />
                  ) : (
                    <StepIcon className="h-4 w-4" />
                  )}
                </div>
                <span
                  className={cn(
                    'text-xs mt-1.5 font-medium text-center',
                    isActive ? 'text-primary' : isDone ? 'text-success' : 'text-muted-foreground',
                  )}
                >
                  {t(`ImportWizardPage.steps.${step.labelKey}.label`)}
                </span>
              </div>
              {/* Connector line */}
              {idx < WIZARD_STEPS.length - 1 && (
                <div
                  className={cn(
                    'flex-1 h-0.5 mx-2 mt-5',
                    currentStep > step.num ? 'bg-success' : 'bg-muted-foreground/20',
                  )}
                />
              )}
            </div>
          );
        })}
      </div>
    );
  }

  // =============================================================================
  // Render: No Session (Site Selection)
  // =============================================================================

  function renderSiteSelection() {
    return (
      <Card className="max-w-lg mx-auto">
        <CardHeader className="text-center">
          <CardTitle>{t('ImportWizardPage.siteSelection.title')}</CardTitle>
          <CardDescription>
            {t('ImportWizardPage.siteSelection.description')}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="space-y-2">
            <Label>{t('ImportWizardPage.siteSelection.selectSite')}</Label>
            <Select value={selectedSiteId} onValueChange={setSelectedSiteId}>
              <SelectTrigger aria-label={t('ImportWizardPage.siteSelection.selectSite')}>
                <SelectValue placeholder={t('ImportWizardPage.siteSelection.sitePlaceholder')} />
              </SelectTrigger>
              <SelectContent>
                {sites.map((s) => (
                  <SelectItem key={s.id} value={s.id}>{s.name}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <FailedRead read={sitesQuery} />
          </div>

          <Button
            className="w-full"
            disabled={!mayWrite || !selectedSiteId || startMutation.isPending}
            onClick={handleStart}
          >
            {startMutation.isPending ? (
              <>
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                {t('ImportWizardPage.siteSelection.discovering')}
              </>
            ) : (
              <>
                <Search className="h-4 w-4 mr-2" />
                {t('ImportWizardPage.siteSelection.startImport')}
              </>
            )}
          </Button>

          {startMutation.isError && (
            <p className="text-sm text-destructive text-center">
              {getApiErrorMessage(startMutation.error, t('ImportWizardPage.siteSelection.startError'))}
            </p>
          )}
        </CardContent>
      </Card>
    );
  }

  // =============================================================================
  // Render: Step 2 · Assign Roles
  // =============================================================================

  function renderAssignRoles() {
    if (!session) return null;
    const discovered = session.discovered_devices as Record<string, DiscoveredDevice>;
    const deviceIds = Object.keys(discovered);

    if (deviceIds.length === 0) {
      return (
        <Card>
          <CardContent noOffset className="py-12 text-center">
            <AlertTriangle className="h-10 w-10 mx-auto text-warning mb-3" />
            <p className="text-lg font-medium">{t('ImportWizardPage.assignRoles.noDevicesTitle')}</p>
            <p className="text-sm text-muted-foreground mt-1">
              {t('ImportWizardPage.assignRoles.noDevicesDescription')}
            </p>
            <Button className="mt-4" variant="outline" asChild>
              <Link to="/firewall/orchestration">{t('ImportWizardPage.actions.backToGateway')}</Link>
            </Button>
          </CardContent>
        </Card>
      );
    }

    const brainCount = Object.values(roles).filter((r) => r === 'brain').length;

    return (
      <div className="space-y-4">
        <Card>
          <CardHeader>
            <CardTitle>{t('ImportWizardPage.assignRoles.title')}</CardTitle>
            <CardDescription>
              {t('ImportWizardPage.assignRoles.descriptionBefore')}{' '}
              <strong>{t('ImportWizardPage.assignRoles.brain')}</strong>
              {t('ImportWizardPage.assignRoles.descriptionMiddle')}{' '}
              <strong>{t('ImportWizardPage.assignRoles.limbs')}</strong>
              {t('ImportWizardPage.assignRoles.descriptionAfter')}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {deviceIds.map((gwId) => {
              const dev = discovered[gwId];
              const role = roles[gwId] ?? 'limb';

              return (
                <div
                  key={gwId}
                  className={cn(
                    'flex flex-wrap items-center justify-between gap-3 p-4 rounded-lg border transition-colors',
                    role === 'brain'
                      ? 'border-purple-500/40 bg-purple-500/5'
                      : 'border-border',
                  )}
                >
                  <div className="flex min-w-0 items-center gap-4">
                    <div className={cn(
                      'w-10 h-10 shrink-0 rounded-full flex items-center justify-center',
                      role === 'brain' ? 'bg-purple-500/20' : 'bg-muted',
                    )}>
                      {role === 'brain' ? (
                        <Brain className="h-5 w-5 text-purple-500" />
                      ) : (
                        <Cpu className="h-5 w-5 text-muted-foreground" />
                      )}
                    </div>
                    <div className="min-w-0">
                      <p className="font-medium break-words">{dev.name}</p>
                      <p className="text-xs text-muted-foreground break-words">
                        {[vendorLabel(dev.vendor), dev.host, dev.detected_version].filter(Boolean).join(' · ')}
                      </p>
                      <div className="flex items-center gap-2 mt-1">
                        <Badge variant="outline" className={cn(
                          dev.is_online ? 'bg-success/10 text-success' : 'bg-destructive/10 text-destructive',
                        )}>
                          {dev.is_online ? t('ImportWizardPage.assignRoles.online') : t('ImportWizardPage.assignRoles.offline')}
                        </Badge>
                      </div>
                    </div>
                  </div>

                  <Select
                    value={role}
                    onValueChange={(v) => setRoles({ ...roles, [gwId]: v as 'brain' | 'limb' })}
                  >
                    <SelectTrigger aria-label={t('common:filterLabels.role')} className="w-32">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="brain">{t('ImportWizardPage.assignRoles.roleBrain')}</SelectItem>
                      <SelectItem value="limb">{t('ImportWizardPage.assignRoles.roleLimb')}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              );
            })}
          </CardContent>
        </Card>

        {brainCount !== 1 && (
          <div role="alert" className="flex items-center gap-2 text-sm text-warning">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            {brainCount === 0 ? t('ImportWizardPage.assignRoles.brainRequired') : t('ImportWizardPage.assignRoles.oneBrain')}
          </div>
        )}

        <div className="flex flex-wrap justify-end gap-3">
          <Button disabled={!mayWrite} variant="outline" onClick={() => setShowCancelDialog(true)}>
            {t('ImportWizardPage.actions.cancel')}
          </Button>
          <Button
            onClick={handleSubmitRoles}
            disabled={!mayWrite || brainCount !== 1 || isProcessing || advanceMutation.isPending}
          >
            {isProcessing || advanceMutation.isPending ? (
              <>
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                {t('ImportWizardPage.assignRoles.scanning')}
              </>
            ) : (
              <>
                <ArrowRight className="h-4 w-4 mr-2" />
                {t('ImportWizardPage.assignRoles.scanDevices')}
              </>
            )}
          </Button>
        </div>
      </div>
    );
  }

  // =============================================================================
  // Render: Step 3 · Scanning (auto)
  // =============================================================================

  function renderScanning() {
    return (
      <Card className="max-w-md mx-auto">
        <CardContent noOffset className="py-12 text-center">
          <Loader2 className="h-12 w-12 mx-auto animate-spin text-primary mb-4" />
          <p className="text-lg font-medium">{t('ImportWizardPage.scanning.title')}</p>
          <p className="text-sm text-muted-foreground mt-1">
            {t('ImportWizardPage.scanning.description')}
          </p>
        </CardContent>
      </Card>
    );
  }

  // =============================================================================
  // Render: Step 4 · Reconcile
  // =============================================================================

  function renderReconcile() {
    if (!session) return null;

    const scan = (session.scan_results ?? {}) as Record<string, unknown>;
    const conflicts = (session.conflicts ?? []) as unknown as ScanConflict[];
    const discovered = session.discovered_devices as Record<string, DiscoveredDevice>;
    const deviceName = (id?: string) => (id && discovered[id]?.name) || t('ImportWizardPage.reconcile.unknownDevice');
    const brainId = Object.entries(savedRoles(session)).find(([, role]) => role === 'brain')?.[0];
    // The scan reads the brain's interfaces, VLANs and DHCP leases one by one; only a failed VLAN read (or a scan that
    // failed as a whole) leaves its VLANs unknown.
    const brainVlansUnread = conflicts.some((c) => c.type === 'scan_error' && c.device_id === brainId
      && !/^(Interfaces|DHCP leases)\b/.test(c.error ?? ''));
    /** What a conflict row says: its heading and the detail under it. */
    const describe = (c: ScanConflict): [string, string] => {
      if (c.type === 'scan_error') return [t('ImportWizardPage.reconcile.scanError', { device: deviceName(c.device_id) }), c.error ?? ''];
      if (c.type === 'double_dhcp') {
        return [
          t('ImportWizardPage.reconcile.doubleDhcp', { tag: c.vlan_tag }),
          t('ImportWizardPage.reconcile.doubleDhcpDetail', { device: deviceName(c.limb) }),
        ];
      }
      if (c.type === 'dhcp_not_checked') {
        return [t('ImportWizardPage.reconcile.dhcpNotChecked', { tag: c.vlan_tag, device: deviceName(c.limb) }), c.message ?? ''];
      }
      if (c.type === 'duplicate_tag') {
        // The server's sentence starts with this heading, then names the one it takes and the one it leaves.
        return [
          t('ImportWizardPage.reconcile.duplicateTag', { tag: c.vlan_tag }),
          (c.message ?? '').replace(/^VLAN \d+ is on the brain more than once: /, ''),
        ];
      }
      return [typeLabel(c.type), c.message ?? c.error ?? ''];
    };

    // Extract discovered VLANs from scan_results
    const brainVlans = (scan.brain_vlans ?? []) as Array<{
      tag: number;
      description: string;
      subnet: string;
      gateway_ip: string;
    }>;
    const needsDistribute = brainVlans.some((vlan) => (decisions[`vlan:${vlan.tag}`] ?? 'import') === 'import');

    return (
      <div className="space-y-4">
        {/* Conflicts */}
        {conflicts.length > 0 && (
          <Card className="border-warning/30">
            <CardHeader>
              <CardTitle className="text-warning flex items-center gap-2">
                <AlertTriangle className="h-5 w-5" />
                {t('ImportWizardPage.reconcile.conflictsTitle', { count: conflicts.length })}
              </CardTitle>
              <CardDescription>
                {t('ImportWizardPage.reconcile.conflictsDescription')}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {conflicts.map((c, idx) => {
                  const [heading, detail] = describe(c);
                  return (
                    <div
                      key={idx}
                      className="flex items-start gap-3 p-3 rounded-lg bg-warning/5 border border-warning/20"
                    >
                      <AlertTriangle className="h-4 w-4 text-warning mt-0.5 flex-shrink-0" />
                      <div>
                        <p className="text-sm font-medium">{heading}</p>
                        {detail && <p className="text-xs text-muted-foreground">{detail}</p>}
                      </div>
                    </div>
                  );
                })}
              </div>
            </CardContent>
          </Card>
        )}

        {/* Discovered VLANs */}
        <Card>
          <CardHeader>
            <CardTitle>{t('ImportWizardPage.reconcile.discoveredVlansTitle')}</CardTitle>
            <CardDescription>
              {t('ImportWizardPage.reconcile.discoveredVlansDescription')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-3">
              {needsDistribute && !mayDistribute && (
                <p role="alert" className="rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm">
                  {t('ImportWizardPage.reconcile.needsDistribute')}
                </p>
              )}
              {brainVlans.length === 0 && (
                <p className="text-sm text-muted-foreground text-center py-4">
                  {brainVlansUnread
                    ? t('ImportWizardPage.reconcile.brainUnread', { device: deviceName(brainId) })
                    : t('ImportWizardPage.reconcile.noVlans')}
                </p>
              )}
              {brainVlans.map((vlan) => {
                const key = `vlan:${vlan.tag}`;
                const decision = decisions[key] ?? 'import';
                const hasConflict = conflicts.some((c) => c.vlan_tag === vlan.tag);

                return (
                  <div
                    key={vlan.tag}
                    className={cn(
                      'flex flex-wrap items-center justify-between gap-3 p-3 rounded-lg border',
                      hasConflict ? 'border-warning/30 bg-warning/5' : 'border-border',
                    )}
                  >
                    <div className="flex min-w-0 flex-wrap items-center gap-3">
                      <div className="w-12 h-8 shrink-0 rounded bg-muted flex items-center justify-center font-mono text-sm font-bold">
                        {vlan.tag}
                      </div>
                      <div>
                        <p className="text-sm font-medium">{vlan.description || t('ImportWizardPage.reconcile.vlanLabel', { tag: vlan.tag })}</p>
                        <p className="text-xs text-muted-foreground font-mono">
                          {[vlan.subnet, vlan.gateway_ip].filter(Boolean).join(' → ') || t('ImportWizardPage.reconcile.noAddress')}
                        </p>
                      </div>
                      {hasConflict && (
                        <Badge variant="outline" className="bg-warning/10 text-warning text-xs">
                          {t('ImportWizardPage.reconcile.conflictBadge')}
                        </Badge>
                      )}
                    </div>

                    <Select
                      value={decision}
                      onValueChange={(v) => setDecisions({ ...decisions, [key]: v as ReconcileDecision[string] })}
                    >
                      <SelectTrigger aria-label={t('common:decision')} className="w-40">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="import">{t('ImportWizardPage.reconcile.decisionImport')}</SelectItem>
                        <SelectItem value="ignore">{t('ImportWizardPage.reconcile.decisionIgnore')}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                );
              })}
            </div>
          </CardContent>
        </Card>

        <div className="flex flex-wrap justify-end gap-3">
          <Button disabled={!mayWrite} variant="outline" onClick={() => setShowCancelDialog(true)}>
            {t('ImportWizardPage.actions.cancel')}
          </Button>
          <Button
            onClick={handleSubmitReconciliation}
            disabled={!mayWrite || (needsDistribute && !mayDistribute) || isProcessing || advanceMutation.isPending}
          >
            {isProcessing || advanceMutation.isPending ? (
              <>
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                {t('ImportWizardPage.reconcile.applying')}
              </>
            ) : (
              <>
                <Rocket className="h-4 w-4 mr-2" />
                {t('ImportWizardPage.reconcile.applyVerify')}
              </>
            )}
          </Button>
        </div>
      </div>
    );
  }

  // =============================================================================
  // Render: Step 5 · Applying (auto)
  // =============================================================================

  function renderApplying() {
    return (
      <Card className="max-w-md mx-auto">
        <CardContent noOffset className="py-12 text-center">
          <Loader2 className="h-12 w-12 mx-auto animate-spin text-primary mb-4" />
          <p className="text-lg font-medium">{t('ImportWizardPage.applying.title')}</p>
          <p className="text-sm text-muted-foreground mt-1">
            {t('ImportWizardPage.applying.description')}
          </p>
        </CardContent>
      </Card>
    );
  }

  // =============================================================================
  // Render: Step 6 · Complete / Verification Report
  // =============================================================================

  function renderComplete() {
    if (!session) return null;

    const report = session.verification_report as {
      status?: string;
      timestamp?: string;
      imported?: number[];
      mismatches?: Array<{ vlan_tag: number | null; type?: string; issue: string }>;
    };
    const mismatches = report?.mismatches ?? [];
    // An error ended the import after some of its VLANs: that is no finished import with differences.
    const stopped = mismatches.some((m) => m.type === 'stopped');
    // A session that imported nothing says `nothing_to_verify` since E447, and "verified" on an older server: there was
    // nothing to find missing. A report from before the `imported` list says so by its distributions.
    const imported = Array.isArray(report?.imported) ? report.imported : null;
    const nothingImported = report?.status === 'nothing_to_verify'
      || (imported ? imported.length === 0 : (session.distribution_ids ?? []).length === 0);
    const verified = report?.status === 'verified' && !nothingImported && !isCancelled;

    return (
      <div className="space-y-4 max-w-2xl mx-auto">
        <Card className={cn(
          'border-2',
          verified ? 'border-success/30' : 'border-warning/30',
        )}>
          <CardContent noOffset className="py-8 text-center">
            {isCancelled ? (
              <>
                <XCircle className="h-14 w-14 mx-auto text-warning mb-4" />
                <p className="text-xl font-bold">{t('ImportWizardPage.failed.cancelledTitle')}</p>
                <p className="text-sm text-muted-foreground mt-1">
                  {!report?.status
                    ? t('ImportWizardPage.failed.cancelledApplying')
                    : nothingImported
                      ? t('ImportWizardPage.failed.cancelledRolesSaved')
                      : `${t('ImportWizardPage.failed.cancelledPartly')} ${t('ImportWizardPage.reconcile.vlanLabel', { tag: (imported ?? []).join(', ') })}`}
                </p>
              </>
            ) : verified ? (
              <>
                <CheckCircle2 className="h-14 w-14 mx-auto text-success mb-4" />
                <p className="text-xl font-bold text-success">{t('ImportWizardPage.complete.verifiedTitle')}</p>
                <p className="text-sm text-muted-foreground mt-1">
                  {t('ImportWizardPage.complete.verifiedDescription')}
                  {imported && ` ${t('ImportWizardPage.reconcile.vlanLabel', { tag: imported.join(', ') })}`}
                </p>
              </>
            ) : nothingImported ? (
              <>
                <Info className="h-14 w-14 mx-auto text-warning mb-4" />
                <p className="text-xl font-bold">{t('ImportWizardPage.complete.nothingTitle')}</p>
                <p className="text-sm text-muted-foreground mt-1">
                  {mismatches.length > 0
                    ? t('ImportWizardPage.complete.nothingWithReasons')
                    : t('ImportWizardPage.complete.nothingDescription')}
                </p>
              </>
            ) : (
              <>
                <AlertTriangle className="h-14 w-14 mx-auto text-warning mb-4" />
                <p className="text-xl font-bold text-warning">
                  {stopped ? t('ImportWizardPage.complete.stoppedTitle') : t('ImportWizardPage.complete.mismatchTitle')}
                </p>
                <p className="text-sm text-muted-foreground mt-1">
                  {stopped
                    ? `${t('ImportWizardPage.complete.stoppedDescription')} ${t('ImportWizardPage.reconcile.vlanLabel', { tag: (imported ?? []).join(', ') })}`
                    : t('ImportWizardPage.complete.mismatchDescription')}
                </p>
              </>
            )}
          </CardContent>
        </Card>

        {mismatches.length > 0 && (
          <Card>
            <CardHeader>
              <CardTitle className="text-warning">{t('ImportWizardPage.complete.mismatchesTitle', { count: mismatches.length })}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {mismatches.map((m, idx) => (
                <div
                  key={idx}
                  className="flex items-start gap-3 p-3 rounded-lg bg-warning/5 border border-warning/20"
                >
                  <AlertTriangle className="h-4 w-4 text-warning mt-0.5 flex-shrink-0" />
                  <div>
                    <p className="text-sm font-medium">
                      {/* The read-back of the whole brain failed, or the import stopped: those rows are about no single VLAN. */}
                      {m.type === 'stopped'
                        ? t('ImportWizardPage.complete.stoppedRow')
                        : m.vlan_tag == null ? t('ImportWizardPage.complete.brainNotReadBack') : t('ImportWizardPage.reconcile.vlanLabel', { tag: m.vlan_tag })}
                    </p>
                    <p className="text-xs text-muted-foreground">{m.issue}</p>
                  </div>
                </div>
              ))}
            </CardContent>
          </Card>
        )}

        {(session.distribution_ids ?? []).length > 0 && (
          <Card>
            <CardHeader>
              <CardTitle>{t('ImportWizardPage.complete.distributionRecordsTitle')}</CardTitle>
            </CardHeader>
            <CardContent>
              <p className="text-sm text-muted-foreground">
                {t('ImportWizardPage.complete.distributionsRan', { count: (session.distribution_ids ?? []).length })}{' '}
                {t('ImportWizardPage.complete.distributionViewDetails')}{' '}
                <Link to="/firewall/orchestration/distribution" className="text-primary underline">
                  {t('ImportWizardPage.complete.distributionTab')}
                </Link>
                .
              </p>
            </CardContent>
          </Card>
        )}

        <div className="flex flex-wrap justify-center gap-3 pt-4">
          <Button variant="outline" asChild>
            <Link to="/firewall/orchestration">
              <ArrowLeft className="h-4 w-4 mr-2" />
              {t('ImportWizardPage.actions.backToGateway')}
            </Link>
          </Button>
          <Button variant="outline" asChild>
            <Link to="/firewall/orchestration/vlans">
              {t('ImportWizardPage.complete.viewCanonicalVlans')}
            </Link>
          </Button>
        </div>
      </div>
    );
  }

  // =============================================================================
  // Render: Failed / Cancelled
  // =============================================================================

  function renderFailed() {
    // The roles step writes the site's role map at once; cancelling does not take it back.
    const rolesSaved = !!session && Object.keys(savedRoles(session)).length > 0;
    return (
      <Card className="max-w-md mx-auto border-destructive/30">
        <CardContent noOffset className="py-12 text-center">
          <XCircle className="h-14 w-14 mx-auto text-destructive mb-4" />
          <p className="text-xl font-bold text-destructive">
            {isCancelled ? t('ImportWizardPage.failed.cancelledTitle') : t('ImportWizardPage.failed.failedTitle')}
          </p>
          <p className="text-sm text-muted-foreground mt-2">
            {isCancelled
              ? rolesSaved ? t('ImportWizardPage.failed.cancelledRolesSaved') : t('ImportWizardPage.failed.cancelledDescription')
              : t('ImportWizardPage.failed.failedDescription')}
          </p>
          <div className="flex flex-wrap justify-center gap-3 mt-6">
            <Button variant="outline" asChild>
              <Link to="/firewall/orchestration">
                <ArrowLeft className="h-4 w-4 mr-2" />
                {t('ImportWizardPage.actions.backToGateway')}
              </Link>
            </Button>
            <Button asChild>
              <Link to="/firewall/orchestration/import">
                {t('ImportWizardPage.failed.retry')}
              </Link>
            </Button>
          </div>
        </CardContent>
      </Card>
    );
  }

  // =============================================================================
  // Render: Step Content
  // =============================================================================

  function renderStepContent() {
    if (sessionLoading) {
      return (
        <div className="space-y-4">
          <Skeleton className="h-32 rounded-xl" />
          <Skeleton className="h-48 rounded-xl" />
        </div>
      );
    }

    if (!session) {
      return (
        <Card className="max-w-md mx-auto">
          <CardContent noOffset className="py-6 text-center">
            <ErrorState error={sessionLoadError} onRetry={() => void refetchSession()} />
            <Button variant="outline" asChild>
              <Link to="/firewall/orchestration">
                <ArrowLeft className="h-4 w-4 mr-2" />
                {t('ImportWizardPage.actions.backToGateway')}
              </Link>
            </Button>
          </CardContent>
        </Card>
      );
    }

    if (isFailed || (isCancelled && !cancelledApply)) return renderFailed();
    if (cancelledApply || isComplete || currentStep === 6) return renderComplete();

    switch (currentStep) {
      case 1:
      case 2:
        return renderAssignRoles();
      case 3:
        return renderScanning();
      case 4:
        return renderReconcile();
      case 5:
        return renderApplying();
      default:
        return renderAssignRoles();
    }
  }

  // =============================================================================
  // Layout
  // =============================================================================

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Router}
        title={t('ImportWizardPage.header.title')}
        subtitle={session
          ? t('ImportWizardPage.header.subtitleSession', { id: session.id.slice(0, 8), step: currentStep })
          : t('ImportWizardPage.header.subtitleDefault')}
        actions={
          session && !isComplete && !isFailed && !isCancelled ? (
            <Button
              disabled={!mayWrite}
              variant="outline"
              size="sm"
              className="text-destructive"
              onClick={() => setShowCancelDialog(true)}
            >
              <XCircle className="h-4 w-4 mr-2" />
              {t('ImportWizardPage.actions.cancelImport')}
            </Button>
          ) : undefined
        }
      />

      <ViewOnlyNote show={!mayWrite} />

      {/* Show step indicator when we have a session */}
      {session && !isFailed && !isCancelled && renderStepIndicator()}

      {/* Content */}
      {!sessionId ? renderSiteSelection() : renderStepContent()}

      {/* Cancel Dialog */}
      <Dialog open={showCancelDialog && !isComplete && !isFailed && !isCancelled} onOpenChange={(o) => { if (!cancelMutation.isPending) setShowCancelDialog(o); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('ImportWizardPage.cancelDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('ImportWizardPage.cancelDialog.description')}
              {session && Object.keys(savedRoles(session)).length > 0 && ` ${t('ImportWizardPage.cancelDialog.rolesSaved')}`}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowCancelDialog(false)}>
              {t('ImportWizardPage.cancelDialog.continue')}
            </Button>
            <Button
              variant="destructive"
              onClick={() => session && cancelMutation.mutate(session.id)}
              disabled={cancelMutation.isPending}
            >
              {cancelMutation.isPending ? t('ImportWizardPage.cancelDialog.cancelling') : t('ImportWizardPage.actions.cancelImport')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
