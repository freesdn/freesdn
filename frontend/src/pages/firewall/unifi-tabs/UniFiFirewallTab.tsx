// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN, UniFi Firewall tab
 *
 * Stages firewall create / delete against gateway-unifi-firewall across
 * the modern zone-based policy model (policies, zones, NAT, groups) and
 * the classic rule model (rules). The zone matrix is read-only, it shows
 * the allow/deny grid between zones for context (no create feature).
 *
 * Like every UniFi domain tab, writes never touch the controller
 * directly, they land as pending rows the operator applies via the
 * Pending Changes drawer (POST /gateway-unifi-firewall/{cid}/changes/...).
 */
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Loader2, Plus, RefreshCw, Shield, Trash2 } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api/client';
import { getApiErrorMessage } from '@/lib/api/client';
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
import { useRememberedState } from '@/hooks/useRememberedState';

import { pollUntilFinal } from '@/lib/api/liveRead';
import { ruleVerdict } from '@/lib/ruleAction';
import { statusText } from '@/lib/statusText';
import { useRowButtonName } from '../rowButtonName';
import { BuiltInBadge } from './BuiltInBadge';
import { isBuiltIn } from './builtIn';
const enc = encodeURIComponent;

// Writable resource kinds map to a URL segment + a singular feature
// noun (``create_<noun>`` / ``delete_<noun>``). ``zone-matrix`` is
// read-only and handled separately, it has no create feature.
type FirewallKind = 'policies' | 'zones' | 'nat' | 'groups' | 'rules';
type FirewallView = FirewallKind | 'zone-matrix';

const FEATURE_NOUN: Record<FirewallKind, string> = {
  policies: 'policy',
  zones: 'zone',
  nat: 'nat',
  groups: 'group',
  rules: 'rule',
};

interface UniFiFirewallEntry {
  _id: string;
  name?: string;
  description?: string;
  enabled?: boolean;
  action?: string;
  ruleset?: string;
  protocol?: string;
  // zone-specific
  zone_key?: string;
  // group-specific
  group_type?: string;
  group_members?: string[];
}

interface UniFiFirewallResponse {
  controller_id: string;
  site: string;
  items: UniFiFirewallEntry[];
  fetched_at: string;
}

// The zone matrix as the controller sends it (lab Network 11.1.61): a row per source zone, and in `data` an entry per
// destination zone, which has the ID of that zone only.
interface UniFiZoneMatrixCell {
  _id?: string;
  action?: string;
  policy_count?: number;
}
interface UniFiZoneMatrixRow {
  _id?: string;
  name?: string;
  zone_key?: string;
  data?: UniFiZoneMatrixCell[];
}
interface UniFiZoneMatrixResponse {
  controller_id: string;
  site: string;
  items: UniFiZoneMatrixRow[];
  fetched_at: string;
}

async function fetchFirewall(
  controllerId: string,
  site: string,
  kind: FirewallKind,
) {
  return api.get<UniFiFirewallResponse>(
    `/gateway-unifi-firewall/${enc(controllerId)}/sites/${enc(site)}/${enc(kind)}`,
  );
}

async function fetchZoneMatrix(controllerId: string, site: string) {
  return api.get<UniFiZoneMatrixResponse>(
    `/gateway-unifi-firewall/${enc(controllerId)}/sites/${enc(site)}/zone-matrix`,
  );
}

async function stageFirewallChange(
  controllerId: string,
  feature: string,
  operation: 'create' | 'update' | 'delete',
  payload: Record<string, unknown>,
  targetId?: string,
) {
  return api.post(
    `/gateway-unifi-firewall/${enc(controllerId)}/changes/${enc(feature)}`,
    targetId ? { payload, target_id: targetId } : { payload },
    { params: { operation } },
  );
}

/**
 * What this name-only form can create. The controller refuses a policy (action, IP version, source, destination,
 * schedule), a NAT rule (type, IP version, protocol, filters) and a legacy rule made from a name alone, and staging
 * now refuses them too (422, lab Network 11.1.61); those are made on the UniFi console. A group needs its type.
 */
const CREATABLE: ReadonlySet<FirewallKind> = new Set<FirewallKind>(['zones', 'groups']);
const GROUP_TYPES = ['address-group', 'ipv6-address-group', 'port-group'] as const;
type GroupType = (typeof GROUP_TYPES)[number];

type FirewallOp =
  | { kind: 'create'; resource: FirewallKind; name: string; groupType?: GroupType }
  | { kind: 'delete'; resource: FirewallKind; targetId: string; label: string };

interface UniFiFirewallTabProps {
  controllerId: string;
  site: string;
  isActive: boolean;
}

export function UniFiFirewallTab({
  controllerId,
  site,
  isActive,
}: UniFiFirewallTabProps) {
  const { t } = useTranslation('firewall');
  const named = useRowButtonName();
  // The server's own rule for a change here (adapter_unifi_firewall.py).
  const mayWrite = useMayWrite('network:write');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [view, setView] = useRememberedState<FirewallView>('unifiFirewallView', 'policies');
  const [name, setName] = useState('');
  const [groupType, setGroupType] = useState<GroupType>('address-group');
  const [confirm, setConfirm] = useState<FirewallOp | null>(null);

  const isMatrix = view === 'zone-matrix';
  const resource = (isMatrix ? 'policies' : view) as FirewallKind;

  const LIST_KEY = ['unifi', 'firewall', controllerId, site, view] as const;

  const listQuery = useQuery({
    queryKey: LIST_KEY,
    queryFn: () => fetchFirewall(controllerId, site, resource),
    enabled: isActive && !!controllerId && !isMatrix,
    refetchInterval: pollUntilFinal(60_000),
  });

  const matrixQuery = useQuery({
    queryKey: ['unifi', 'firewall', controllerId, site, 'zone-matrix'] as const,
    queryFn: () => fetchZoneMatrix(controllerId, site),
    enabled: isActive && !!controllerId && isMatrix,
    refetchInterval: pollUntilFinal(60_000),
  });

  const activeQuery = isMatrix ? matrixQuery : listQuery;

  const stageMut = useMutation({
    mutationFn: async (op: FirewallOp) => {
      const noun = FEATURE_NOUN[op.resource];
      if (op.kind === 'create') {
        const feature = `unifi.firewall.create_${noun}`;
        return stageFirewallChange(controllerId, feature, 'create', {
          site,
          name: op.name.trim(),
          ...(op.resource === 'groups' ? { group_type: op.groupType } : {}),
        });
      }
      const feature = `unifi.firewall.delete_${noun}`;
      return stageFirewallChange(
        controllerId,
        feature,
        'delete',
        { site },
        op.targetId,
      );
    },
    onSuccess: (_data, vars) => {
      toast({
        title:
          vars.kind === 'create'
            ? t('UniFiFirewallTab.toast.created.title')
            : t('UniFiFirewallTab.toast.deleted.title'),
        description: vars.kind === 'create' ? vars.name : vars.label,
      });
      setConfirm(null);
      if (vars.kind === 'create') setName('');
      queryClient.invalidateQueries({ queryKey: LIST_KEY });
    },
    onError: (err: unknown) => {
      toast({
        title: t('UniFiFirewallTab.toast.stageFailed.title'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const entries = listQuery.data?.data?.items ?? [];
  const matrixRows = matrixQuery.data?.data?.items ?? [];
  const zoneName = (row: UniFiZoneMatrixRow | undefined) => row?.name || row?.zone_key || row?._id;
  const count = isMatrix ? matrixRows.length : entries.length;
  const canStage = name.trim().length > 0;

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between">
        <div>
          <CardTitle className="flex items-center gap-2">
            <Shield className="h-4 w-4" /> {t('UniFiFirewallTab.title')}
            {activeQuery.data && <Badge variant="default">{count}</Badge>}
          </CardTitle>
          <p className="text-sm text-muted-foreground mt-1">
            {t('UniFiFirewallTab.siteLabel')}{' '}
            <code className="font-mono">{site}</code> ·{' '}
            {t('UniFiFirewallTab.description')}
          </p>
        </div>
        <Button aria-label={t('common:refresh')}
          variant="outline"
          size="sm"
          onClick={() => activeQuery.refetch()}
          busy={activeQuery.isFetching}
        >
          {activeQuery.isFetching ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <RefreshCw className="h-4 w-4" />
          )}
        </Button>
      </CardHeader>

      <CardContent className="space-y-4">
        {/* Resource / view selector */}
        <div className="flex items-center gap-2">
          <Label className="text-xs">{t('UniFiFirewallTab.fields.view')}</Label>
          <Select
            value={view}
            onValueChange={(v) => setView(v as FirewallView)}
          >
            <SelectTrigger aria-label={t('UniFiFirewallTab.fields.view')} className="w-auto min-w-[192px] max-w-[280px] text-sm">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="policies">
                {t('UniFiFirewallTab.views.policies')}
              </SelectItem>
              <SelectItem value="zones">
                {t('UniFiFirewallTab.views.zones')}
              </SelectItem>
              <SelectItem value="zone-matrix">
                {t('UniFiFirewallTab.views.zoneMatrix')}
              </SelectItem>
              <SelectItem value="nat">
                {t('UniFiFirewallTab.views.nat')}
              </SelectItem>
              <SelectItem value="groups">
                {t('UniFiFirewallTab.views.groups')}
              </SelectItem>
              <SelectItem value="rules">
                {t('UniFiFirewallTab.views.rules')}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>

        {/* Stage create form (writable resources only; the zone matrix
            is read-only). Payload is minimal (name); operators refine
            in the drawer payload preview or via a follow-up update. */}
        {!isMatrix && !CREATABLE.has(resource) && (
          <p role="note" className="text-xs text-muted-foreground">
            {t('UniFiFirewallTab.form.createOnConsole', {
              resource: t(`UniFiFirewallTab.viewsSingular.${resource}`),
            })}
          </p>
        )}
        {!isMatrix && CREATABLE.has(resource) && (
          <div className="border border-border rounded-lg p-3 space-y-3">
            <Label className="text-sm font-medium">
              {t('UniFiFirewallTab.form.create', {
                resource: t(`UniFiFirewallTab.viewsSingular.${resource}`),
              })}
            </Label>
            <div className="flex items-end gap-2">
              <div className="flex-1 space-y-1">
                <Label htmlFor="fw-name" className="text-xs">
                  {t('UniFiFirewallTab.fields.name')}
                </Label>
                <Input
                  id="fw-name"
                  placeholder={t('UniFiFirewallTab.fields.namePlaceholder')}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="text-sm"
                />
              </div>
              {resource === 'groups' && (
                <div className="space-y-1">
                  <Label className="text-xs">{t('UniFiFirewallTab.fields.groupType')}</Label>
                  <Select value={groupType} onValueChange={(v) => setGroupType(v as GroupType)}>
                    <SelectTrigger aria-label={t('UniFiFirewallTab.fields.groupType')} className="w-auto min-w-[192px] max-w-[280px] text-sm">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {GROUP_TYPES.map((g) => (
                        <SelectItem key={g} value={g}>{t(`UniFiFirewallTab.groupTypes.${g}`)}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
              <Button
                size="sm"
                onClick={() =>
                  setConfirm({ kind: 'create', resource, name, groupType: resource === 'groups' ? groupType : undefined })
                }
                disabled={!mayWrite || !canStage}
              >
                <Plus className="h-4 w-4 mr-1" />{' '}
                {t('UniFiFirewallTab.actions.stageCreate')}
              </Button>
            </div>
          </div>
        )}

        {activeQuery.isError && (
          <div role="alert" className="rounded-md bg-destructive/10 border border-destructive p-3 text-sm text-destructive">
            {t('UniFiFirewallTab.loadError')}{' '}
            {getApiErrorMessage(activeQuery.error, t('UniFiFirewallTab.unknownError'))}
          </div>
        )}

        {activeQuery.isLoading ? (
          <div className="flex items-center justify-center py-8 text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin mr-2" />{' '}
            {t('UniFiFirewallTab.loading')}
          </div>
        ) : !activeQuery.data ? null : isMatrix ? (
          matrixRows.length === 0 ? (
            <div className="text-center py-8 text-sm text-muted-foreground">
              {t('UniFiFirewallTab.matrixEmpty')}
            </div>
          ) : (
            <ul className="space-y-2">
              {matrixRows.map((row, i) => (
                <li
                  key={row._id || i}
                  className="border border-border rounded-lg p-3"
                >
                  <div className="text-sm font-medium">
                    {zoneName(row) || t('UniFiFirewallTab.unnamed')}
                  </div>
                  <div className="mt-1 flex flex-wrap gap-1">
                    {(row.data ?? []).map((cell, j) => {
                      const verdict = ruleVerdict(cell.action);
                      return (
                        <Badge
                          key={cell._id || j}
                          variant={verdict === 'allow' ? 'success' : verdict === 'deny' ? 'destructive' : 'outline'}
                        >
                          {zoneName(matrixRows.find((r) => r._id === cell._id)) || cell._id || '?'}
                          {': '}
                          {verdict === 'other' ? statusText(t, cell.action) : t(`UniFiFirewallTab.matrix.${verdict}`)}
                          {cell.policy_count ? ` · ${t('UniFiFirewallTab.matrix.policyCount', { count: cell.policy_count })}` : ''}
                        </Badge>
                      );
                    })}
                  </div>
                </li>
              ))}
            </ul>
          )
        ) : entries.length === 0 ? (
          <div className="text-center py-8 text-sm text-muted-foreground">
            {t(CREATABLE.has(resource) ? 'UniFiFirewallTab.empty' : 'UniFiFirewallTab.emptyNoCreate')}
          </div>
        ) : (
          <ul className="space-y-2">
            {entries.map((e) => {
              const label = e.name || e.description || e._id;
              return (
                <li
                  key={e._id}
                  className="flex items-center justify-between border border-border rounded-lg p-3"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="text-sm font-medium">{label}</div>
                    <div className="text-xs text-muted-foreground font-mono">
                      {e._id}
                      {e.action ? ` · ${e.action}` : ''}
                      {e.ruleset ? ` · ${e.ruleset}` : ''}
                      {e.protocol ? ` · ${e.protocol}` : ''}
                      {e.group_type ? ` · ${e.group_type}` : ''}
                      {e.enabled === false
                        ? ` · ${t('UniFiFirewallTab.status.disabled')}`
                        : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    {isBuiltIn(e) ? <BuiltInBadge /> : (
                    <Button {...named(t('common:delete'), label)}
                      size="sm"
                      variant="ghost"
                      onClick={() =>
                        setConfirm({
                          kind: 'delete',
                          resource,
                          targetId: e._id,
                          label,
                        })
                      }
                      disabled={!mayWrite || stageMut.isPending}
                      className="text-destructive hover:bg-destructive/10"
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </CardContent>

      <AlertDialog
        open={!!confirm}
        onOpenChange={(open) => !open && setConfirm(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {confirm?.kind === 'delete'
                ? t('UniFiFirewallTab.dialog.deleteTitle')
                : t('UniFiFirewallTab.dialog.createTitle')}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {confirm?.kind === 'delete'
                ? t('UniFiStage.delete', { name: confirm.label })
                : t('UniFiStage.create', { name: confirm?.name })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>
              {t('UniFiFirewallTab.actions.cancel')}
            </AlertDialogCancel>
            <AlertDialogAction
              onClick={() => confirm && stageMut.mutate(confirm)}
              disabled={stageMut.isPending}
            >
              {t('UniFiFirewallTab.actions.stage')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
