// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayNatTab · NAT rules, port forwards, and 1:1 (binat) NAT.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Owns the
 * natColumns and portFwdColumns definitions (only used here) and receives all
 * data, loading flags, and add/edit/delete callbacks via props.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { hostPort } from '@/lib/hostUrl';
import { useTranslation } from 'react-i18next';
import { Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { isAutomaticGatewayRow, isReadOnlyGatewayRow } from './gatewayRuleId';
import { useGatewayTableEmpty } from './useGatewayNotSupported';
import { flagOn } from '@/lib/vendorFlag';
import { vendorWord } from './vendorWords';
import { DESCRIPTION_COLUMN } from './gatewayColumns';
import { YesNoIcon } from './YesNoIcon';
import { natRuleName, portForwardName } from './gatewayRowNames';
import { rowWriteId } from './gatewayRowForms';

export interface GatewayNatTabProps {
  natRules: any[];
  natLoading: boolean;
  portForwards: any[];
  portFwdLoading: boolean;
  oneToOneNatData: any;
  oneToOneNatLoading: boolean;
  /** Left out for a vendor without source NAT writes (pfSense). */
  onAddSourceNat?: () => void;
  /** Set only for a vendor whose source NAT rules FreeSDN can change (OPNsense). */
  onEditNatRule?: (item: any) => void;
  onAddPortForward: () => void;
  onEditPortForward: (item: any) => void;
  onDeleteNatRule?: (item: any, vid: string) => void;
  onDeletePortForward: (item: any, vid: string) => void;
}

export function GatewayNatTab({
  natRules,
  natLoading,
  portForwards,
  portFwdLoading,
  oneToOneNatData,
  oneToOneNatLoading,
  onAddSourceNat,
  onEditNatRule,
  onAddPortForward,
  onEditPortForward,
  onDeleteNatRule,
  onDeletePortForward,
}: GatewayNatTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const tableEmpty = useGatewayTableEmpty();

  const natColumns: DataTableColumn<any>[] = [
    { id: 'type', header: t('GatewayNatTab.columns.type'), accessorFn: (r: any) => r.type || r.chain || 'nat' },
    { id: 'protocol', header: t('GatewayNatTab.columns.protocol'), accessorFn: (r: any) => vendorWord(t, 'match', r.protocol || 'any') },
    { id: 'source', header: t('GatewayNatTab.columns.source'), accessorFn: (r: any) => vendorWord(t, 'match', r.source || r.src_address || 'any') },
    { id: 'destination', header: t('GatewayNatTab.columns.destination'), accessorFn: (r: any) => vendorWord(t, 'match', r.destination || r.dst_address || 'any') },
    { id: 'target', header: t('GatewayNatTab.columns.target'), accessorFn: (r: any) => r.target || r.to_addresses || r.to_ports || '-' },
    { id: 'description', className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('GatewayNatTab.columns.description'), accessorFn: (r: any) => r.description || r.comment || '-' },
    { id: 'actions', header: '', cell: (r: any) => {
      const vid = isReadOnlyGatewayRow(r) ? null : rowWriteId(r);
      return vid ? (
        <div className="flex justify-end">
          {onEditNatRule && <Button disabled={!mayWrite} aria-label={t('common:editNamed', { name: natRuleName(t, r) })} title={t('common:edit')} variant="ghost" size="sm" onClick={() => onEditNatRule(r)}><Pencil className="h-3.5 w-3.5" /></Button>}
          {onDeleteNatRule && <Button disabled={!mayWrite} aria-label={t('common:deleteNamed', { name: natRuleName(t, r) })} title={t('common:delete')} variant="ghost" size="sm" onClick={() => onDeleteNatRule(r, vid)}><Trash2 className="h-3.5 w-3.5 text-destructive" /></Button>}
        </div>
      ) : null;
    }},
  ];

  const portFwdColumns: DataTableColumn<any>[] = [
    { id: 'interface', header: t('GatewayNatTab.columns.interface'), accessorFn: (r: any) => r.interface || '-' },
    { id: 'protocol', header: t('GatewayNatTab.columns.protocol'), accessorFn: (r: any) => vendorWord(t, 'match', r.protocol || 'any') },
    { id: 'src', header: t('GatewayNatTab.columns.source'), accessorFn: (r: any) => vendorWord(t, 'match', r.source || r.src_address || 'any') },
    { id: 'dst_port', header: t('GatewayNatTab.columns.destPort'), accessorFn: (r: any) => r.dst_port || r.destination_port || '-' },
    // pfSense sends the target port as `local_port`.
    { id: 'target', header: t('GatewayNatTab.columns.target'), accessorFn: (r: any) => {
      const ip = r.target_ip || r.target;
      const port = r.target_port || r.local_port;
      return ip ? hostPort(ip, port || null) : '-';
    } },
    { id: 'description', className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('GatewayNatTab.columns.description'), accessorFn: (r: any) => r.description || '-' },
    { id: 'enabled', header: t('GatewayNatTab.columns.enabled'), cell: (r: any) => {
      const enabled = flagOn(r.enabled, true) && !flagOn(r.disabled);
      return <YesNoIcon yes={enabled} />;
    }},
    { id: 'actions', header: '', cell: (r: any) => {
      // OPNsense's anti-lockout port forwards (lockout_0..): it makes them itself and its API cannot change them.
      if (isReadOnlyGatewayRow(r)) {
        return (
          <Badge variant="secondary" className="text-xs whitespace-nowrap" title={t('GatewayNatTab.automaticHint')}>
            {isAutomaticGatewayRow(r) ? t('GatewayNatTab.automatic') : t('GatewayNatTab.readOnly')}
          </Badge>
        );
      }
      const vid = r.uuid || r.id;
      return (
        <div className="flex items-center gap-1">
          <Button disabled={!mayWrite} aria-label={t('common:editNamed', { name: portForwardName(t, r) })} title={t('common:edit')} variant="ghost" size="sm" onClick={() => onEditPortForward(r)}><Pencil className="h-3.5 w-3.5" /></Button>
          {vid && <Button disabled={!mayWrite} aria-label={t('common:deleteNamed', { name: portForwardName(t, r) })} title={t('common:delete')} variant="ghost" size="sm" onClick={() => onDeletePortForward(r, vid)}><Trash2 className="h-3.5 w-3.5 text-destructive" /></Button>}
        </div>
      );
    }},
  ];

  return (
    <>
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle>{t('GatewayNatTab.natRules.title')}</CardTitle>
              <CardDescription>{t('GatewayNatTab.natRules.description')}</CardDescription>
            </div>
            {onAddSourceNat && (
              <Button disabled={!mayWrite} size="sm" variant="outline" onClick={onAddSourceNat}>
                <Plus className="h-4 w-4 mr-1" /> {t('GatewayNatTab.actions.sourceNat')}
              </Button>
            )}
          </div>
        </CardHeader>
        <DataTable data={natRules} emptyState={tableEmpty('nat-rules')} columns={natColumns} isLoading={natLoading} searchable embedded />
      </Card>
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle>{t('GatewayNatTab.portForwards.title')}</CardTitle>
              <CardDescription>{t('GatewayNatTab.portForwards.description')}</CardDescription>
            </div>
            <Button disabled={!mayWrite} size="sm" onClick={onAddPortForward}>
              <Plus className="h-4 w-4 mr-1" /> {t('GatewayNatTab.actions.addForward')}
            </Button>
          </div>
        </CardHeader>
        <DataTable data={portForwards} emptyState={tableEmpty('port-forwards')} columns={portFwdColumns} isLoading={portFwdLoading} searchable embedded />
      </Card>

      {/* ─── 1:1 NAT (Binat) Rules ──────────────────────────── */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayNatTab.binat.title')}</CardTitle>
          <CardDescription>{t('GatewayNatTab.binat.description')}</CardDescription>
        </CardHeader>
        {oneToOneNatLoading ? (
          <CardContent><div className="flex items-center gap-2 text-muted-foreground"><RefreshCw className="h-4 w-4 animate-spin" /> {t('GatewayNatTab.binat.loading')}</div></CardContent>
        ) : (() => {
          const rules = oneToOneNatData?.data?.onetoone_nat_rules || [];
          return (
            <DataTable
              data={rules} emptyState={tableEmpty('onetoone-nat')}
              isLoading={oneToOneNatLoading}
              columns={[
                { header: t('GatewayNatTab.columns.enabled'), accessorKey: 'enabled', cell: (r: any) => <Badge variant={flagOn(r.enabled) ? 'default' : 'secondary'}>{flagOn(r.enabled) ? t('GatewayNatTab.values.yes') : t('GatewayNatTab.values.no')}</Badge> },
                { header: t('GatewayNatTab.columns.interface'), accessorKey: 'interface' },
                { header: t('GatewayNatTab.columns.type'), accessorKey: 'type' },
                { header: t('GatewayNatTab.columns.externalIp'), accessorKey: 'external' },
                { header: t('GatewayNatTab.columns.internalIp'), accessorKey: 'internal' },
                { header: t('GatewayNatTab.columns.destination'), accessorKey: 'destination' },
                { header: t('GatewayNatTab.columns.description'), accessorKey: 'description' },
              ] as DataTableColumn<any>[]}
              searchable
              embedded
            />
          );
        })()}
      </Card>
    </>
  );
}
