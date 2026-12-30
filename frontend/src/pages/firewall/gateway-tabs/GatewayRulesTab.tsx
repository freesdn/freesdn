// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayRulesTab · firewall rules table with push, edit and delete actions.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Owns the
 * ruleColumns definition (only used here) and receives the rules data, vendor
 * label, and add/delete callbacks via props.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { ChevronDown, ChevronRight, Pencil, Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { gatewayRuleVendorId, isAutomaticGatewayRow, isReadOnlyGatewayRow } from './gatewayRuleId';
import { useGatewayTableEmpty } from './useGatewayNotSupported';
import { ruleActionVariant } from '@/lib/ruleAction';
import { flagOn } from '@/lib/vendorFlag';
import { DESCRIPTION_COLUMN } from './gatewayColumns';
import { YesNoIcon } from './YesNoIcon';
import { endpointText, ruleName } from './gatewayRowNames';
import { vendorWord } from './vendorWords';
import { filledColumns } from '@/lib/filledColumns';

export interface GatewayRulesTabProps {
  rules: any[];
  /** How many rules the gateway holds, by its own count; more than `rules` when the read stopped at its limit. */
  total?: number;
  rulesLoading: boolean;
  /** Gateway vendor id (e.g. 'pfsense'); picks the id a rule is deleted by. */
  vendor?: string;
  vendorLabel: string;
  onAddRule: () => void;
  /** Opens the rule dialog on this rule; a rule without a write id (automatic, no tracker) has no edit. */
  onEditRule?: (rule: any, vid: string) => void;
  onDeleteRule: (rule: any, vid: string) => void;
}

export function GatewayRulesTab({
  rules,
  total,
  rulesLoading,
  vendor,
  vendorLabel,
  onAddRule,
  onEditRule,
  onDeleteRule,
}: GatewayRulesTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const tableEmpty = useGatewayTableEmpty();
  // OPNsense lists its rules in the order it checks them (automatic rules
  // first, then each group by sequence): keep that order and show the numbers.
  const ordered = vendor === 'opnsense';
  // OPNsense 26.x adds the rules it makes itself to every rule list (26 of 30 on the lab box). They go in their own
  // group, closed by default, as OPNsense shows them; the backend refuses a write to one (19c76e563).
  const automatic = ordered ? rules.filter(isAutomaticGatewayRow) : [];
  const own = ordered ? rules.filter((r) => !isAutomaticGatewayRow(r)) : rules;
  const [showAutomatic, setShowAutomatic] = useState(false);
  const ruleColumns: DataTableColumn<any>[] = [
    ...(ordered
      ? [{
          id: 'sequence',
          header: t('GatewayRulesTab.columns.order'),
          accessorFn: (r: any) => r.sequence ?? (r.raw?.is_automatic === true ? t('GatewayRulesTab.automatic') : '-'),
        }]
      : []),
    // pfSense REST API v2 names the action ``type`` and the description ``descr``.
    { id: 'action', phoneLead: true, header: t('GatewayRulesTab.columns.action'), accessorFn: (r: any) => r.action ?? r.type, cell: (r: any) => {
      const action = r.action ?? r.type;
      return (
        <Badge variant={ruleActionVariant(action)} className="text-xs uppercase">
          {action || '-'}
        </Badge>
      );
    }},
    { id: 'direction', header: t('GatewayRulesTab.columns.direction'), accessorFn: (r: any) => r.direction || 'in' },
    { id: 'protocol', header: t('GatewayRulesTab.columns.protocol'), accessorFn: (r: any) => vendorWord(t, 'match', r.protocol || 'any') },
    { id: 'source', header: t('GatewayRulesTab.columns.source'), cell: (r: any) => <span className="text-xs font-mono">{endpointText(t, r.source_net || r.source, r.source_port)}{r.source_invert ? t('GatewayRulesTab.notSuffix') : ''}</span> },
    { id: 'destination', header: t('GatewayRulesTab.columns.destination'), cell: (r: any) => <span className="text-xs font-mono">{endpointText(t, r.destination_net || r.destination, r.destination_port)}{r.destination_invert ? t('GatewayRulesTab.notSuffix') : ''}</span> },
    { id: 'interface', header: t('GatewayRulesTab.columns.interface'), accessorFn: (r: any) => {
      const iface = r.interface_name || r.interface;
      return (Array.isArray(iface) ? iface.join(', ') : iface) || '-';
    }},
    { id: 'gateway', header: t('GatewayRulesTab.columns.gateway'), accessorFn: (r: any) => r.gateway || '-' },
    { id: 'description', phoneLead: true, className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('GatewayRulesTab.columns.description'), accessorFn: (r: any) => r.description || r.descr || '-' },
    { id: 'enabled', header: t('GatewayRulesTab.columns.enabled'), cell: (r: any) => {
      const enabled = flagOn(r.enabled, true) && !flagOn(r.disabled);
      return <YesNoIcon yes={enabled} />;
    }},
    { id: 'log', header: t('GatewayRulesTab.columns.log'), cell: (r: any) => {
      return <YesNoIcon yes={!!r.log} yesColor="text-info" noColor="text-muted-foreground/30" />;
    }},
    { id: 'actions', header: '', cell: (r: any) => {
      if (ordered && isReadOnlyGatewayRow(r) && !isAutomaticGatewayRow(r)) {
        return (
          <div className="flex justify-end">
            <Badge variant="secondary" className="text-xs whitespace-nowrap" title={t('GatewayRulesTab.readOnlyHint')}>{t('GatewayRulesTab.readOnly')}</Badge>
          </div>
        );
      }
      const vid = gatewayRuleVendorId(vendor, r);
      if (!vid) return null;
      const name = ruleName(t, r);
      return (
        <div className="flex items-center justify-end gap-1">
          {onEditRule && (
            <Button disabled={!mayWrite} aria-label={t('common:editNamed', { name })} title={t('common:editNamed', { name })} variant="ghost" size="sm" onClick={() => onEditRule(r, vid)}><Pencil className="h-3.5 w-3.5" /></Button>
          )}
          <Button disabled={!mayWrite} aria-label={t('common:deleteNamed', { name })} title={t('common:deleteNamed', { name })} variant="ghost" size="sm" onClick={() => onDeleteRule(r, vid)}><Trash2 className="h-3.5 w-3.5 text-destructive" /></Button>
        </div>
      );
    }},
  ];

  return (
    <Card className="border-border/50">
      <CardHeader className="pb-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex-1 basis-40">
            <CardTitle>{t('GatewayRulesTab.title')}</CardTitle>
            <CardDescription>
              {t('GatewayRulesTab.liveRulesFrom', { vendor: vendorLabel })}
              {/* Its own line: run on after the first phrase it read "Live rules from OPNsense OPNsense checks...". */}
              {ordered && <span className="mt-1 block">{t('GatewayRulesTab.orderNote')}</span>}
            </CardDescription>
          </div>
          <Button disabled={!mayWrite} size="sm" onClick={onAddRule}>
            <Plus className="h-4 w-4 mr-1" /> {t('GatewayRulesTab.pushRule')}
          </Button>
        </div>
        {!rulesLoading && <ListCapNote shown={rules.length} total={total} />}
      </CardHeader>
      <DataTable data={own} emptyState={tableEmpty('firewall-rules')} columns={filledColumns(own, ruleColumns, { gateway: (r: any) => r.gateway })} isLoading={rulesLoading} searchable searchPlaceholder={t('GatewayRulesTab.searchPlaceholder')} embedded />
      {automatic.length > 0 && (
        <div className="border-t border-border/50 px-6 py-3">
          <Button
            variant="ghost"
            size="sm"
            className="-ml-2"
            aria-expanded={showAutomatic}
            onClick={() => setShowAutomatic((v) => !v)}
          >
            {showAutomatic ? <ChevronDown className="h-4 w-4 mr-1" /> : <ChevronRight className="h-4 w-4 mr-1" />}
            {t('GatewayRulesTab.automaticGroup', { count: automatic.length })}
          </Button>
          <p className="mt-1 text-xs text-muted-foreground">{t('GatewayRulesTab.automaticNote')}</p>
        </div>
      )}
      {automatic.length > 0 && showAutomatic && (
        // No order (OPNsense gives these none) and no actions (its API cannot change them).
        <DataTable
          data={automatic}
          emptyState={tableEmpty('firewall-rules')}
          columns={filledColumns(automatic, ruleColumns.filter((c) => c.id !== 'actions' && c.id !== 'sequence'), { gateway: (r: any) => r.gateway })}
          embedded
        />
      )}
    </Card>
  );
}
