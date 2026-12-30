// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayAliasesTab · firewall aliases listing for the gateway detail page.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Owns the
 * aliasColumns definition (only used here) and receives data + edit/delete
 * callbacks via props.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { Pencil, Plus, Trash2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { useGatewayTableEmpty } from './useGatewayNotSupported';
import { flagOn } from '@/lib/vendorFlag';
import { DESCRIPTION_COLUMN } from './gatewayColumns';
import { YesNoIcon } from './YesNoIcon';
import { filledColumns } from '@/lib/filledColumns';
import { aliasEntries, aliasFamilyLabel } from './aliasEntries';
import { aliasTypeKey } from './aliasTypes';
import { isAutomaticGatewayRow, isReadOnlyGatewayRow } from './gatewayRuleId';

export interface GatewayAliasesTabProps {
  aliases: any[];
  aliasesLoading: boolean;
  onAddAlias: () => void;
  onEditAlias: (item: any) => void;
  onDeleteAlias: (item: any, vid: string) => void;
  /** The gateway's vendor: OpenWrt aliases are address sets, described as such. */
  vendor?: string;
}

export function GatewayAliasesTab({
  aliases,
  aliasesLoading,
  onAddAlias,
  onEditAlias,
  onDeleteAlias,
  vendor,
}: GatewayAliasesTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const tableEmpty = useGatewayTableEmpty();

  const aliasType = (r: any) => r.alias_type || r.type;
  const aliasColumns = filledColumns<DataTableColumn<any>, any>(aliases, [
    { id: 'name', header: t('GatewayAliasesTab.columns.name'), accessorFn: (r: any) => r.name || '-', sortable: true },
    { id: 'type', header: t('GatewayAliasesTab.columns.type'), accessorFn: (r: any) => {
      const type = aliasType(r);
      const key = aliasTypeKey(type);
      return key ? t(key) : type || '-';
    } },
    { id: 'family', header: t('GatewayAliasesTab.columns.family'), accessorFn: (r: any) => aliasFamilyLabel(r.family) ?? '-' },
    { id: 'content', header: t('GatewayAliasesTab.columns.content'), cell: (r: any) => {
      const items = aliasEntries(r);
      if (items.length === 0) return <span className="text-xs text-muted-foreground">-</span>;
      return <span className="text-xs font-mono">{items.slice(0, 3).join(', ')}{items.length > 3 ? ` +${items.length - 3}` : ''}</span>;
    }},
    { id: 'description', className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('GatewayAliasesTab.columns.description'), accessorFn: (r: any) => r.description || '-' },
    { id: 'enabled', header: t('GatewayAliasesTab.columns.enabled'), cell: (r: any) => {
      const enabled = flagOn(r.enabled, true);
      return <YesNoIcon yes={enabled} />;
    }},
    { id: 'actions', header: '', cell: (r: any) => {
      // OPNsense's built-in aliases (bogons, sshlockout, __lan_network ...): it makes them itself and its API cannot
      // change them; the backend refuses such a write (3862fbd6d).
      if (isReadOnlyGatewayRow(r)) {
        return (
          <Badge variant="secondary" className="text-xs whitespace-nowrap" title={t('GatewayAliasesTab.builtInHint')}>
            {isAutomaticGatewayRow(r) ? t('GatewayAliasesTab.builtIn') : t('GatewayRulesTab.readOnly')}
          </Badge>
        );
      }
      const vid = r.uuid || r.id;
      return (
        <div className="flex items-center gap-1">
          <Button disabled={!mayWrite} aria-label={t('common:editNamed', { name: r.name || vid })} title={t('common:edit')} variant="ghost" size="sm" onClick={() => onEditAlias(r)}><Pencil className="h-3.5 w-3.5" /></Button>
          {vid && <Button disabled={!mayWrite} aria-label={t('common:deleteNamed', { name: r.name || vid })} title={t('common:delete')} variant="ghost" size="sm" onClick={() => onDeleteAlias(r, vid)}><Trash2 className="h-3.5 w-3.5 text-destructive" /></Button>}
        </div>
      );
    }},
  ], {
    type: aliasType,
    family: (r: any) => aliasFamilyLabel(r.family),
    description: (r: any) => r.description,
  });

  return (
    <Card className="border-border/50">
      <CardHeader className="pb-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex-1 basis-40">
            <CardTitle>{t('GatewayAliasesTab.title')}</CardTitle>
            <CardDescription>{vendor === 'openwrt' ? t('GatewayAliasesTab.descriptionOpenwrt') : t('GatewayAliasesTab.description')}</CardDescription>
          </div>
          <Button disabled={!mayWrite} size="sm" onClick={onAddAlias}>
            <Plus className="h-4 w-4 mr-1" /> {t('GatewayAliasesTab.actions.addAlias')}
          </Button>
        </div>
      </CardHeader>
      <DataTable data={aliases} emptyState={tableEmpty('aliases')} columns={aliasColumns} isLoading={aliasesLoading} searchable searchPlaceholder={t('GatewayAliasesTab.searchPlaceholder')} embedded />
    </Card>
  );
}
