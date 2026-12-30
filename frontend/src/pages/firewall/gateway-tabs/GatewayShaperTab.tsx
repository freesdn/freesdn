// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayShaperTab · traffic shaper pipes, queues, and rules.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Owns the
 * shaperPipeColumns definition (only used here) and receives data, loading
 * flags, and add/delete callbacks via props.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { useTranslation } from 'react-i18next';
import { Gauge, Pencil, Plus, Trash2 } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { shaperLabel } from '../gatewayWriteFields';
import { useGatewayTableEmpty } from './useGatewayNotSupported';
import { flagOn } from '@/lib/vendorFlag';
import { vendorWord } from './vendorWords';
import { shaperDirectionFromRow } from './gatewayRowForms';
import { DESCRIPTION_COLUMN } from './gatewayColumns';
import { YesNoIcon } from './YesNoIcon';
import { pipeBitsPerSecond, shaperPipeFormFromRow } from './gatewayRowForms';

export interface GatewayShaperTabProps {
  shaperPipes: any[];
  shaperLoading: boolean;
  shaperQueues: any[];
  shaperRules: any[];
  /** The shaper writes are left out together for a vendor without a traffic shaper (pfSense). */
  onAddPipe?: () => void;
  onDeletePipe?: (item: any, vid: string) => void;
  /** OPNsense changes a pipe, queue or rule in place; other vendors leave the buttons out. */
  onEditPipe?: (item: any) => void;
  onEditQueue?: (item: any) => void;
  onEditRule?: (item: any) => void;
  onAddQueue?: () => void;
  onDeleteQueue?: (item: any, vid: string) => void;
  onAddRule?: () => void;
  onDeleteRule?: (item: any, vid: string) => void;
}

export function GatewayShaperTab({
  shaperPipes,
  shaperLoading,
  shaperQueues,
  shaperRules,
  onAddPipe,
  onDeletePipe,
  onEditPipe,
  onEditQueue,
  onEditRule,
  onAddQueue,
  onDeleteQueue,
  onAddRule,
  onDeleteRule,
}: GatewayShaperTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const tableEmpty = useGatewayTableEmpty();

  const shaperPipeColumns: DataTableColumn<any>[] = [
    { id: 'description', className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('GatewayShaperTab.columns.description'), accessorFn: (r: any) => r.description || r.descr || '-', sortable: true },
    { id: 'bandwidth', header: t('GatewayShaperTab.columns.bandwidth'), accessorFn: (r: any) => pipeBitsPerSecond(r), cell: (r: any) => r.bandwidth ? `${r.bandwidth} ${r.bandwidth_metric || 'Kbit/s'}` : '-' },
    { id: 'mask', header: t('GatewayShaperTab.columns.mask'), accessorFn: (r: any) => vendorWord(t, 'mask', r.mask || 'none') },
    { id: 'enabled', header: t('GatewayShaperTab.columns.enabled'), cell: (r: any) => {
      const enabled = flagOn(r.enabled, true);
      return <YesNoIcon yes={enabled} />;
    }},
    { id: 'actions', header: '', cell: (r: any) => {
      const vid = r.uuid || r.id;
      if (!vid) return null;
      return (
        <div className="flex items-center justify-end gap-1">
          {onEditPipe && shaperPipeFormFromRow(r) && <Button disabled={!mayWrite} aria-label={t('common:editNamed', { name: r.description || vid })} title={t('common:edit')} variant="ghost" size="sm" onClick={() => onEditPipe(r)}><Pencil className="h-3.5 w-3.5" /></Button>}
          {onDeletePipe && <Button disabled={!mayWrite} aria-label={t('common:deleteNamed', { name: r.description || vid })} title={t('common:delete')} variant="ghost" size="sm" onClick={() => onDeletePipe(r, vid)}><Trash2 className="h-3.5 w-3.5 text-destructive" /></Button>}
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
              <CardTitle className="flex items-center gap-2"><Gauge className="h-4 w-4" /> {t('GatewayShaperTab.pipes.title')}</CardTitle>
              <CardDescription>{t('GatewayShaperTab.pipes.description')}</CardDescription>
            </div>
            {onAddPipe && (
              <Button disabled={!mayWrite} size="sm" onClick={onAddPipe}>
                <Plus className="h-4 w-4 mr-1" /> {t('GatewayShaperTab.actions.addPipe')}
              </Button>
            )}
          </div>
        </CardHeader>
        <DataTable data={shaperPipes} emptyState={tableEmpty('shaper-pipes')} columns={shaperPipeColumns} isLoading={shaperLoading} searchable embedded />
      </Card>
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle>{t('GatewayShaperTab.queues.title')}</CardTitle>
              <CardDescription>{t('GatewayShaperTab.queues.description')}</CardDescription>
            </div>
            {onAddQueue && (
              <Button disabled={!mayWrite} size="sm" onClick={onAddQueue}>
                <Plus className="h-4 w-4 mr-1" /> {t('GatewayShaperTab.actions.addQueue')}
              </Button>
            )}
          </div>
        </CardHeader>
        <DataTable
          data={shaperQueues} emptyState={tableEmpty('shaper-queues')}
          columns={[
            { header: t('GatewayShaperTab.columns.description'), accessorKey: 'description' },
            { header: t('GatewayShaperTab.columns.pipe'), id: 'pipe', accessorFn: (r: any) => shaperLabel(shaperPipes, r.pipe) },
            { header: t('GatewayShaperTab.columns.weight'), accessorKey: 'weight' },
            { header: t('GatewayShaperTab.columns.mask'), id: 'mask', accessorFn: (r: any) => vendorWord(t, 'mask', r.mask || 'none') },
            { header: t('GatewayShaperTab.columns.enabled'), accessorKey: 'enabled', cell: (r: any) => <Badge variant={flagOn(r.enabled, true) ? 'default' : 'secondary'}>{flagOn(r.enabled, true) ? t('GatewayShaperTab.values.yes') : t('GatewayShaperTab.values.no')}</Badge> },
            { header: t('GatewayShaperTab.columns.actions'), id: 'actions', cell: (r: any) => (
              <div className="flex items-center justify-end gap-1">
                {onEditQueue && r.uuid && <Button disabled={!mayWrite} aria-label={t('common:editNamed', { name: r.description || r.uuid })} title={t('common:edit')} variant="ghost" size="sm" onClick={() => onEditQueue(r)}><Pencil className="h-4 w-4" /></Button>}
                {onDeleteQueue && (
                  <Button disabled={!mayWrite} aria-label={t('common:deleteNamed', { name: r.description || r.uuid })} title={t('common:delete')} variant="ghost" size="sm" className="text-destructive" onClick={() => onDeleteQueue(r, r.uuid)}>
                    <Trash2 className="h-4 w-4" />
                  </Button>
                )}
              </div>
            )},
          ] as DataTableColumn<any>[]}
          embedded
        />
      </Card>
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle>{t('GatewayShaperTab.rules.title')}</CardTitle>
              <CardDescription>{t('GatewayShaperTab.rules.description')}</CardDescription>
            </div>
            {onAddRule && (
              <Button disabled={!mayWrite} size="sm" onClick={onAddRule}>
                <Plus className="h-4 w-4 mr-1" /> {t('GatewayShaperTab.actions.addRule')}
              </Button>
            )}
          </div>
        </CardHeader>
        <DataTable
          data={shaperRules} emptyState={tableEmpty('shaper-rules')}
          columns={[
            { header: '#', accessorKey: 'sequence' },
            { header: t('GatewayShaperTab.columns.description'), accessorKey: 'description' },
            { header: t('GatewayShaperTab.columns.interface'), accessorKey: 'interface' },
            { header: t('GatewayShaperTab.columns.protocol'), accessorKey: 'protocol' },
            { header: t('GatewayShaperTab.columns.source'), id: 'source', accessorFn: (r: any) => vendorWord(t, 'match', r.source) },
            { header: t('GatewayShaperTab.columns.destination'), id: 'destination', accessorFn: (r: any) => vendorWord(t, 'match', r.destination) },
            { header: t('GatewayShaperTab.columns.direction'), id: 'direction', accessorFn: (r: any) => {
              const d = shaperDirectionFromRow(r.direction);
              return d ? t(`GatewayResourceDialogs.options.${d}`) : '';
            } },
            // A rule targets a pipe or a queue, never both: one column (two left one always "-" and pushed the table wide).
            { header: t('GatewayResourceDialogs.fields.shaperTarget'), id: 'target', accessorFn: (r: any) => (r.target_queue
              ? t('GatewayResourceDialogs.options.targetQueue', { name: shaperLabel(shaperQueues, r.target_queue) })
              : r.target_pipe ? t('GatewayResourceDialogs.options.targetPipe', { name: shaperLabel(shaperPipes, r.target_pipe) }) : '-') },
            { header: t('GatewayShaperTab.columns.enabled'), accessorKey: 'enabled', cell: (r: any) => <Badge variant={flagOn(r.enabled, true) ? 'default' : 'secondary'}>{flagOn(r.enabled, true) ? t('GatewayShaperTab.values.yes') : t('GatewayShaperTab.values.no')}</Badge> },
            { header: t('GatewayShaperTab.columns.actions'), id: 'actions', cell: (r: any) => (
              <div className="flex items-center justify-end gap-1">
                {onEditRule && r.uuid && <Button disabled={!mayWrite} aria-label={t('common:editNamed', { name: r.description || r.uuid })} title={t('common:edit')} variant="ghost" size="sm" onClick={() => onEditRule(r)}><Pencil className="h-4 w-4" /></Button>}
                {onDeleteRule && (
                  <Button disabled={!mayWrite} aria-label={t('common:deleteNamed', { name: r.description || r.uuid })} title={t('common:delete')} variant="ghost" size="sm" className="text-destructive" onClick={() => onDeleteRule(r, r.uuid)}>
                    <Trash2 className="h-4 w-4" />
                  </Button>
                )}
              </div>
            )},
          ] as DataTableColumn<any>[]}
          searchable
          embedded
        />
      </Card>
    </>
  );
}
