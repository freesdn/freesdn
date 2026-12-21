// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * RouterOS IP services (/ip/service through the shared gateway services read): which management services listen,
 * on which port and from which addresses. Read only: the adapter's service restart disables and re-enables a
 * service, which can lock FreeSDN out of api / www-ssl, so this page offers no control.
 */
import { useTranslation } from 'react-i18next';
import { Server } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Card, CardDescription, CardHeader, CardTitle, CardContent } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { flagOn } from '@/lib/vendorFlag';
import { useGatewayTableEmpty } from '../gateway-tabs/useGatewayNotSupported';

export interface MikroTikServicesCardProps {
  services: Record<string, unknown>[];
  loading: boolean;
  error: boolean;
}

const text = (value: unknown) => (typeof value === 'string' || typeof value === 'number' ? String(value).trim() : '');

export function MikroTikServicesCard({ services, loading, error }: MikroTikServicesCardProps) {
  const { t } = useTranslation('firewall');
  const tableEmpty = useGatewayTableEmpty();
  // RouterOS sends certificate "none" on services without TLS: the column shows only when one has a certificate.
  const hasCert = (r: Record<string, unknown>) => !!text(r.certificate) && text(r.certificate) !== 'none';
  const columns: DataTableColumn<Record<string, unknown>>[] = [
    { id: 'name', header: t('MikroTikServicesCard.columns.service'), accessorFn: (r) => text(r.name) || '-', sortable: true },
    { id: 'port', header: t('MikroTikServicesCard.columns.port'), accessorFn: (r) => text(r.port) || '-' },
    { id: 'address', header: t('MikroTikServicesCard.columns.allowedFrom'), cell: (r) => {
      const from = text(r.address);
      return from ? <span className="font-mono text-xs">{from.split(',').join(', ')}</span> : <span className="text-muted-foreground">{t('MikroTikServicesCard.anyAddress')}</span>;
    } },
    ...(services.some(hasCert)
      ? [{ id: 'certificate', header: t('MikroTikServicesCard.columns.certificate'), accessorFn: (r: Record<string, unknown>) => (hasCert(r) ? text(r.certificate) : '-') }]
      : []),
    { id: 'state', header: t('MikroTikServicesCard.columns.state'), cell: (r) => {
      const on = !flagOn(r.disabled);
      return <Badge variant={on ? 'default' : 'secondary'}>{on ? t('MikroTikServicesCard.enabled') : t('MikroTikServicesCard.disabled')}</Badge>;
    } },
  ];

  return (
    <Card className="border-border/50">
      <CardHeader className="pb-4">
        <CardTitle className="flex items-center gap-2"><Server className="h-4 w-4" /> {t('MikroTikServicesCard.title')}</CardTitle>
        <CardDescription>{t('MikroTikServicesCard.description')}</CardDescription>
      </CardHeader>
      {error ? (
        <CardContent><p role="status" className="text-sm text-muted-foreground">{t('MikroTikServicesCard.unavailable')}</p></CardContent>
      ) : (
        <DataTable data={services} columns={columns} isLoading={loading} emptyState={tableEmpty('services')} embedded />
      )}
    </Card>
  );
}
