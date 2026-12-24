// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The "Pending" tab of the /gateway/* tool pages: the staged changes of that page's kind, and the way to the page
 * where they are applied or discarded (these tabs have no Apply of their own).
 *
 * The nine pages had a copy each. Three of them read a failed request as "No pending changes", and all of them
 * printed the operation as "Create" for a reboot and the time as the raw timestamp.
 */
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { AlertTriangle, ArrowRight, CheckCircle, RefreshCw } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import type { PendingChangeResponse } from '@/lib/api/gatewayCommon';
import { stagedOperationKind } from '@/lib/stagedOperation';
import { statusText } from '@/lib/statusText';
import { controllerTime } from './controllerValue';

interface Props {
  title: string;
  /** Said when the read worked and there is nothing: "No pending firmware changes". */
  empty: string;
  query: {
    data?: { data?: PendingChangeResponse[] };
    isLoading: boolean;
    error: unknown;
    refetch: () => unknown;
  };
  controllerId: string;
  /** Null on the system page, which works on the controller and not on a site. */
  siteId?: string | null;
}

export function GatewayPendingCard({ title, empty, query, controllerId, siteId }: Props) {
  const { t } = useTranslation('gateway');
  const items = query.data?.data;
  const to = `/gateway/pending?${new URLSearchParams({ controller: controllerId, ...(siteId ? { site: siteId } : {}) })}`;
  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-2 space-y-0">
        <div className="min-w-0 flex-1 basis-60 space-y-1.5">
          <CardTitle className="text-base">{title}</CardTitle>
          <CardDescription>{t('GatewayPendingCard.description')}</CardDescription>
        </div>
        <div className="flex items-center gap-1">
          <Button variant="outline" size="sm" asChild>
            <Link to={to}>
              {t('GatewayPendingCard.open')}
              <ArrowRight className="ml-2 h-4 w-4" />
            </Link>
          </Button>
          <Button aria-label={t('common:refresh')} variant="ghost" size="sm" onClick={() => void query.refetch()}>
            <RefreshCw className="h-4 w-4" />
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        {query.isLoading ? (
          <Skeleton className="h-32 w-full" />
        ) : !items ? (
          <ErrorState error={query.error} message={t('GatewayPendingCard.loadError')} onRetry={() => void query.refetch()} />
        ) : items.length === 0 ? (
          <EmptyState icon={CheckCircle} title={empty} />
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('GatewayPendingCard.columns.feature')}</TableHead>
                <TableHead>{t('GatewayPendingCard.columns.operation')}</TableHead>
                <TableHead>{t('GatewayPendingCard.columns.target')}</TableHead>
                <TableHead>{t('GatewayPendingCard.columns.created')}</TableHead>
                <TableHead>{t('GatewayPendingCard.columns.status')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((it) => (
                <TableRow key={it.id}>
                  <TableCell className="font-mono text-xs">{it.feature}</TableCell>
                  <TableCell>
                    <Badge variant="outline">
                      {t(`common:PendingChangesDrawer.operations.${stagedOperationKind(it.feature, it.operation)}`, { defaultValue: it.operation })}
                    </Badge>
                  </TableCell>
                  <TableCell className="font-mono text-xs">{it.target_id ?? '-'}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">{controllerTime(it.created_at)}</TableCell>
                  <TableCell>
                    <Badge variant={it.status === 'failed' ? 'destructive' : it.status === 'applied' ? 'default' : 'secondary'}>
                      {it.status === 'pending' ? <AlertTriangle className="mr-1 h-3 w-3" /> : null}
                      {statusText(t, it.status)}
                    </Badge>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}
