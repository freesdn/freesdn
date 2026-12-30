// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hypervisor Module - Subscriptions Tab
 * Shows Proxmox subscription status per node.
 */
import { useQueries } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import { Skeleton } from '@/components/ui/skeleton';
import { ErrorState } from '@/components/ui/empty-state';
import { Key, CheckCircle, XCircle, MinusCircle } from 'lucide-react';
import { hypervisorApi } from '@/lib/api';
import type { HypervisorNode } from '@/lib/api';
import { pveSubscriptionLevel } from './helpers';
import { NodesWithoutAnswer, nodeAnswers } from './NodesWithoutAnswer';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatDateTime } from '@/lib/formatLocale';

interface SubscriptionsTabProps {
  controllerId: string;
  nodes: HypervisorNode[];
}

interface SubscriptionInfo {
  status?: string;
  level?: string;
  serverid?: string;
  key?: string;
  nextduedate?: string;
  productname?: string;
  regdate?: string;
  url?: string;
}

/** Proxmox sends the day alone ("2027-01-14"), which is that day in every time zone. */
function dueDate(day: string | undefined): string {
  const date = day ? new Date(`${day}T00:00:00`) : null;
  return date && Number.isFinite(date.getTime()) ? formatDateTime(date, 'date') : day || '-';
}

function statusBadge(status: string | undefined, t: TFunction) {
  const s = (status || '').toLowerCase();
  if (s === 'active') return <Badge className="bg-success text-success-foreground">{t('SubscriptionsTab.status.active')}</Badge>;
  if (s === 'expired' || s === 'invalid' || s === 'suspended') return <Badge variant="destructive">{t(`SubscriptionsTab.status.${s}`)}</Badge>;
  if (s === 'new' || s === 'notfound') return <Badge variant="secondary">{t('SubscriptionsTab.status.none')}</Badge>;
  return <Badge variant="secondary">{status || t('SubscriptionsTab.status.unknown')}</Badge>;
}

export function SubscriptionsTab({ controllerId, nodes }: SubscriptionsTabProps) {
  const { t } = useTranslation('hypervisor');
  // Fetch subscription for all nodes
  const nodeQueryResults = useQueries({
    queries: nodes.map((n) => ({
      queryKey: ['hypervisor', 'subscription', controllerId, n.node],
      queryFn: () => hypervisorApi.getNodeSubscription(controllerId, n.node),
      enabled: !!controllerId,
    })),
  });

  const isLoading = nodeQueryResults.some((q) => q.isLoading);
  const { failed, noneAnswered, retry } = nodeAnswers(nodes, nodeQueryResults);

  const subscriptions: (SubscriptionInfo & { _node: string })[] = [];
  for (let i = 0; i < nodes.length; i++) {
    const info = (nodeQueryResults[i]?.data?.data as SubscriptionInfo | undefined) || {};
    subscriptions.push({ ...info, _node: nodes[i].node });
  }

  const active = subscriptions.filter((s) => (s.status || '').toLowerCase() === 'active').length;
  const notUsable = subscriptions.filter((s) => ['expired', 'invalid', 'suspended'].includes((s.status || '').toLowerCase())).length;
  // Only what a node said: one that did not answer, or sent no status, is unknown and in no card.
  const none = subscriptions.filter((s) => ['new', 'notfound'].includes((s.status || '').toLowerCase())).length;

  if (isLoading) {
    return (
      <div className="space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          {[1, 2, 3].map((i) => <Skeleton key={i} className="h-20" />)}
        </div>
        <Skeleton className="h-64" />
      </div>
    );
  }

  if (noneAnswered) {
    return <ErrorState message={getApiErrorMessage(failed[0].error, t('SubscriptionsTab.errors.fetchFailed'))} onRetry={retry} />;
  }

  return (
    <div className="space-y-4">
      <NodesWithoutAnswer failed={failed} onRetry={retry} />
      {/* Summary cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <Card>
          <CardContent noOffset className="flex items-center gap-3">
            <CheckCircle className="h-8 w-8 text-success" />
            <div>
              <p className="text-2xl font-bold">{active}</p>
              <p className="text-xs text-muted-foreground">{t('SubscriptionsTab.status.active')}</p>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent noOffset className="flex items-center gap-3">
            <XCircle className="h-8 w-8 text-destructive" />
            <div>
              <p className="text-2xl font-bold">{notUsable}</p>
              <p className="text-xs text-muted-foreground">{t('SubscriptionsTab.status.notUsable')}</p>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent noOffset className="flex items-center gap-3">
            <MinusCircle className="h-8 w-8 text-muted-foreground" />
            <div>
              <p className="text-2xl font-bold">{none}</p>
              <p className="text-xs text-muted-foreground">{t('SubscriptionsTab.status.none')}</p>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Subscriptions table */}
      <Card>
        <CardHeader className="pb-2">
          <div className="flex items-center gap-2">
            <Key className="h-4 w-4 text-muted-foreground" />
            <CardTitle className="text-sm">{t('SubscriptionsTab.table.title')}</CardTitle>
          </div>
        </CardHeader>
        <CardContent className="p-0">
          <div className="overflow-x-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('SubscriptionsTab.table.node')}</TableHead>
                <TableHead>{t('SubscriptionsTab.table.status')}</TableHead>
                <TableHead>{t('SubscriptionsTab.table.level')}</TableHead>
                <TableHead>{t('SubscriptionsTab.table.product')}</TableHead>
                <TableHead>{t('SubscriptionsTab.table.serverId')}</TableHead>
                <TableHead>{t('SubscriptionsTab.table.key')}</TableHead>
                <TableHead>{t('SubscriptionsTab.table.nextDueDate')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {subscriptions.map((s) => (
                <TableRow key={s._node}>
                  <TableCell>
                    <Badge variant="outline">{s._node}</Badge>
                  </TableCell>
                  <TableCell>{statusBadge(s.status, t)}</TableCell>
                  <TableCell className="text-sm">{pveSubscriptionLevel(s.level) ?? '-'}</TableCell>
                  <TableCell className="text-sm">{s.productname || '-'}</TableCell>
                  <TableCell className="font-mono text-xs">{s.serverid || '-'}</TableCell>
                  <TableCell className="font-mono text-xs">{s.key ? `${s.key.slice(0, 8)}${'*'.repeat(Math.max(0, (s.key.length || 0) - 12))}${s.key.slice(-4)}` : '-'}</TableCell>
                  <TableCell className="text-sm whitespace-nowrap">{dueDate(s.nextduedate)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
