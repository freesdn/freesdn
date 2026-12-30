// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Gateway Insights page, pure read-only telemetry: anomalies and mesh
 * topology. No staging, no writes. No Omada controller has top talkers or
 * AI suggestions, so the page has no tab for them.
 */

import { useTranslation } from 'react-i18next';
import { isControllerUnreachable } from '@/lib/api/client';
import { useQuery } from '@tanstack/react-query';
import {
  TrendingUp,
  AlertTriangle,
  GitMerge,
} from 'lucide-react';
import { PageHeader } from '@/components/layout';
import { Badge } from '@/components/ui/badge';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from '@/components/ui/tabs';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { gatewayInsightsApi } from '@/lib/api/gatewayInsights';
import { everyController } from '@/lib/api/everyRow';
import { useSiteStore } from '@/stores/siteStore';
import { useGatewayScope } from '@/hooks/useGatewayScope';
import { statusText } from '@/lib/statusText';
import { controllerTime } from '../gateway-firmware/controllerValue';
import { GatewayControllerSitePicker } from '../gateway-firmware/GatewayControllerSitePicker';
import { ObjectView } from '@/components/object-view/ObjectView';

/** This page's tabs, first is the default (see useGatewayScope). */
const SCOPE_TABS = ['anomalies', 'mesh'] as const;

export default function GatewayInsightsPage() {
  const { t } = useTranslation('gateway');
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const { controllerId, setControllerId, siteId, setSiteId, tab, setTab } = useGatewayScope(SCOPE_TABS);

  const ready = !!(controllerId && siteId);

  const { data: controllersResp, isLoading: controllersLoading, error: controllersError, refetch: refetchControllers } = useQuery({
    queryKey: ['controllers', 'for-insights', selectedSiteId],
    queryFn: async () => ({ data: await everyController(selectedSiteId ?? undefined, 'omada') }),
  });
  const controllers =
    (controllersResp?.data as { items?: unknown[] })?.items ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('GatewayInsightsPage.header.title')}
        description={t('GatewayInsightsPage.header.description')}
        icon={TrendingUp}
      />

      <Card>
        <CardHeader>
          <CardTitle className="text-base">
            {t('GatewayInsightsPage.target.title')}
          </CardTitle>
          <CardDescription>
            {t('GatewayInsightsPage.target.description')}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <GatewayControllerSitePicker
            loading={controllersLoading}
            error={controllersError}
            onRetry={() => void refetchControllers()}
            controllers={
              controllers as Array<{ id: string; name: string; site_id?: string }>
            }
            controllerId={controllerId}
            onControllerChange={setControllerId}
            siteId={siteId}
            onSiteChange={setSiteId}
          />
        </CardContent>
      </Card>

      {!ready && !controllersLoading && !controllersError && (
        <EmptyState
          icon={TrendingUp}
          title={t('GatewayInsightsPage.empty.pickTarget.title')}
          description={t('GatewayInsightsPage.empty.pickTarget.description')}
        />
      )}

      {ready && (
        <Tabs value={tab} onValueChange={setTab} className="w-full">
          <TabsList>
            <TabsTrigger value="anomalies">
              <AlertTriangle className="mr-2 h-4 w-4" /> {t('GatewayInsightsPage.tabs.anomalies')}
            </TabsTrigger>
            <TabsTrigger value="mesh">
              <GitMerge className="mr-2 h-4 w-4" /> {t('GatewayInsightsPage.tabs.meshTopology')}
            </TabsTrigger>
          </TabsList>

          <TabsContent value="anomalies">
            <AnomaliesCard controllerId={controllerId!} siteId={siteId!} />
          </TabsContent>

          <TabsContent value="mesh">
            <MeshTopologyCard controllerId={controllerId!} siteId={siteId!} />
          </TabsContent>
        </Tabs>
      )}
    </div>
  );
}

function AnomaliesCard({
  controllerId,
  siteId,
}: {
  controllerId: string;
  siteId: string;
}) {
  const { t } = useTranslation('gateway');
  const query = useQuery({
    queryKey: ['gw-insights-anomalies', controllerId, siteId],
    queryFn: () =>
      gatewayInsightsApi.anomalies(controllerId, siteId, { period: '24h' }),
  });

  const items = ((query.data?.data as { data?: unknown[] })?.data ?? []) as Array<
    Record<string, unknown>
  >;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">
          {t('GatewayInsightsPage.anomalies.title')}
        </CardTitle>
        <CardDescription>
          {t('GatewayInsightsPage.anomalies.description')}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {query.isLoading ? (
          <Skeleton className="h-32 w-full" />
        ) : query.isError ? (
          <ErrorState
            error={query.error}
            message={
              isControllerUnreachable(query.error)
                ? t('GatewayControllerSitePicker.unreachable')
                : t('GatewayInsightsPage.anomalies.error')
            }
            onRetry={() => {
              query.refetch();
            }}
          />
        ) : items.length === 0 ? (
          <EmptyState
            icon={AlertTriangle}
            title={t('GatewayInsightsPage.anomalies.empty')}
          />
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('GatewayInsightsPage.anomalies.columns.when')}</TableHead>
                <TableHead>{t('GatewayInsightsPage.anomalies.columns.severity')}</TableHead>
                <TableHead>{t('GatewayInsightsPage.anomalies.columns.type')}</TableHead>
                <TableHead>{t('GatewayInsightsPage.anomalies.columns.description')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((it, i) => (
                <TableRow key={i}>
                  <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                    {controllerTime(it.timestamp ?? it.detectedAt)}
                  </TableCell>
                  <TableCell>
                    <Badge
                      variant={
                        it.severity === 'critical' || it.severity === 'high'
                          ? 'destructive'
                          : it.severity === 'medium'
                            ? 'default'
                            : 'secondary'
                      }
                    >
                      {statusText(t, it.severity == null ? null : String(it.severity))}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline">{String(it.type ?? '-')}</Badge>
                  </TableCell>
                  <TableCell className="min-w-[16rem] max-w-xl whitespace-normal break-words text-xs">
                    {String(it.description ?? it.message ?? '')}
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

function MeshTopologyCard({
  controllerId,
  siteId,
}: {
  controllerId: string;
  siteId: string;
}) {
  const { t } = useTranslation('gateway');
  const query = useQuery({
    queryKey: ['gw-insights-mesh', controllerId, siteId],
    queryFn: () => gatewayInsightsApi.meshTopology(controllerId, siteId),
  });

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">
          {t('GatewayInsightsPage.meshTopology.title')}
        </CardTitle>
        <CardDescription>
          {t('GatewayInsightsPage.meshTopology.description')}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {query.isLoading ? (
          <Skeleton className="h-32 w-full" />
        ) : query.isError ? (
          <ErrorState
            error={query.error}
            message={
              isControllerUnreachable(query.error)
                ? t('GatewayControllerSitePicker.unreachable')
                : t('GatewayInsightsPage.meshTopology.error')
            }
            onRetry={() => {
              query.refetch();
            }}
          />
        ) : (
          <ObjectView value={(query.data?.data as { data?: unknown })?.data ?? {}} />
        )}
      </CardContent>
    </Card>
  );
}
