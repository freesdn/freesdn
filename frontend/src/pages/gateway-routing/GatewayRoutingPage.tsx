// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Gateway Routing page, VRRP, IPv6 static, BGP read surface, plus
 * BGP neighbors and the live routing table. Edits are staged; nothing
 * pushes to the controller until it is applied on the Pending changes page.
 */

import { useTranslation } from 'react-i18next';
import { isControllerUnreachable } from '@/lib/api/client';
import { useQuery } from '@tanstack/react-query';
import {
  Network,
  Route,
  Globe,
  Clock,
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
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { gatewayRoutingApi, type RoutingRead } from '@/lib/api/gatewayRouting';
import { everyController } from '@/lib/api/everyRow';
import { useSiteStore } from '@/stores/siteStore';
import { useGatewayScope } from '@/hooks/useGatewayScope';
import { GatewayControllerSitePicker } from '../gateway-firmware/GatewayControllerSitePicker';
import { GatewayPendingCard } from '../gateway-firmware/GatewayPendingCard';
import { ObjectView } from '@/components/object-view/ObjectView';

const READ_TABS: Array<{ key: RoutingRead; labelKey: string }> = [
  { key: 'vrrp', labelKey: 'readTabs.vrrp' },
  { key: 'bgp', labelKey: 'readTabs.bgp' },
  { key: 'bgp_neighbors', labelKey: 'readTabs.bgpNeighbors' },
  { key: 'ipv6_static', labelKey: 'readTabs.ipv6Static' },
  { key: 'routing_table', labelKey: 'readTabs.routingTable' },
];

/** This page's tabs, first is the default (see useGatewayScope). */
const SCOPE_TABS = [...READ_TABS.map((t) => t.key), 'pending'];

export default function GatewayRoutingPage() {
  const { t } = useTranslation('gateway');
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const { controllerId, setControllerId, siteId, setSiteId, tab, setTab } = useGatewayScope(SCOPE_TABS);

  const ready = controllerId && siteId;

  const { data: controllersResp, isLoading: controllersLoading, error: controllersError, refetch: refetchControllers } = useQuery({
    queryKey: ['controllers', 'for-routing', selectedSiteId],
    queryFn: async () => ({ data: await everyController(selectedSiteId ?? undefined, 'omada') }),
  });
  const controllers =
    (controllersResp?.data as { items?: unknown[] })?.items ?? [];

  const pendingQuery = useQuery({
    queryKey: ['gw-routing-pending', controllerId, siteId],
    queryFn: () => gatewayRoutingApi.listPending(controllerId!, siteId!),
    enabled: !!ready,
    refetchInterval: 30_000,
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('GatewayRoutingPage.header.title')}
        description={t('GatewayRoutingPage.header.description')}
        icon={Route}
      />

      <Card>
        <CardHeader>
          <CardTitle className="text-base">
            {t('GatewayRoutingPage.target.title')}
          </CardTitle>
          <CardDescription>
            {t('GatewayRoutingPage.target.description')}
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
          icon={Network}
          title={t('GatewayRoutingPage.empty.title')}
          description={t('GatewayRoutingPage.empty.description')}
        />
      )}

      {ready && (
        <Tabs value={tab} onValueChange={setTab} className="w-full">
          <TabsList>
            {READ_TABS.map((tab) => (
              <TabsTrigger key={tab.key} value={tab.key}>
                <Globe className="mr-2 h-4 w-4" />{' '}
                {t(`GatewayRoutingPage.${tab.labelKey}`)}
              </TabsTrigger>
            ))}
            <TabsTrigger value="pending">
              <Clock className="mr-2 h-4 w-4" /> {t('GatewayRoutingPage.tabs.pending')}
              {pendingQuery.data?.data?.length ? (
                <Badge variant="secondary" className="ml-2">
                  {pendingQuery.data.data.length}
                </Badge>
              ) : null}
            </TabsTrigger>
          </TabsList>

          {READ_TABS.map((tab) => (
            <TabsContent key={tab.key} value={tab.key}>
              <RoutingDataCard
                controllerId={controllerId}
                siteId={siteId}
                what={tab.key}
                labelKey={tab.labelKey}
              />
            </TabsContent>
          ))}

          <TabsContent value="pending">
            <GatewayPendingCard
              title={t('GatewayRoutingPage.pending.title')}
              empty={t('GatewayRoutingPage.pending.empty')}
              query={pendingQuery}
              controllerId={controllerId}
              siteId={siteId}
            />
          </TabsContent>
        </Tabs>
      )}
    </div>
  );
}

function RoutingDataCard({
  controllerId,
  siteId,
  what,
  labelKey,
}: {
  controllerId: string;
  siteId: string;
  what: RoutingRead;
  labelKey: string;
}) {
  const { t } = useTranslation('gateway');
  const label = t(`GatewayRoutingPage.${labelKey}`);
  const query = useQuery({
    queryKey: ['gw-routing', controllerId, siteId, what],
    queryFn: () => gatewayRoutingApi.get(controllerId, siteId, what),
  });

  const body = query.data?.data as { data?: unknown } | undefined;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{label}</CardTitle>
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
                : t('GatewayRoutingPage.loadError', { label })
            }
            onRetry={() => {
              query.refetch();
            }}
          />
        ) : (
          <ObjectView value={body?.data ?? {}} />
        )}
      </CardContent>
    </Card>
  );
}
