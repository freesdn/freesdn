// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Gateway Hotspot page, read-only surface over hotspot operators,
 * SMS gateway config and free-auth policies. All edits are staged
 * via the Pending Changes screen, this page never stages anything.
 */

import { useTranslation } from 'react-i18next';
import { isControllerUnreachable } from '@/lib/api/client';
import { useQuery } from '@tanstack/react-query';
import {
  Wifi,
  Users,
  MessageSquare,
  KeyRound,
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
import { gatewayHotspotApi } from '@/lib/api/gatewayHotspot';
import { everyController } from '@/lib/api/everyRow';
import { useControllerCapabilities } from '@/hooks/useControllerCapabilities';
import { useSiteStore } from '@/stores/siteStore';
import { useGatewayScope } from '@/hooks/useGatewayScope';
import { GatewayControllerSitePicker } from '../gateway-firmware/GatewayControllerSitePicker';
import { GatewayPendingCard } from '../gateway-firmware/GatewayPendingCard';
import { controllerState } from '../gateway-firmware/controllerValue';
import { ObjectView } from '@/components/object-view/ObjectView';
import { statusText } from '@/lib/statusText';

/** This page's tabs, first is the default (see useGatewayScope). */
const SCOPE_TABS = ['operators', 'sms', 'free-auth', 'pending'] as const;

export default function GatewayHotspotPage() {
  const { t } = useTranslation('gateway');
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const { controllerId, setControllerId, siteId, setSiteId, tab, setTab } = useGatewayScope(SCOPE_TABS);

  const ready = controllerId && siteId;

  const { data: controllersResp, isLoading: controllersLoading, error: controllersError, refetch: refetchControllers } = useQuery({
    queryKey: ['controllers', 'for-hotspot', selectedSiteId],
    queryFn: async () => ({ data: await everyController(selectedSiteId ?? undefined, 'omada') }),
  });
  const controllers =
    (controllersResp?.data as { items?: unknown[] })?.items ?? [];

  // Hide hotspot sub-tabs the adapter doesn't advertise. Fail-open
  // on first paint (the hook returns ``true`` from ``has`` until
  // the manifest has loaded) so navigation doesn't flicker.
  const caps = useControllerCapabilities(controllerId);
  const showOperators = caps.has('hotspot.operators');
  const showSms = caps.has('hotspot.sms_gateway');
  const showFreeAuth = caps.has('hotspot.free_auth');
  // The first tab, or the one in the address, may be one this controller does not have.
  const shownTabs = SCOPE_TABS.filter((v) => ({ operators: showOperators, sms: showSms, 'free-auth': showFreeAuth, pending: true })[v]);
  const openTab = shownTabs.includes(tab) ? tab : shownTabs[0];

  const operatorsQuery = useQuery({
    queryKey: ['gw-hotspot-operators', controllerId, siteId],
    queryFn: () => gatewayHotspotApi.listOperators(controllerId!, siteId!),
    enabled: !!ready,
  });

  const smsQuery = useQuery({
    queryKey: ['gw-hotspot-sms', controllerId, siteId],
    queryFn: () => gatewayHotspotApi.getSmsGateway(controllerId!, siteId!),
    enabled: !!ready,
  });

  const freeAuthQuery = useQuery({
    queryKey: ['gw-hotspot-free-auth', controllerId, siteId],
    queryFn: () =>
      gatewayHotspotApi.listFreeAuthPolicies(controllerId!, siteId!),
    enabled: !!ready,
  });

  const pendingQuery = useQuery({
    queryKey: ['gw-hotspot-pending', controllerId, siteId],
    queryFn: () => gatewayHotspotApi.listPending(controllerId!, siteId!),
    enabled: !!ready,
    refetchInterval: 30_000,
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('GatewayHotspotPage.header.title')}
        description={t('GatewayHotspotPage.header.description')}
        icon={Wifi}
      />

      <Card>
        <CardHeader>
          <CardTitle className="text-base">
            {t('GatewayHotspotPage.target.title')}
          </CardTitle>
          <CardDescription>
            {t('GatewayHotspotPage.target.description')}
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
          icon={Wifi}
          title={t('GatewayHotspotPage.picker.title')}
          description={t('GatewayHotspotPage.picker.description')}
        />
      )}

      {ready && (
        <Tabs value={openTab} onValueChange={setTab} className="w-full">
          <TabsList>
            {showOperators && (
              <TabsTrigger value="operators">
                <Users className="mr-2 h-4 w-4" /> {t('GatewayHotspotPage.tabs.operators')}
              </TabsTrigger>
            )}
            {showSms && (
              <TabsTrigger value="sms">
                <MessageSquare className="mr-2 h-4 w-4" /> {t('GatewayHotspotPage.tabs.sms')}
              </TabsTrigger>
            )}
            {showFreeAuth && (
              <TabsTrigger value="free-auth">
                <KeyRound className="mr-2 h-4 w-4" /> {t('GatewayHotspotPage.tabs.freeAuth')}
              </TabsTrigger>
            )}
            <TabsTrigger value="pending">
              <Clock className="mr-2 h-4 w-4" /> {t('GatewayHotspotPage.tabs.pending')}
              {pendingQuery.data?.data?.length ? (
                <Badge variant="secondary" className="ml-2">
                  {pendingQuery.data.data.length}
                </Badge>
              ) : null}
            </TabsTrigger>
          </TabsList>

          <TabsContent value="operators">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">
                  {t('GatewayHotspotPage.operators.title')}
                </CardTitle>
                <CardDescription>
                  {t('GatewayHotspotPage.operators.description')}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {operatorsQuery.isLoading ? (
                  <Skeleton className="h-32 w-full" />
                ) : operatorsQuery.isError ? (
                  <ErrorState
                    error={operatorsQuery.error}
                    message={
                    isControllerUnreachable(operatorsQuery.error)
                      ? t('GatewayControllerSitePicker.unreachable')
                      : t('GatewayHotspotPage.operators.error')
                  }
                    onRetry={() => {
                      operatorsQuery.refetch();
                    }}
                  />
                ) : (
                  <OperatorsTable
                    items={
                      ((operatorsQuery.data?.data as { items?: unknown[] })
                        ?.items ?? []) as Array<Record<string, unknown>>
                    }
                  />
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="sms">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">
                  {t('GatewayHotspotPage.sms.title')}
                </CardTitle>
                <CardDescription>
                  {t('GatewayHotspotPage.sms.description')}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {smsQuery.isLoading ? (
                  <Skeleton className="h-32 w-full" />
                ) : smsQuery.isError ? (
                  <ErrorState
                    error={smsQuery.error}
                    message={
                    isControllerUnreachable(smsQuery.error)
                      ? t('GatewayControllerSitePicker.unreachable')
                      : t('GatewayHotspotPage.sms.error')
                  }
                    onRetry={() => {
                      smsQuery.refetch();
                    }}
                  />
                ) : (
                  <ObjectView value={(smsQuery.data?.data as { item?: unknown })?.item ?? {}} />
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="free-auth">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">
                  {t('GatewayHotspotPage.freeAuth.title')}
                </CardTitle>
                <CardDescription>
                  {t('GatewayHotspotPage.freeAuth.description')}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {freeAuthQuery.isLoading ? (
                  <Skeleton className="h-32 w-full" />
                ) : freeAuthQuery.isError ? (
                  <ErrorState
                    error={freeAuthQuery.error}
                    message={
                    isControllerUnreachable(freeAuthQuery.error)
                      ? t('GatewayControllerSitePicker.unreachable')
                      : t('GatewayHotspotPage.freeAuth.error')
                  }
                    onRetry={() => {
                      freeAuthQuery.refetch();
                    }}
                  />
                ) : (
                  <FreeAuthTable
                    items={
                      ((freeAuthQuery.data?.data as { items?: unknown[] })
                        ?.items ?? []) as Array<Record<string, unknown>>
                    }
                  />
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="pending">
            <GatewayPendingCard
              title={t('GatewayHotspotPage.pending.title')}
              empty={t('GatewayHotspotPage.pending.empty')}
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

function OperatorsTable({ items }: { items: Array<Record<string, unknown>> }) {
  const { t } = useTranslation('gateway');
  if (items.length === 0) {
    return (
      <EmptyState icon={Users} title={t('GatewayHotspotPage.operators.empty')} />
    );
  }
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{t('GatewayHotspotPage.operators.columns.username')}</TableHead>
          <TableHead>{t('GatewayHotspotPage.operators.columns.role')}</TableHead>
          <TableHead>{t('GatewayHotspotPage.operators.columns.portal')}</TableHead>
          <TableHead>{t('GatewayHotspotPage.operators.columns.notes')}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {items.map((it, i) => (
          <TableRow key={i}>
            <TableCell className="font-medium">
              {String(it.username ?? it.name ?? '-')}
            </TableCell>
            <TableCell>
              <Badge variant="outline">
                {String(it.role ?? it.type ?? '-')}
              </Badge>
            </TableCell>
            <TableCell className="font-mono text-xs">
              {String(it.portalId ?? it.portal_id ?? '-')}
            </TableCell>
            <TableCell className="text-xs text-muted-foreground">
              {String(it.note ?? it.notes ?? '')}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

function FreeAuthTable({ items }: { items: Array<Record<string, unknown>> }) {
  const { t } = useTranslation('gateway');
  if (items.length === 0) {
    return (
      <EmptyState
        icon={KeyRound}
        title={t('GatewayHotspotPage.freeAuth.empty')}
      />
    );
  }
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{t('GatewayHotspotPage.freeAuth.columns.name')}</TableHead>
          <TableHead>{t('GatewayHotspotPage.freeAuth.columns.status')}</TableHead>
          <TableHead>{t('GatewayHotspotPage.freeAuth.columns.match')}</TableHead>
          <TableHead>{t('GatewayHotspotPage.freeAuth.columns.id')}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {items.map((it, i) => (
          <TableRow key={i}>
            <TableCell className="font-medium">
              {String(it.name ?? '-')}
            </TableCell>
            <TableCell>
              <Badge variant={controllerState(it) === 'enabled' ? 'default' : 'secondary'}>
                {statusText(t, controllerState(it))}
              </Badge>
            </TableCell>
            <TableCell className="text-xs text-muted-foreground max-w-md truncate">
              {String(it.matchType ?? it.match ?? '-')}
            </TableCell>
            <TableCell className="font-mono text-xs">
              {String(it.id ?? '-')}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
