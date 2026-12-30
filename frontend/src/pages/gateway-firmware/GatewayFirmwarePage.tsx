// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Gateway Firmware page, controller-side firmware management for the
 * managed gateway (Omada today). Distinct from FreeSDN's own
 * /firmware page which tracks locally-stored firmware images for our
 * device inventory.
 *
 * Read paths run live against the controller. Writes (upgrade now,
 * batch upgrade, schedule CRUD) are STAGED, they show up in the
 * "Pending" tab and only push to the controller when an operator
 * applies them on the Pending changes page, which read-only mode refuses.
 */

import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { isControllerUnreachable } from '@/lib/api/client';
import { useQuery } from '@tanstack/react-query';
import {
  HardDrive,
  Calendar,
  History,
  Package,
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
import { gatewayFirmwareApi } from '@/lib/api/gatewayFirmware';
import { everyController } from '@/lib/api/everyRow';
import { useSiteStore } from '@/stores/siteStore';
import { useGatewayScope } from '@/hooks/useGatewayScope';
import { GatewayControllerSitePicker } from './GatewayControllerSitePicker';
import { GatewayPendingCard } from './GatewayPendingCard';
import { controllerTime } from './controllerValue';
import { statusText } from '@/lib/statusText';

/** This page's tabs, first is the default (see useGatewayScope). */
const SCOPE_TABS = ['available', 'schedules', 'history', 'pending'] as const;

export default function GatewayFirmwarePage() {
  const { t } = useTranslation('gateway');
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const { controllerId, setControllerId, siteId, setSiteId, tab, setTab } = useGatewayScope(SCOPE_TABS);

  const ready = controllerId && siteId;

  // Fetch controllers (for picker)
  const { data: controllersResp, isLoading: controllersLoading, error: controllersError, refetch: refetchControllers } = useQuery({
    queryKey: ['controllers', 'for-firmware', selectedSiteId],
    queryFn: async () => ({ data: await everyController(selectedSiteId ?? undefined, 'omada') }),
  });
  const controllers =
    (controllersResp?.data as { items?: unknown[] })?.items ?? [];

  // Live: available firmware images
  const availableQuery = useQuery({
    queryKey: ['gw-firmware-available', controllerId, siteId],
    queryFn: () => gatewayFirmwareApi.getAvailable(controllerId!, siteId!),
    enabled: !!ready,
  });

  // Live: schedules
  const schedulesQuery = useQuery({
    queryKey: ['gw-firmware-schedules', controllerId, siteId],
    queryFn: () => gatewayFirmwareApi.listSchedules(controllerId!, siteId!),
    enabled: !!ready,
  });

  // Live: history
  const historyQuery = useQuery({
    queryKey: ['gw-firmware-history', controllerId, siteId],
    queryFn: () =>
      gatewayFirmwareApi.getHistory(controllerId!, siteId!, { limit: 50 }),
    enabled: !!ready,
  });

  // Pending changes
  const pendingQuery = useQuery({
    queryKey: ['gw-firmware-pending', controllerId, siteId],
    queryFn: () =>
      gatewayFirmwareApi.listPendingChanges(controllerId!, siteId!),
    enabled: !!ready,
    refetchInterval: 30_000,
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('GatewayFirmwarePage.header.title')}
        description={t('GatewayFirmwarePage.header.description')}
        icon={HardDrive}
      />

      <Card>
        <CardHeader>
          <CardTitle className="text-base">
            {t('GatewayFirmwarePage.target.title')}
          </CardTitle>
          <CardDescription>
            {t('GatewayFirmwarePage.target.description')}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <GatewayControllerSitePicker
            loading={controllersLoading}
            error={controllersError}
            onRetry={() => void refetchControllers()}
            controllers={controllers as Array<{ id: string; name: string; site_id?: string }>}
            controllerId={controllerId}
            onControllerChange={setControllerId}
            siteId={siteId}
            onSiteChange={setSiteId}
          />
        </CardContent>
      </Card>

      {!ready && !controllersLoading && !controllersError && (
        <EmptyState
          icon={HardDrive}
          title={t('GatewayFirmwarePage.notReady.title')}
          description={t('GatewayFirmwarePage.notReady.description')}
        />
      )}

      {ready && (
        <Tabs value={tab} onValueChange={setTab} className="w-full">
          <TabsList>
            <TabsTrigger value="available">
              <Package className="mr-2 h-4 w-4" /> {t('GatewayFirmwarePage.tabs.available')}
            </TabsTrigger>
            <TabsTrigger value="schedules">
              <Calendar className="mr-2 h-4 w-4" /> {t('GatewayFirmwarePage.tabs.schedules')}
            </TabsTrigger>
            <TabsTrigger value="history">
              <History className="mr-2 h-4 w-4" /> {t('GatewayFirmwarePage.tabs.history')}
            </TabsTrigger>
            <TabsTrigger value="pending">
              <Clock className="mr-2 h-4 w-4" /> {t('GatewayFirmwarePage.tabs.pending')}
              {pendingQuery.data?.data?.length ? (
                <Badge variant="secondary" className="ml-2">
                  {pendingQuery.data.data.length}
                </Badge>
              ) : null}
            </TabsTrigger>
          </TabsList>

          <TabsContent value="available">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">
                  {t('GatewayFirmwarePage.available.title')}
                </CardTitle>
              </CardHeader>
              <CardContent>
                {availableQuery.isLoading ? (
                  <Skeleton className="h-32 w-full" />
                ) : availableQuery.isError ? (
                  <ErrorState
                    error={availableQuery.error}
                    message={
                    isControllerUnreachable(availableQuery.error)
                      ? t('GatewayControllerSitePicker.unreachable')
                      : t('GatewayFirmwarePage.available.loadError')
                  }
                    onRetry={() => {
                      availableQuery.refetch();
                    }}
                  />
                ) : (
                  <FirmwareTable
                    items={
                      ((availableQuery.data?.data as { items?: unknown[] })
                        ?.items ?? []) as Array<Record<string, unknown>>
                    }
                  />
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="schedules">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">
                  {t('GatewayFirmwarePage.schedules.title')}
                </CardTitle>
                <CardDescription>
                  {t('GatewayFirmwarePage.schedules.description')}{' '}
                  <Link
                    to={`/gateway/pending?${new URLSearchParams({ controller: controllerId, site: siteId })}`}
                    className="text-primary underline"
                  >
                    {t('GatewayPendingCard.open')}
                  </Link>
                </CardDescription>
              </CardHeader>
              <CardContent>
                {schedulesQuery.isLoading ? (
                  <Skeleton className="h-32 w-full" />
                ) : schedulesQuery.isError ? (
                  <ErrorState
                    error={schedulesQuery.error}
                    message={
                    isControllerUnreachable(schedulesQuery.error)
                      ? t('GatewayControllerSitePicker.unreachable')
                      : t('GatewayFirmwarePage.schedules.loadError')
                  }
                    onRetry={() => {
                      schedulesQuery.refetch();
                    }}
                  />
                ) : (
                  <SchedulesTable
                    items={
                      ((schedulesQuery.data?.data as { items?: unknown[] })
                        ?.items ?? []) as Array<Record<string, unknown>>
                    }
                  />
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="history">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">
                  {t('GatewayFirmwarePage.history.title')}
                </CardTitle>
              </CardHeader>
              <CardContent>
                {historyQuery.isLoading ? (
                  <Skeleton className="h-32 w-full" />
                ) : historyQuery.isError ? (
                  <ErrorState
                    error={historyQuery.error}
                    message={
                    isControllerUnreachable(historyQuery.error)
                      ? t('GatewayControllerSitePicker.unreachable')
                      : t('GatewayFirmwarePage.history.loadError')
                  }
                    onRetry={() => {
                      historyQuery.refetch();
                    }}
                  />
                ) : (
                  <HistoryTable
                    items={
                      ((historyQuery.data?.data as { items?: unknown[] })
                        ?.items ?? []) as Array<Record<string, unknown>>
                    }
                  />
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="pending">
            <GatewayPendingCard
              title={t('GatewayFirmwarePage.pending.title')}
              empty={t('GatewayFirmwarePage.pending.empty')}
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

// ── Helper tables ─────────────────────────────────────────────────────

function FirmwareTable({ items }: { items: Array<Record<string, unknown>> }) {
  const { t } = useTranslation('gateway');
  if (items.length === 0) {
    return (
      <EmptyState
        icon={Package}
        title={t('GatewayFirmwarePage.firmwareTable.emptyTitle')}
      />
    );
  }
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{t('GatewayFirmwarePage.firmwareTable.model')}</TableHead>
          <TableHead>{t('GatewayFirmwarePage.firmwareTable.version')}</TableHead>
          <TableHead>{t('GatewayFirmwarePage.firmwareTable.released')}</TableHead>
          <TableHead>{t('GatewayFirmwarePage.firmwareTable.notes')}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {items.map((it, i) => (
          <TableRow key={i}>
            <TableCell className="font-medium">{String(it.model ?? '-')}</TableCell>
            <TableCell>
              <Badge variant="outline">{String(it.version ?? '-')}</Badge>
            </TableCell>
            <TableCell className="whitespace-nowrap">{controllerTime(it.releaseDate)}</TableCell>
            <TableCell className="min-w-[16rem] max-w-md whitespace-normal break-words">
              {String(it.releaseNotes ?? '')}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

/** A schedule without a cron line has a recurrence (daily, weekly, monthly) and a time of day. */
function scheduleTime(t: (key: string, options: { defaultValue: string }) => string, it: Record<string, unknown>): string {
  const often = it.recurrence ? t(`GatewayFirmwarePage.schedulesTable.recurrence.${String(it.recurrence)}`, { defaultValue: String(it.recurrence) }) : '';
  return [often, it.timeOfDay].filter(Boolean).join(' ');
}

function SchedulesTable({ items }: { items: Array<Record<string, unknown>> }) {
  const { t } = useTranslation('gateway');
  if (items.length === 0) {
    return (
      <EmptyState
        icon={Calendar}
        title={t('GatewayFirmwarePage.schedulesTable.emptyTitle')}
        description={t('GatewayFirmwarePage.schedulesTable.emptyDescription')}
      />
    );
  }
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{t('GatewayFirmwarePage.schedulesTable.name')}</TableHead>
          <TableHead>{t('GatewayFirmwarePage.schedulesTable.models')}</TableHead>
          <TableHead>{t('GatewayFirmwarePage.schedulesTable.when')}</TableHead>
          <TableHead>{t('GatewayFirmwarePage.schedulesTable.stableOnly')}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {items.map((it, i) => (
          <TableRow key={i}>
            <TableCell className="font-medium">{String(it.name ?? '-')}</TableCell>
            <TableCell>
              {Array.isArray(it.deviceModels)
                ? (it.deviceModels as unknown[]).join(', ')
                : '-'}
            </TableCell>
            <TableCell>
              {String(it.cron ?? (scheduleTime(t, it) || '-'))}
            </TableCell>
            <TableCell>
              {it.stableOnly == null
                ? '-'
                : it.stableOnly
                  ? t('GatewayFirmwarePage.common.yes')
                  : t('GatewayFirmwarePage.common.no')}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

function HistoryTable({ items }: { items: Array<Record<string, unknown>> }) {
  const { t } = useTranslation('gateway');
  if (items.length === 0) {
    return (
      <EmptyState
        icon={History}
        title={t('GatewayFirmwarePage.historyTable.emptyTitle')}
      />
    );
  }
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{t('GatewayFirmwarePage.historyTable.device')}</TableHead>
          <TableHead>{t('GatewayFirmwarePage.historyTable.fromTo')}</TableHead>
          <TableHead>{t('GatewayFirmwarePage.historyTable.status')}</TableHead>
          <TableHead>{t('GatewayFirmwarePage.historyTable.when')}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {items.map((it, i) => {
          // The controller's words are success, fail and in-progress: an upgrade that runs is not a failure.
          const status = String(it.status ?? '').toLowerCase();
          const word = ({ fail: 'failed', 'in-progress': 'in_progress' } as Record<string, string>)[status];
          const tone = status === 'success' ? 'default' : /fail|error/.test(status) ? 'destructive' : 'secondary';
          return (
            <TableRow key={i}>
              <TableCell className="whitespace-nowrap font-mono text-xs">
                {String(it.deviceMac ?? '-')}
              </TableCell>
              <TableCell>
                <span className="text-muted-foreground">
                  {String(it.fromVersion ?? '?')}
                </span>{' '}
                → <span>{String(it.toVersion ?? '?')}</span>
              </TableCell>
              <TableCell>
                <Badge variant={tone}>
                  {statusText(t, word ?? (it.status == null ? null : String(it.status)))}
                </Badge>
              </TableCell>
              <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                {controllerTime(it.completedAt ?? it.startedAt)}
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}
