// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { CardContent } from '@/components/ui/card';
import { useParams } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { InlineErrorBanner } from '@/components/ui/empty-state';
import { useGatewayReadErrors, useUnsupportedGatewayReads } from './unsupportedGatewayReads';

/**
 * A live panel that is loading, waiting out a busy gateway, or failed.
 * ``busy`` (the read's last answer was a device-busy 503 and it is being
 * retried) says so calmly instead of showing a plain spinner. When ``read`` (the query key's third part,
 * e.g. 'monit') last answered 501, the gateway cannot answer it at all: it says so, with no retry, since
 * asking again cannot change it.
 */
export function GatewayLiveReadNotice({ loading = false, busy = false, onRetry, read }: { loading?: boolean; busy?: boolean; onRetry?: () => void; read?: string }) {
  const { t } = useTranslation('firewall');
  const { id } = useParams<{ id: string }>();
  const unsupported = useUnsupportedGatewayReads(id);
  if (!loading && read && unsupported.has(read)) return <CardContent><GatewayNotSupported /></CardContent>;
  return <CardContent>
    {loading ? <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><RefreshCw className="h-4 w-4 animate-spin motion-reduce:animate-none" />{busy ? t('GatewayLiveRead.busy') : t('GatewayLiveRead.loading')}</p>
      : <div role="alert" className="space-y-3"><p className="text-sm text-muted-foreground">{t('GatewayLiveRead.unavailable')}</p>{onRetry && <Button variant="outline" size="sm" onClick={onRetry}>{t('GatewayLiveRead.retry')}</Button>}</div>}
  </CardContent>;
}

/** A read whose answer is still on its way: a table's emptyState or a card's body until the gateway replies. */
export function GatewayReading() {
  const { t } = useTranslation('firewall');
  return (
    <p role="status" className="flex items-center justify-center gap-2 text-sm text-muted-foreground">
      <RefreshCw className="h-4 w-4 animate-spin motion-reduce:animate-none" />
      {t('GatewayLiveRead.reading')}
    </p>
  );
}

/** A read this gateway cannot answer (HTTP 501). Also a table's emptyState. */
export function GatewayNotSupported() {
  const { t } = useTranslation('firewall');
  return <p role="status" className="text-sm text-muted-foreground">{t('GatewayLiveRead.notSupported')}</p>;
}

/**
 * A read this gateway failed (502, 504...): not an empty list. Generic on purpose: the device's reason is not
 * reflected into the page. Also a table's emptyState, so a table never says "none" while the device could not be read.
 */
export function GatewayReadFailed({ onRetry }: { onRetry?: () => void }) {
  const { t } = useTranslation('firewall');
  return (
    <div role="alert" className="flex flex-col items-center gap-2 text-center">
      <p className="text-sm text-muted-foreground">{t('GatewayLiveRead.readFailed')}</p>
      {onRetry && <Button variant="outline" size="sm" onClick={onRetry}>{t('GatewayLiveRead.retry')}</Button>}
    </div>
  );
}

/**
 * A read the gateway answered with an empty list. A gateway table's emptyState after a successful read, in place
 * of the generic "No items found ... will appear here once added", which reads as if FreeSDN had not looked.
 */
export function GatewayReturnedNone() {
  const { t } = useTranslation('firewall');
  return <p role="status" className="text-sm text-muted-foreground">{t('GatewayLiveRead.none')}</p>;
}

/**
 * The main reads of the tabs, and those whose card is left out when they fail. Any other read says it in its own
 * table or card.
 */
const NOTED_READS: ReadonlySet<string> = new Set([
  'status', 'firewall-rules', 'nat-rules', 'interfaces', 'services', 'vpn', 'wireguard', 'dhcp', 'kea-dhcpv4-leases',
  'dns-overrides', 'aliases', 'static-routes', 'ids-alerts', 'backups',
  'ipsec-status', 'wg-handshakes', 'ids-status', 'temperature', 'disk-usage', 'traffic', 'pf-info', 'health-check',
]);

/**
 * Over the tabs of a gateway, for every vendor: something of the open tab could not be read. Either a card is
 * missing, or a table still shows its earlier answer. What the gateway cannot answer at all (501) is no failure.
 */
export function GatewayReadProblems({ gatewayId }: { gatewayId: string }) {
  const { t } = useTranslation('firewall');
  const queryClient = useQueryClient();
  const errors = useGatewayReadErrors(gatewayId);
  const failed = [...errors].filter(([read, e]) => e.active && !e.unsupported && (e.kept || NOTED_READS.has(read))).map(([read]) => read);
  if (failed.length === 0) return null;
  return (
    <InlineErrorBanner onRetry={() => failed.forEach((read) => void queryClient.refetchQueries({ queryKey: ['gateways', gatewayId, read], type: 'active' }))}>
      {t('GatewayDetailPage.errors.partialLoad')}
    </InlineErrorBanner>
  );
}
