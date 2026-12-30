// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayDiagnosticsTab · ping/traceroute/DNS lookup utilities + active PF states.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Owns its
 * own host-input state but receives the three diagnostic mutations and the
 * connections data via props.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Activity, Loader2, Route, Search, Terminal } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { Input } from '@/components/ui/input';
import { useGatewayTableEmpty } from './useGatewayNotSupported';
import { DiagnosticResult } from '@/components/diagnostics/DiagnosticResult';
import { formatBytes } from '@/lib/bytes';
import { formatLocale } from '@/lib/formatLocale';

export interface DiagnosticMutation {
  data?: any;
  isPending: boolean;
  mutate: (host: string) => void;
}

export interface GatewayDiagnosticsTabProps {
  ping: DiagnosticMutation;
  /** Left out where the gateway has no such probe (pfSense): no button. */
  traceroute?: DiagnosticMutation;
  dnsLookup?: DiagnosticMutation;
  connectionsData?: any;
  connectionsLoading?: boolean;
  /** False where the adapter has no connection-table read (MikroTik): only the probes show. */
  showConnections?: boolean;
}

export function GatewayDiagnosticsTab({
  ping,
  traceroute,
  dnsLookup,
  connectionsData,
  connectionsLoading = false,
  showConnections = true,
}: GatewayDiagnosticsTabProps) {
  const { t } = useTranslation('firewall');
  // The server asks for "write" at the gateway's site: the gateway sends the packets.
  const mayTest = useMayWrite('firewall.view', undefined, 'write');
  const tableEmpty = useGatewayTableEmpty();
  const [diagHost, setDiagHost] = useState('');
  const connections: any[] = connectionsData?.data?.connections || [];
  const cut = connectionsData?.data?.truncated === true;
  const total = new Intl.NumberFormat(formatLocale()).format(connectionsData?.data?.count ?? 0);

  return (
    <>
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2"><Terminal className="h-4 w-4" /> {t('GatewayDiagnosticsTab.diagnostics.title')}</CardTitle>
          <CardDescription>{traceroute && dnsLookup ? t('GatewayDiagnosticsTab.diagnostics.description') : t('GatewayDiagnosticsTab.diagnostics.descriptionPing')}</CardDescription>
        </CardHeader>
        <CardContent>
          {/* Wraps: at 390 px the host box was a 26 px stub and DNS lookup ran past the card. */}
          <div className="flex flex-wrap items-center gap-3 mb-4">
            <Input
              aria-label={t('GatewayDiagnosticsTab.diagnostics.hostPlaceholder')}
              placeholder={t('GatewayDiagnosticsTab.diagnostics.hostPlaceholder')}
              value={diagHost}
              onChange={(e) => setDiagHost(e.target.value)}
              className="basis-full sm:flex-1 sm:basis-0"
            />
            <Button size="sm" onClick={() => ping.mutate(diagHost)} disabled={!mayTest || !diagHost || ping.isPending}>
              {ping.isPending ? <Loader2 className="h-4 w-4 animate-spin mr-1" /> : <Activity className="h-4 w-4 mr-1" />}
              {t('GatewayDiagnosticsTab.actions.ping')}
            </Button>
            {traceroute && (
              <Button size="sm" variant="outline" onClick={() => traceroute.mutate(diagHost)} disabled={!mayTest || !diagHost || traceroute.isPending}>
                {traceroute.isPending ? <Loader2 className="h-4 w-4 animate-spin mr-1" /> : <Route className="h-4 w-4 mr-1" />}
                {t('GatewayDiagnosticsTab.actions.traceroute')}
              </Button>
            )}
            {dnsLookup && (
              <Button size="sm" variant="outline" onClick={() => dnsLookup.mutate(diagHost)} disabled={!mayTest || !diagHost || dnsLookup.isPending}>
                {dnsLookup.isPending ? <Loader2 className="h-4 w-4 animate-spin mr-1" /> : <Search className="h-4 w-4 mr-1" />}
                {t('GatewayDiagnosticsTab.actions.dnsLookup')}
              </Button>
            )}
          </div>

          {/* Ping Result */}
          {ping.data && (
            <div className="mb-3">
              <p className="text-xs font-medium text-muted-foreground mb-1">{t('GatewayDiagnosticsTab.results.ping')}</p>
              <DiagnosticResult value={ping.data.data?.result ?? ping.data.data} />
            </div>
          )}

          {/* Traceroute Result */}
          {traceroute?.data && (
            <div className="mb-3">
              <p className="text-xs font-medium text-muted-foreground mb-1">{t('GatewayDiagnosticsTab.results.traceroute')}</p>
              <DiagnosticResult value={traceroute.data.data?.result ?? traceroute.data.data} />
            </div>
          )}

          {/* DNS Lookup Result */}
          {dnsLookup?.data && (
            <div>
              <p className="text-xs font-medium text-muted-foreground mb-1">{t('GatewayDiagnosticsTab.results.dnsLookup')}</p>
              <DiagnosticResult value={dnsLookup.data.data?.result ?? dnsLookup.data.data} />
            </div>
          )}
        </CardContent>
      </Card>

      {/* Active Connections */}
      {showConnections && (
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayDiagnosticsTab.connections.title')}</CardTitle>
          <CardDescription>{t('GatewayDiagnosticsTab.connections.description')}</CardDescription>
          {cut && connections.length > 0 && (
            <p className="text-sm text-muted-foreground" role="status">
              {t('GatewayDiagnosticsTab.connections.truncated', {
                shown: new Intl.NumberFormat(formatLocale()).format(connections.length),
                total,
              })}
            </p>
          )}
        </CardHeader>
        <DataTable
          data={connections}
          // Only their number came (an OpenWrt login that may not read the list): that is not "none".
          emptyState={cut ? <p className="py-8 text-center text-sm text-muted-foreground">{t('GatewayDiagnosticsTab.connections.notListed', { total })}</p> : tableEmpty('connections')}
          isLoading={connectionsLoading}
          columns={connectionColumns(t, connections)}
          searchable
          searchPlaceholder={t('GatewayDiagnosticsTab.connections.searchPlaceholder')}
          embedded
        />
      </Card>
      )}
    </>
  );
}

const mono = (v: unknown) => <span className="font-mono text-xs">{typeof v === 'string' && v ? v : '-'}</span>;

/** pf's byte count (both directions), as a size; a value the gateway did not send reads "-". */
function stateBytes(v: unknown): string {
  const n = typeof v === 'number' ? v : typeof v === 'string' && v.trim() ? Number(v) : NaN;
  return Number.isFinite(n) && n >= 0 ? formatBytes(n) : '-';
}

/**
 * The state table's columns. Interface comes from both firewalls; OPNsense 26.x (`query_states`) adds the
 * translated address, shown under the source it replaces, and the matching rule, shown only when a row has one.
 */
function connectionColumns(t: (key: string, opts?: Record<string, unknown>) => string, rows: any[]): DataTableColumn<any>[] {
  const c = (key: string) => t(`GatewayDiagnosticsTab.connections.columns.${key}`);
  const some = (key: string) => rows.some((r) => typeof r?.[key] === 'string' && r[key].trim() !== '');
  return [
    { id: 'protocol', header: c('protocol'), accessorKey: 'protocol' },
    ...(some('interface') ? [{ id: 'interface', header: c('interface'), accessorKey: 'interface' }] : []),
    { id: 'source', header: c('source'), accessorKey: 'source', cell: (r: any) => (
      <div className="space-y-0.5">
        {mono(r.source)}
        {typeof r.nat === 'string' && r.nat && (
          <p className="font-mono text-xs text-muted-foreground whitespace-nowrap">{t('GatewayDiagnosticsTab.connections.natAs', { address: r.nat })}</p>
        )}
      </div>
    ) },
    { id: 'destination', header: c('destination'), accessorKey: 'destination', cell: (r: any) => mono(r.destination) },
    { id: 'state', header: c('state'), accessorKey: 'state', cell: (r: any) => <span className="text-xs">{r.state || '-'}</span> },
    { id: 'direction', header: c('direction'), accessorKey: 'direction' },
    { id: 'bytes', header: c('bytes'), accessorFn: (r: any) => (typeof r.bytes === 'number' ? r.bytes : -1), cell: (r: any) => <span className="tabular-nums whitespace-nowrap">{stateBytes(r.bytes)}</span>, sortable: true },
    ...(some('rule') ? [{ id: 'rule', header: c('rule'), accessorKey: 'rule', cell: (r: any) => (
      <span className="block max-w-36 truncate" title={r.rule || undefined}>{r.rule || '-'}</span>
    ) }] : []),
    // How long the state has lived and how long until pf drops it idle, as the firewall writes them (hh:mm:ss).
    ...(some('age') ? [{ id: 'age', header: c('age'), accessorKey: 'age', cell: (r: any) => <span className="tabular-nums whitespace-nowrap">{r.age || '-'}</span> }] : []),
    ...(some('expires_in') ? [{ id: 'expires_in', header: c('expiresIn'), accessorKey: 'expires_in', cell: (r: any) => <span className="tabular-nums whitespace-nowrap">{r.expires_in || '-'}</span> }] : []),
  ] as DataTableColumn<any>[];
}
