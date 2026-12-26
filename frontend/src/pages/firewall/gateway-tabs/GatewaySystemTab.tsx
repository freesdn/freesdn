// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewaySystemTab · installed packages/plugins, cron jobs, trust store
 * (certs/CAs/CRLs), ACME / Let's Encrypt, syslog destinations, HA / config sync,
 * certificate lifecycle warnings, plus three top-of-tab actions
 * (Check Updates · Download Config · Halt).
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Receives
 * all data via props and exposes three write callbacks (the parent owns the
 * shared writeOp helper that handles toast + queryClient invalidation).
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { useTranslation } from 'react-i18next';
import { Activity, Archive, Lock, Power, RefreshCw, ScrollText, Search, Shield } from 'lucide-react';
import { useMayExportConfig, useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { ObjectView } from '@/components/object-view/ObjectView';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { Skeleton } from '@/components/ui/skeleton';
import { useConfirm } from '@/hooks';
import { useGatewayNotSupported, useGatewayReadNotice, useGatewayTableEmpty } from './useGatewayNotSupported';
import { formatDateTime } from '@/lib/formatLocale';
import { flagOn } from '@/lib/vendorFlag';
import { DESCRIPTION_COLUMN } from './gatewayColumns';
import { keyLabel } from '@/lib/statusText';

export interface GatewaySystemTabProps {
  gatewayId: string;
  packagesData: any;
  packagesLoading: boolean;
  /** OPNsense's firmware changelogs (`GET firmware/changelog`); the card shows only with `showChangelog`. */
  changelogData?: any;
  showChangelog?: boolean;
  pluginsData: any;
  cronData: any;
  cronLoading: boolean;
  trustData: any;
  trustLoading: boolean;
  trustError: boolean;
  onRetryTrust: () => void;
  acmeData: any;
  acmeLoading: boolean;
  acmeError: boolean;
  onRetryAcme: () => void;
  syslogData: any;
  syslogLoading: boolean;
  haStatusData: any;
  haStatusLoading: boolean;
  certExpiryData: any;
  certExpiryLoading: boolean;
  certExpiryError: boolean;
  onRetryCertificateExpiry: () => void;
  /** Each left out for a vendor whose adapter has no such action (pfSense). */
  onCheckUpdates?: () => void;
  onDownloadConfig?: () => void;
  isDownloadingConfig?: boolean;
  onHaltGateway: () => void;
}

function validTrustInventory(data: any, gatewayId: string, kind: 'trust' | 'acme'): boolean {
  if (!data || data.gateway_id !== gatewayId) return false;
  const inventory = data[kind];
  if (!inventory || typeof inventory !== 'object' || Array.isArray(inventory)) return false;
  const keys = kind === 'trust' ? ['certificates', 'certificate_authorities', 'crls'] : ['certificates', 'accounts', 'validations', 'actions'];
  if (!keys.every((key) => Array.isArray(inventory[key]) && inventory[key].every((row: any) =>
    row && typeof row === 'object' && !Array.isArray(row) && typeof row.uuid === 'string' && row.uuid.trim() &&
    Object.values(row).every((value) => value === null || typeof value === 'string' || typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value)))
  ))) return false;
  const counts = kind === 'trust'
    ? [['cert_count', 'certificates'], ['ca_count', 'certificate_authorities'], ['crl_count', 'crls']]
    : [['cert_count', 'certificates'], ['account_count', 'accounts']];
  if (!counts.every(([count, key]) => Number.isSafeInteger(inventory[count]) && inventory[count] === inventory[key].length)) return false;
  return kind === 'trust' || (
    typeof inventory.settings?.enabled === 'boolean' && typeof inventory.settings?.auto_renewal === 'boolean' &&
    [...inventory.certificates, ...inventory.accounts].every((row: any) => typeof row.enabled === 'boolean')
  );
}

/** pfSense writes certificate dates as "YYYY-MM-DD HH:MM:SS" in UTC, OPNsense as epoch seconds; anything unparseable is shown as given. */
function certDate(value: unknown): string {
  if (typeof value === 'number') return certDate(String(value));
  if (typeof value !== 'string' || !value.trim()) return '-';
  if (/^\d{9,11}$/.test(value.trim())) return formatDateTime(new Date(Number(value) * 1000), 'date');
  const parsed = Date.parse(value.trim().replace(' ', 'T') + (/[zZ]|[+-]\d\d:?\d\d$/.test(value.trim()) ? '' : 'Z'));
  return Number.isFinite(parsed) ? formatDateTime(new Date(parsed), 'date') : value;
}

/** OPNsense keeps the ACME last-update time as epoch seconds in a string; anything else is shown as given. */
function acmeTime(value: unknown): string {
  if (typeof value !== 'string' || !value.trim()) return '-';
  if (!/^\d{9,11}$/.test(value.trim())) return value;
  return formatDateTime(new Date(Number(value) * 1000));
}

function validCertificateSummary(data: any, gatewayId: string): boolean {
  if (!data || data.gateway_id !== gatewayId || data.days_threshold !== 30) return false;
  const counts = [data.total_certificates, data.valid_count, data.unknown_count];
  if (!counts.every((value) => Number.isSafeInteger(value) && value >= 0)) return false;
  const rowsValid = (rows: any, status: string) => Array.isArray(rows) && rows.every((row) => {
    if (!row || typeof row !== 'object' || Array.isArray(row) || row.status !== status ||
      typeof row.name !== 'string' || typeof row.common_name !== 'string') return false;
    return status === 'unknown'
      ? row.expires === null && row.days_remaining === null
      : typeof row.expires === 'string' && Number.isFinite(Date.parse(row.expires)) && Number.isSafeInteger(row.days_remaining);
  });
  if (!rowsValid(data.expired, 'expired') || !rowsValid(data.expiring_soon, 'expiring_soon') || !rowsValid(data.unknown, 'unknown')) return false;
  const warnings = data.expired.length + data.expiring_soon.length + data.unknown.length;
  return data.unknown_count === data.unknown.length &&
    data.total_certificates === data.valid_count + warnings && data.needs_attention === (warnings > 0);
}

export function GatewaySystemTab({
  gatewayId,
  packagesData,
  packagesLoading,
  changelogData,
  showChangelog = false,
  pluginsData,
  cronData,
  cronLoading,
  trustData,
  trustLoading,
  trustError,
  onRetryTrust,
  acmeData,
  acmeLoading,
  acmeError,
  onRetryAcme,
  syslogData,
  syslogLoading,
  haStatusData,
  haStatusLoading,
  certExpiryData,
  certExpiryLoading,
  certExpiryError,
  onRetryCertificateExpiry,
  onCheckUpdates,
  onDownloadConfig,
  isDownloadingConfig = false,
  onHaltGateway,
}: GatewaySystemTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const mayAdmin = useMayWrite('firewall.admin');
  // The configuration file is for super admins: it holds every secret of the gateway.
  const mayDownload = useMayExportConfig();
  const notSupported = useGatewayNotSupported();
  const readNotice = useGatewayReadNotice();
  const tableEmpty = useGatewayTableEmpty();
  const confirm = useConfirm();
  return (
    <>
      {/* Wraps: in Spanish the row was wider than a phone and Halt ran off the screen. */}
      <div className="flex flex-wrap items-center gap-2">
        {onCheckUpdates && (
          <Button disabled={!mayWrite} variant="outline" size="sm" onClick={onCheckUpdates}>
            <Search className="h-4 w-4 mr-1" /> {t('GatewaySystemTab.actions.checkUpdates')}
          </Button>
        )}
        {onDownloadConfig && (
          <Button variant="outline" size="sm" onClick={onDownloadConfig} disabled={!mayDownload || isDownloadingConfig} aria-busy={isDownloadingConfig}>
            <Archive className="h-4 w-4 mr-1" /> {t('GatewaySystemTab.actions.downloadConfig')}
          </Button>
        )}
        <Button disabled={!mayAdmin} variant="destructive" size="sm" onClick={async () => {
          const ok = await confirm({
            title: t('GatewaySystemTab.actions.haltTitle'),
            description: t('GatewaySystemTab.actions.haltBody'),
            confirmLabel: t('GatewaySystemTab.actions.haltAction'),
            destructive: true,
          });
          if (ok) onHaltGateway();
        }}>
          <Power className="h-4 w-4 mr-1" /> {t('GatewaySystemTab.actions.halt')}
        </Button>
      </div>
      {onDownloadConfig && mayWrite && !mayDownload && (
        <p className="text-sm text-muted-foreground">{t('GatewayDetailPage.roleNotes.export')}</p>
      )}

      <Card className="border-border/50">
        <CardHeader className="pb-4"><CardTitle>{t('GatewaySystemTab.packages.title')}</CardTitle></CardHeader>
        <CardContent>
          {packagesLoading ? <Skeleton className="h-20" /> : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
              {(packagesData?.data?.packages || []).map((pkg: any, i: number) => (
                <div key={i} className="flex justify-between text-sm p-2 border rounded">
                  <span className="font-medium">{pkg.name || pkg}</span>
                  <span className="text-muted-foreground">{pkg.version || ''}</span>
                </div>
              ))}
              {(!packagesData?.data?.packages || packagesData.data.packages.length === 0) && (
                readNotice('packages') ?? <p className="text-sm text-muted-foreground col-span-full">{t('GatewaySystemTab.packages.empty')}</p>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {showChangelog && (() => {
        // The rows come as the firewall gives them (version and date known; any other key stays as OPNsense names it).
        const rows = changelogData?.data?.changelog?.changelog;
        return (
          <Card className="border-border/50">
            <CardHeader className="pb-4">
              <CardTitle>{t('GatewaySystemTab.changelog.title')}</CardTitle>
              <CardDescription>{t('GatewaySystemTab.changelog.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              {Array.isArray(rows) && rows.length > 0 ? (
                <ObjectView
                  value={rows}
                  labels={{ version: t('GatewaySystemTab.changelog.fields.version'), date: t('GatewaySystemTab.changelog.fields.date') }}
                />
              ) : (
                readNotice('firmware-changelog') ?? <p className="text-sm text-muted-foreground">{t('GatewaySystemTab.changelog.empty')}</p>
              )}
            </CardContent>
          </Card>
        );
      })()}

      <Card className="border-border/50">
        <CardHeader className="pb-4"><CardTitle>{t('GatewaySystemTab.plugins.title')}</CardTitle></CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
            {(pluginsData?.data?.plugins || []).map((p: any, i: number) => (
              <div key={i} className="flex justify-between text-sm p-2 border rounded">
                <span className="font-medium">{p.name || p}</span>
                <span className="text-muted-foreground">{p.version || ''}</span>
              </div>
            ))}
            {(!pluginsData?.data?.plugins || pluginsData.data.plugins.length === 0) && (
              readNotice('plugins') ?? <p className="text-sm text-muted-foreground col-span-full">{t('GatewaySystemTab.plugins.empty')}</p>
            )}
          </div>
        </CardContent>
      </Card>

      <Card className="border-border/50">
        <CardHeader className="pb-4"><CardTitle>{t('GatewaySystemTab.cron.title')}</CardTitle></CardHeader>
        <DataTable
          data={cronData?.data?.cron_jobs || []} emptyState={tableEmpty('cron-jobs')}
          isLoading={cronLoading}
          columns={[
            { id: 'description', className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('GatewaySystemTab.cron.columns.description'), accessorKey: 'description' },
            { id: 'schedule', header: t('GatewaySystemTab.cron.columns.schedule'), accessorFn: (r: any) => r.schedule || `${r.minutes || '*'} ${r.hours || '*'} ${r.days || '*'} ${r.months || '*'} ${r.weekdays || '*'}`, cell: (r: any) => <code>{r.schedule || `${r.minutes || '*'} ${r.hours || '*'} ${r.days || '*'} ${r.months || '*'} ${r.weekdays || '*'}`}</code> },
            { id: 'command', header: t('GatewaySystemTab.cron.columns.command'), accessorKey: 'command' },
            { id: 'enabled', header: t('GatewaySystemTab.cron.columns.enabled'), cell: (r: any) => <Badge variant={flagOn(r.enabled, true) ? 'default' : 'secondary'}>{flagOn(r.enabled, true) ? t('GatewaySystemTab.common.yes') : t('GatewaySystemTab.common.no')}</Badge> },
          ] as DataTableColumn<any>[]}
          embedded
        />
      </Card>

      {/* Certificate Management (Trust Store) */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2"><Lock className="h-4 w-4" /> {t('GatewaySystemTab.trust.title')}</CardTitle>
          <CardDescription>{t('GatewaySystemTab.trust.description')}</CardDescription>
        </CardHeader>
        {trustLoading ? (
          <CardContent><Skeleton className="h-24" /></CardContent>
        ) : notSupported('trust-overview') ? (
          <CardContent>{notSupported('trust-overview')}</CardContent>
        ) : trustError || !validTrustInventory(trustData?.data, gatewayId, 'trust') ? (
          <CardContent className="space-y-3" role="status">
            <p className="text-sm text-muted-foreground">{t('GatewaySystemTab.trust.unavailable')}</p>
            <Button variant="outline" size="sm" onClick={onRetryTrust}>{t('GatewaySystemTab.trust.retry')}</Button>
          </CardContent>
        ) : (() => {
          const trust = trustData?.data?.trust;
          const certs = trust?.certificates || [];
          // pfSense reports each certificate's valid_to; OPNsense does not, so the column shows only when present.
          const certsHaveExpiry = certs.some((c: any) => typeof c.valid_to === 'string' && c.valid_to.trim());
          // A gateway that does not say whether a certificate is in use gets "-", not "No". OPNsense says it as a string.
          const usedFlag = (v: unknown): boolean | undefined =>
            typeof v === 'boolean' ? v : typeof v === 'string' && /^(1|0|yes|no|true|false)$/i.test(v.trim()) ? flagOn(v) : undefined;
          const inUseBadge = (inUse: unknown) => {
            const used = usedFlag(inUse);
            return used === undefined ? '-' : <Badge variant={used ? 'default' : 'secondary'}>{used ? t('GatewaySystemTab.common.yes') : t('GatewaySystemTab.common.no')}</Badge>;
          };
          // Both adapters send key_type and key_size ("RSA", 2048); the table read key_length, so it showed "-".
          const keyText = (r: any): string => [r.key_type, r.key_size || r.key_length].filter((v) => v !== undefined && v !== null && String(v).trim() !== '').join(' ');
          const cas = trust?.certificate_authorities || [];
          // A certificate names its CA by refid (caref); show the CA's name where the gateway lists it.
          const caName = (c: any): string => c.ca || cas.find((a: any) => a.refid && a.refid === c.caref)?.descr || c.caref || '-';
          // A column no row reports (pfSense sends no key or in-use for a certificate) is left out, not filled with "-".
          const certsHaveKey = certs.some((c: any) => keyText(c) !== '');
          const certsHaveInUse = certs.some((c: any) => usedFlag(c.in_use) !== undefined);
          const casHaveKey = cas.some((c: any) => keyText(c) !== '');
          const casHaveInUse = cas.some((c: any) => usedFlag(c.in_use) !== undefined);
          const crls = trust.crls;
          return (
            <CardContent noOffset className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-4">
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold">{certs.length}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewaySystemTab.trust.certificates')}</p>
                </div>
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold">{cas.length}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewaySystemTab.trust.certificateAuthorities')}</p>
                </div>
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold">{crls.length}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewaySystemTab.trust.revocationLists')}</p>
                </div>
              </div>

              {cas.length > 0 && (
                <div>
                  <p className="text-sm font-medium mb-2">{t('GatewaySystemTab.trust.certificateAuthorities')}</p>
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead><tr className="border-b text-left text-muted-foreground">
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.trust.columns.name')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.trust.columns.dn')}</th>
                        {casHaveKey && <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.trust.columns.keyLength')}</th>}
                        {casHaveInUse && <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.trust.columns.inUse')}</th>}
                      </tr></thead>
                      <tbody>
                        {cas.map((ca: any, i: number) => (
                          <tr key={i} className="border-b last:border-0">
                            <td className="px-3 py-2 font-medium">{ca.descr || ca.name}</td>
                            <td title={ca.dn || ca.distinguished_name || ca.dn_commonname || '-'} className="px-3 py-2 text-xs font-mono truncate max-w-[250px]">{ca.dn || ca.distinguished_name || ca.dn_commonname || '-'}</td>
                            {casHaveKey && <td className="px-3 py-2 whitespace-nowrap">{keyText(ca) || '-'}</td>}
                            {casHaveInUse && <td className="px-3 py-2">{inUseBadge(ca.in_use)}</td>}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {certs.length > 0 && (
                <div>
                  <p className="text-sm font-medium mb-2">{t('GatewaySystemTab.trust.certificates')}</p>
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead><tr className="border-b text-left text-muted-foreground">
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.trust.columns.name')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.trust.columns.ca')}</th>
                        {certsHaveKey && <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.trust.columns.keyLength')}</th>}
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.trust.columns.type')}</th>
                        {certsHaveExpiry && <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.trust.columns.expires')}</th>}
                        {certsHaveInUse && <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.trust.columns.inUse')}</th>}
                      </tr></thead>
                      <tbody>
                        {certs.map((c: any, i: number) => (
                          <tr key={i} className="border-b last:border-0">
                            <td className="px-3 py-2 font-medium">{c.descr || c.name}</td>
                            <td className="px-3 py-2">{caName(c)}</td>
                            {certsHaveKey && <td className="px-3 py-2 whitespace-nowrap">{keyText(c) || '-'}</td>}
                            <td className="px-3 py-2">{c.type || '-'}</td>
                            {certsHaveExpiry && <td className="px-3 py-2 whitespace-nowrap">{certDate(c.valid_to)}</td>}
                            {certsHaveInUse && <td className="px-3 py-2">{inUseBadge(c.in_use)}</td>}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {certs.length === 0 && cas.length === 0 && crls.length === 0 && (
                notSupported('trust-overview') ?? <p className="text-sm text-muted-foreground text-center py-4">{t('GatewaySystemTab.trust.empty')}</p>
              )}
            </CardContent>
          );
        })()}
      </Card>

      {/* ACME / Let's Encrypt */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2"><Shield className="h-4 w-4" /> {t('GatewaySystemTab.acme.title')}</CardTitle>
          <CardDescription>{t('GatewaySystemTab.acme.description')}</CardDescription>
        </CardHeader>
        {acmeLoading ? (
          <CardContent><Skeleton className="h-24" /></CardContent>
        ) : notSupported('acme-overview') ? (
          <CardContent>{notSupported('acme-overview')}</CardContent>
        ) : acmeError || !validTrustInventory(acmeData?.data, gatewayId, 'acme') ? (
          <CardContent className="space-y-3" role="status">
            <p className="text-sm text-muted-foreground">{t('GatewaySystemTab.acme.unavailable')}</p>
            <Button variant="outline" size="sm" onClick={onRetryAcme}>{t('GatewaySystemTab.acme.retry')}</Button>
          </CardContent>
        ) : (() => {
          const acme = acmeData?.data?.acme;
          const acmeCerts = acme?.certificates || [];
          const accounts = acme?.accounts || [];
          const validations = acme?.validations || [];
          const actions = acme?.actions || [];
          return (
            <CardContent noOffset className="space-y-4">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold">{acmeCerts.length}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewaySystemTab.acme.certificates')}</p>
                </div>
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold">{accounts.length}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewaySystemTab.acme.accounts')}</p>
                </div>
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold">{validations.length}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewaySystemTab.acme.validations')}</p>
                </div>
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold">{actions.length}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewaySystemTab.acme.actions')}</p>
                </div>
              </div>

              {acmeCerts.length > 0 && (
                <div>
                  <p className="text-sm font-medium mb-2">{t('GatewaySystemTab.acme.certificatesHeading')}</p>
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead><tr className="border-b text-left text-muted-foreground">
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.acme.columns.name')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.acme.columns.domains')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.acme.columns.account')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.acme.columns.lastUpdate')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.acme.columns.status')}</th>
                      </tr></thead>
                      <tbody>
                        {acmeCerts.map((c: any, i: number) => (
                          <tr key={i} className="border-b last:border-0">
                            <td className="px-3 py-2 font-medium">{c.name || c.description}</td>
                            <td className="px-3 py-2 font-mono text-xs">{c.alt_names || '-'}</td>
                            <td className="px-3 py-2">{c.account || '-'}</td>
                            <td className="px-3 py-2 text-xs">{acmeTime(c.last_update)}</td>
                            <td className="px-3 py-2"><Badge variant={flagOn(c.enabled) ? 'default' : 'secondary'}>{flagOn(c.enabled) ? t('GatewaySystemTab.acme.enabled') : t('GatewaySystemTab.acme.disabled')}</Badge></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {accounts.length > 0 && (
                <div>
                  <p className="text-sm font-medium mb-2">{t('GatewaySystemTab.acme.accountsHeading')}</p>
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead><tr className="border-b text-left text-muted-foreground">
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.acme.columns.name')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.acme.columns.email')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.acme.columns.ca')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.acme.columns.status')}</th>
                      </tr></thead>
                      <tbody>
                        {accounts.map((a: any, i: number) => (
                          <tr key={i} className="border-b last:border-0">
                            <td className="px-3 py-2 font-medium">{a.name || a.description}</td>
                            <td className="px-3 py-2">{a.email || '-'}</td>
                            <td className="px-3 py-2">{a.ca || a.certificateAuthority || '-'}</td>
                            <td className="px-3 py-2"><Badge variant={flagOn(a.enabled) ? 'default' : 'secondary'}>{flagOn(a.enabled) ? t('GatewaySystemTab.acme.enabled') : t('GatewaySystemTab.acme.disabled')}</Badge></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {acmeCerts.length === 0 && accounts.length === 0 && validations.length === 0 && actions.length === 0 && (
                notSupported('acme-overview') ?? <p className="text-sm text-muted-foreground text-center py-4">{t('GatewaySystemTab.acme.empty')}</p>
              )}
            </CardContent>
          );
        })()}
      </Card>

      {/* Syslog Destinations */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2"><ScrollText className="h-4 w-4" /> {t('GatewaySystemTab.syslog.title')}</CardTitle>
          <CardDescription>{t('GatewaySystemTab.syslog.description')}</CardDescription>
        </CardHeader>
        {syslogLoading ? (
          <CardContent><Skeleton className="h-16" /></CardContent>
        ) : (() => {
          const dests = syslogData?.data?.syslog_destinations || [];
          return (
            <CardContent>
              {dests.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead><tr className="border-b text-left text-muted-foreground">
                      <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.syslog.columns.description')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.syslog.columns.transport')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.syslog.columns.hostname')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.syslog.columns.port')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.syslog.columns.level')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewaySystemTab.syslog.columns.status')}</th>
                    </tr></thead>
                    <tbody>
                      {dests.map((d: any, i: number) => (
                        <tr key={i} className="border-b last:border-0">
                          <td className="px-3 py-2 font-medium">{d.description || t('GatewaySystemTab.syslog.defaultDestination', { n: i + 1 })}</td>
                          <td className="px-3 py-2">{d.transport || '-'}</td>
                          <td className="px-3 py-2 font-mono text-xs">{d.hostname || '-'}</td>
                          <td className="px-3 py-2">{d.port || '-'}</td>
                          <td className="px-3 py-2">{d.level || '-'}</td>
                          <td className="px-3 py-2"><Badge variant={flagOn(d.enabled) ? 'default' : 'secondary'}>{flagOn(d.enabled) ? t('GatewaySystemTab.common.enabled') : t('GatewaySystemTab.common.disabled')}</Badge></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                readNotice('syslog') ?? <p className="text-sm text-muted-foreground text-center py-4">{t('GatewaySystemTab.syslog.empty')}</p>
              )}
            </CardContent>
          );
        })()}
      </Card>

      {/* HA / Config Sync Status */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2"><Activity className="h-4 w-4" /> {t('GatewaySystemTab.ha.title')}</CardTitle>
          <CardDescription>{t('GatewaySystemTab.ha.description')}</CardDescription>
        </CardHeader>
        {haStatusLoading ? (
          <CardContent><Skeleton className="h-16" /></CardContent>
        ) : (() => {
          // The OPNsense adapter (the only one with an HA read) answers `ha_settings`; reading `ha_status`
          // left this card saying HA was not available on every real OPNsense.
          const ha = haStatusData?.data?.ha_settings;
          if (!ha) return readNotice('ha-status') ? <CardContent>{readNotice('ha-status')}</CardContent> : (
            <CardContent>
              <p className="text-sm text-muted-foreground text-center py-4">{t('GatewaySystemTab.ha.empty')}</p>
            </CardContent>
          );
          return (
            <CardContent noOffset>
              <dl className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                {Object.entries(ha)
                  .filter(([, val]) => val !== null && val !== undefined && typeof val !== 'object')
                  .map(([key, val]) => (
                  <div key={key}>
                    <dt className="text-muted-foreground">{t(`GatewaySystemTab.ha.fields.${key}`, { defaultValue: keyLabel(key) })}</dt>
                    <dd className="font-medium">{typeof val === 'boolean' ? (val ? t('GatewaySystemTab.common.yes') : t('GatewaySystemTab.common.no')) : String(val ?? '-')}</dd>
                  </div>
                ))}
              </dl>
            </CardContent>
          );
        })()}
      </Card>

      {/* ─── Certificate Expiry ───────────────────────────────── */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2"><Lock className="h-4 w-4" /> {t('GatewaySystemTab.lifecycle.title')}</CardTitle>
          <CardDescription>{t('GatewaySystemTab.lifecycle.description')}</CardDescription>
        </CardHeader>
        {certExpiryLoading ? (
          <CardContent><div className="flex items-center gap-2 text-muted-foreground"><RefreshCw className="h-4 w-4 animate-spin" /> {t('GatewaySystemTab.lifecycle.checking')}</div></CardContent>
        ) : (() => {
          const ce = certExpiryData?.data;
          if (notSupported('cert-expiry')) return <CardContent>{notSupported('cert-expiry')}</CardContent>;
          if (certExpiryError || !validCertificateSummary(ce, gatewayId)) return (
            <CardContent className="space-y-3">
              <p role="alert" className="text-sm text-muted-foreground">{t('GatewaySystemTab.lifecycle.unavailable')}</p>
              <Button variant="outline" size="sm" onClick={onRetryCertificateExpiry}>{t('GatewaySystemTab.lifecycle.retry')}</Button>
            </CardContent>
          );
          const expired = ce.expired;
          const expiring = ce.expiring_soon;
          const unknown = ce.unknown;
          return (
            <CardContent className="space-y-4">
              <div className="grid grid-cols-2 md:grid-cols-5 gap-4 text-sm">
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold">{ce.total_certificates || 0}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewaySystemTab.lifecycle.totalCertificates')}</p>
                </div>
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold text-success">{ce.valid_count || 0}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewaySystemTab.lifecycle.valid')}</p>
                </div>
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold text-warning">{expiring.length}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewaySystemTab.lifecycle.expiringSoon')}</p>
                </div>
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold text-destructive">{expired.length}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewaySystemTab.lifecycle.expired')}</p>
                </div>
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold text-warning">{ce.unknown_count}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewaySystemTab.lifecycle.unknown')}</p>
                </div>
              </div>
              {unknown.length > 0 && <p role="alert" className="text-sm text-muted-foreground">{t('GatewaySystemTab.lifecycle.unknownExpiry')}</p>}
              {(expired.length > 0 || expiring.length > 0 || unknown.length > 0) && (
                <div className="overflow-auto max-h-[250px] rounded border">
                  <table className="w-full text-xs">
                    <thead className="bg-muted sticky top-0"><tr><th className="px-3 py-2 text-left">{t('GatewaySystemTab.lifecycle.columns.certificate')}</th><th className="px-3 py-2 text-left">{t('GatewaySystemTab.lifecycle.columns.cn')}</th><th className="px-3 py-2 text-left">{t('GatewaySystemTab.lifecycle.columns.status')}</th><th className="px-3 py-2 text-left">{t('GatewaySystemTab.lifecycle.columns.daysRemaining')}</th><th className="px-3 py-2 text-left">{t('GatewaySystemTab.lifecycle.columns.expires')}</th></tr></thead>
                    <tbody>
                      {[...expired, ...expiring, ...unknown].map((c: any, i: number) => (
                        <tr key={i} className="border-t">
                          <td className="px-3 py-1.5 font-medium">{c.name}</td>
                          <td className="px-3 py-1.5 font-mono">{c.common_name}</td>
                          <td className="px-3 py-1.5"><Badge variant={c.status === 'expired' ? 'destructive' : 'outline'}>{c.status === 'expired' ? t('GatewaySystemTab.lifecycle.expired') : c.status === 'unknown' ? t('GatewaySystemTab.lifecycle.unknown') : t('GatewaySystemTab.lifecycle.expiringSoon')}</Badge></td>
                          <td className="px-3 py-1.5 font-mono">{c.days_remaining ?? '-'}</td>
                          <td className="px-3 py-1.5">{c.expires === null ? '-' : formatDateTime(new Date(c.expires), 'date')}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {ce.total_certificates === 0 && <p className="text-sm text-muted-foreground">{t('GatewaySystemTab.lifecycle.empty')}</p>}
              {!ce.needs_attention && ce.total_certificates > 0 && <p className="text-sm text-muted-foreground">{t('GatewaySystemTab.lifecycle.allValid')}</p>}
            </CardContent>
          );
        })()}
      </Card>
    </>
  );
}
