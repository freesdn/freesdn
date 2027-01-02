// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayIdsTab · IDS/IPS settings, alerts, rulesets, rules, plus CrowdSec.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Owns the
 * idsAlertColumns definition (only used here) and receives all IDS data plus
 * IDS-control / per-rule-toggle / clear-alerts callbacks via props.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { hostPort } from '@/lib/hostUrl';
import { GatewayLiveReadNotice } from './GatewayLiveReadNotice';
import { idsRuleEnabled } from './idsRuleEnabled';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Pencil, Play, RefreshCw, RotateCcw, ShieldAlert, Square, Trash2 } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { ListCapNote } from '@/components/ui/list-cap-note';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { useGatewayNotSupported, useGatewayReadNotice, useGatewayTableEmpty } from './useGatewayNotSupported';
import { idsServiceState } from './idsServiceState';
import { formatDateTime } from '@/lib/formatLocale';
import { flagOn } from '@/lib/vendorFlag';
import { vendorWord } from './vendorWords';
import { NewTabHint } from '@/components/ui/new-tab-hint';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { DateTimeText } from '@/components/ui/date-time-text';

export type IdsAction = 'start' | 'stop' | 'restart' | 'update-rules';

/** An address and port as "ip:port"; the port left off when the alert has none (ICMP, or not sent). */
function endpoint(ip: unknown, port: unknown): string {
  const host = typeof ip === 'string' ? ip.trim() : '';
  if (!host) return '-';
  return hostPort(host, port === null || port === undefined ? port : String(port));
}

/** Enabled rulesets first (OPNsense offers 68 and most are off), then by name. */
function rulesetOrder(a: any, b: any): number {
  const on = Number(idsRuleEnabled(b.enabled)) - Number(idsRuleEnabled(a.enabled));
  return on || String(a.name ?? '').localeCompare(String(b.name ?? ''));
}

/** The firewall's download time: a parsable date reads in the user's locale, anything else as sent. */
function downloadedAt(value: unknown): string | null {
  const text = typeof value === 'string' ? value.trim() : '';
  if (!text) return null;
  const at = Date.parse(text.replace(/^(\d{4})\/(\d{2})\/(\d{2})/, '$1-$2-$3'));
  return Number.isFinite(at) ? formatDateTime(new Date(at)) : text;
}

/** Only a web address becomes a link; the firewall sends this field. */
function docsUrl(value: unknown): string | null {
  return typeof value === 'string' && /^https?:\/\//i.test(value) ? value : null;
}

export interface GatewayIdsTabProps {
  idsStatusData: any;
  idsSettings: Record<string, any>;
  idsAlerts: any[];
  /** The gateway's own number of alerts, and whether it holds more than were read; absent on an older server. */
  idsAlertsCount?: number;
  idsAlertsTruncated?: boolean;
  idsAlertsLoading: boolean;
  idsRulesetsData: any;
  idsRulesData: any;
  idsRulesLoading: boolean;
  crowdsecData: any;
  crowdsecLoading: boolean;
  crowdsecError?: boolean;
  onRetryCrowdsec?: () => void;
  /** The four IDS writes are left out together for a vendor without them (pfSense). */
  onControl?: (action: IdsAction) => void;
  onEditSettings?: () => void;
  onClearAlerts?: () => void;
  onToggleRule?: (sid: string, enabled?: boolean) => void;
}

// OPNsense's reads stopped at this many rows (backend opnsense/client.py) and the reply did not say how many there
// are: a full list is "the first 1000", not a count of the firewall's rules or alerts. A server that sends `truncated`
// counts them itself, and its answer comes before this guess.
const RULE_LIMIT = 1000;
const ALERT_LIMIT = 500;

export function GatewayIdsTab({
  idsStatusData,
  idsSettings,
  idsAlerts,
  idsAlertsCount,
  idsAlertsTruncated,
  idsAlertsLoading,
  idsRulesetsData,
  idsRulesData,
  idsRulesLoading,
  crowdsecData,
  crowdsecLoading,
  crowdsecError,
  onRetryCrowdsec,
  onControl,
  onEditSettings,
  onClearAlerts,
  onToggleRule,
}: GatewayIdsTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const readNotice = useGatewayReadNotice();
  const notSupported = useGatewayNotSupported();
  const tableEmpty = useGatewayTableEmpty();
  const alertsCut = typeof idsAlertsTruncated === 'boolean' ? idsAlertsTruncated : idsAlerts.length >= ALERT_LIMIT;
  // None is an answer only once the gateway gave it: not while it is asked, after a failed read, or when it cannot.
  const alertsRead = idsAlerts.length > 0 || !(idsAlertsLoading || readNotice('ids-alerts') || notSupported('ids-alerts'));
  const idsRules: any[] = idsRulesData?.data?.rules || [];
  const rulesSaid = typeof idsRulesData?.data?.truncated === 'boolean';
  const rulesCut = rulesSaid ? idsRulesData.data.truncated : idsRules.length >= RULE_LIMIT;
  // Confirmations for destructive / long-running IDS actions.
  const [showClearAlerts, setShowClearAlerts] = useState(false);
  const [showUpdateRules, setShowUpdateRules] = useState(false);

  const idsAlertColumns: DataTableColumn<any>[] = [
    { id: 'timestamp', header: t('GatewayIdsTab.alertColumns.time'), accessorFn: (r: any) => r.timestamp || r.date || '-', sortable: true, className: 'min-w-32', cell: (r: any) => (
      r.timestamp ? <DateTimeText value={new Date(r.timestamp)} className="text-xs" /> : <span className="text-xs">{r.date || '-'}</span>
    )},
    { id: 'severity', phoneLead: true, header: t('GatewayIdsTab.alertColumns.severity'), cell: (r: any) => (
      <Badge variant={r.severity === 'critical' || r.severity === 'high' || r.severity === 1 ? 'destructive' : r.severity === 'medium' || r.severity === 2 ? 'default' : 'secondary'}>
        {vendorWord(t, 'severity', r.severity) || '-'}
      </Badge>
    )},
    // The adapter's NormalizedIDSAlert: source_ip / source_port, destination_ip / destination_port, alert_msg.
    // Suricata's own names (src_ip, alert.signature) stay as a fallback.
    { id: 'source', header: t('GatewayIdsTab.alertColumns.source'), accessorFn: (r: any) => endpoint(r.source_ip || r.src_ip, r.source_port ?? r.src_port) },
    { id: 'dest', header: t('GatewayIdsTab.alertColumns.destination'), accessorFn: (r: any) => endpoint(r.destination_ip || r.dst_ip || r.dest_ip, r.destination_port ?? r.dst_port ?? r.dest_port) },
    { id: 'signature', phoneLead: true, header: t('GatewayIdsTab.alertColumns.signature'), accessorFn: (r: any) => r.alert_msg || r.alert?.signature || r.signature || r.msg || '-' },
    { id: 'action', header: t('GatewayIdsTab.alertColumns.action'), accessorFn: (r: any) => vendorWord(t, 'alertAction', r.alert?.action || r.action) || '-' },
  ];

  return (
    <>
      {/* IDS Settings Card */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          {/* Wraps: at 390 px the four service buttons ran 236 px past the screen edge, out of reach. */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2"><ShieldAlert className="h-4 w-4" /> {t('GatewayIdsTab.settings.title')}</CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              {idsServiceState(idsStatusData?.data?.status) && (
                <Badge variant={idsServiceState(idsStatusData?.data?.status) === 'running' ? 'default' : 'secondary'}>
                  {t(`GatewayIdsTab.status.${idsServiceState(idsStatusData?.data?.status)}`)}
                </Badge>
              )}
              {onControl && (
                <>
                  <Button disabled={!mayWrite} size="sm" variant="outline" onClick={() => onControl('start')}>
                    <Play className="h-3 w-3 mr-1" /> {t('GatewayIdsTab.actions.start')}
                  </Button>
                  <Button disabled={!mayWrite} size="sm" variant="outline" onClick={() => onControl('stop')}>
                    <Square className="h-3 w-3 mr-1" /> {t('GatewayIdsTab.actions.stop')}
                  </Button>
                  <Button disabled={!mayWrite} size="sm" variant="outline" onClick={() => onControl('restart')}>
                    <RotateCcw className="h-3 w-3 mr-1" /> {t('GatewayIdsTab.actions.restart')}
                  </Button>
                  <Button disabled={!mayWrite} size="sm" variant="outline" onClick={() => setShowUpdateRules(true)}>
                    <RefreshCw className="h-3 w-3 mr-1" /> {t('GatewayIdsTab.actions.updateRules')}
                  </Button>
                </>
              )}
              {onEditSettings && (
                // The edit form starts from the gateway's settings and Update writes every field: opened before they
                // were read (still reading, or the read failed) it offered IDS off with no interfaces, and Update
                // wrote that to the gateway.
                <DisabledReason reason={Object.keys(idsSettings).length > 0 ? undefined : t('GatewayIdsTab.actions.editNeedsRead')}>
                  <Button size="sm" variant="outline" onClick={onEditSettings} disabled={!mayWrite || Object.keys(idsSettings).length === 0}>
                    <Pencil className="h-4 w-4 mr-1" /> {t('GatewayIdsTab.actions.edit')}
                  </Button>
                </DisabledReason>
              )}
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {Object.keys(idsSettings).length > 0 ? (
            <dl className="grid grid-cols-1 gap-x-8 gap-y-2 text-sm sm:grid-cols-2">
              {[
                ['enabled', t('GatewayIdsTab.settings.fields.enabled'), idsSettings.enabled != null ? (flagOn(idsSettings.enabled) ? t('GatewayIdsTab.common.yes') : t('GatewayIdsTab.common.no')) : '-'],
                ['ipsMode', t('GatewayIdsTab.settings.fields.ipsMode'), idsSettings.ips_mode != null ? (idsSettings.ips_mode ? t('GatewayIdsTab.settings.values.activeDrop') : t('GatewayIdsTab.settings.values.alertOnly')) : '-'],
                ['patternMatcher', t('GatewayIdsTab.settings.fields.patternMatcher'), idsSettings.pattern_matcher || '-'],
                ['interfaces', t('GatewayIdsTab.settings.fields.interfaces'), Array.isArray(idsSettings.interfaces) ? idsSettings.interfaces.join(', ') : '-'],
              ].map(([key, label, val]) => (
                <div key={key as string} className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd className="min-w-0 break-words text-right font-medium">{val}</dd>
                </div>
              ))}
            </dl>
          ) : (
            readNotice('ids-settings') ?? <p className="text-sm text-muted-foreground py-4 text-center">{t('GatewayIdsTab.settings.empty')}</p>
          )}
        </CardContent>
      </Card>
      {/* IDS Alerts */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle>{!alertsRead ? t('GatewayIdsTab.alerts.titleUnread') : t(alertsCut ? 'GatewayIdsTab.alerts.titleFirst' : 'GatewayIdsTab.alerts.title', { count: idsAlerts.length })}</CardTitle>
              <CardDescription>{t(alertsCut && idsAlertsTruncated === undefined ? 'GatewayIdsTab.alerts.descriptionFirst' : 'GatewayIdsTab.alerts.description')}</CardDescription>
              {idsAlertsTruncated && <ListCapNote shown={idsAlerts.length} total={idsAlertsCount} className="mt-1" />}
            </div>
            {onClearAlerts && (
              <Button disabled={!mayWrite} variant="destructive" size="sm" onClick={() => setShowClearAlerts(true)}>
                <Trash2 className="h-4 w-4 mr-1" /> {t('GatewayIdsTab.actions.clearAlerts')}
              </Button>
            )}
          </div>
        </CardHeader>
        <DataTable data={idsAlerts} emptyState={tableEmpty('ids-alerts')} columns={idsAlertColumns} isLoading={idsAlertsLoading} searchable searchPlaceholder={t('GatewayIdsTab.alerts.searchPlaceholder')} embedded />
      </Card>
      {/* IDS Rulesets: shown once the read answers (an empty list is the firewall's answer), or with its notice */}
      {(() => {
        const rulesets: any[] = Array.isArray(idsRulesetsData?.data?.rulesets) ? [...idsRulesetsData.data.rulesets].sort(rulesetOrder) : [];
        const answered = Array.isArray(idsRulesetsData?.data?.rulesets);
        const notice = answered || notSupported('ids-rulesets') ? undefined : readNotice('ids-rulesets');
        if (!answered && !notice) return null;
        const enabled = rulesets.filter((r) => idsRuleEnabled(r.enabled)).length;
        return (
          <Card className="border-border/50">
            <CardHeader className="pb-4">
              <CardTitle>{t('GatewayIdsTab.rulesets.title')}</CardTitle>
              <CardDescription>
                {answered && rulesets.length > 0
                  ? t('GatewayIdsTab.rulesets.summary', { enabled, count: rulesets.length })
                  : t('GatewayIdsTab.rulesets.description')}
              </CardDescription>
            </CardHeader>
            {notice ? (
              <CardContent>{notice}</CardContent>
            ) : (
              <DataTable
                data={rulesets} emptyState={tableEmpty('ids-rulesets')}
                columns={[
                  { header: t('GatewayIdsTab.rulesets.columns.name'), accessorKey: 'name', cell: (r: any) => <span className="font-mono text-xs">{r.name}</span> },
                  {
                    header: t('GatewayIdsTab.rulesets.columns.description'), accessorKey: 'description',
                    cell: (r: any) => {
                      const url = docsUrl(r.documentation_url);
                      return (
                        <div className="space-y-0.5">
                          <div>{r.description || '-'}</div>
                          {url && (
                            <a href={url} target="_blank" rel="noopener noreferrer" className="text-xs text-primary hover:underline">
                              {t('GatewayIdsTab.rulesets.documentation')}
                              <NewTabHint />
                            </a>
                          )}
                        </div>
                      );
                    },
                  },
                  { header: t('GatewayIdsTab.rulesets.columns.enabled'), accessorKey: 'enabled', cell: (r: any) => <Badge variant={idsRuleEnabled(r.enabled) ? 'default' : 'secondary'}>{idsRuleEnabled(r.enabled) ? t('GatewayIdsTab.common.yes') : t('GatewayIdsTab.common.no')}</Badge> },
                  {
                    header: t('GatewayIdsTab.rulesets.columns.downloaded'), accessorKey: 'downloaded',
                    cell: (r: any) => {
                      const at = downloadedAt(r.downloaded);
                      return at
                        ? <span className="whitespace-nowrap">{at}</span>
                        : <span className="text-muted-foreground">{t('GatewayIdsTab.rulesets.notDownloaded')}</span>;
                    },
                  },
                ] as DataTableColumn<any>[]}
                searchable
                embedded
              />
            )}
          </Card>
        );
      })()}
      {/* IDS Rules */}
      {idsRules.length > 0 && (
        <Card className="border-border/50">
          <CardHeader className="pb-4">
            <CardTitle>{t(rulesCut ? 'GatewayIdsTab.rules.titleFirst' : 'GatewayIdsTab.rules.title', { count: rulesCut ? idsRules.length : idsRulesData.data.count || 0 })}</CardTitle>
            <CardDescription>{t(rulesCut && !rulesSaid ? 'GatewayIdsTab.rules.descriptionFirst' : 'GatewayIdsTab.rules.description')}</CardDescription>
            {rulesSaid && rulesCut && <ListCapNote shown={idsRules.length} total={idsRulesData.data.count} className="mt-1" />}
          </CardHeader>
          <DataTable
            data={idsRules} emptyState={tableEmpty('ids-rules')}
            isLoading={idsRulesLoading}
            columns={[
              { header: t('GatewayIdsTab.rules.columns.sid'), accessorKey: 'sid' },
              { header: t('GatewayIdsTab.rules.columns.description'), accessorKey: 'msg' },
              { header: t('GatewayIdsTab.rules.columns.severity'), accessorKey: 'severity' },
              { header: t('GatewayIdsTab.rules.columns.enabled'), accessorKey: 'enabled', cell: (r: any) => <Badge variant={idsRuleEnabled(r.enabled) ? 'default' : 'secondary'}>{idsRuleEnabled(r.enabled) ? t('GatewayIdsTab.common.yes') : t('GatewayIdsTab.common.no')}</Badge> },
              { header: t('GatewayIdsTab.rules.columns.actions'), id: 'actions', cell: (r: any) => onToggleRule && (
                <Button
                  disabled={!mayWrite}
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    const on = idsRuleEnabled(r.enabled);
                    onToggleRule(r.sid, on === undefined ? undefined : !on);
                  }}
                >
                  {t('GatewayIdsTab.rules.toggle')}
                </Button>
              )},
            ] as DataTableColumn<any>[]}
            searchable
            searchPlaceholder={t('GatewayIdsTab.rules.searchPlaceholder')}
            embedded
          />
        </Card>
      )}

      {/* ─── CrowdSec IPS ───────────────────────────────────── */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayIdsTab.crowdsec.title')}</CardTitle>
          <CardDescription>{t('GatewayIdsTab.crowdsec.description')}</CardDescription>
        </CardHeader>
        {crowdsecLoading ? (
          <GatewayLiveReadNotice loading />
        ) : crowdsecError || !crowdsecData ? (
          <GatewayLiveReadNotice read="crowdsec" onRetry={onRetryCrowdsec} />
        ) : (() => {
          const cs = crowdsecData?.data?.crowdsec || {};

          const alerts = cs.alerts || [];
          const decisions = cs.decisions || [];
          return (
            <CardContent noOffset className="space-y-4">
              <dl className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                <div>
                  <dt className="text-muted-foreground">{t('GatewayIdsTab.crowdsec.service')}</dt>
                  <dd><Badge variant={cs.running ? 'default' : 'secondary'}>{cs.running ? t('GatewayLiveRead.running') : t('GatewayLiveRead.stopped')}</Badge></dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t('GatewayIdsTab.crowdsec.alerts')}</dt>
                  <dd className="font-medium">{cs.alert_total ?? alerts.length}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t('GatewayIdsTab.crowdsec.activeDecisions')}</dt>
                  <dd className="font-medium">{cs.decision_total ?? decisions.length}</dd>
                </div>
              </dl>
              {cs.alert_truncated && <p role="status" className="text-sm text-muted-foreground">{t('GatewayIdsTab.crowdsec.alertWindow', { count: cs.alert_total, shown: alerts.length, total: cs.alert_total })}</p>}
              {cs.decision_truncated && <p role="status" className="text-sm text-muted-foreground">{t('GatewayIdsTab.crowdsec.decisionWindow', { count: cs.decision_total, shown: decisions.length, total: cs.decision_total })}</p>}
              {decisions.length > 0 && (
                <div>
                  <h3 className="text-sm font-medium mb-2">{t('GatewayIdsTab.crowdsec.activeDecisions')}</h3>
                  <div className="overflow-auto max-h-[200px] rounded border">
                    <table className="w-full text-xs">
                      <thead className="bg-muted sticky top-0"><tr><th className="px-3 py-2 text-left">{t('GatewayIdsTab.crowdsec.columns.ipRange')}</th><th className="px-3 py-2 text-left">{t('GatewayIdsTab.crowdsec.columns.source')}</th><th className="px-3 py-2 text-left">{t('GatewayIdsTab.crowdsec.columns.action')}</th><th className="px-3 py-2 text-left">{t('GatewayIdsTab.crowdsec.columns.expires')}</th></tr></thead>
                      <tbody>
                        {decisions.map((d: any, i: number) => (
                          <tr key={i} className="border-t"><td className="px-3 py-1.5 font-mono">{d.value || d.ip}</td><td className="px-3 py-1.5">{d.origin || d.scope || '-'}</td><td className="px-3 py-1.5">{d.type || d.action}</td><td className="px-3 py-1.5">{d.duration || '-'}</td></tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </CardContent>
          );
        })()}
      </Card>

      {/* Clear Alerts Confirmation */}
      <AlertDialog open={showClearAlerts} onOpenChange={setShowClearAlerts}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('GatewayIdsTab.dialogs.clearAlerts.title')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('GatewayIdsTab.dialogs.clearAlerts.description')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('GatewayIdsTab.actions.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                onClearAlerts?.();
                setShowClearAlerts(false);
              }}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {t('GatewayIdsTab.actions.clearAlerts')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Update Rules Confirmation */}
      <AlertDialog open={showUpdateRules} onOpenChange={setShowUpdateRules}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('GatewayIdsTab.dialogs.updateRules.title')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('GatewayIdsTab.dialogs.updateRules.description')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('GatewayIdsTab.actions.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                onControl?.('update-rules');
                setShowUpdateRules(false);
              }}
            >
              {t('GatewayIdsTab.actions.updateRules')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
