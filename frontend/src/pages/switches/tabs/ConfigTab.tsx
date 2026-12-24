// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * ConfigTab · STP/RSTP, IGMP snooping, port mirroring, QoS, DHCP snooping,
 * and ACL rules tables for the switch detail view.
 *
 * Extracted from SwitchesPage as part of the monolith breakup. Purely
 * presentational; receives all data via props from the parent's queries.
 */
import { Shield } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge } from '@/components/ui/badge';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type {
  STPConfig,
  ACLRule,
  IGMPConfig,
  MirrorConfig,
  QoSConfig,
  DHCPSnoopingConfig,
} from '@/lib/api';
import { formatUnit } from '@/lib/duration';
import { humanizeValue, statusText } from '@/lib/statusText';
import { ruleActionVariant } from '@/lib/ruleAction';
import { ReadState, wasRead, type CardRead } from './ReadState';

export interface ConfigTabProps {
  stp: CardRead;
  acl: CardRead;
  igmp: CardRead;
  mirror: CardRead;
  qos: CardRead;
  dhcpSnooping: CardRead;
}

export function ConfigTab({ stp, acl, igmp, mirror, qos, dhcpSnooping }: ConfigTabProps) {
  const { t } = useTranslation('switches');
  // An empty answer is one the controller did not fill in: every value below shows "-" then.
  const stpConfig = (stp.data ?? {}) as Partial<STPConfig>;
  const igmpConfig = (igmp.data ?? {}) as Partial<IGMPConfig>;
  const mirrorConfig = (mirror.data ?? {}) as Partial<MirrorConfig>;
  const qosConfig = (qos.data ?? {}) as Partial<QoSConfig>;
  const dhcpSnoopingConfig = (dhcpSnooping.data ?? {}) as Partial<DHCPSnoopingConfig>;
  const aclRules = (acl.data ?? []) as ACLRule[];
  const seconds = (n: number | undefined) => (n == null ? '-' : formatUnit(n, 'second'));
  /** A state the controller may not have reported. */
  const flag = (on: boolean | undefined, yes: string, no: string) =>
    on == null
      ? <span className="text-sm font-medium">-</span>
      : <Badge variant={on ? 'default' : 'secondary'}>{on ? yes : no}</Badge>;
  const enabledText = (on: boolean | undefined) =>
    on == null ? '-' : on ? t('ConfigTab.common.enabled') : t('ConfigTab.common.disabled');
  return (
    <>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* STP Config */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm font-medium">{t('ConfigTab.stp.title')}</CardTitle>
            <CardDescription>{t('ConfigTab.stp.description')}</CardDescription>
          </CardHeader>
          <CardContent>
            <ReadState read={stp} loading={t('ConfigTab.stp.loading')}>
              <div className="space-y-3">
                {[
                  { label: t('ConfigTab.stp.mode'), value: stpConfig.mode != null && String(stpConfig.mode) !== '' ? String(stpConfig.mode).toUpperCase() : '-' },
                  { label: t('ConfigTab.stp.priority'), value: String(stpConfig.priority ?? '-') },
                  { label: t('ConfigTab.stp.helloTime'), value: seconds(stpConfig.hello_time) },
                  { label: t('ConfigTab.stp.forwardDelay'), value: seconds(stpConfig.forward_delay) },
                  { label: t('ConfigTab.stp.maxAge'), value: seconds(stpConfig.max_age) },
                  { label: t('ConfigTab.stp.rootBridge'), value: stpConfig.root_bridge || '-' },
                ].map((row) => (
                  <div key={row.label} className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{row.label}</span>
                    <span className="font-medium">{row.value}</span>
                  </div>
                ))}
              </div>
            </ReadState>
          </CardContent>
        </Card>

        {/* IGMP Snooping */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm font-medium">{t('ConfigTab.igmp.title')}</CardTitle>
            <CardDescription>{t('ConfigTab.igmp.description')}</CardDescription>
          </CardHeader>
          <CardContent>
            <ReadState read={igmp} loading={t('ConfigTab.igmp.loading')}>
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-muted-foreground">{t('ConfigTab.igmp.enabled')}</span>
                  {flag(igmpConfig.enabled, t('ConfigTab.common.on'), t('ConfigTab.common.off'))}
                </div>
                {[
                  { label: t('ConfigTab.igmp.version'), value: String(igmpConfig.version ?? '-') },
                  { label: t('ConfigTab.igmp.fastLeave'), value: enabledText(igmpConfig.fast_leave) },
                  { label: t('ConfigTab.igmp.querier'), value: enabledText(igmpConfig.querier) },
                  { label: t('ConfigTab.igmp.queryInterval'), value: seconds(igmpConfig.query_interval) },
                ].map((row) => (
                  <div key={row.label} className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{row.label}</span>
                    <span className="font-medium">{row.value}</span>
                  </div>
                ))}
              </div>
            </ReadState>
          </CardContent>
        </Card>

        {/* Port Mirroring */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm font-medium">{t('ConfigTab.mirror.title')}</CardTitle>
            <CardDescription>{t('ConfigTab.mirror.description')}</CardDescription>
          </CardHeader>
          <CardContent>
            <ReadState read={mirror} loading={t('ConfigTab.mirror.loading')}>
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-muted-foreground">{t('ConfigTab.common.status')}</span>
                  {flag(mirrorConfig.enabled, t('ConfigTab.common.active'), t('ConfigTab.common.inactive'))}
                </div>
                {mirrorConfig.destination_port !== undefined && (
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('ConfigTab.mirror.destinationPort')}</span>
                    <span className="font-medium">{t('ConfigTab.mirror.portValue', { port: mirrorConfig.destination_port })}</span>
                  </div>
                )}
                {mirrorConfig.source_ports?.length ? (
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('ConfigTab.mirror.sourcePorts')}</span>
                    <span className="font-medium">{mirrorConfig.source_ports?.join(', ')}</span>
                  </div>
                ) : null}
                {mirrorConfig.direction && (
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('ConfigTab.common.direction')}</span>
                    <span className="font-medium">{humanizeValue(String(mirrorConfig.direction))}</span>
                  </div>
                )}
              </div>
            </ReadState>
          </CardContent>
        </Card>

        {/* QoS Config */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm font-medium">{t('ConfigTab.qos.title')}</CardTitle>
            <CardDescription>{t('ConfigTab.qos.description')}</CardDescription>
          </CardHeader>
          <CardContent>
            <ReadState read={qos} loading={t('ConfigTab.qos.loading')}>
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-muted-foreground">{t('ConfigTab.common.status')}</span>
                  {flag(qosConfig.enabled, t('ConfigTab.common.enabled'), t('ConfigTab.common.disabled'))}
                </div>
                {qosConfig.mode && (
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('ConfigTab.qos.mode')}</span>
                    <span className="font-medium">{humanizeValue(String(qosConfig.mode))}</span>
                  </div>
                )}
                {qosConfig.trust_mode && (
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('ConfigTab.qos.trustMode')}</span>
                    <span className="font-medium">{humanizeValue(String(qosConfig.trust_mode))}</span>
                  </div>
                )}
              </div>
            </ReadState>
          </CardContent>
        </Card>

        {/* DHCP Snooping */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm font-medium">{t('ConfigTab.dhcp.title')}</CardTitle>
            <CardDescription>{t('ConfigTab.dhcp.description')}</CardDescription>
          </CardHeader>
          <CardContent>
            <ReadState read={dhcpSnooping} loading={t('ConfigTab.dhcp.loading')}>
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-muted-foreground">{t('ConfigTab.common.status')}</span>
                  {flag(dhcpSnoopingConfig.enabled, t('ConfigTab.common.enabled'), t('ConfigTab.common.disabled'))}
                </div>
                {dhcpSnoopingConfig.verify_mac !== undefined && (
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('ConfigTab.dhcp.verifyMac')}</span>
                    <span className="font-medium">{dhcpSnoopingConfig.verify_mac ? t('ConfigTab.common.yes') : t('ConfigTab.common.no')}</span>
                  </div>
                )}
                {dhcpSnoopingConfig.trusted_ports?.length ? (
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('ConfigTab.dhcp.trustedPorts')}</span>
                    <span className="font-medium">{dhcpSnoopingConfig.trusted_ports?.join(', ')}</span>
                  </div>
                ) : null}
              </div>
            </ReadState>
          </CardContent>
        </Card>
      </div>

      {/* ACL Rules Table */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-sm font-medium flex items-center gap-2">
            <Shield className="h-4 w-4" />
            {t('ConfigTab.acl.title')}
          </CardTitle>
          {wasRead(acl) && aclRules.length > 0 && <CardDescription>{t('ConfigTab.acl.rulesConfigured', { count: aclRules.length })}</CardDescription>}
        </CardHeader>
        <CardContent>
          <ReadState read={acl} loading={t('ConfigTab.acl.loading')}>
          {aclRules.length ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>#</TableHead>
                  <TableHead>{t('ConfigTab.acl.columns.name')}</TableHead>
                  <TableHead>{t('ConfigTab.acl.columns.action')}</TableHead>
                  <TableHead>{t('ConfigTab.acl.columns.protocol')}</TableHead>
                  <TableHead>{t('ConfigTab.acl.columns.source')}</TableHead>
                  <TableHead>{t('ConfigTab.acl.columns.destination')}</TableHead>
                  <TableHead>{t('ConfigTab.acl.columns.direction')}</TableHead>
                  <TableHead>{t('ConfigTab.acl.columns.status')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {aclRules.map((rule, i) => (
                  <TableRow key={rule.id || i}>
                    <TableCell>{rule.index ?? i + 1}</TableCell>
                    <TableCell className="font-medium">{rule.name || '-'}</TableCell>
                    <TableCell>
                      <Badge variant={ruleActionVariant(rule.action)} className="text-xs">
                        {statusText(t, rule.action)}
                      </Badge>
                    </TableCell>
                    <TableCell>{rule.protocol || t('ConfigTab.acl.any')}</TableCell>
                    <TableCell className="font-mono text-xs">
                      {rule.src_ip ? `${rule.src_ip}${rule.src_port ? `:${rule.src_port}` : ''}` : t('ConfigTab.acl.any')}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {rule.dst_ip ? `${rule.dst_ip}${rule.dst_port ? `:${rule.dst_port}` : ''}` : t('ConfigTab.acl.any')}
                    </TableCell>
                    <TableCell>{rule.direction ? humanizeValue(rule.direction) : '-'}</TableCell>
                    <TableCell>
                      <Badge variant={rule.enabled ? 'default' : 'secondary'} className="text-xs">
                        {rule.enabled ? t('ConfigTab.common.active') : t('ConfigTab.common.disabled')}
                      </Badge>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            // The controller part answers an empty list for a failed read too, so "none" is not certain.
            <p className="text-sm text-muted-foreground py-4 text-center">{t('ConfigTab.acl.empty')}</p>
          )}
          </ReadState>
        </CardContent>
      </Card>
    </>
  );
}
