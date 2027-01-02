// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hypervisor Module - Certificates Tab
 * Shows TLS certificate info for each Proxmox node with renew/upload actions.
 */
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueries } from '@tanstack/react-query';
import { useMayOperate } from '../useMayOperate';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { Shield, Upload, RefreshCw, Trash2 } from 'lucide-react';
import { hypervisorApi } from '@/lib/api';
import { NodesWithoutAnswer, nodeAnswers } from './NodesWithoutAnswer';
import { CertificateOperationDialog } from './dialogs/CertificateOperationDialog';
import type { HypervisorNode } from '@/lib/api';
import { formatDateTime } from '@/lib/formatLocale';
import { getApiErrorMessage } from '@/lib/api/errors';

interface CertificatesTabProps {
  controllerId: string;
  nodes: HypervisorNode[];
  onTracked: () => void;
}

interface CertInfo {
  filename?: string;
  subject?: string;
  issuer?: string;
  fingerprint?: string;
  notbefore?: string | number;
  notafter?: string | number;
  'public-key-type'?: string;
  'public-key-bits'?: number;
  san?: string[];
}

function formatCertDate(val: string | number | undefined): string {
  if (!val) return '-';
  const d = typeof val === 'number' ? new Date(val * 1000) : new Date(val);
  return Number.isFinite(d.getTime()) ? formatDateTime(d, 'date') : '-';
}

function daysUntilExpiry(val: string | number | undefined): number | null {
  if (!val) return null;
  const d = typeof val === 'number' ? new Date(val * 1000) : new Date(val);
  return Number.isFinite(d.getTime()) ? Math.floor((d.getTime() - Date.now()) / 86400000) : null;
}

function expiryBadge(val: string | number | undefined, t: (key: string, options?: Record<string, unknown>) => string) {
  const days = daysUntilExpiry(val);
  if (days === null) return <Badge variant="secondary">{t('CertificatesTab.status.unknown')}</Badge>;
  if (days < 0) return <Badge variant="destructive">{t('CertificatesTab.status.expired')}</Badge>;
  if (days < 30) return <Badge className="bg-warning text-warning-foreground">{t('CertificatesTab.status.daysLeft', { days })}</Badge>;
  return <Badge variant="secondary">{t('CertificatesTab.status.daysLeft', { days })}</Badge>;
}

export function CertificatesTab({ controllerId, nodes, onTracked }: CertificatesTabProps) {
  const { t } = useTranslation('hypervisor');
  const mayOperate = useMayOperate();
  const [intent, setIntent] = useState<{ node: string; action: 'upload' | 'delete' | 'renew' } | null>(null);

  // Several nodes and files have the same buttons; without the row they were all called "Renew" or "Upload".
  const named = (action: string, c: CertInfo & { _node: string }) => t('HypervisorPage.rowAction', { action, name: [c.filename, c._node].filter(Boolean).join(', ') });

  // Fetch certs for all nodes
  const nodeQueryResults = useQueries({
    queries: nodes.map((n) => ({
      queryKey: ['hypervisor', 'certificates', controllerId, n.node],
      queryFn: () => hypervisorApi.getNodeCertificates(controllerId, n.node),
      enabled: !!controllerId,
    })),
  });

  const isLoading = nodeQueryResults.some((q) => q.isLoading);
  const { failed, noneAnswered, retry } = nodeAnswers(nodes, nodeQueryResults);

  // Flatten certs with node info
  const allCerts: (CertInfo & { _node: string })[] = [];
  for (let i = 0; i < nodes.length; i++) {
    const items = (nodeQueryResults[i]?.data?.data as CertInfo[] | undefined) || [];
    for (const cert of items) {
      allCerts.push({ ...cert, _node: nodes[i].node });
    }
  }

  if (isLoading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-64" />
      </div>
    );
  }

  if (noneAnswered) {
    return <ErrorState message={getApiErrorMessage(failed[0].error, t('CertificatesTab.error.fetchFailed'))} onRetry={retry} />;
  }

  return (
    <div className="space-y-4">
      <NodesWithoutAnswer failed={failed} onRetry={retry} />
      <Card>
        <CardHeader className="pb-2">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-muted-foreground" />
            <CardTitle className="text-sm">{t('CertificatesTab.title')}</CardTitle>
          </div>
        </CardHeader>
        <CardContent className="p-0">
          {allCerts.length === 0 ? (
            <div className="py-4">
              <EmptyState icon={Shield} title={t('CertificatesTab.empty.title')} description={t('CertificatesTab.empty.description')} />
            </div>
          ) : (
            <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('CertificatesTab.columns.node')}</TableHead>
                  <TableHead>{t('CertificatesTab.columns.subject')}</TableHead>
                  <TableHead>{t('CertificatesTab.columns.expires')}</TableHead>
                  <TableHead>{t('CertificatesTab.columns.status')}</TableHead>
                  <TableHead>{t('CertificatesTab.columns.issuer')}</TableHead>
                  <TableHead>{t('CertificatesTab.columns.fingerprint')}</TableHead>
                  <TableHead>{t('CertificatesTab.columns.validFrom')}</TableHead>
                  <TableHead className="text-right">{t('CertificatesTab.columns.actions')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {allCerts.map((c, i) => (
                  <TableRow key={`${c._node}-${c.filename}-${i}`}>
                    <TableCell>
                      <Badge variant="outline" className="whitespace-nowrap">{c._node}</Badge>
                    </TableCell>
                    <TableCell className="text-sm max-w-48 truncate" title={c.subject || undefined}>{c.subject || '-'}</TableCell>
                    <TableCell className="text-sm whitespace-nowrap">{formatCertDate(c.notafter)}</TableCell>
                    <TableCell className="whitespace-nowrap">{expiryBadge(c.notafter, t)}</TableCell>
                    <TableCell className="text-sm max-w-48 truncate text-muted-foreground" title={c.issuer || undefined}>{c.issuer || '-'}</TableCell>
                    <TableCell className="font-mono text-xs max-w-32 truncate" title={c.fingerprint || undefined}>{c.fingerprint || '-'}</TableCell>
                    <TableCell className="text-sm whitespace-nowrap">{formatCertDate(c.notbefore)}</TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-1">
                        {c.filename === 'pveproxy-ssl.pem' && <><Button
                          disabled={!mayOperate}
                          variant="ghost"
                          size="sm"
                          aria-label={named(t('CertificatesTab.actions.renew'), c)}
                          title={t('CertificatesTab.actions.renew')}
                          onClick={() => setIntent({ node: c._node, action: 'renew' })}
                        >
                          {/* Icons only below xl: the pinned column hid the certificates on a tablet. */}
                          <RefreshCw className="h-3 w-3 min-[120rem]:mr-1" />
                          <span className="hidden min-[120rem]:inline">{t('CertificatesTab.actions.renew')}</span>
                        </Button><Button disabled={!mayOperate} variant="ghost" size="sm" aria-label={named(t('CertificateOperationDialog.remove'), c)} title={t('CertificateOperationDialog.remove')} onClick={() => setIntent({ node: c._node, action: 'delete' })}><Trash2 className="h-3 w-3 min-[120rem]:mr-1" /><span className="hidden min-[120rem]:inline">{t('CertificateOperationDialog.remove')}</span></Button></>}
                        <Button
                          disabled={!mayOperate}
                          variant="ghost"
                          size="sm"
                          aria-label={named(t('CertificatesTab.actions.upload'), c)}
                          title={t('CertificatesTab.actions.upload')}
                          onClick={() => setIntent({ node: c._node, action: 'upload' })}
                        >
                          <Upload className="h-3 w-3 min-[120rem]:mr-1" />
                          <span className="hidden min-[120rem]:inline">{t('CertificatesTab.actions.upload')}</span>
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            </div>
          )}
        </CardContent>
      </Card>

      {intent && <CertificateOperationDialog controllerId={controllerId} node={intent.node} action={intent.action} onClose={() => setIntent(null)} onTracked={onTracked} />}
    </div>
  );
}
