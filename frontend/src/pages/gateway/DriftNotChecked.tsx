// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { AlertTriangle } from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { typeLabel } from '@/components/ui/type-badge';
import type { DriftNotChecked as NotCheckedRow } from '@/lib/api';

/** A drift check compares these four, one after another (drift_service.check_site). */
const KIND_KEYS: Record<string, string> = {
  vlan: 'notCheckedVlan',
  dhcp_scope: 'notCheckedDhcpScope',
  dns_record: 'notCheckedDnsRecord',
  dhcp: 'notCheckedDhcp',
};

/**
 * What the last drift check of this page could not compare, and why (E446). No event for one of these is not "no
 * drift": it stays on the page until the next check, where a toast would be gone before it is read.
 */
export function DriftNotChecked({ rows }: { rows: NotCheckedRow[] }) {
  const { t } = useTranslation('gateway');
  if (rows.length === 0) return null;
  return (
    <Card role="status" className="border-warning/40">
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          <AlertTriangle className="h-4 w-4 text-warning" aria-hidden="true" />
          {t('GatewayPage.drift.notCheckedTitle')}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-2">
        <p className="text-sm text-muted-foreground">{t('GatewayPage.drift.notCheckedBody')}</p>
        <ul className="space-y-1 text-sm">
          {rows.map((row, i) => (
            <li key={`${row.device_id ?? ''}-${row.kind}-${i}`} className="break-words">
              <span className="font-medium">
                {KIND_KEYS[row.kind] ? t(`GatewayPage.drift.${KIND_KEYS[row.kind]}`) : typeLabel(row.kind)}
                {row.device ? ` · ${row.device}` : ''}
              </span>
              <span className="text-muted-foreground">: {row.reason}</span>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}
