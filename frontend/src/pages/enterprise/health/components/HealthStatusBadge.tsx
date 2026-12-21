// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { Badge } from '@/components/ui/badge';

export function HealthStatusBadge({ status }: { status: string }) {
  const { t } = useTranslation('enterprise');
  const variants: Record<string, { label: string; className: string }> = {
    healthy:  { label: t('HealthStatusBadge.status.healthy'),  className: 'bg-success/10 text-success border-success/20' },
    warning:  { label: t('HealthStatusBadge.status.warning'),  className: 'bg-warning/10 text-warning border-warning/20' },
    degraded: { label: t('HealthStatusBadge.status.degraded'), className: 'bg-degraded/10 text-degraded border-degraded/20' },
    critical: { label: t('HealthStatusBadge.status.critical'), className: 'bg-destructive/10 text-destructive border-destructive/20' },
    unknown:  { label: t('HealthStatusBadge.status.unknown'),  className: 'bg-muted text-muted-foreground' },
  };
  const v = variants[status] ?? variants.unknown;
  return <Badge variant="outline" className={v.className}>{v.label}</Badge>;
}
