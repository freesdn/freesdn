// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { HelpCircle } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { cn } from '@/lib/utils';

/** In place of "Online" for a camera whose recorder never says whether it is (`shownCameraStatus`). */
export function NotReportedBadge({ className }: { className?: string }) {
  const { t } = useTranslation('common');
  const why = t('NotReportedBadge.why');
  return (
    <Badge variant="outline" title={why} className={cn('shrink-0 gap-1 whitespace-nowrap bg-muted text-muted-foreground border-border', className)}>
      <HelpCircle className="h-3 w-3" aria-hidden="true" />
      {t('statusValues.not_reported')}
      <span className="sr-only">{why}</span>
    </Badge>
  );
}
