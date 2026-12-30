// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { Badge } from '@/components/ui/badge';

/** Stands where Delete would, on an entry the controller made itself (`isBuiltIn`). */
export function BuiltInBadge() {
  const { t } = useTranslation('firewall');
  return (
    <Badge variant="secondary" className="shrink-0 whitespace-nowrap" title={t('UniFiStage.builtInHint')}>
      {t('UniFiStage.builtIn')}
    </Badge>
  );
}
