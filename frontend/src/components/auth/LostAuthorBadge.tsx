// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { StatusBadge } from '@/components/ui/status-indicator';

/**
 * On an SLA policy, a correlation rule or a scan schedule whose `author_lost_access` is set: whoever last saved it may
 * no longer change it. Unlike an alert rule, which pauses then, it goes on. Any change by somebody who may clears it.
 */
export function LostAuthorBadge({ show }: { show?: boolean }) {
  const { t } = useTranslation('common');
  if (!show) return null;
  return (
    <DisabledReason reason={t('LostAuthorBadge.explain')}>
      <StatusBadge variant="warning">{t('LostAuthorBadge.badge')}</StatusBadge>
    </DisabledReason>
  );
}
