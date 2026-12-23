// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';

/** What turning Verify SSL off means. The Add gateway page, the Add dialog and the Edit dialog all show this one. */
export function InsecureTlsWarning({ id }: { id: string }) {
  const { t } = useTranslation('firewall');
  return (
    <p id={id} role="alert" className="text-sm text-warning">
      {t('FirewallPage.fields.insecureTlsWarning')}
    </p>
  );
}
