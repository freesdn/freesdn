// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';

/** What an icon button of a row is called: the action and its row ("Delete: web-server"), so no two rows sound alike. */
export function useRowButtonName() {
  const { t } = useTranslation('firewall');
  return (action: string, name: string) => {
    const label = t('GatewayWords.row.named', { action, name });
    return { 'aria-label': label, title: label };
  };
}
