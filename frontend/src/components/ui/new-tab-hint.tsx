// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';

/**
 * Screen-reader text for a link that opens a new tab: "(opens in a new tab)". Put it last inside the `<a>`. A link
 * named by `aria-label` ignores its content, so there append `t('common:opensInNewTab')` to the label instead.
 */
export function NewTabHint() {
  const { t } = useTranslation('common');
  return <span className="sr-only"> {t('opensInNewTab')}</span>;
}
