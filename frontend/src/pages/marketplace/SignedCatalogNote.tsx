// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { FileCheck2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';

/**
 * The entry comes from a catalogue whose signature the server checked (`signed_catalog`). It says who published the
 * entry and that a download is compared with it: not that anybody reviewed the code, and nothing about a copy that is
 * installed, so it stands only where there is something to download. Spans, because a dialog's description is a <p>.
 */
export function SignedCatalogNote() {
  const { t } = useTranslation('marketplace');
  return (
    <span className="flex items-start gap-1.5 text-xs text-muted-foreground">
      <FileCheck2 className="mt-px h-3.5 w-3.5 shrink-0 text-success" aria-hidden="true" />
      <span>{t('MarketplacePage.signedCatalog')}</span>
    </span>
  );
}
