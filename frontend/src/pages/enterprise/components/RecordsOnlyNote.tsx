// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { Info } from 'lucide-react';

/**
 * Config templates, drift and bulk config push are records in FreeSDN: no adapter applies a whole configuration, so
 * nothing here changes a device (project decision, 2026-12-10). The pages say so and point to the gateway pages.
 */
export function RecordsOnlyNote({ page }: { page: 'templates' | 'reconciliation' | 'pushConfig' }) {
  const { t } = useTranslation('enterprise');
  return (
    <div role="note" className="flex items-start gap-2 rounded-md border border-border bg-muted/50 p-3 text-sm">
      <Info className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />
      <p>
        {t(`RecordsOnlyNote.${page}`)}{' '}
        <Link to="/firewall/orchestration" className="text-primary underline underline-offset-2">
          {t('RecordsOnlyNote.link')}
        </Link>
      </p>
    </div>
  );
}
