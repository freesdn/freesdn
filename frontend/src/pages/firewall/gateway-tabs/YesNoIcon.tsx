// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { CheckCircle, XCircle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/utils';

/**
 * A yes or no that a table column ("Enabled", "Active", "Log") shows as an icon. The word is there for a screen reader
 * and on hover: the icon alone left the cell empty. `words` replaces yes and no where the column asks something else
 * ("State": up, down).
 */
export function YesNoIcon({ yes, className = 'h-4 w-4', yesColor = 'text-success', noColor = 'text-muted-foreground', words }: {
  yes: boolean;
  className?: string;
  yesColor?: string;
  noColor?: string;
  words?: readonly [yes: string, no: string];
}) {
  const { t } = useTranslation('common');
  const word = yes ? words?.[0] ?? t('yes') : words?.[1] ?? t('no');
  const Icon = yes ? CheckCircle : XCircle;
  return (
    <span role="img" aria-label={word} title={word} className="inline-flex align-middle">
      <Icon className={cn(className, yes ? yesColor : noColor)} />
    </span>
  );
}
