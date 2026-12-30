// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { DropdownMenuLabel, DropdownMenuSeparator } from '@/components/ui/dropdown-menu';

/**
 * Why some actions are off, where the account may do others (with none at all, the page has its ViewOnlyNote).
 * `inMenu`: as the last line of a menu, whose disabled entries show no hover text.
 */
export function RightsNote({ show, inMenu = false }: { show: boolean; inMenu?: boolean }) {
  const { t } = useTranslation('network');
  if (!show) return null;
  if (!inMenu) return <p className="text-sm text-muted-foreground">{t('RightsNote.partOff')}</p>;
  return (
    <>
      <DropdownMenuSeparator />
      <DropdownMenuLabel className="max-w-56 text-xs font-normal text-muted-foreground">{t('RightsNote.partOff')}</DropdownMenuLabel>
    </>
  );
}
