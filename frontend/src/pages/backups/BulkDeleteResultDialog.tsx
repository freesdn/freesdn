// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';

/** A backup a bulk delete left behind: why, and whether its record can be forgotten instead. */
export interface RefusedDelete {
  id: string;
  name: string;
  message: string;
  canForget: boolean;
}

/** What a bulk delete left behind. The backups that were deleted are only counted; the others are named. */
export function BulkDeleteResultDialog({ total, refused, forgetting, onForget, onClose }: {
  total: number;
  refused: RefusedDelete[];
  forgetting: boolean;
  onForget: (id: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation('backup');
  if (refused.length === 0) return null;
  return (
    <Dialog open onOpenChange={(open) => { if (!open) onClose(); }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('BackupsPage.bulk.notDeleted', { count: refused.length, total })}</DialogTitle>
          <DialogDescription>
            {refused.some((r) => r.canForget) ? t('BackupsPage.deleteDialog.forgetExplain') : t('BackupsPage.bulk.stillListed')}
          </DialogDescription>
        </DialogHeader>
        <ul className="max-h-80 space-y-2 overflow-y-auto">
          {refused.map((r) => (
            <li key={r.id} className="space-y-2 rounded-md border border-border p-3 text-sm">
              <p className="break-words font-medium">{r.name}</p>
              <p className="break-words text-muted-foreground">{r.message}</p>
              {r.canForget && (
                <Button
                  size="sm"
                  variant="outline"
                  aria-label={t('BackupsPage.bulk.forgetNamed', { name: r.name })}
                  disabled={forgetting}
                  onClick={() => onForget(r.id)}
                >
                  {t('BackupsPage.actions.forgetRecord')}
                </Button>
              )}
            </li>
          ))}
        </ul>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>{t('BackupsPage.actions.close')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
