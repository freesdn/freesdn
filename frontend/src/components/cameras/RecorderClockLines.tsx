// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the recorder's clock means for one evidence hold: the window on that clock, and why the footage may be from
 * another hour. For both lists of holds, on the page of a camera and in multi-playback.
 */
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/utils';
import { recorderClockWarnings, recorderClockWindow, type RecorderClockDetails } from '@/lib/recorderClockNote';

export function RecorderClockLines({ clock, className }: { clock?: Partial<RecorderClockDetails> | null; className?: string }) {
  const { t } = useTranslation('common');
  const moved = recorderClockWindow(clock, t);
  return (
    <>
      {moved && <div className={cn('text-xs text-muted-foreground', className)}>{moved}</div>}
      {recorderClockWarnings(clock, t).map((warning) => (
        <div key={warning} className={cn('text-xs text-warning', className)}>{warning}</div>
      ))}
    </>
  );
}
