// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import * as React from 'react';
import { useTranslation } from 'react-i18next';
import { Input, type InputProps } from '@/components/ui/input';
import { NativeSelect } from '@/components/ui/native-select';
import { formatLocale } from '@/lib/formatLocale';
import { clockChangeAt, toLocalInput } from '@/lib/localInput';
import { cn } from '@/lib/utils';

/** "1:30 AM EDT": the hour with the name of its zone, which tells the two hours of the night the clocks go back apart. */
const withZone = (ms: number) =>
  new Intl.DateTimeFormat(formatLocale(), { hour: 'numeric', minute: '2-digit', timeZoneName: 'short' }).format(ms);

export interface LocalTimeInputProps extends Omit<InputProps, 'type' | 'value' | 'onChange' | 'step'> {
  /** The instant in milliseconds, or null for an empty field. */
  value: number | null;
  onChange: (value: number | null) => void;
  /** Shows the seconds too: the borders of a recording. */
  seconds?: boolean;
}

/**
 * A date and time on the reader's clock that stands for one instant.
 *
 * The browser's own field holds a text without a zone. A page that kept only that text lost the seconds of a
 * recording, and in the night the clocks go back it took the first of two equal hours for the second one. Here the
 * instant is kept, and the field asks which of the two is meant.
 */
export function LocalTimeInput({ value, onChange, seconds = false, className, ...props }: LocalTimeInputProps) {
  const { t } = useTranslation('common');
  const note = React.useId();
  const [text, setText] = React.useState(() => toLocalInput(value, seconds));
  const [known, setKnown] = React.useState(value);
  if (value !== known) {
    setKnown(value);
    setText(toLocalInput(value, seconds));
  }
  const give = (ms: number | null) => { setKnown(ms); onChange(ms); };
  const change = clockChangeAt(text);
  return (
    <>
      <Input
        {...props}
        type="datetime-local"
        step={seconds ? 1 : undefined}
        value={text}
        aria-describedby={[props['aria-describedby'], change && note].filter(Boolean).join(' ') || undefined}
        onChange={(e) => {
          setText(e.target.value);
          const ms = e.target.value ? new Date(e.target.value).getTime() : NaN;
          give(Number.isFinite(ms) ? ms : null);
        }}
        className={className}
      />
      {change?.kind === 'twice' && value !== null && (
        <div id={note} role="status" className={cn('mt-1 space-y-1 text-xs text-warning', className?.includes('w-52') && 'w-52')}>
          <p>{t('LocalTimeInput.twice')}</p>
          <NativeSelect
            aria-label={t('LocalTimeInput.which')}
            className="h-8 w-full px-2 text-xs text-foreground"
            value={value - change.first >= change.later ? 'second' : 'first'}
            // The seconds stay: the two instants lie exactly the change of the clock apart.
            onChange={(e) => give(e.target.value === 'second' ? change.first + change.later : change.first)}
          >
            <option value="first">{t('LocalTimeInput.first', { time: withZone(change.first) })}</option>
            <option value="second">{t('LocalTimeInput.second', { time: withZone(change.first + change.later) })}</option>
          </NativeSelect>
        </div>
      )}
      {change?.kind === 'never' && value !== null && (
        <p id={note} role="status" className={cn('mt-1 text-xs text-warning', className?.includes('w-52') && 'w-52')}>
          {t('LocalTimeInput.never', { time: withZone(value) })}
        </p>
      )}
    </>
  );
}
