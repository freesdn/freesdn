// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import * as React from 'react';
import { useTranslation } from 'react-i18next';
import { Input, type InputProps } from './input';

export interface IntegerInputProps extends Omit<InputProps, 'value' | 'onChange' | 'type' | 'min' | 'max'> {
  value: number | null | undefined;
  /** Called only with a whole number inside min..max; the field keeps the text while it is not one. */
  onValueChange: (value: number) => void;
  /** Given, an empty field is a value too (not known, not set): clearing the field calls it. */
  onClear?: () => void;
  min?: number;
  max?: number;
  /** Take a decimal (a ratio such as 0.75) instead of a whole number. */
  decimal?: boolean;
}

/** The message for text that is not a number of the field's kind in range, or null when it is one. */
export function integerProblem(
  text: string,
  min?: number,
  max?: number,
  decimal = false,
): 'range' | 'min' | 'max' | 'whole' | 'decimalRange' | 'decimalMin' | 'decimalMax' | 'decimal' | null {
  const bound = min !== undefined && max !== undefined ? 'range' : min !== undefined ? 'min' : max !== undefined ? 'max' : '';
  const kind = decimal
    ? (`decimal${bound ? bound[0].toUpperCase() + bound.slice(1) : ''}` as 'decimalRange' | 'decimalMin' | 'decimalMax' | 'decimal')
    : bound || 'whole';
  const v = text.trim();
  if (!(decimal ? /^-?(\d+(\.\d*)?|\.\d+)$/ : /^-?\d+$/).test(v)) return kind;
  const n = Number(v);
  return (min !== undefined && n < min) || (max !== undefined && n > max) ? kind : null;
}

/**
 * A whole-number field (port, interval, count, VLAN id).
 *
 * The fields it replaces wrote `parseInt(text) || default` on every key: clearing the field to type a new number
 * snapped it back to the default, and the dialogs' `noValidate` forms sent 70000 as a port. Here the text is the
 * user's while they type; only a whole number in min..max reaches the form, a value outside says so under the
 * field, Enter does not submit it, and leaving the field puts back the last good value. With `decimal` it takes a
 * decimal: the confidence field that wrote `parseFloat(text) || 0.7` turned "0" (the start of "0.5") into 0.7.
 */
export const IntegerInput = React.forwardRef<HTMLInputElement, IntegerInputProps>(
  ({ value, onValueChange, onClear, min, max, decimal = false, onBlur, onKeyDown, ...props }, ref) => {
    const { t } = useTranslation('common');
    const id = React.useId();
    const shown = value == null || Number.isNaN(value) ? '' : String(value);
    const [text, setText] = React.useState(shown);
    // A value set from outside (a reset, a loaded record) replaces the text unless it is what the text already says.
    React.useEffect(() => {
      setText((cur) => (cur.trim() !== '' && Number(cur) === value ? cur : shown));
    }, [shown, value]);
    const check = (v: string) => (onClear && v.trim() === '' ? null : integerProblem(v, min, max, decimal));
    const problem = text === shown ? null : check(text);
    return (
      <>
        <Input
          {...props}
          ref={ref}
          type="number"
          inputMode={decimal ? 'decimal' : 'numeric'}
          min={min}
          max={max}
          value={text}
          aria-invalid={problem ? true : props['aria-invalid']}
          aria-describedby={problem ? id : props['aria-describedby']}
          onChange={(e) => {
            setText(e.target.value);
            if (onClear && e.target.value.trim() === '') onClear();
            else if (!integerProblem(e.target.value, min, max, decimal)) onValueChange(Number(e.target.value));
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && problem) e.preventDefault();
            onKeyDown?.(e);
          }}
          onBlur={(e) => {
            if (problem) setText(shown);
            onBlur?.(e);
          }}
        />
        {problem && (
          <p id={id} className="mt-1 text-xs text-destructive">
            {t(`IntegerInput.${problem}`, { min, max })}
          </p>
        )}
      </>
    );
  },
);
IntegerInput.displayName = 'IntegerInput';
