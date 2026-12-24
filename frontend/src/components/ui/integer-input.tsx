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
 * user's while they type; only a whole number in min..max reaches the form, and a value outside says so under the
 * field. The form then gets back what it had before the typing began: 70000 typed as a port passes 7000 on its way,
 * and that was what a click on Save sent. Leaving the field shows that value again; the form's own submit is stopped
 * instead, with the text and its message kept. With `decimal` it takes a decimal: the confidence field that wrote
 * `parseFloat(text) || 0.7` turned "0" (the start of "0.5") into 0.7.
 */
export const IntegerInput = React.forwardRef<HTMLInputElement, IntegerInputProps>(
  ({ value, onValueChange, onClear, min, max, decimal = false, onFocus, onBlur, onKeyDown, ...props }, ref) => {
    const { t } = useTranslation('common');
    const id = React.useId();
    const shown = value == null || Number.isNaN(value) ? '' : String(value);
    const [text, setText] = React.useState(shown);
    const input = React.useRef<HTMLInputElement | null>(null);
    React.useImperativeHandle(ref, () => input.current as HTMLInputElement);
    /** What the form had when the field got the focus. */
    const start = React.useRef(value);
    /** What this field gave the form last: its return as `value` is no change from outside. */
    const given = React.useRef<{ value: number | null } | null>(null);
    const give = (n: number | null) => {
      given.current = { value: n };
      if (n === null) onClear?.();
      else onValueChange(n);
    };
    // A value set from outside (a reset, a loaded record) replaces the text unless it is what the text already says.
    React.useEffect(() => {
      const own = given.current !== null && given.current.value === (value ?? null);
      given.current = null;
      if (own) return;
      setText((cur) => (cur.trim() !== '' && Number(cur) === value ? cur : shown));
    }, [shown, value]);
    const check = (v: string) => (onClear && v.trim() === '' ? null : integerProblem(v, min, max, decimal));
    const problem = text === shown ? null : check(text);
    React.useEffect(() => {
      const form = problem ? input.current?.form : null;
      if (!form) return;
      const stop = (e: Event) => {
        e.preventDefault();
        e.stopPropagation();
        input.current?.focus();
      };
      form.addEventListener('submit', stop, true);
      return () => form.removeEventListener('submit', stop, true);
    }, [problem]);
    return (
      <>
        <Input
          {...props}
          ref={input}
          type="number"
          inputMode={decimal ? 'decimal' : 'numeric'}
          min={min}
          max={max}
          value={text}
          aria-invalid={problem ? true : props['aria-invalid']}
          aria-describedby={problem ? id : props['aria-describedby']}
          onChange={(e) => {
            setText(e.target.value);
            if (onClear && e.target.value.trim() === '') give(null);
            else if (!integerProblem(e.target.value, min, max, decimal)) give(Number(e.target.value));
            else if (value === start.current) return;
            else give(start.current == null || Number.isNaN(start.current) ? null : start.current);
          }}
          onFocus={(e) => {
            // Back from a stopped submit, the text is still the one that was wrong.
            if (!problem) start.current = value;
            onFocus?.(e);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && problem) e.preventDefault();
            onKeyDown?.(e);
          }}
          onBlur={(e) => {
            // Not when the focus goes to the form's own button, which is stopped; nor when there was no value to put back.
            const to = e.relatedTarget;
            const submits = to instanceof HTMLButtonElement && to.type === 'submit' && !!to.form && to.form === e.target.form;
            if (problem && !submits && value === start.current) setText(shown);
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
