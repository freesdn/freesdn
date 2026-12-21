// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import * as React from 'react';
import { useTranslation } from 'react-i18next';
import { Input, type InputProps } from './input';
import { netProblem, type NetCheck } from '@/lib/netInput';

/**
 * An address, port or MAC field that says when its text is plainly malformed, before anything is sent to the
 * device (`lib/netInput.ts`: names, aliases, ranges and "any" pass). The dialog also disables its submit button
 * with `netProblem(check, value)`.
 */
export const CheckedInput = React.forwardRef<HTMLInputElement, InputProps & { check: NetCheck }>(
  ({ check, value, ...props }, ref) => {
    const { t } = useTranslation('common');
    const id = React.useId();
    const bad = netProblem(check, value);
    const kind = check === 'addressList' ? 'address' : check;
    return (
      <>
        <Input
          {...props}
          ref={ref}
          verbatim
          value={value}
          aria-invalid={bad || undefined}
          aria-describedby={bad ? id : props['aria-describedby']}
        />
        {bad && <p id={id} className="mt-1 text-xs text-destructive">{t(`netInput.${kind}`)}</p>}
      </>
    );
  },
);
CheckedInput.displayName = 'CheckedInput';
