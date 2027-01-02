// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import * as React from 'react';
import { cn } from '../../lib/utils';

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  /**
   * The value is typed exactly (address, hostname, interface, MAC, user name, key): phone keyboards do not
   * capitalize or autocorrect it and the spell checker leaves it alone.
   */
  verbatim?: boolean;
}

const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ className, type, verbatim, ...props }, ref) => {
    return (
      <input
        type={type}
        // An address or URL is typed exactly: no capital first letter, no autocorrect, no spelling marks.
        {...(verbatim || props.inputMode === 'email' || props.inputMode === 'url'
          ? { autoCapitalize: 'none', autoCorrect: 'off', spellCheck: false }
          : {})}
        className={cn(
          'flex h-9 w-full text-ellipsis rounded-md border border-input bg-background px-3 py-2 text-sm text-foreground placeholder:text-muted-foreground transition-colors duration-150 focus:outline-none focus:border-primary focus:ring-2 focus:ring-primary/20 disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:focus:ring-destructive/20 user-invalid:border-destructive user-invalid:focus:ring-destructive/20',
          className
        )}
        ref={ref}
        {...props}
      />
    );
  }
);
Input.displayName = 'Input';

export { Input };
