// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import * as React from 'react';

import { cn } from '@/lib/utils';

/**
 * A native `<select>` that looks like the app's `Input`: same height, border token, focus ring and disabled state.
 * Hand-built selects each carried their own border, radius and padding ("block border rounded p-2"), with no focus
 * ring and an untokenized border, so a form row's dropdown and its text field did not match (2026-12-07).
 * Use it where a native element is wanted (keyboard type-ahead, tests driving `selectOptions`); `Select` (Radix)
 * elsewhere. A compact row passes its size classes (`h-8 px-2 text-xs`), which win over the defaults.
 */
const NativeSelect = React.forwardRef<HTMLSelectElement, React.ComponentProps<'select'>>(
  ({ className, ...props }, ref) => (
    <select
      ref={ref}
      className={cn(
        'flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm text-foreground transition-colors duration-150 focus:outline-none focus:border-primary focus:ring-2 focus:ring-primary/20 disabled:cursor-not-allowed disabled:opacity-50',
        className,
      )}
      {...props}
    />
  ),
);
NativeSelect.displayName = 'NativeSelect';

export { NativeSelect };
