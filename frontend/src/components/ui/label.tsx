// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import * as React from 'react';
import * as LabelPrimitive from '@radix-ui/react-label';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '../../lib/utils';

const labelVariants = cva(
  'text-sm font-medium leading-tight peer-disabled:cursor-not-allowed peer-disabled:opacity-70'
);

const FIELD = 'input, textarea, button[role="combobox"], button[role="switch"], button[role="checkbox"]';

/**
 * Many labels are not linked to a field; the one beside them carries the same words as its `aria-label`. A click on such a
 * label goes to that field, as with a linked one: it turns a switch or takes the cursor to a box. Only a field with
 * the label's own name is taken, so a heading never touches the control below it.
 */
function clickItsField(event: React.MouseEvent<HTMLLabelElement>) {
  const label = event.currentTarget;
  if (event.defaultPrevented || label.control) return;
  const name = label.textContent?.replace(/\s*\*$/, '').trim();
  if (!name) return;
  let box = label.parentElement;
  for (let up = 0; box && up < 3; up += 1, box = box.parentElement) {
    const field = Array.from(box.querySelectorAll<HTMLElement>(FIELD)).find((el) => el.getAttribute('aria-label') === name);
    if (!field) continue;
    field.focus();
    if (field.matches('[role="switch"], [role="checkbox"], [type="checkbox"]')) field.click();
    return;
  }
}

const Label = React.forwardRef<
  React.ElementRef<typeof LabelPrimitive.Root>,
  React.ComponentPropsWithoutRef<typeof LabelPrimitive.Root> &
    VariantProps<typeof labelVariants>
>(({ className, onClick, ...props }, ref) => (
  <LabelPrimitive.Root
    ref={ref}
    className={cn(labelVariants(), className)}
    onClick={(event) => {
      onClick?.(event);
      clickItsField(event);
    }}
    {...props}
  />
));
Label.displayName = LabelPrimitive.Root.displayName;

/**
 * The red asterisk after a required field's label. Screen readers skip it: the field itself says `required`
 * (`aria-required`), so it is announced once, as the field's state.
 */
function RequiredMark() {
  return <span aria-hidden="true" className="ml-0.5 text-destructive">*</span>;
}

export { Label, RequiredMark };
