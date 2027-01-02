// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import * as React from 'react';
import * as TooltipPrimitive from '@radix-ui/react-tooltip';
import { cn } from '../../lib/utils';

const TooltipProvider = TooltipPrimitive.Provider;

const Tooltip = TooltipPrimitive.Root;

const TooltipTrigger = TooltipPrimitive.Trigger;

const TooltipContent = React.forwardRef<
  React.ElementRef<typeof TooltipPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof TooltipPrimitive.Content>
>(({ className, sideOffset = 4, ...props }, ref) => (
  <TooltipPrimitive.Content
    ref={ref}
    sideOffset={sideOffset}
    className={cn(
      'z-50 overflow-hidden rounded-md border border-border bg-popover px-3 py-1.5 text-sm text-popover-foreground shadow-md animate-in fade-in-0 zoom-in-95 data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-95 data-[side=bottom]:slide-in-from-top-2 data-[side=left]:slide-in-from-right-2 data-[side=right]:slide-in-from-left-2 data-[side=top]:slide-in-from-bottom-2',
      className
    )}
    {...props}
  />
));
TooltipContent.displayName = TooltipPrimitive.Content.displayName;

interface TooltipStopProps extends React.HTMLAttributes<HTMLElement> {
  as?: 'span' | 'div';
  /** False when there is no note after all: the text is no stop then. */
  stop?: boolean;
}

/**
 * A text (or a control that is switched off) that is a stop of the Tab key only because its note opens there. The
 * browser gives a plain focusable element no name, so a screen reader heard the note and not what it belongs to: this
 * one is named by its own content. Use it inside `<TooltipTrigger asChild>`.
 */
const TooltipStop = React.forwardRef<HTMLElement, TooltipStopProps>(({ as: As = 'span', stop = true, ...props }, ref) => {
  const ownId = React.useId();
  const id = props.id ?? ownId;
  const named = stop ? { id, role: 'group', tabIndex: 0, 'aria-labelledby': id } : {};
  return <As ref={ref as React.Ref<HTMLSpanElement & HTMLDivElement>} {...named} {...props} />;
});
TooltipStop.displayName = 'TooltipStop';

export { Tooltip, TooltipTrigger, TooltipContent, TooltipProvider, TooltipStop };
