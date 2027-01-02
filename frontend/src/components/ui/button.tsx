// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import * as React from 'react';
import { Slot } from '@radix-ui/react-slot';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '../../lib/utils';

const buttonVariants = cva(
  'inline-flex items-center justify-center whitespace-nowrap rounded-md text-sm font-medium ring-offset-background transition-all duration-150 ease-out focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-50 active:scale-[0.98]',
  {
    variants: {
      variant: {
        default: 'bg-primary text-primary-foreground hover:bg-primary/90 shadow-sm hover:shadow-md',
        destructive: 'bg-destructive text-destructive-foreground hover:bg-destructive/90 shadow-sm',
        outline: 'border border-input bg-transparent hover:bg-accent hover:text-accent-foreground',
        secondary: 'bg-secondary text-secondary-foreground hover:bg-secondary/80',
        ghost: 'hover:bg-accent hover:text-accent-foreground',
        link: 'text-primary underline-offset-4 hover:underline',
        glass: 'glass hover:bg-white/10 text-foreground',
      },
      size: {
        default: 'h-9 px-4 py-2',
        sm: 'h-8 rounded-md px-3 text-xs',
        lg: 'h-10 rounded-md px-6',
        icon: 'h-9 w-9',
      },
    },
    defaultVariants: {
      variant: 'default',
      size: 'default',
    },
  }
);

/**
 * A button that starts a change is switched off while it works, and the browser takes the keyboard focus from it: after
 * "Save" the focus was nowhere. The button gets it back when it is on again, unless something else has had it meanwhile;
 * the page stays where it was scrolled to.
 *
 * On the last page "Next" stays off for good: the focus goes to the button beside it that turns back.
 */
function useFocusBack(off: boolean, turnsPage: boolean) {
  const own = React.useRef<HTMLButtonElement | null>(null);
  const dropped = React.useRef(false);
  React.useLayoutEffect(() => {
    const el = own.current;
    if (!el) return;
    if (off) {
      dropped.current = document.activeElement === el && el.matches(':focus-visible');
      if (!dropped.current) return;
      if (turnsPage) {
        const pages = el.parentElement?.querySelectorAll<HTMLButtonElement>('button[data-turns-page]') ?? [];
        const back = [...pages].find((button) => button !== el && !button.disabled);
        if (back) {
          dropped.current = false;
          back.focus({ preventScroll: true });
          return;
        }
      }
      const movedOn = (e: FocusEvent) => { if (e.target !== el) dropped.current = false; };
      document.addEventListener('focusin', movedOn);
      return () => document.removeEventListener('focusin', movedOn);
    }
    if (dropped.current && (!document.activeElement || document.activeElement === document.body)) el.focus({ preventScroll: true });
    dropped.current = false;
  }, [off, turnsPage]);
  return own;
}

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
  /**
   * A read is running, so another press does nothing. Unlike `disabled` the button keeps the keyboard focus: the
   * browser takes it from a button that is switched off, so the focus ring was gone, Enter did nothing and a screen
   * reader lost the button (every five seconds in a panel that reads by itself). A change takes `disabled`.
   */
  busy?: boolean;
  /** "Previous" or "Next" of a list: when it is switched off at the end, the other one takes the keyboard focus. */
  turnsPage?: boolean;
}

/**
 * A plain `<button>` inside a `<form>` submits it, so a "Show password", "Add row" or "Cancel" button in a form
 * sent the form. Button is `type="button"` unless told otherwise: a form's submit button says `type="submit"`.
 */
const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, type, busy = false, turnsPage = false, onClick, ...props }, ref) => {
    const Comp = asChild ? Slot : 'button';
    const own = useFocusBack(Boolean(props.disabled), turnsPage);
    const both = React.useCallback(
      (el: HTMLButtonElement | null) => {
        own.current = el;
        if (typeof ref === 'function') return ref(el);
        if (ref) ref.current = el;
      },
      [own, ref]
    );
    return (
      <Comp
        className={cn(buttonVariants({ variant, size, className }), busy && 'cursor-default opacity-50')}
        ref={both}
        type={asChild ? type : (type ?? 'button')}
        aria-busy={busy || undefined}
        data-turns-page={turnsPage || undefined}
        onClick={busy ? (e: React.MouseEvent<HTMLButtonElement>) => e.preventDefault() : onClick}
        {...props}
      />
    );
  }
);
Button.displayName = 'Button';

export { Button, buttonVariants };
