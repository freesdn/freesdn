// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The two ends of a row that scrolls sideways (tabs): a fade and an arrow on the side where more is hidden. The row's
 * parent must be `relative`.
 */
import * as React from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { scrollBehavior } from '@/lib/motion';
import { cn } from '@/lib/utils';

export interface StripOverflow {
  left: boolean;
  right: boolean;
}

/** On which sides a scrolling row hides something, kept current while it scrolls or changes its width. */
export function useStripOverflow(ref: React.RefObject<HTMLElement | null>): StripOverflow {
  const [hidden, setHidden] = React.useState<StripOverflow>({ left: false, right: false });

  React.useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => {
      // 2px fudge avoids flicker at exact edges
      const left = el.scrollLeft > 2;
      const right = el.scrollLeft + el.clientWidth < el.scrollWidth - 2;
      setHidden((was) => (was.left === left && was.right === right ? was : { left, right }));
    };
    update();
    const sizes = new ResizeObserver(update);
    sizes.observe(el);
    Array.from(el.children).forEach((child) => sizes.observe(child));
    el.addEventListener('scroll', update, { passive: true });
    return () => {
      sizes.disconnect();
      el.removeEventListener('scroll', update);
    };
  }, [ref]);

  return hidden;
}

/** Scrolls a row by most of its visible width. */
export function scrollStrip(el: HTMLElement | null, side: 'left' | 'right') {
  el?.scrollBy({ left: el.clientWidth * 0.8 * (side === 'left' ? -1 : 1), behavior: scrollBehavior() });
}

const SIDES = [
  { side: 'left', Icon: ChevronLeft, at: 'left-0', fade: 'bg-gradient-to-r' },
  { side: 'right', Icon: ChevronRight, at: 'right-0', fade: 'bg-gradient-to-l' },
] as const;

export function StripArrows({ hidden, onScroll }: { hidden: StripOverflow; onScroll: (side: 'left' | 'right') => void }) {
  const { t } = useTranslation('common');
  return (
    <>
      {SIDES.map(({ side, Icon, at, fade }) => (
        <React.Fragment key={side}>
          {hidden[side] && (
            <button
              type="button"
              aria-label={side === 'left' ? t('Tabs.aria.scrollLeft') : t('Tabs.aria.scrollRight')}
              tabIndex={-1}
              onClick={() => onScroll(side)}
              className={cn(
                'absolute top-1/2 z-20 -translate-y-1/2',
                at,
                'flex h-7 w-7 items-center justify-center rounded-full',
                'bg-background/95 text-muted-foreground shadow-sm ring-1 ring-border',
                'hover:text-foreground hover:bg-background',
                'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
              )}
            >
              <Icon className="h-4 w-4" />
            </button>
          )}
          <div
            aria-hidden
            className={cn(
              'pointer-events-none absolute inset-y-0 z-10 w-8 from-background to-transparent',
              at,
              fade,
              'transition-opacity duration-150',
              hidden[side] ? 'opacity-100' : 'opacity-0',
            )}
          />
        </React.Fragment>
      ))}
    </>
  );
}
