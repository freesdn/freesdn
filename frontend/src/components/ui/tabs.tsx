// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import * as React from 'react';
import * as TabsPrimitive from '@radix-ui/react-tabs';
import { cn } from '../../lib/utils';
import { formatCount } from '@/lib/formatLocale';
import { scrollBehavior } from '@/lib/motion';
import { StripArrows, scrollStrip } from './strip-arrows';

const Tabs = TabsPrimitive.Root;

/**
 * TabsList · horizontally scrollable tab strip with overflow affordances.
 *
 * Behavior:
 *  - Hidden native scrollbar; horizontal scroll on overflow
 *  - Edge gradient fades signal more content is available
 *  - Chevron buttons on either side scroll by ~80% viewport when overflowing
 *  - The active tab auto-scrolls into view (smooth, centered) on state change
 *  - Keyboard arrow keys still work via Radix primitive
 *
 * The line under the tabs belongs to the box around them: put space below on TabsContent, not on the list.
 */
const TabsList = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.List>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.List>
>(({ className, children, ...props }, ref) => {
  const innerRef = React.useRef<HTMLDivElement | null>(null);
  const [showLeftFade, setShowLeftFade] = React.useState(false);
  const [showRightFade, setShowRightFade] = React.useState(false);

  // Compose external ref + our innerRef
  const setRefs = React.useCallback(
    (node: HTMLDivElement | null) => {
      innerRef.current = node;
      if (typeof ref === 'function') ref(node);
      else if (ref) (ref as React.MutableRefObject<HTMLDivElement | null>).current = node;
    },
    [ref]
  );

  const updateFades = React.useCallback(() => {
    const el = innerRef.current;
    if (!el) return;
    const { scrollLeft, scrollWidth, clientWidth } = el;
    // 2px fudge avoids flicker at exact edges
    setShowLeftFade(scrollLeft > 2);
    setShowRightFade(scrollLeft + clientWidth < scrollWidth - 2);
  }, []);

  // Set once the reader has moved the strip: from then on it stays where they left it, until another tab is chosen.
  const movedByHand = React.useRef(false);

  // Centre the active tab in the strip (smooth). Only the strip scrolls, sideways: scrollIntoView also scrolled the
  // page, so a page whose tabs sat below the fold (Backups on a phone) opened scrolled down past its header.
  const scrollActiveIntoView = React.useCallback(() => {
    const el = innerRef.current;
    if (!el) return;
    const active = el.querySelector<HTMLElement>('[data-state="active"]');
    if (!active) return;
    const strip = el.getBoundingClientRect();
    const tab = active.getBoundingClientRect();
    const left = el.scrollLeft + (tab.left - strip.left) - (el.clientWidth - tab.width) / 2;
    if (typeof el.scrollTo === 'function') el.scrollTo({ left: Math.max(0, left), behavior: scrollBehavior() });
  }, []);

  React.useEffect(() => {
    const el = innerRef.current;
    if (!el) return;

    updateFades();

    // Resize: container width or content width changed. A count that arrives late ("Backups 12") widens the tabs before
    // the active one and pushed it out of view.
    const ro = new ResizeObserver(() => {
      updateFades();
      if (!movedByHand.current) scrollActiveIntoView();
    });
    ro.observe(el);
    Array.from(el.children).forEach((c) => ro.observe(c as Element));

    // Mutation: tabs added/removed OR data-state attribute flipped (active change)
    const mo = new MutationObserver((mutations) => {
      let activeChanged = false;
      for (const m of mutations) {
        if (m.type === 'attributes' && m.attributeName === 'data-state') {
          activeChanged = true;
        }
      }
      updateFades();
      if (activeChanged) {
        movedByHand.current = false;
        scrollActiveIntoView();
      }
    });
    mo.observe(el, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['data-state'],
    });

    // Initial: scroll active into view if it starts off-screen
    requestAnimationFrame(() => {
      scrollActiveIntoView();
      updateFades();
    });

    const onScroll = () => updateFades();
    el.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', updateFades);

    // Convert vertical wheel into horizontal scroll when the strip overflows.
    // Only intercepts when there's actual horizontal overflow to scroll into,
    // so pages still scroll vertically when the tab strip already fits.
    const onWheel = (e: WheelEvent) => {
      const overflow = el.scrollWidth - el.clientWidth;
      if (overflow <= 0) return;
      // Prefer the larger axis (lets touchpad horizontal swipes pass through naturally)
      const delta = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY;
      if (delta === 0) return;
      const atStart = el.scrollLeft <= 0 && delta < 0;
      const atEnd = el.scrollLeft >= overflow && delta > 0;
      if (atStart || atEnd) return; // let page scroll take over at the edges
      e.preventDefault();
      movedByHand.current = true;
      el.scrollLeft += delta;
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    const onTouch = () => { movedByHand.current = true; };
    el.addEventListener('touchmove', onTouch, { passive: true });

    return () => {
      ro.disconnect();
      mo.disconnect();
      el.removeEventListener('scroll', onScroll);
      el.removeEventListener('wheel', onWheel);
      el.removeEventListener('touchmove', onTouch);
      window.removeEventListener('resize', updateFades);
    };
  }, [updateFades, scrollActiveIntoView]);

  return (
    <div className="relative w-full border-b border-border">
      <StripArrows hidden={{ left: showLeftFade, right: showRightFade }} onScroll={(side) => { movedByHand.current = true; scrollStrip(innerRef.current, side); }} />

      <TabsPrimitive.List
        ref={setRefs}
        className={cn(
          'flex h-9 items-center gap-1 overflow-x-auto scrollbar-hide',
          // Avoid bottom-edge clipping of underline when scrolling
          'scroll-smooth',
          className
        )}
        {...props}
      >
        {children}
      </TabsPrimitive.List>
    </div>
  );
});
TabsList.displayName = TabsPrimitive.List.displayName;

const TabsTrigger = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.Trigger>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.Trigger>
>(({ className, ...props }, ref) => (
  <TabsPrimitive.Trigger
    ref={ref}
    className={cn(
      'relative inline-flex shrink-0 items-center justify-center whitespace-nowrap px-3 pb-2 text-sm font-medium text-muted-foreground',
      // Keyboard focus ring · essential a11y for users navigating tabs with arrow keys
      'rounded-sm transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background',
      'disabled:pointer-events-none disabled:opacity-50',
      'hover:text-foreground',
      'data-[state=active]:text-foreground',
      'after:absolute after:bottom-0 after:left-0 after:right-0 after:h-0.5 after:bg-transparent',
      'data-[state=active]:after:bg-primary',
      className
    )}
    {...props}
  />
));
TabsTrigger.displayName = TabsPrimitive.Trigger.displayName;

const TabsContent = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.Content>
>(({ className, ...props }, ref) => (
  <TabsPrimitive.Content
    ref={ref}
    className={cn(
      'mt-2 ring-offset-background focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2',
      className
    )}
    {...props}
  />
));
TabsContent.displayName = TabsPrimitive.Content.displayName;

/**
 * The panels of the tabs that are not open, empty and hidden, for a page that draws the open one alone. Every tab
 * names its panel to a screen reader, and without these the name led nowhere. Stands before the open panel.
 */
function ClosedTabPanels({ tabs, open }: { tabs: readonly { key: string }[]; open: string }) {
  return tabs.filter((tab) => tab.key !== open).map((tab) => <TabsPrimitive.Content key={tab.key} value={tab.key} />);
}

/**
 * A tab's item count, as a neutral pill after the label ("Policies 4"). Tabs used to write it into the label in
 * brackets ("Policies (4)") on some pages and as this pill on others (PageTabs).
 */
function TabCount({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <span
      className={cn(
        'ml-1.5 rounded-full bg-muted px-1.5 py-0.5 text-[10px] font-medium leading-none tabular-nums text-muted-foreground',
        className
      )}
    >
      {typeof children === 'number' ? formatCount(children) : children}
    </span>
  );
}

export { Tabs, TabsList, TabsTrigger, TabsContent, TabCount, ClosedTabPanels };
