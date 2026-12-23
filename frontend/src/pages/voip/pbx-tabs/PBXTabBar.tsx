// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * PBXTabBar · the PBX page's own tab bar (its look is deliberate, so it is not the shared TabsList).
 *
 * Eleven tabs do not fit a phone: the open one is brought into view inside the strip, sideways only (scrollIntoView
 * would also scroll the page), and an arrow shows on the side where tabs are hidden. Arrow keys, Home and End move between tabs, as in the shared one.
 */
import { useEffect, useRef, type KeyboardEvent } from 'react';
import type { LucideIcon } from 'lucide-react';
import { StripArrows, scrollStrip, useStripOverflow } from '@/components/ui/strip-arrows';
import { scrollBehavior } from '@/lib/motion';
import { cn } from '@/lib/utils';

export const PBX_TAB_PANEL_ID = 'pbx-tab-panel';
export const pbxTabId = (id: string) => `pbx-tab-${id}`;

export interface PBXTabBarProps {
  tabs: { id: string; label: string; icon: LucideIcon; badge?: number }[];
  active: string;
  onChange: (id: string) => void;
}

export function PBXTabBar({ tabs, active, onChange }: PBXTabBarProps) {
  const strip = useRef<HTMLElement>(null);
  const hidden = useStripOverflow(strip);

  useEffect(() => {
    const el = strip.current;
    const tab = el?.querySelector<HTMLElement>('[aria-selected="true"]');
    if (!el || !tab || typeof el.scrollTo !== 'function') return;
    const box = el.getBoundingClientRect();
    const at = tab.getBoundingClientRect();
    const left = el.scrollLeft + (at.left - box.left) - (el.clientWidth - at.width) / 2;
    el.scrollTo({ left: Math.max(0, left), behavior: scrollBehavior() });
  }, [active]);

  const onKeyDown = (e: KeyboardEvent) => {
    const now = tabs.findIndex((tab) => tab.id === active);
    const next = { ArrowRight: (now + 1) % tabs.length, ArrowLeft: (now - 1 + tabs.length) % tabs.length, Home: 0, End: tabs.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    onChange(tabs[next].id);
    strip.current?.querySelectorAll<HTMLElement>('[role="tab"]')[next]?.focus({ preventScroll: true });
  };

  return (
    <div className="relative border-b border-border">
      <StripArrows hidden={hidden} onScroll={(side) => scrollStrip(strip.current, side)} />
      <nav ref={strip} role="tablist" onKeyDown={onKeyDown} className="flex gap-1 -mb-px overflow-x-auto scrollbar-hide">
        {tabs.map(({ id, label, icon: TabIcon, badge }) => (
          <button
            key={id}
            id={pbxTabId(id)}
            type="button"
            role="tab"
            aria-selected={active === id}
            aria-controls={PBX_TAB_PANEL_ID}
            tabIndex={active === id ? 0 : -1}
            onClick={() => onChange(id)}
            className={cn(
              'flex items-center gap-2 py-3 px-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap',
              active === id
                ? 'border-primary text-primary'
                : 'border-transparent text-muted-foreground hover:text-foreground hover:border-border',
            )}
          >
            <TabIcon className="h-4 w-4" />
            {label}
            {!!badge && (
              <span className="px-1.5 py-0.5 text-xs bg-destructive text-destructive-foreground rounded-full">
                {badge}
              </span>
            )}
          </button>
        ))}
      </nav>
    </div>
  );
}
