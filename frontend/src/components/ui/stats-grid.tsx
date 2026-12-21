// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN Design System - Stats Grid Component
 * 
 * Consistent statistics grid layout with animated cards.
 * Used across all pages for enterprise-grade consistency.
 */

import { motion } from 'framer-motion';
import { LucideIcon } from 'lucide-react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Card, CardContent } from './card';
import { Skeleton } from './skeleton';
import { cn } from '../../lib/utils';
import { formatLocale } from '@/lib/formatLocale';
import { formatPercent } from '@/lib/number';

// ============================================================================
// Types
// ============================================================================

type StatVariant = 'default' | 'primary' | 'success' | 'warning' | 'destructive' | 'info';

interface StatItem {
  /** Stat title/label */
  title: string;
  /** Stat value */
  value: string | number;
  /** Icon to display */
  icon: LucideIcon;
  /** Color variant */
  variant?: StatVariant;
  /** Additional description */
  description?: string;
  /** This card's read failed with nothing cached: "-" and "Could not be read" (see StatsGrid `unavailable`). */
  unavailable?: boolean;
  /** Trend indicator */
  trend?: {
    value: number;
    direction: 'up' | 'down';
  };
  /** Make the card a router link to this path (Alerts → /alerts/incidents pattern) */
  linkTo?: string;
  /** Make the card a clickable button with this onClick handler */
  onClick?: () => void;
}

interface StatsGridProps {
  /** Array of stat items */
  stats: StatItem[];
  /**
   * Columns at full width. Match it to the number of cards so none is left
   * alone on a row: five cards want columns={5}. Narrower screens step down
   * (see GRID_COLS); a last card that would sit alone on a two-column row
   * spans the row instead.
   */
  columns?: StatsColumns;
  /** Loading state */
  isLoading?: boolean;
  /**
   * The read behind the cards failed and nothing earlier is cached: each card shows "-" and says it could not be
   * read. Counts computed from an empty list would say 0, which the server never said.
   */
  unavailable?: boolean;
  /** Animation delay */
  delay?: number;
  /** Additional className */
  className?: string;
}

type StatsColumns = 2 | 3 | 4 | 5 | 6;

// ============================================================================
// Responsive columns
// ============================================================================

// Each count steps down at narrower widths without stranding a card: 3 goes
// straight from one column to three (two would leave the third alone), 5 and
// 6 pass through three. Wherever the grid is two columns wide, an odd last
// card spans both so the row is never half empty. Breakpoints are viewport
// widths; the sidebar takes 256px from lg up, which is why five and six
// columns wait for xl.
const GRID_COLS: Record<StatsColumns, string> = {
  2: 'grid-cols-2 [&>*:last-child:nth-child(odd)]:col-span-2',
  3: 'grid-cols-1 sm:grid-cols-3',
  4: 'grid-cols-2 md:grid-cols-4 max-md:[&>*:last-child:nth-child(odd)]:col-span-2',
  5: 'grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 max-sm:[&>*:last-child:nth-child(odd)]:col-span-2',
  6: 'grid-cols-2 sm:grid-cols-3 xl:grid-cols-6',
};

// ============================================================================
// Variant Colors
// ============================================================================

const variantColors: Record<StatVariant, string> = {
  default: 'text-muted-foreground bg-muted/50',
  primary: 'text-primary bg-primary/10',
  success: 'text-success bg-success/10',
  warning: 'text-warning bg-warning/10',
  destructive: 'text-destructive bg-destructive/10',
  info: 'text-info bg-info/10',
};

// ============================================================================
// Loading Skeleton
// ============================================================================

function StatsSkeleton({ columns = 4, className }: { columns?: StatsColumns; className?: string }) {
  return (
    <div
      className={cn('grid gap-3 sm:gap-4', GRID_COLS[columns] ?? GRID_COLS[4], className)}
      aria-busy="true"
      data-testid="stats-skeleton"
    >
      {Array.from({ length: columns }).map((_, i) => (
        <Card key={i}>
          <CardContent noOffset className="p-4">
            <div className="flex items-center gap-3">
              <Skeleton className="h-10 w-10 rounded-lg" />
              <div className="space-y-2">
                <Skeleton className="h-6 w-12" />
                <Skeleton className="h-3 w-20" />
              </div>
            </div>
          </CardContent>
        </Card>
      ))}
    </div>
  );
}

// ============================================================================
// Stat Card Component
// ============================================================================

interface StatCardProps extends StatItem {
  index: number;
  delay: number;
}

/** Values longer than these (characters) step down a size, then another. */
const LONG_VALUE = 8;
const VERY_LONG_VALUE = 14;

function StatCard({ title, value, icon: Icon, variant = 'primary', description, trend, linkTo, onClick, index, delay }: StatCardProps) {
  const isClickable = !!(linkTo || onClick);
  // Numbers get the locale's grouping (24,305, not 24305) on every page.
  const valueText = typeof value === 'number' ? value.toLocaleString(formatLocale()) : typeof value === 'string' ? value : '';

  // Inner card body · the canonical icon-LEFT + value-stack-RIGHT layout.
  // items-center vertically centers the icon block against the text stack
  // so the card reads as one balanced row regardless of how many lines of
  // description are present. This is the look used by PoE / Network Discovery.
  const body = (
    <Card
      className={cn(
        'overflow-hidden h-full',
        isClickable && 'transition-all hover:shadow-md hover:border-primary/30 cursor-pointer',
      )}
    >
      <CardContent noOffset className="@container p-4 sm:p-5">
        {/* In a narrow card the icon sits above the value: beside it, a
            half-width card on a phone left about 86 px for the value, and a
            quarter-width card at 1024 with the sidebar open left 66 px, cutting
            "203.0.113.10", "18d 4h 12m" and even "Online" short. The switch
            follows the card's own width (container query), not the screen's. */}
        <div className="flex flex-col items-start gap-2.5 @[13rem]:flex-row @[13rem]:items-center @[13rem]:gap-4" data-testid="stat-card-body">
          <div
            className={cn(
              'flex h-9 w-9 sm:h-11 sm:w-11 items-center justify-center rounded-lg flex-shrink-0',
              variantColors[variant],
            )}
          >
            <Icon className="h-5 w-5 sm:h-[1.4rem] sm:w-[1.4rem]" />
          </div>
          <div className="min-w-0 w-full @[13rem]:w-auto @[13rem]:flex-1">
            <div className="flex items-baseline gap-2">
              <p
                className={cn(
                  'min-w-0 font-bold tracking-tight tabular-nums text-foreground',
                  // An address or a "288 / 520" ratio did not fit a quarter-
                  // width card at the full size and was cut to "203.0.113...";
                  // long values step down a size. A very long one (a stored
                  // version, "2.7.2-RELEASE (stored)") wraps to a second line
                  // rather than losing its marker to an ellipsis.
                  valueText.length > VERY_LONG_VALUE
                    ? 'leading-tight line-clamp-2 break-words text-base @[13rem]:text-xl'
                    : valueText.length > LONG_VALUE
                      ? 'leading-none truncate text-lg @[13rem]:text-2xl'
                      : 'leading-none truncate text-2xl @[13rem]:text-[1.7rem]',
                )}
                title={valueText || undefined}
              >
                {typeof value === 'number' ? valueText : value}
              </p>
              {trend && (
                <span
                  className={cn(
                    'text-xs font-medium',
                    trend.direction === 'up' ? 'text-success' : 'text-destructive',
                  )}
                >
                  {trend.direction === 'up' ? '↑' : '↓'} {formatPercent(Math.abs(trend.value))}
                </span>
              )}
            </div>
            {/* Two lines before an ellipsis: at 390 px a card is about 170 px
                wide and one line cut "Total Controllers" to "Total Controll...". */}
            <p className="text-xs sm:text-sm text-muted-foreground mt-1 line-clamp-2 break-words" title={typeof title === 'string' ? title : undefined}>{title}</p>
            {description && (
              <p className="text-[11px] sm:text-xs text-muted-foreground mt-0.5 line-clamp-2 break-words" title={typeof description === 'string' ? description : undefined}>
                {description}
              </p>
            )}
          </div>
        </div>
      </CardContent>
    </Card>
  );

  // Wrap in motion + (Link | button | div) based on interactivity.
  // Clickable cards are tab stops; give them the same focus ring as buttons.
  const focusRing =
    'rounded-lg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background';
  const wrapped = linkTo ? (
    <Link to={linkTo} className={cn('block h-full', focusRing)}>
      {body}
    </Link>
  ) : onClick ? (
    <button type="button" onClick={onClick} className={cn('block h-full w-full text-left', focusRing)}>
      {body}
    </button>
  ) : (
    body
  );

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: delay + index * 0.05 }}
      className="min-w-0"
    >
      {wrapped}
    </motion.div>
  );
}

// ============================================================================
// Main Stats Grid Component
// ============================================================================

export function StatsGrid({
  stats,
  columns = 4,
  isLoading = false,
  unavailable = false,
  delay = 0.1,
  className,
}: StatsGridProps) {
  const { t } = useTranslation('common');
  if (isLoading) {
    return <StatsSkeleton columns={columns} className={className} />;
  }

  return (
    <div className={cn('grid gap-3 sm:gap-4', GRID_COLS[columns] ?? GRID_COLS[4], className)}>
      {stats.map((stat, index) => (
        <StatCard
          key={stat.title}
          {...stat}
          {...(unavailable || stat.unavailable ? { value: '-', description: t('StatsGrid.unavailable'), trend: undefined } : {})}
          index={index}
          delay={delay}
        />
      ))}
    </div>
  );
}

// ============================================================================
// Exports
// ============================================================================

export type { StatItem, StatVariant, StatsColumns };
export { StatsSkeleton };
