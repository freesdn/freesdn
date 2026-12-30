// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN Design System - Bulk Actions Bar Component
 * 
 * Consistent bulk actions bar that appears when items are selected.
 * Used across all data pages for enterprise-grade consistency.
 * Includes Django admin-style "select all" functionality.
 */

import { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { motion, AnimatePresence } from 'framer-motion';
import { CheckSquare, X, LucideIcon } from 'lucide-react';
import { cn } from '../../lib/utils';

// The pill uses the inverted surface (bg-foreground), so its focus ring uses
// the inverted ring colour to stay visible against it.
const PILL_FOCUS =
  'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-background focus-visible:ring-offset-2 focus-visible:ring-offset-foreground';

interface BulkAction {
  label: string;
  icon?: LucideIcon;
  onClick: () => void;
  disabled?: boolean;
  variant?: 'default' | 'outline' | 'destructive';
}

interface BulkActionsBarProps {
  /** Number of selected items */
  selectedCount: number;
  /** Clear selection callback */
  onClear: () => void;
  /** Action buttons (new declarative API) */
  actions?: BulkAction[];
  /** Action buttons (legacy children API) */
  children?: ReactNode;
  /**
   * Not shown. The count reads "3 selected" in every language: the bar used to append an English "s" to the
   * caller's translated noun ("3 policys", "已选择 3 个设备s"). Kept so existing callers still type-check.
   */
  itemName?: string;
  /** Additional className */
  className?: string;
  /** Total count of all items (for "select all" feature) */
  totalCount?: number;
  /** Callback to select all items */
  onSelectAll?: () => void;
  /** Whether all items on current page are selected */
  isAllPageSelected?: boolean;
}

export function BulkActionsBar({
  selectedCount,
  onClear,
  actions,
  children,
  className,
  totalCount,
  onSelectAll,
  isAllPageSelected,
}: BulkActionsBarProps) {
  const { t } = useTranslation('common');
  const isAllSelected = totalCount !== undefined && selectedCount === totalCount;
  const showSelectAllLink = isAllPageSelected && totalCount && selectedCount < totalCount && onSelectAll;

  // Don't show if nothing selected
  if (selectedCount === 0) return null;

  return (
    <AnimatePresence>
      <motion.div
        initial={{ opacity: 0, y: 20, scale: 0.95 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        exit={{ opacity: 0, y: 20, scale: 0.95 }}
        className={cn(
          'fixed bottom-6 left-1/2 -translate-x-1/2 z-50',
          'flex items-center gap-2 rounded-full',
          // Dark in the light theme: without on-dark, "Delete" took the red that is written for a white page.
          'bg-foreground text-background on-dark',
          'shadow-2xl ring-1 ring-foreground/10',
          'px-2 py-2',
          // Stays inside the viewport: the pill scrolls. On a phone nothing showed that it does, and the last
          // button was cut off, so there it takes the width of the screen and its buttons wrap.
          'max-w-[calc(100vw-1rem)] overflow-x-auto scrollbar-hide',
          'max-sm:inset-x-2 max-sm:max-w-none max-sm:translate-x-0 max-sm:flex-wrap max-sm:justify-center max-sm:rounded-2xl',
          className,
        )}
      >
        {/* No label wraps: Chinese ones broke after each character. */}
        <div className="flex shrink-0 items-center gap-2 whitespace-nowrap pl-3">
          <CheckSquare className="h-4 w-4" />
          <span className="text-sm font-medium">
            {t('BulkActionsBar.selectedCount', { count: selectedCount })}
          </span>
          {showSelectAllLink && (
            <>
              <span className="opacity-50">·</span>
              <button
                type="button"
                onClick={onSelectAll}
                className={cn('rounded-sm text-sm font-medium underline-offset-2 hover:underline', PILL_FOCUS)}
              >
                {t('BulkActionsBar.selectAll', { count: totalCount })}
              </button>
            </>
          )}
          {isAllSelected && totalCount && totalCount > selectedCount && (
            <span className="text-sm text-muted-foreground">{t('BulkActionsBar.all')}</span>
          )}
        </div>

        <div className="mx-1 h-5 w-px shrink-0 bg-background/20 max-sm:hidden" />

        <div className="flex shrink-0 items-center gap-1 whitespace-nowrap max-sm:shrink max-sm:flex-wrap max-sm:justify-center">
          {actions?.map((action, index) => {
            const Icon = action.icon;
            const isDestructive = action.variant === 'destructive';
            return (
              <button
                key={index}
                type="button"
                onClick={action.onClick}
                disabled={action.disabled}
                className={cn(
                  'inline-flex items-center gap-2 rounded-full px-3 py-1.5 text-sm font-medium',
                  'transition-colors hover:bg-background/10 disabled:opacity-50',
                  PILL_FOCUS,
                  // The pill is inverted: dark in the light theme, light in
                  // the dark theme. red-400 alone read at under 3:1 on the
                  // light pill, i.e. in the default theme.
                  isDestructive &&
                    'text-red-400 hover:bg-red-400/10 hover:text-red-300 dark:text-red-700 dark:hover:bg-red-700/10 dark:hover:text-red-800',
                )}
              >
                {Icon && <Icon className="h-4 w-4" />}
                {action.label}
              </button>
            );
          })}
          {children}
          <button
            type="button"
            onClick={onClear}
            className={cn(
              'inline-flex items-center justify-center rounded-full p-1.5',
              'transition-colors hover:bg-background/10',
              PILL_FOCUS,
            )}
            aria-label={t('BulkActionsBar.clearSelection')}
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </motion.div>
    </AnimatePresence>
  );
}
