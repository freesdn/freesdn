// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Unified Search Bar Component
 * 
 * Provides a consistent full-width search input across all pages.
 * Features: search icon, clear (X) button, full-width, keyboard accessible.
 * 
 * Usage:
 * <SearchBar
 *   value={searchQuery}
 *   onChange={setSearchQuery}
 *   placeholder="Search devices by name, MAC, IP..."
 * />
 */

import { useEffect, useRef, useState } from 'react';
import { Search, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/utils';
import { Input } from '@/components/ui/input';
import { useRememberedSearch } from '@/hooks/useRememberedSearch';

export interface SearchBarProps {
  /** Current search value */
  value: string;
  /** Change handler - receives the new value string */
  onChange: (value: string) => void;
  /** Placeholder text */
  placeholder?: string;
  /** Additional CSS classes for the wrapper */
  className?: string;
  /**
   * How many items the list shows for the current search. When given, a screen reader hears "12 results" (or "No
   * results") once typing pauses. Only a change of the search text is announced: data that loads or refreshes on
   * its own (first load, live mode) stays quiet.
   */
  resultCount?: number;
  /**
   * The count is not ready yet (the server is still running the search): the announcement waits until it is, so
   * it never reads the previous search's number.
   */
  resultsPending?: boolean;
  /** `sm`: the 32px-high, smaller-text field used in dialogs, pickers and dense toolbars. */
  size?: 'default' | 'sm';
}

/** Polite live region for a search: the count after a short pause, once per change of the search text. */
function ResultAnnouncer({ value, count, pending }: { value: string; count: number; pending: boolean }) {
  const { t } = useTranslation('common');
  const [message, setMessage] = useState('');
  const announced = useRef(value);
  useEffect(() => {
    if (pending || value === announced.current) return;
    const id = window.setTimeout(() => {
      announced.current = value;
      setMessage(count === 0 ? t('SearchBar.noResults') : t('SearchBar.results', { count }));
    }, 600);
    return () => window.clearTimeout(id);
  }, [value, count, pending, t]);
  return (
    <span aria-live="polite" aria-atomic="true" data-testid="search-results-status" className="sr-only">
      {message}
    </span>
  );
}

export function SearchBar({
  value,
  onChange,
  placeholder,
  className,
  resultCount,
  resultsPending = false,
  size = 'default',
}: SearchBarProps) {
  const sm = size === 'sm';
  const { t } = useTranslation('common');
  const resolvedPlaceholder = placeholder ?? t('SearchBar.placeholder');
  const wrapper = useRef<HTMLDivElement>(null);
  // Back or reload returns to the list as it was left (see useRememberedSearch).
  useRememberedSearch(wrapper, resolvedPlaceholder, value, onChange);
  return (
    // Grows like flex-1, but from a 14rem basis: in a wrapping toolbar the filters move to the next line before the
    // search is squeezed to its icon (it was 64-75px at 768-1024 on several pages); alone on a phone it still shrinks.
    <div ref={wrapper} data-remembered-search={resolvedPlaceholder} className={cn('relative flex-[1_1_14rem]', className)}>
      <Search
        className={cn(
          'absolute top-1/2 -translate-y-1/2 text-muted-foreground pointer-events-none',
          sm ? 'left-2.5 h-3.5 w-3.5' : 'left-3 h-4 w-4',
        )}
      />
      <Input
        type="text"
        placeholder={resolvedPlaceholder}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className={sm ? 'h-8 pl-8 pr-8 text-sm' : 'pl-9 pr-9'}
        aria-label={resolvedPlaceholder}
      />
      {value && (
        <button
          type="button"
          onClick={() => onChange('')}
          className={cn(
            'absolute top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground transition-colors',
            sm ? 'right-2.5' : 'right-3',
          )}
          aria-label={t('SearchBar.clear')}
        >
          <X className={sm ? 'h-3.5 w-3.5' : 'h-4 w-4'} />
        </button>
      )}
      {resultCount !== undefined && <ResultAnnouncer value={value} count={resultCount} pending={resultsPending} />}
    </div>
  );
}

export default SearchBar;
