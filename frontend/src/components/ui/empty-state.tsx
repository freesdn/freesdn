// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Empty State Component
 * 
 * Consistent empty state UI for lists, tables, and pages
 */

import { useContext, useState, type ComponentProps } from 'react';
import { QueryClientContext } from '@tanstack/react-query';
import { AlertTriangle, Info, LucideIcon, Package, Search, Plus, RefreshCw, X } from 'lucide-react';
import { getApiErrorMessage, loadFailureText } from '@/lib/api/errors';
import { isNotSupportedError } from '@/lib/api/liveRead';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { Button } from './button';
import { cn } from '@/lib/utils';
import { relativeTime } from '@/lib/relativeTime';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useMounted } from '@/hooks/use-mounted';

/**
 * "Try again" for a read that failed. The failure stays on screen while the read is repeated, so the button says that
 * it works: from the click until every read it started has ended. It is not disabled meanwhile, which would drop the
 * keyboard focus; another click does nothing.
 */
function RetryButton({ onRetry, label, iconClassName, ...props }: { onRetry: () => unknown; label: string; iconClassName: string } & ComponentProps<typeof Button>) {
  const cache = useContext(QueryClientContext)?.getQueryCache();
  const [busy, setBusy] = useState(false);
  const mounted = useMounted();
  const retry = async () => {
    if (busy) return;
    setBusy(true);
    const running = () => cache?.findAll({ fetchStatus: 'fetching' }) ?? [];
    const before = new Set(running());
    try {
      const own = onRetry();
      const started = running().filter((query) => !before.has(query) || query.state.status === 'error');
      // At least long enough to be seen: a read that fails at once would leave the click without any sign.
      await Promise.allSettled([own, new Promise((done) => setTimeout(done, 400)), ...started.map((query) => query.promise)]);
    } finally {
      if (mounted.current) setBusy(false);
    }
  };
  return (
    <Button {...props} onClick={() => void retry()} aria-busy={busy}>
      <RefreshCw className={cn(iconClassName, busy && 'animate-spin')} aria-hidden="true" />
      {label}
    </Button>
  );
}

interface EmptyStateProps {
  icon?: LucideIcon;
  title: string;
  description?: string;
  action?: {
    label: string;
    onClick: () => void;
    icon?: LucideIcon;
    /** Reads again what failed: the button says that it works until the reads have ended. */
    retry?: boolean;
  };
  secondaryAction?: {
    label: string;
    onClick: () => void;
  };
  /** Where the page belongs, as a link. Only the default variant shows it. */
  back?: { label: string; to: string };
  /** 1 when this stands in place of a whole page, which has no other heading then. */
  headingLevel?: 1 | 2;
  className?: string;
  variant?: 'default' | 'compact' | 'card';
  /** `destructive` tints the icon for failures. */
  tone?: 'neutral' | 'destructive';
  /** ARIA role for the container, e.g. `alert` for a failure. */
  role?: string;
}

/**
 * What the server says whenever an Omada controller refuses a read. A newer console often has the function under an
 * address FreeSDN does not use, so the page says what is true in both cases, in its own language.
 */
const OMADA_NOT_OFFERED = 'This version of the Omada controller does not offer this function';

/**
 * What a list shows when its search left nothing. A page's first-use empty state ("No events have been recorded
 * yet", "Add your first ...") read as if there were no data at all, so a search that matches nothing shows this
 * instead, with a button that clears the search.
 */
export function SearchEmptyState({
  query,
  onClear,
  variant = 'default',
  className,
}: {
  query: string;
  onClear?: () => void;
  variant?: EmptyStateProps['variant'];
  className?: string;
}) {
  const { t } = useTranslation('common');
  return (
    <EmptyState
      icon={Search}
      title={t('SearchBar.noMatchTitle')}
      description={t('SearchBar.noMatchDescription', { query: query.trim() })}
      action={onClear ? { label: t('SearchBar.clear'), onClick: onClear, icon: X } : undefined}
      variant={variant}
      className={className}
    />
  );
}

export function EmptyState({
  icon: Icon = Package,
  title,
  description,
  action,
  secondaryAction,
  back,
  headingLevel = 2,
  className,
  variant = 'default',
  tone = 'neutral',
  role,
}: EmptyStateProps) {
  const ActionIcon = action?.icon || Plus;
  const actionButton = (size?: 'sm') => {
    if (!action) return null;
    const look = size ? ({ size, variant: 'outline' } as const) : {};
    if (action.retry) return <RetryButton {...look} onRetry={action.onClick} label={action.label} iconClassName="mr-2 h-4 w-4" />;
    return (
      <Button {...look} onClick={action.onClick}>
        <ActionIcon className="mr-2 h-4 w-4" />
        {action.label}
      </Button>
    );
  };
  const iconWrap = tone === 'destructive' ? 'bg-destructive/10' : 'bg-muted';
  const iconColor = tone === 'destructive' ? 'text-destructive' : 'text-muted-foreground';

  if (variant === 'compact') {
    return (
      <div className={cn('flex items-center justify-center py-8 text-center', className)} role={role} data-empty-state={tone}>
        <div className="space-y-2 max-w-sm">
          <div className={cn('mx-auto flex h-12 w-12 items-center justify-center rounded-full', iconWrap)}>
            <Icon className={cn('h-6 w-6', iconColor)} aria-hidden="true" />
          </div>
          <p className="text-sm font-medium text-foreground">{title}</p>
          {description && (
            <p className="text-xs text-muted-foreground">{description}</p>
          )}
          {actionButton('sm')}
        </div>
      </div>
    );
  }

  if (variant === 'card') {
    return (
      <div className={cn(
        'flex flex-col items-center justify-center rounded-lg border border-dashed p-8 text-center',
        className
      )} role={role} data-empty-state={tone}>
        <div className={cn('flex h-14 w-14 items-center justify-center rounded-full', iconWrap)}>
          <Icon className={cn('h-6 w-6', iconColor)} aria-hidden="true" />
        </div>
        <h2 className="mt-4 text-lg font-semibold">{title}</h2>
        {description && (
          <p className="mt-2 text-sm text-muted-foreground max-w-sm">{description}</p>
        )}
        {(action || secondaryAction) && (
          <div className="mt-6 flex items-center gap-2">
            {actionButton()}
            {secondaryAction && (
              <Button variant="outline" onClick={secondaryAction.onClick}>
                {secondaryAction.label}
              </Button>
            )}
          </div>
        )}
      </div>
    );
  }

  // Default variant
  const Heading = headingLevel === 1 ? 'h1' : 'h2';
  return (
    <div className={cn('flex flex-col items-center justify-center px-4 py-12 sm:py-16 text-center', className)} role={role} data-empty-state={tone}>
      <div className={cn('flex h-16 w-16 sm:h-20 sm:w-20 items-center justify-center rounded-full', iconWrap)}>
        <Icon className={cn('h-8 w-8 sm:h-10 sm:w-10', iconColor)} aria-hidden="true" />
      </div>
      <Heading className="mt-6 text-xl font-semibold">{title}</Heading>
      {description && (
        <p className="mt-2 text-muted-foreground max-w-md">{description}</p>
      )}
      {(action || secondaryAction || back) && (
        <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
          {actionButton()}
          {secondaryAction && (
            <Button variant="outline" onClick={secondaryAction.onClick}>
              {secondaryAction.label}
            </Button>
          )}
          {back && (
            <Button variant="outline" asChild>
              <Link to={back.to}>{back.label}</Link>
            </Button>
          )}
        </div>
      )}
    </div>
  );
}

// Pre-built empty states for common scenarios
export function NoResultsState({ 
  searchQuery, 
  onClear 
}: {
  searchQuery?: string;
  onClear?: () => void;
}) {
  const { t } = useTranslation('common');
  return (
    <EmptyState
      icon={Search}
      title={t('EmptyState.noResults.title')}
      description={searchQuery
        ? t('EmptyState.noResults.descriptionWithQuery', { query: searchQuery })
        : t('EmptyState.noResults.description')
      }
      // With no search text, what hides every row is a filter, and the button clears filters.
      action={onClear ? { label: t(searchQuery ? 'EmptyState.noResults.clear' : 'EmptyState.noResults.clearFilters'), onClick: onClear } : undefined}
    />
  );
}

export function NoDataState({
  type = 'items',
  onAdd,
}: {
  type?: string;
  onAdd?: () => void;
}) {
  const { t } = useTranslation('common');
  const singular = type.replace(/s$/, '');
  return (
    <EmptyState
      icon={Package}
      title={t('EmptyState.noData.title', { type })}
      description={t('EmptyState.noData.description', { type: singular })}
      action={onAdd ? { label: t('EmptyState.noData.add', { type: singular }), onClick: onAdd } : undefined}
    />
  );
}

export function ErrorState({
  message,
  error,
  onRetry,
  back,
  variant,
  className,
}: {
  /** Text to show. With `error` too, the server's own words come first when it refused or is busy. */
  message?: string;
  /** The thrown value (a query error); its server message is shown. */
  error?: unknown;
  onRetry?: () => void;
  /**
   * For an error that takes the place of the whole page: the list it belongs to. Without it such a page said "Error"
   * under no heading, not what had failed, and had no way back.
   */
  back?: { label: string; to: string };
  /** `back` is for the default one, which takes a whole page: the other two do not show it. */
  variant?: 'default' | 'compact' | 'card';
  className?: string;
}) {
  const { t } = useTranslation('common');
  // A 501 is the answer of a controller or device without this function, not a failure: its own words, and no retry,
  // because a second try answers the same.
  if (isNotSupportedError(error)) {
    const reason = getApiErrorMessage(error, t('EmptyState.notOffered.description'));
    return (
      <EmptyState icon={Info} role="status" variant={variant} className={className} headingLevel={back ? 1 : 2} back={back}
        title={t('EmptyState.notOffered.title')} description={reason === OMADA_NOT_OFFERED ? t('EmptyState.notOffered.omadaVersion') : reason} />
    );
  }
  const description =
    message !== undefined
      ? loadFailureText(error, message)
      : error ? getApiErrorMessage(error, t('EmptyState.error.description')) : t('EmptyState.error.description');
  return (
    <EmptyState
      icon={AlertTriangle}
      tone="destructive"
      role="alert"
      variant={variant}
      className={className}
      title={t(back ? 'EmptyState.error.pageTitle' : 'EmptyState.error.title')}
      headingLevel={back ? 1 : 2}
      back={back}
      description={description}
      action={onRetry ? { label: t('EmptyState.error.retry'), onClick: onRetry, retry: true } : undefined}
    />
  );
}

/**
 * InlineErrorBanner · compact in-page error bar for partial failures.
 * Use when SOME data loaded but a sub-query failed.
 *
 *   {hasError && <InlineErrorBanner>Some metrics failed to load.</InlineErrorBanner>}
 */
export function InlineErrorBanner({
  children,
  onRetry,
  className,
}: {
  children: React.ReactNode;
  onRetry?: () => void;
  className?: string;
}) {
  const { t } = useTranslation('common');
  return (
    <div
      className={cn(
        'flex items-center gap-3 rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-3',
        className,
      )}
      role="alert"
    >
      <AlertTriangle className="h-5 w-5 text-destructive flex-shrink-0" aria-hidden="true" />
      <div className="flex-1 min-w-0 text-sm text-foreground break-words">{children}</div>
      {onRetry && (
        <RetryButton size="sm" variant="ghost" onRetry={onRetry} className="shrink-0" label={t('EmptyState.inlineError.retry')} iconClassName="mr-1.5 h-3.5 w-3.5" />
      )}
    </div>
  );
}

/** What FailedRead looks at: a useQuery result fits. */
export interface ReadState {
  isError: boolean;
  data: unknown;
  error: unknown;
  refetch: () => unknown;
}

/**
 * Shown when a read failed and there is nothing from before: the reason and a retry, beside a select or a list that
 * would otherwise read as "there are none". Renders nothing in every other case.
 */
export function FailedRead({ read, className }: { read: ReadState; className?: string }) {
  if (!read.isError || read.data !== undefined) return null;
  return (
    <InlineErrorBanner onRetry={() => void read.refetch()} className={className}>
      {getApiErrorMessage(read.error)}
    </InlineErrorBanner>
  );
}

/**
 * A record that loaded once and whose refresh then failed stays on screen. Without a word it reads as current: a
 * gateway "Online" and "last seen" that the server could no longer confirm. Say that the refresh failed and how old
 * the shown read is.
 */
export function StaleReadBanner({
  show,
  updatedAt,
  onRetry,
  className,
}: {
  show: boolean;
  updatedAt: number;
  onRetry?: () => void;
  className?: string;
}) {
  const { t } = useTranslation('common');
  // The age keeps counting while the page stays open.
  useMinuteTick();
  if (!show) return null;
  return (
    <InlineErrorBanner onRetry={onRetry} className={className}>
      {t('EmptyState.staleRead', { when: relativeTime(updatedAt) ?? '-' })}
    </InlineErrorBanner>
  );
}

/**
 * For a view that reads again by itself: why the first read failed, or, over what the view still shows, that the
 * refresh did. One failed poll must not take away a list the operator is working with.
 */
export function ReadProblem({
  read,
  message,
  className,
}: {
  read: ReadState & { dataUpdatedAt: number };
  /** What could not be loaded; the server's own words come first when it refused or is busy. */
  message: string;
  className?: string;
}) {
  if (!read.isError) return null;
  const retry = () => void read.refetch();
  return read.data === undefined ? (
    <InlineErrorBanner onRetry={retry} className={className}>
      {loadFailureText(read.error, message)}
    </InlineErrorBanner>
  ) : (
    <StaleReadBanner show updatedAt={read.dataUpdatedAt} onRetry={retry} className={className} />
  );
}
